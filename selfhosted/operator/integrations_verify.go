package operator

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"
)

// checkIntegrations checks the integrations of names, or every one that the
// release has when names is empty.
func checkIntegrations(ctx context.Context, k *kube, client *http.Client, e integrationEnv, names []string, r *report) {
	known := []string{ssoListSpec.name}
	for _, spec := range integrationSpecs {
		known = append(known, spec.name)
	}
	for _, name := range names {
		if !slices.Contains(known, name) {
			r.fail(name, "not an integration: choose from "+strings.Join(known, ", "))
		}
	}
	configured := func(spec integrationSpec) bool { return e.value(spec.configured) != "" }
	specs := append(slices.Clone(integrationSpecs), ssoListSpec)
	if len(names) == 0 && !slices.ContainsFunc(specs, configured) {
		r.skip("integrations", "the release has none besides source control: nullify selfhosted integrations list shows what it can have")
	}
	for _, spec := range specs {
		switch {
		case len(names) > 0 && !slices.Contains(names, spec.name):
		case configured(spec):
			checkIntegration(ctx, k, client, e, spec, r)
		case len(names) > 0:
			setup := "integrations setup " + spec.name + " --apply"
			if spec.name == ssoListSpec.name {
				setup = "sso create <entra|okta|google|keycloak|oidc> --apply"
			}
			r.notChecked(spec.name, "the release does not have it", "nullify selfhosted "+setup)
		}
	}
}

// checkIntegration asks the vendor of an integration whether it accepts the
// keys of the release.
func checkIntegration(ctx context.Context, k *kube, client *http.Client, e integrationEnv, spec integrationSpec, r *report) {
	if spec.identity || spec.name == ssoListSpec.name {
		checkClientSecret(ctx, k, client, e.values, r)
		return
	}
	setup := "nullify selfhosted integrations setup " + spec.name + " --apply"
	secretName := e.value(spec.secretValue)
	if spec.name == "teams" && secretName == "" && e.values.Advanced.SCM.AzureDevOps.Enabled {
		secretName = firstNonEmpty(e.values.Advanced.SCM.AzureDevOps.ExistingSecret, e.value("advanced.scm.azureDevOps.existingSecret"))
	}
	if secretName == "" {
		r.add(checkResult{check: spec.name + " keys", status: statusFail, detail: spec.secretValue + " is empty", fix: setup})
		return
	}
	_, data, _, err := readSecret(ctx, k, secretName)
	if err != nil {
		r.fail(spec.name+" keys", err.Error())
		return
	}
	for _, key := range spec.secretKeys() {
		if len(data[key]) == 0 {
			r.add(checkResult{check: spec.name + " keys", status: statusFail, detail: "Secret " + secretName + " has no key " + key, fix: setup})
			return
		}
	}

	clientID, secret := e.value(spec.clientIDPath()), string(data["client-secret"])
	switch spec.name {
	case "slack":
		addClientResult(r, spec, setup, testSlackClient(ctx, client, clientID, secret))
		checkSlackEvents(ctx, client, e.webhook+slackWebhookPath, string(data["signing-secret"]), r)
	case "linear":
		endpoint := tokenEndpoint{URL: "https://api.linear.app/oauth/token", Methods: []string{"client_secret_post"}}
		addClientResult(r, spec, setup, testClientSecret(ctx, client, endpoint, clientID, secret, e.api+"/admin/integrations/linear/oauth/callback"))
		checkWebhookRoute(ctx, client, spec.name, e.webhook+linearWebhookPath, r)
	case "jira":
		endpoint := tokenEndpoint{URL: "https://auth.atlassian.com/oauth/token", Methods: []string{"client_secret_post"}}
		addClientResult(r, spec, setup, testClientSecret(ctx, client, endpoint, clientID, secret, e.api+"/admin/integrations/jira/oauth/callback"))
		checkWebhookRoute(ctx, client, spec.name, e.webhook+jiraWebhookPath, r)
	case "gitlab":
		base := strings.TrimSuffix(firstNonEmpty(e.value("advanced.scm.gitlab.baseURL"), "https://gitlab.com"), "/")
		addClientResult(r, spec, setup, testClientSecret(ctx, client, tokenEndpoint{URL: base + "/oauth/token"}, clientID, secret, e.api+"/admin/integrations/gitlab/connect/callback"))
	case "teams":
		tenantID := e.value("advanced.integrations.teams.tenantId")
		if tenantID == "" && e.values.Advanced.SCM.AzureDevOps.Enabled {
			tenantID = e.value("advanced.scm.azureDevOps.tenantId")
		}
		checkTeamsApp(ctx, client, spec, setup, tenantID, clientID, secret, r)
		if e.servesWebhooks(spec) {
			checkWebhookRoute(ctx, client, spec.name, e.webhook+teamsWebhookPath, r)
		}
	}
}

// addClientResult reports the answer of a vendor to the client id and the
// secret. Only a clear refusal is a failure.
func addClientResult(r *report, spec integrationSpec, setup string, err error) {
	check := spec.name + " client"
	switch {
	case err == nil:
		r.pass(check, spec.title+" does not refuse the client id and the client secret")
	case errors.Is(err, errClientRefused):
		r.add(checkResult{check: check, status: statusFail, detail: strings.Replace(err.Error(), errClientRefused.Error(), spec.title+" refuses the client id or the client secret", 1), fix: strings.Replace(setup, " --apply", " --rotate --apply", 1)})
	default:
		r.notChecked(check, "no clear answer to this machine: "+err.Error(), "run nullify selfhosted integrations check "+spec.name+" on a machine that reaches the vendor")
	}
}

// testSlackClient asks Slack about an authorization code that nobody has.
// invalid_code means that Slack did not refuse the client.
func testSlackClient(ctx context.Context, client *http.Client, clientID, secret string) error {
	var answer slackAnswer
	form := url.Values{"client_id": {clientID}, "client_secret": {secret}, "code": {"nullify-client-check"}}
	if _, err := vendorCall(ctx, client, http.MethodPost, slackAPI+"oauth.v2.access", nil, form, &answer); err != nil {
		return err
	}
	switch answer.Error {
	case "invalid_code":
		return nil
	case "invalid_client_id", "bad_client_secret":
		return fmt.Errorf("%w (%s)", errClientRefused, answer.Error)
	}
	return fmt.Errorf("%w: Slack answers %q to a test code, which does not tell", ErrInvalidOption, truncate(cell(answer.Error), 80))
}

// checkSlackEvents sends the test event of Slack, signed with the signing
// secret, to the public webhook host. The release answers with the challenge
// only when the route, the api and the signing secret are right.
func checkSlackEvents(ctx context.Context, client *http.Client, address, signingSecret string, r *report) {
	const check = "slack events"
	if !strings.HasPrefix(address, "https://") {
		r.add(checkResult{check: check, status: statusFail, detail: "the release has no public webhook host (exposure.webhooks.host), and the vendor calls the install from the internet", fix: "nullify selfhosted integrations setup slack --webhook-host <public DNS name> --apply"})
		return
	}
	challenge := rand.Text()
	body, _ := json.Marshal(map[string]string{"type": "url_verification", "challenge": challenge})
	stamp := strconv.FormatInt(time.Now().Unix(), 10)
	mac := hmac.New(sha256.New, []byte(signingSecret))
	_, _ = fmt.Fprintf(mac, "v0:%s:%s", stamp, body)

	status, answer, err := postWebhook(ctx, client, address, body, map[string]string{"X-Slack-Request-Timestamp": stamp, "X-Slack-Signature": "v0=" + hex.EncodeToString(mac.Sum(nil))})
	switch {
	case err != nil:
		r.notChecked(check, "this machine cannot reach "+address+": "+err.Error(), "check the DNS name, the certificate and the ingress of the public webhook host (exposure.webhooks)")
	case status == http.StatusOK && strings.Contains(answer, challenge):
		r.pass(check, address+" answers the test event of Slack")
	case status == http.StatusUnauthorized || status == http.StatusForbidden:
		r.add(checkResult{check: check, status: statusFail, detail: fmt.Sprintf("%s refuses a signed test event with HTTP %d", address, status),
			fix: "the api must run with the signing secret of the Slack app, and exposure.webhooks must admit Slack: nullify selfhosted health"})
	default:
		r.add(checkResult{check: check, status: statusFail, detail: fmt.Sprintf("%s answers a signed test event with HTTP %d and not with its challenge", address, status),
			fix: "check that the public webhook host goes to the webhook port of the api: nullify selfhosted doctor"})
	}
}

// expectedUnsignedWebhookStatus reports whether status is the handler's own
// unauthenticated refusal for an unsigned empty POST body. HTTP 403 is
// excluded because ingress IP allowlists and WAFs return 403 before traffic
// reaches the Nullify API.
func expectedUnsignedWebhookStatus(name string, status int) bool {
	switch name {
	case "linear":
		return status == http.StatusBadRequest || status == http.StatusUnauthorized
	case "jira":
		return status == http.StatusUnauthorized
	case "teams":
		return status == http.StatusUnauthorized
	default:
		return status == http.StatusBadRequest || status == http.StatusUnauthorized
	}
}

// checkWebhookRoute sends an event without a signature: the api refuses it,
// which shows that the public webhook host reaches the api.
func checkWebhookRoute(ctx context.Context, client *http.Client, name, address string, r *report) {
	check := name + " events"
	if !strings.HasPrefix(address, "https://") {
		r.add(checkResult{check: check, status: statusFail, detail: "the release has no public webhook host (exposure.webhooks.host), and the vendor calls the install from the internet", fix: "nullify selfhosted integrations setup " + name + " --webhook-host <public DNS name> --apply"})
		return
	}
	status, _, err := postWebhook(ctx, client, address, []byte("{}"), nil)
	fix := "check the DNS name, the certificate and the ingress of the public webhook host (exposure.webhooks): nullify selfhosted doctor"
	switch {
	case err != nil:
		r.notChecked(check, "this machine cannot reach "+address+": "+err.Error(), fix)
	case expectedUnsignedWebhookStatus(name, status):
		detail := fmt.Sprintf("%s answers and refuses an event without a signature (HTTP %d)", address, status)
		if name == "teams" {
			detail += ". This check does not read the messaging endpoint of the bot: it must be this address"
		}
		r.pass(check, detail)
	case status == http.StatusForbidden:
		r.add(checkResult{
			check:  check,
			status: statusFail,
			detail: fmt.Sprintf("%s returned HTTP 403 Forbidden before reaching the Nullify webhook handler (blocked by an ingress IP allowlist, WAF, or reverse proxy)", address),
			fix:    "check ingress IP allowlists (exposure.webhooks.allowFrom / whitelist-source-range) and WAF rules so the vendor and this check can reach " + address,
		})
	case status == http.StatusNotFound:
		r.add(checkResult{check: check, status: statusFail, detail: address + " has no route (HTTP 404)", fix: "upgrade the release when it is older than this command, else " + fix})
	default:
		r.add(checkResult{check: check, status: statusFail, detail: fmt.Sprintf("%s answers an event without a signature with HTTP %d, not with a refusal", address, status), fix: fix})
	}
}

func postWebhook(ctx context.Context, client *http.Client, address string, body []byte, header map[string]string) (int, string, error) {
	request, err := http.NewRequestWithContext(ctx, http.MethodPost, address, bytes.NewReader(body))
	if err != nil {
		return 0, "", err
	}
	request.Header.Set("Content-Type", "application/json")
	for key, value := range header {
		request.Header.Set(key, value)
	}
	response, err := client.Do(request)
	if err != nil {
		return 0, "", err
	}
	defer func() { _ = response.Body.Close() }()
	answer, err := io.ReadAll(io.LimitReader(response.Body, clientSecretAnswerLimit))
	return response.StatusCode, string(answer), err
}

// checkTeamsApp gets a token of the Entra application, as the release does,
// and compares its permissions with those that the product uses.
func checkTeamsApp(ctx context.Context, client *http.Client, spec integrationSpec, setup, tenant, clientID, secret string, r *report) {
	request, err := http.NewRequestWithContext(ctx, http.MethodPost, "https://login.microsoftonline.com/"+url.PathEscape(tenant)+"/oauth2/v2.0/token",
		strings.NewReader(url.Values{"grant_type": {"client_credentials"}, "client_id": {clientID}, "client_secret": {secret}, "scope": {"https://graph.microsoft.com/.default"}}.Encode()))
	if err != nil {
		addClientResult(r, spec, setup, err)
		return
	}
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	var answer struct {
		tokenError
		AccessToken string `json:"access_token"`
	}
	_, err = doJSON(withoutRedirects(client), request, &answer)
	switch {
	case err != nil:
	case answer.Error == "invalid_client", answer.Error == "unauthorized_client":
		err = fmt.Errorf("%w: %s", errClientRefused, truncate(cell(answer.Description), 240))
	case answer.AccessToken == "":
		err = fmt.Errorf("%w: Microsoft answers %q", ErrInvalidOption, truncate(cell(answer.Error+" "+answer.Description), 240))
	}
	addClientResult(r, spec, setup, err)
	if err != nil {
		return
	}

	const check = "teams permissions"
	granted, err := tokenRoles(answer.AccessToken)
	if err != nil {
		r.notChecked(check, err.Error(), "compare the permissions of the application in the Entra admin center with "+strings.Join(teamsPermissions, ", "))
		return
	}
	missing := slices.DeleteFunc(slices.Clone(teamsPermissions), func(permission string) bool { return slices.Contains(granted, permission) })
	if len(missing) > 0 {
		r.add(checkResult{check: check, status: statusFail, detail: "the application has no consent for " + strings.Join(missing, ", "),
			fix: "an administrator grants the permissions of the application: " + adminConsentURL(tenant, clientID) + " (first add them with " + setup + " --use-teams-cli)"})
		return
	}
	r.pass(check, "the application has "+strings.Join(teamsPermissions, ", "))
}

// tokenRoles are the application permissions of an access token. The check
// reads its own new token, so it needs no signature check.
func tokenRoles(token string) ([]string, error) {
	parts := strings.Split(token, ".")
	if len(parts) != 3 {
		return nil, fmt.Errorf("%w: the access token of Microsoft is not a JWT", ErrInvalidOption)
	}
	raw, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return nil, fmt.Errorf("read the access token of Microsoft: %w", err)
	}
	var claims struct {
		Roles []string `json:"roles"`
	}
	if err := json.Unmarshal(raw, &claims); err != nil {
		return nil, fmt.Errorf("read the access token of Microsoft: %w", err)
	}
	return claims.Roles, nil
}
