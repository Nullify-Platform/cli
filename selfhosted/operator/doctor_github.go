package operator

import (
	"bytes"
	"context"
	"crypto/subtle"
	"fmt"
	"io"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"time"
)

const (
	githubSecretCheck       = "github app secret"
	githubDexSecretCheck    = "github dex secret"
	githubWebhookCheck      = "github webhook"
	githubInstallationCheck = "github installation"
	githubDeliveriesCheck   = "github webhook deliveries"
)

type githubVerifyOptions struct {
	scmCAFile           string
	now                 time.Time
	client              *http.Client
	skipInstallRequired bool
}

func githubAppSecretName(k *kube, values *chartValues) string {
	if values != nil && strings.TrimSpace(values.GitHub.ExistingSecret) != "" {
		return strings.TrimSpace(values.GitHub.ExistingSecret)
	}
	if k != nil && strings.TrimSpace(k.release) != "" {
		return name(k.release, "github")
	}
	return githubAppSecret
}

type githubHookConfig struct {
	URL         string `json:"url"`
	ContentType string `json:"content_type"`
	Secret      string `json:"secret"`
	InsecureSSL string `json:"insecure_ssl"`
}

type githubHookDelivery struct {
	ID          int64  `json:"id"`
	Event       string `json:"event"`
	Status      string `json:"status"`
	StatusCode  int    `json:"status_code"`
	Redelivery  bool   `json:"redelivery"`
	DeliveredAt string `json:"delivered_at"`
}

// checkGitHubApp verifies the GitHub App Kubernetes Secret, Dex client-secret
// alignment, GitHub App JWT authentication, permissions, events, webhook
// configuration, installation state, and recent webhook deliveries.
func checkGitHubApp(ctx context.Context, k *kube, values *chartValues, r *report) {
	checkGitHubAppWithOptions(ctx, k, values, githubVerifyOptions{}, r)
}

func checkGitHubAppWithOptions(ctx context.Context, k *kube, values *chartValues, opts githubVerifyOptions, r *report) {
	if values == nil || !values.GitHub.Enabled || values.Advanced.Install.TestInstall {
		return
	}

	secretName := githubAppSecretName(k, values)
	_, data, found, err := readSecret(ctx, k, secretName)
	if err != nil {
		r.add(checkResult{
			check:  githubSecretCheck,
			status: statusFail,
			detail: err.Error(),
			fix:    "check that your kubeconfig user can read Secret " + secretName + " in namespace " + k.namespace,
		})
		return
	}
	if !found {
		r.add(checkResult{
			check:  githubSecretCheck,
			status: statusFail,
			detail: fmt.Sprintf("Secret %s does not exist", secretName),
			fix:    "run nullify selfhosted github create --apply, or create Secret " + secretName + " with keys private-key, webhook-secret and client-secret",
		})
		return
	}

	var secretProblems []string
	for _, keyName := range []string{"private-key", "webhook-secret", "client-secret"} {
		if len(bytes.TrimSpace(data[keyName])) == 0 {
			secretProblems = append(secretProblems, "missing or empty key "+keyName)
		}
	}

	key, keyErr := parseGitHubAppKey(data["private-key"])
	if len(bytes.TrimSpace(data["private-key"])) > 0 && keyErr != nil {
		secretProblems = append(secretProblems, "private-key: "+keyErr.Error())
	}

	appID := firstNonEmpty(strings.TrimSpace(string(values.GitHub.AppID)), strings.TrimSpace(string(data["app-id"])))
	if appID == "" {
		secretProblems = append(secretProblems, "App ID is empty in both github.appId and Secret key app-id")
	}

	if len(secretProblems) > 0 {
		r.add(checkResult{
			check:  githubSecretCheck,
			status: statusFail,
			detail: fmt.Sprintf("Secret %s: %s", secretName, strings.Join(secretProblems, "; ")),
			fix:    "run nullify selfhosted github create --apply --replace, or populate private-key, webhook-secret, client-secret and app-id in Secret " + secretName,
		})
		return
	}
	r.pass(githubSecretCheck, fmt.Sprintf("Secret %s has private-key, webhook-secret and client-secret (App %s)", secretName, appID))

	baseURL := strings.TrimSuffix(firstNonEmpty(values.GitHub.BaseURL, githubCom), "/")
	isGitHubCom := strings.EqualFold(baseURL, githubCom)
	dexSecretName, dexKeyName, usesDexGitHub := dexGitHubConnectorSecret(values, !isGitHubCom)
	if usesDexGitHub {
		checkGitHubDexSecret(ctx, k, secretName, data["client-secret"], dexSecretName, dexKeyName, r)
	}

	airGapped := values.Advanced.AirGapped || values.InstallProfile().IsAirgapped()
	if airGapped && isGitHubCom {
		r.skip(githubAppCheck, "the install is air-gapped: skipping live GitHub.com API checks")
		return
	}

	client := opts.client
	if client == nil {
		client, err = githubHTTPClient(ctx, k, values, opts.scmCAFile)
		if err != nil {
			r.add(checkResult{
				check:  githubAppCheck,
				status: statusFail,
				detail: err.Error(),
				fix:    "pass a valid PEM CA bundle with --scm-ca-file or configure advanced.trust.caConfigMap",
			})
			return
		}
	}

	now := opts.now
	if now.IsZero() {
		now = time.Now()
	}
	token, err := githubAppJWT(key, appID, now)
	if err != nil {
		r.fail(githubAppCheck, err.Error())
		return
	}

	api := githubAPIURL(baseURL)
	var app githubApp
	status, err := githubGet(ctx, client, api+"/app", token, &app)
	switch {
	case err != nil:
		r.add(checkResult{
			check:  githubAppCheck,
			status: statusWarn,
			detail: fmt.Sprintf("this machine cannot reach %s: %v", api, err),
			fix:    "run from a machine with network access to GitHub (and pass --scm-ca-file for a private CA) to verify the App, webhook and installations",
		})
		return
	case status == http.StatusUnauthorized:
		r.add(checkResult{
			check:  githubAppCheck,
			status: statusFail,
			detail: fmt.Sprintf("GitHub refuses private-key in Secret %s for App %s", secretName, appID),
			fix:    "verify github.appId and update private-key in Secret " + secretName + " with a valid private key from the GitHub App settings",
		})
		return
	case status != http.StatusOK:
		r.warn(githubAppCheck, fmt.Sprintf("GET %s/app answered HTTP %d", api, status))
		return
	}

	appSlug := firstNonEmpty(strings.TrimSpace(values.GitHub.AppSlug), strings.TrimSpace(string(data["app-slug"])))
	clientID := firstNonEmpty(strings.TrimSpace(values.GitHub.ClientID), strings.TrimSpace(string(data["client-id"])))
	ownerID := firstNonEmpty(strings.TrimSpace(string(values.GitHub.OwnerID)), strings.TrimSpace(string(data["owner-id"])))
	reqPerms := requiredGitHubPermissions(usesDexGitHub)

	var problems, fixes []string
	if appSlug != "" && app.Slug != "" && !strings.EqualFold(appSlug, app.Slug) {
		problems = append(problems, fmt.Sprintf("configured appSlug is %s, GitHub App is %s", appSlug, app.Slug))
		fixes = append(fixes, "set github.appSlug to "+app.Slug)
	}
	if clientID != "" && app.ClientID != "" && clientID != app.ClientID {
		problems = append(problems, fmt.Sprintf("configured clientId is %s, GitHub App has %s", clientID, app.ClientID))
		fixes = append(fixes, "set github.clientId to "+app.ClientID)
	}
	if missing := missingPermissionsFor(app.Permissions, reqPerms); len(missing) > 0 {
		problems = append(problems, "the App lacks permissions "+strings.Join(missing, ", "))
		fixes = append(fixes, githubPermissionsFix(missing))
	}
	if missing := missingEvents(app.Events); len(missing) > 0 {
		problems = append(problems, "the App does not subscribe to events "+strings.Join(missing, ", "))
		fixes = append(fixes, "subscribe to the missing events in the GitHub App settings (Permissions and events)")
	}
	if len(problems) > 0 {
		r.add(checkResult{check: githubAppCheck, status: statusFail, detail: strings.Join(problems, "; "), fix: strings.Join(fixes, "; ")})
	} else {
		r.pass(githubAppCheck, fmt.Sprintf("GitHub accepts App %s (%s) with required permissions and events", appID, app.Slug))
	}

	webhooksMode := firstNonEmpty(values.Webhooks, "direct")
	checkGitHubWebhookConfig(ctx, client, api, token, values, secretName, webhooksMode, r)
	appHasInstPerms := len(missingPermissionsFor(app.Permissions, githubAppPermissions)) == 0
	checkGitHubInstallations(ctx, client, api, baseURL, token, appID, app.Slug, ownerID, string(values.GitHub.InstallationID), githubAppPermissions, appHasInstPerms, opts.skipInstallRequired, r)
	checkGitHubWebhookDeliveries(ctx, client, api, token, secretName, webhooksMode, r)
}

// warnGitHubWebhook warns when the GitHub App does not send its webhooks to the
// address that a planned change of the webhook values gives: the release then
// gets no event. A plan that cannot be read prints nothing: the checks of the
// upgrade report it.
func warnGitHubWebhook(ctx context.Context, k *kube, plan *helmPlan, out io.Writer) {
	values, err := plan.values(k.release)
	if err != nil || values.Webhooks == "relay" {
		return
	}

	found := &report{out: io.Discard}
	checkGitHubApp(ctx, k, values, found)
	for _, result := range found.results {
		if result.status == statusPass || !slices.Contains([]string{githubSecretCheck, githubAppCheck, githubWebhookCheck}, result.check) {
			continue
		}
		_, _ = fmt.Fprintf(out, "Warning: %s: %s. With direct webhooks the release gets events only from a GitHub App that sends them to %s. Fix: %s.\n",
			result.check, result.detail, expectedGitHubWebhookURL(values), firstNonEmpty(result.fix, "run nullify selfhosted doctor to check it"))
	}
}

func dexGitHubConnectorKey(connectors []any, ghes bool) (keyName string, found bool) {
	defaultKey := "GITHUB_CLIENT_SECRET"
	if ghes {
		defaultKey = "GHES_CLIENT_SECRET"
	}
	if len(connectors) == 0 {
		return defaultKey, true
	}
	for _, entry := range connectors {
		connector, isMap := entry.(map[string]any)
		if !isMap || fmt.Sprint(connector["type"]) != "github" {
			continue
		}
		key := defaultKey
		if cfg, isCfg := connector["config"].(map[string]any); isCfg {
			if raw, isStr := cfg["clientSecret"].(string); isStr && strings.HasPrefix(raw, "$") && len(raw) > 1 {
				key = strings.TrimPrefix(raw, "$")
			}
		}
		return key, true
	}
	return "", false
}

func dexGitHubConnectorSecret(values *chartValues, ghes bool) (secretName, keyName string, ok bool) {
	if values == nil || values.Identity.Mode != "dex" {
		return "", "", false
	}
	secretName = firstNonEmpty(values.Identity.Dex.ConnectorSecret, dexConnectorSecret)
	keyName, ok = dexGitHubConnectorKey(values.Identity.Dex.Connectors, ghes)
	if !ok {
		return "", "", false
	}
	return secretName, keyName, true
}

func checkGitHubDexSecret(ctx context.Context, k *kube, githubSecretName string, appClientSecret []byte, dexSecretName, dexKeyName string, r *report) {
	_, dexData, found, err := readSecret(ctx, k, dexSecretName)
	if err != nil {
		r.add(checkResult{
			check:  githubDexSecretCheck,
			status: statusFail,
			detail: err.Error(),
			fix:    "check that your kubeconfig user can read Secret " + dexSecretName + " in namespace " + k.namespace,
		})
		return
	}
	if !found {
		r.add(checkResult{
			check:  githubDexSecretCheck,
			status: statusFail,
			detail: fmt.Sprintf("Secret %s does not exist", dexSecretName),
			fix:    fmt.Sprintf("create Secret %s with key %s matching client-secret in Secret %s (or run nullify selfhosted github create --apply --replace)", dexSecretName, dexKeyName, githubSecretName),
		})
		return
	}
	dexVal := bytes.TrimSpace(dexData[dexKeyName])
	if len(dexVal) == 0 {
		r.add(checkResult{
			check:  githubDexSecretCheck,
			status: statusFail,
			detail: fmt.Sprintf("Secret %s has no key %s", dexSecretName, dexKeyName),
			fix:    fmt.Sprintf("set key %s in Secret %s to match client-secret in Secret %s", dexKeyName, dexSecretName, githubSecretName),
		})
		return
	}
	appVal := bytes.TrimSpace(appClientSecret)
	if len(dexVal) != len(appVal) || subtle.ConstantTimeCompare(dexVal, appVal) != 1 {
		r.add(checkResult{
			check:  githubDexSecretCheck,
			status: statusFail,
			detail: fmt.Sprintf("key %s in Secret %s does not match client-secret in Secret %s", dexKeyName, dexSecretName, githubSecretName),
			fix:    fmt.Sprintf("update key %s in Secret %s to match client-secret in Secret %s and restart Dex", dexKeyName, dexSecretName, githubSecretName),
		})
		return
	}
	r.pass(githubDexSecretCheck, fmt.Sprintf("key %s in Secret %s matches client-secret in Secret %s", dexKeyName, dexSecretName, githubSecretName))
}

func expectedGitHubWebhookURL(values *chartValues) string {
	if values == nil {
		return ""
	}
	if values.Exposure.Webhooks.Host != "" {
		return "https://" + strings.TrimRight(values.Exposure.Webhooks.Host, "/") + githubWebhookPath
	}
	appOrigin := strings.TrimRight(values.appURL(), "/")
	if appOrigin == "" && values.Domain != "" {
		appOrigin = "https://" + strings.TrimRight(values.Domain, "/")
	}
	if appOrigin == "" {
		return ""
	}
	return appOrigin + githubWebhookPath
}

func checkGitHubWebhookConfig(ctx context.Context, client *http.Client, api, token string, values *chartValues, secretName, webhooksMode string, r *report) {
	var hook githubHookConfig
	status, err := githubGet(ctx, client, api+"/app/hook/config", token, &hook)
	wantURL := expectedGitHubWebhookURL(values)
	switch {
	case err != nil:
		r.warn(githubWebhookCheck, fmt.Sprintf("read webhook config from %s: %v", api, err))
		return
	case status == http.StatusNotFound:
		fix := "enable the webhook in the GitHub App settings with key webhook-secret from Secret " + secretName
		if wantURL != "" {
			fix = "enable the webhook in the GitHub App settings with URL " + wantURL + " and key webhook-secret from Secret " + secretName
		}
		r.add(checkResult{check: githubWebhookCheck, status: statusFail, detail: "the GitHub App has no webhook configured", fix: fix})
		return
	case status != http.StatusOK:
		r.warn(githubWebhookCheck, fmt.Sprintf("GET %s/app/hook/config answered HTTP %d", api, status))
		return
	}

	var problems, fixes []string
	if strings.TrimSpace(hook.URL) == "" {
		problems = append(problems, "the GitHub App webhook URL is empty")
		if wantURL != "" {
			fixes = append(fixes, "set the Webhook URL to "+wantURL+" in the GitHub App settings")
		} else {
			fixes = append(fixes, "set an active Webhook URL in the GitHub App settings")
		}
	}
	if strings.TrimSpace(hook.Secret) == "" {
		problems = append(problems, "the GitHub App webhook has no secret configured")
		fixes = append(fixes, "set the Webhook secret in the GitHub App settings to match key webhook-secret of Secret "+secretName)
	}
	if webhooksMode != "relay" && hook.URL != "" && wantURL != "" && !strings.EqualFold(strings.TrimRight(hook.URL, "/"), strings.TrimRight(wantURL, "/")) {
		problems = append(problems, fmt.Sprintf("the App sends webhooks to %s, not %s", hook.URL, wantURL))
		fixes = append(fixes, "set the Webhook URL of the App to "+wantURL+" (App settings, General, Webhook)")
	}
	if len(problems) > 0 {
		r.add(checkResult{check: githubWebhookCheck, status: statusFail, detail: strings.Join(problems, "; "), fix: strings.Join(fixes, "; ")})
		return
	}

	if webhooksMode == "relay" {
		r.pass(githubWebhookCheck, fmt.Sprintf("webhook active (%s) with secret configured (relay mode)", hook.URL))
		return
	}
	if hook.ContentType != "" && !strings.EqualFold(hook.ContentType, "json") {
		r.add(checkResult{
			check:  githubWebhookCheck,
			status: statusWarn,
			detail: fmt.Sprintf("webhook URL %s has secret configured, but content_type is %q instead of json", hook.URL, hook.ContentType),
			fix:    "set Content type to application/json in the GitHub App webhook settings",
		})
		return
	}
	r.pass(githubWebhookCheck, fmt.Sprintf("webhook sends JSON to %s with secret configured", hook.URL))
}

func checkGitHubInstallations(ctx context.Context, client *http.Client, api, baseURL, token, appID, appSlug, ownerID, installationID string, reqPerms map[string]string, appHasPerms, skipInstallRequired bool, r *report) {
	installURL := baseURL + "/apps/" + appSlug + "/installations/new"
	if appSlug == "" {
		installURL = baseURL + "/settings/apps"
	}

	if installationID != "" {
		var inst githubInstallation
		status, err := githubGet(ctx, client, api+"/app/installations/"+installationID, token, &inst)
		switch {
		case err != nil:
			r.warn(githubInstallationCheck, fmt.Sprintf("read installation %s: %v", installationID, err))
			return
		case status == http.StatusNotFound:
			r.add(checkResult{
				check:  githubInstallationCheck,
				status: statusFail,
				detail: fmt.Sprintf("installation %s is not an installation of App %s", installationID, appID),
				fix:    "install the App at " + installURL + " and update github.installationId",
			})
			return
		case status != http.StatusOK:
			r.warn(githubInstallationCheck, fmt.Sprintf("GET %s/app/installations/%s answered HTTP %d", api, installationID, status))
			return
		}
		checkOneGitHubInstallation(inst, ownerID, reqPerms, appHasPerms, r)
		return
	}

	var installations []githubInstallation
	status, err := githubGet(ctx, client, api+"/app/installations?per_page=100", token, &installations)
	switch {
	case err != nil:
		r.warn(githubInstallationCheck, fmt.Sprintf("list installations from %s: %v", api, err))
		return
	case status != http.StatusOK:
		r.warn(githubInstallationCheck, fmt.Sprintf("GET %s/app/installations answered HTTP %d", api, status))
		return
	}

	if len(installations) == 0 {
		if skipInstallRequired {
			r.add(checkResult{
				check:  githubInstallationCheck,
				status: statusWarn,
				detail: "the GitHub App is not installed yet (--wait-install=false)",
				fix:    "install the GitHub App at " + installURL,
			})
			return
		}
		r.add(checkResult{
			check:  githubInstallationCheck,
			status: statusFail,
			detail: "the GitHub App is not installed on any organization or account",
			fix:    "install the GitHub App at " + installURL,
		})
		return
	}

	if ownerID != "" {
		for _, inst := range installations {
			if strconv.FormatInt(inst.Account.ID, 10) == ownerID {
				checkOneGitHubInstallation(inst, ownerID, reqPerms, appHasPerms, r)
				return
			}
		}
		r.add(checkResult{
			check:  githubInstallationCheck,
			status: statusFail,
			detail: fmt.Sprintf("the GitHub App is not installed on owner id %s", ownerID),
			fix:    "install the GitHub App on that organization at " + installURL,
		})
		return
	}

	checkOneGitHubInstallation(installations[0], "", reqPerms, appHasPerms, r)
}

func checkOneGitHubInstallation(inst githubInstallation, ownerID string, reqPerms map[string]string, appHasPerms bool, r *report) {
	var problems, fixes []string
	if ownerID != "" && strconv.FormatInt(inst.Account.ID, 10) != ownerID {
		problems = append(problems, fmt.Sprintf("installation %d is on %s (id %d), not owner id %s", inst.ID, inst.Account.Login, inst.Account.ID, ownerID))
		fixes = append(fixes, fmt.Sprintf("set github.ownerId to %d or install the App on owner id %s", inst.Account.ID, ownerID))
	}
	if inst.SuspendedAt != nil && strings.TrimSpace(*inst.SuspendedAt) != "" {
		problems = append(problems, fmt.Sprintf("installation %d on %s is suspended", inst.ID, inst.Account.Login))
		fixes = append(fixes, "unsuspend the GitHub App installation in the organization settings on GitHub")
	}
	if appHasPerms {
		if missing := missingPermissionsFor(inst.Permissions, reqPerms); len(missing) > 0 {
			problems = append(problems, "the installation has not accepted permissions "+strings.Join(missing, ", "))
			fixes = append(fixes, "accept the updated permissions in the GitHub App installation settings")
		}
	}
	if len(problems) > 0 {
		r.add(checkResult{check: githubInstallationCheck, status: statusFail, detail: strings.Join(problems, "; "), fix: strings.Join(fixes, "; ")})
		return
	}
	if !appHasPerms {
		r.pass(githubInstallationCheck, fmt.Sprintf("installation %d active on %s (id %d) (repository/organization permissions not checked until App permissions are granted)", inst.ID, inst.Account.Login, inst.Account.ID))
		return
	}
	r.pass(githubInstallationCheck, fmt.Sprintf("installation %d active on %s (id %d) with required repository/organization permissions", inst.ID, inst.Account.Login, inst.Account.ID))
}

func githubPermissionsFix(missing []string) string {
	hasEmails := false
	hasOther := false
	for _, perm := range missing {
		if perm == "emails=read" {
			hasEmails = true
		} else {
			hasOther = true
		}
	}
	switch {
	case hasEmails && !hasOther:
		return "grant Account permissions -> Email addresses (Read-only) in the GitHub App settings (Permissions and events)"
	case hasEmails && hasOther:
		return "grant the missing permissions in the GitHub App settings (Permissions and events; for emails=read set Account permissions -> Email addresses (Read-only)), then accept them in the installation"
	default:
		return "grant the missing permissions in the GitHub App settings (Permissions and events), then accept them in the installation"
	}
}

func checkGitHubWebhookDeliveries(ctx context.Context, client *http.Client, api, token, secretName, webhooksMode string, r *report) {
	var deliveries []githubHookDelivery
	status, err := githubGet(ctx, client, api+"/app/hook/deliveries?per_page=10", token, &deliveries)
	switch {
	case err != nil:
		r.warn(githubDeliveriesCheck, fmt.Sprintf("read webhook deliveries from %s: %v", api, err))
		return
	case status != http.StatusOK:
		r.warn(githubDeliveriesCheck, fmt.Sprintf("GET %s/app/hook/deliveries answered HTTP %d", api, status))
		return
	}

	if len(deliveries) == 0 {
		r.pass(githubDeliveriesCheck, "no deliveries recorded yet")
		return
	}

	latest := deliveries[0]
	code := latest.StatusCode
	event := firstNonEmpty(latest.Event, "webhook")
	if webhooksMode == "relay" && (code == 0 || code >= 400) {
		r.pass(githubDeliveriesCheck, fmt.Sprintf("relay mode: direct delivery returned %s (HTTP %d); the relay poller replays events from the GitHub API", firstNonEmpty(latest.Status, "non-2xx"), code))
		return
	}
	switch {
	case code >= 200 && code < 300:
		r.pass(githubDeliveriesCheck, fmt.Sprintf("latest delivery (%s) succeeded with HTTP %d", event, code))
	case code == http.StatusUnauthorized || code == http.StatusForbidden:
		r.add(checkResult{
			check:  githubDeliveriesCheck,
			status: statusFail,
			detail: fmt.Sprintf("latest delivery (%s) returned HTTP %d: likely webhook-secret mismatch between the GitHub App and Secret %s key webhook-secret", event, code, secretName),
			fix:    fmt.Sprintf("set the GitHub App webhook secret and key webhook-secret in Secret %s to the same value, then restart the API workloads", secretName),
		})
	case code == http.StatusNotFound:
		r.add(checkResult{
			check:  githubDeliveriesCheck,
			status: statusFail,
			detail: fmt.Sprintf("latest delivery (%s) returned HTTP 404: wrong webhook URL path (expected %s)", event, githubWebhookPath),
			fix:    fmt.Sprintf("set the GitHub App webhook URL to end with %s (App settings, General, Webhook)", githubWebhookPath),
		})
	case code == 0 || code >= 500:
		r.add(checkResult{
			check:  githubDeliveriesCheck,
			status: statusWarn,
			detail: fmt.Sprintf("latest delivery (%s) failed (%s, HTTP %d)", event, firstNonEmpty(latest.Status, "unreachable"), code),
			fix:    "check that GitHub can reach the webhook ingress and that the API workloads are healthy",
		})
	default:
		r.add(checkResult{
			check:  githubDeliveriesCheck,
			status: statusWarn,
			detail: fmt.Sprintf("latest delivery (%s) returned HTTP %d (%s)", event, code, firstNonEmpty(latest.Status, "unexpected response")),
			fix:    "inspect recent webhook deliveries in the GitHub App settings (Advanced, Recent Deliveries)",
		})
	}
}
