package operator

import (
	"context"
	"crypto"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"net/http"
	"os"
	"slices"
	"strconv"
	"strings"
	"time"
)

// githubAppPermissions are the permissions that Nullify needs on the GitHub
// App. They are the permissions of the App that the web app creates.
var githubAppPermissions = map[string]string{
	"actions":       "read",
	"checks":        "write",
	"contents":      "write",
	"issues":        "write",
	"members":       "read",
	"metadata":      "read",
	"pull_requests": "write",
	"statuses":      "read",
	"workflows":     "write",
}

// githubAppEvents are the webhook events that Nullify needs from the GitHub
// App.
var githubAppEvents = []string{
	"check_run", "check_suite", "commit_comment", "issue_comment", "issues", "pull_request",
	"pull_request_review", "pull_request_review_comment", "pull_request_review_thread", "push", "repository", "status",
}

// errGitHubAppKey is the error of a --github-private-key that is not the PEM
// RSA private key of a GitHub App.
var errGitHubAppKey = errors.New("not the PEM RSA private key of a GitHub App")

const githubAppCheck = "github app"

type githubApp struct {
	Slug        string            `json:"slug"`
	ClientID    string            `json:"client_id"`
	Permissions map[string]string `json:"permissions"`
	Events      []string          `json:"events"`
	Owner       struct {
		Login string `json:"login"`
		Type  string `json:"type"`
	} `json:"owner"`
}

type githubInstallation struct {
	ID          int64   `json:"id"`
	SuspendedAt *string `json:"suspended_at"`
	Account     struct {
		ID    int64  `json:"id"`
		Login string `json:"login"`
		Type  string `json:"type"`
	} `json:"account"`
	Permissions map[string]string `json:"permissions"`
}

// checkGitHubAppCredentials signs in to GitHub as the App of the answers
// with --github-private-key, and checks the App id, slug, client id, the
// permissions and events, and that the installation id is an installation
// of the App on the owner. It finds a wrong key or id before the install,
// not at the first webhook.
func (c *setupCheck) checkGitHubAppCredentials(ctx context.Context, r *report) {
	if c.a == nil || !c.a.githubApp() || c.a.githubAppID == "" {
		return
	}
	raw, err := c.a.githubPrivateKey()
	if err == nil && raw == "" {
		return
	}
	if err != nil {
		r.add(checkResult{check: githubAppCheck, status: statusFail, detail: "--github-private-key: " + err.Error(),
			fix: "give --github-private-key the .pem file that the App settings gave (Private keys, Generate a private key)"})
		return
	}
	key, err := parseGitHubAppKey([]byte(raw))
	if err != nil {
		r.add(checkResult{check: githubAppCheck, status: statusFail, detail: "--github-private-key: " + err.Error(),
			fix: "give --github-private-key the .pem file that the App settings gave (Private keys, Generate a private key)"})
		return
	}
	token, err := githubAppJWT(key, c.a.githubAppID, c.now)
	if err != nil {
		r.fail(githubAppCheck, err.Error())
		return
	}
	client, err := c.githubClient()
	if err != nil {
		r.add(checkResult{check: githubAppCheck, status: statusFail, detail: err.Error(),
			fix: "give --scm-ca-file the PEM file of the CA that signed the server certificate"})
		return
	}
	api := githubAPIURL(c.a.githubBaseURL)

	var app githubApp
	status, err := githubGet(ctx, client, api+"/app", token, &app)
	switch {
	case err != nil:
		r.add(checkResult{check: githubAppCheck, status: statusWarn, detail: fmt.Sprintf("this machine cannot reach %s: %v", api, err),
			fix: "run setup from a machine that reaches GitHub to check the App credentials before the install"})
		return
	case status == http.StatusUnauthorized:
		r.add(checkResult{check: githubAppCheck, status: statusFail,
			detail: fmt.Sprintf("GitHub refuses the key of --github-private-key for App id %s: the key is of another App, or it was deleted", c.a.githubAppID),
			fix:    "check --github-app-id (App settings, General, App ID) and generate a new private key in the settings of that App"})
		return
	case status != http.StatusOK:
		r.add(checkResult{check: githubAppCheck, status: statusWarn, detail: fmt.Sprintf("GET %s/app answered %d", api, status)})
		return
	}

	var problems, fixes []string
	if c.a.githubAppSlug != "" && !strings.EqualFold(c.a.githubAppSlug, app.Slug) {
		problems = append(problems, fmt.Sprintf("--github-app-slug is %s, the App is %s", c.a.githubAppSlug, app.Slug))
		fixes = append(fixes, "set --github-app-slug "+app.Slug)
	}
	if c.a.githubClientID != "" && app.ClientID != "" && c.a.githubClientID != app.ClientID {
		problems = append(problems, fmt.Sprintf("--github-client-id is %s, the App has %s", c.a.githubClientID, app.ClientID))
		fixes = append(fixes, "set --github-client-id "+app.ClientID)
	}
	if missing := missingPermissions(app.Permissions); len(missing) > 0 {
		problems = append(problems, "the App lacks the permissions "+strings.Join(missing, ", "))
		fixes = append(fixes, "grant them in the App settings (Permissions and events), then accept them in the installation")
	}
	if missing := missingEvents(app.Events); len(missing) > 0 {
		problems = append(problems, "the App does not subscribe to the events "+strings.Join(missing, ", "))
		fixes = append(fixes, "subscribe to them in the App settings (Permissions and events)")
	}

	if c.values != nil && c.values.Webhooks != "relay" && c.a.webhooks != "relay" {
		want := c.values.githubWebhookURL(c.values.appURL())
		var hook struct {
			URL    string `json:"url"`
			Secret string `json:"secret"`
		}
		status, err := githubGet(ctx, client, api+"/app/hook/config", token, &hook)
		switch {
		case err != nil:
			problems = append(problems, "read the webhook of the App: "+err.Error())
		case status == http.StatusNotFound || (status == http.StatusOK && hook.URL == ""):
			problems = append(problems, "the App has no webhook")
			fixes = append(fixes, "turn on the webhook of the App with the URL "+want+" (App settings, General, Webhook)")
		case status == http.StatusOK:
			if !strings.EqualFold(strings.TrimRight(hook.URL, "/"), want) {
				problems = append(problems, fmt.Sprintf("the App sends webhooks to %s, not to %s", hook.URL, want))
				fixes = append(fixes, "set the Webhook URL of the App to "+want+" (App settings, General, Webhook)")
			}
			if strings.TrimSpace(hook.Secret) == "" {
				problems = append(problems, "the App webhook has no secret")
				fixes = append(fixes, "set the Webhook secret of the App to match key webhook-secret of the GitHub App Secret (App settings, General, Webhook)")
			}
		}
	}

	if c.a.githubInstallationID != "" {
		var installation githubInstallation
		status, err := githubGet(ctx, client, api+"/app/installations/"+c.a.githubInstallationID, token, &installation)
		switch {
		case err != nil:
			problems = append(problems, fmt.Sprintf("read installation %s: %v", c.a.githubInstallationID, err))
		case status == http.StatusNotFound:
			problems = append(problems, fmt.Sprintf("installation %s is not an installation of App %s", c.a.githubInstallationID, c.a.githubAppID))
			fixes = append(fixes, "install the App on the organization and give --github-installation-id the number at the end of the installation settings URL")
		case status != http.StatusOK:
			problems = append(problems, fmt.Sprintf("GET /app/installations/%s answered %d", c.a.githubInstallationID, status))
		default:
			if c.a.githubOwnerID != "" && strconv.FormatInt(installation.Account.ID, 10) != c.a.githubOwnerID {
				problems = append(problems, fmt.Sprintf("installation %s is on %s (id %d), not on owner id %s",
					c.a.githubInstallationID, installation.Account.Login, installation.Account.ID, c.a.githubOwnerID))
				fixes = append(fixes, fmt.Sprintf("set --github-owner-id %d, or use the installation on the owner of --github-owner-id", installation.Account.ID))
			}
			if c.a.githubOwnerType != "" && installation.Account.Type != "" && c.a.githubOwnerType != installation.Account.Type {
				problems = append(problems, fmt.Sprintf("installation %s is on the %s %s, not on an owner of type %s",
					c.a.githubInstallationID, installation.Account.Type, installation.Account.Login, c.a.githubOwnerType))
				fixes = append(fixes, "set --github-owner-type "+installation.Account.Type)
			}
			if missing := missingPermissions(installation.Permissions); len(missing) > 0 && len(missingPermissions(app.Permissions)) == 0 {
				problems = append(problems, "the installation has not accepted the permissions "+strings.Join(missing, ", "))
				fixes = append(fixes, "accept the new permissions in the installation settings on GitHub")
			}
		}
	}

	if len(problems) > 0 {
		r.add(checkResult{check: githubAppCheck, status: statusFail, detail: strings.Join(problems, "; "), fix: strings.Join(fixes, "; ")})
		return
	}
	r.pass(githubAppCheck, fmt.Sprintf("GitHub accepts the key of App %s (%s)", c.a.githubAppID, app.Slug))
}

// githubClient returns an HTTP client that trusts --scm-ca-file on GitHub
// Enterprise Server while preserving any RootCAs configured on http.DefaultTransport.
func (c *setupCheck) githubClient() (*http.Client, error) {
	extraCA := ""
	if c.a.scm == scmGitHubEnterprise {
		extraCA = c.a.scmCAFile
	}
	return githubHTTPClient(context.Background(), nil, nil, extraCA)
}

// githubHTTPClient returns an HTTP client for GitHub API calls that clones
// http.DefaultTransport, preserves existing TLSClientConfig.RootCAs (such as
// --ca-bundle or NULLIFY_CA_BUNDLE), and appends PEM certificates from
// extraCAFile and advanced.trust.caConfigMap when configured.
func githubHTTPClient(ctx context.Context, k *kube, values *chartValues, extraCAFile string) (*http.Client, error) {
	var transport *http.Transport
	if base, ok := http.DefaultTransport.(*http.Transport); ok && base != nil {
		transport = base.Clone()
	} else {
		transport = &http.Transport{}
	}
	var pool *x509.CertPool
	if transport.TLSClientConfig != nil && transport.TLSClientConfig.RootCAs != nil {
		pool = transport.TLSClientConfig.RootCAs.Clone()
	}

	ensurePool := func() *x509.CertPool {
		if pool != nil {
			return pool
		}
		p, err := x509.SystemCertPool()
		if err != nil || p == nil {
			p = x509.NewCertPool()
		}
		pool = p
		return pool
	}

	extended := false
	if extraCAFile != "" {
		raw, err := os.ReadFile(extraCAFile)
		if err != nil {
			return nil, fmt.Errorf("read --scm-ca-file: %w", err)
		}
		if !ensurePool().AppendCertsFromPEM(raw) {
			return nil, fmt.Errorf("%s has no PEM certificate", extraCAFile)
		}
		extended = true
	}

	if values != nil {
		if inlineCA := strings.TrimSpace(values.Advanced.Trust.CABundle); inlineCA != "" {
			if ensurePool().AppendCertsFromPEM([]byte(inlineCA)) {
				extended = true
			}
		}
		if k != nil && values.Advanced.Trust.CAConfigMap != "" {
			var configMap struct {
				Data map[string]string `json:"data"`
			}
			if k.getJSON(ctx, &configMap, "configmap", values.Advanced.Trust.CAConfigMap) == nil {
				for _, key := range sortedKeys(configMap.Data) {
					if raw := strings.TrimSpace(configMap.Data[key]); raw != "" {
						if ensurePool().AppendCertsFromPEM([]byte(raw)) {
							extended = true
						}
					}
				}
			}
		}
	}

	if extended {
		tlsConfig := &tls.Config{MinVersion: tls.VersionTLS12}
		if transport.TLSClientConfig != nil {
			tlsConfig = transport.TLSClientConfig.Clone()
			if tlsConfig.MinVersion == 0 {
				tlsConfig.MinVersion = tls.VersionTLS12
			}
		}
		tlsConfig.RootCAs = pool
		transport.TLSClientConfig = tlsConfig
	}

	return &http.Client{Timeout: probeTimeout, Transport: transport}, nil
}

// githubAPIURL returns the REST API root of a GitHub web origin.
func githubAPIURL(baseURL string) string {
	base := strings.TrimSuffix(firstNonEmpty(baseURL, githubCom), "/")
	if strings.EqualFold(base, githubCom) {
		return "https://api.github.com"
	}
	return base + "/api/v3"
}

func githubGet(ctx context.Context, client *http.Client, url, token string, out any) (int, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return 0, err
	}
	req.Header.Set("Authorization", "Bearer "+token)
	req.Header.Set("Accept", "application/vnd.github+json")
	resp, err := client.Do(req)
	if err != nil {
		return 0, err
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		return resp.StatusCode, nil
	}
	if err := json.NewDecoder(resp.Body).Decode(out); err != nil {
		return resp.StatusCode, fmt.Errorf("read the answer of %s: %w", url, err)
	}
	return resp.StatusCode, nil
}

func parseGitHubAppKey(raw []byte) (*rsa.PrivateKey, error) {
	block, _ := pem.Decode(raw)
	if block == nil {
		return nil, errGitHubAppKey
	}
	if key, err := x509.ParsePKCS1PrivateKey(block.Bytes); err == nil {
		return key, nil
	}
	parsed, err := x509.ParsePKCS8PrivateKey(block.Bytes)
	if err != nil {
		return nil, errGitHubAppKey
	}
	key, ok := parsed.(*rsa.PrivateKey)
	if !ok {
		return nil, errGitHubAppKey
	}
	return key, nil
}

// githubAppJWT signs the RS256 token that GitHub takes from an App.
func githubAppJWT(key *rsa.PrivateKey, appID string, now time.Time) (string, error) {
	header := base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"RS256","typ":"JWT"}`))
	claims, err := json.Marshal(map[string]any{"iat": now.Add(-time.Minute).Unix(), "exp": now.Add(9 * time.Minute).Unix(), "iss": appID})
	if err != nil {
		return "", err
	}
	unsigned := header + "." + base64.RawURLEncoding.EncodeToString(claims)
	digest := sha256.Sum256([]byte(unsigned))
	signature, err := rsa.SignPKCS1v15(nil, key, crypto.SHA256, digest[:])
	if err != nil {
		return "", fmt.Errorf("sign the GitHub App token: %w", err)
	}
	return unsigned + "." + base64.RawURLEncoding.EncodeToString(signature), nil
}

func requiredGitHubPermissions(includeEmails bool) map[string]string {
	perms := make(map[string]string, len(githubAppPermissions)+1)
	for name, level := range githubAppPermissions {
		perms[name] = level
	}
	if includeEmails {
		perms["emails"] = "read"
	}
	return perms
}

func missingPermissions(granted map[string]string) []string {
	return missingPermissionsFor(granted, githubAppPermissions)
}

func missingPermissionsFor(granted, required map[string]string) []string {
	var missing []string
	for name, need := range required {
		have := granted[name]
		if have == "write" || have == "admin" || (need == "read" && have == "read") {
			continue
		}
		missing = append(missing, name+"="+need)
	}
	slices.Sort(missing)
	return missing
}

func missingEvents(events []string) []string {
	var missing []string
	for _, event := range githubAppEvents {
		if !slices.Contains(events, event) {
			missing = append(missing, event)
		}
	}
	return missing
}
