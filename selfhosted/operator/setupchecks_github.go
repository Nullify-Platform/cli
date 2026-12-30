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
	HTMLURL     string            `json:"html_url,omitempty"`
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
// permissions and events, and the installation of the App on the owner. It finds
// a wrong key or id before the install, not at the first webhook.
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

	problems, fixes := githubAppFaults(app, githubAppWant{
		slug: c.a.githubAppSlug, slugSetting: "--github-app-slug",
		clientID: c.a.githubClientID, clientIDSetting: "--github-client-id",
		permissions: requiredGitHubPermissions(c.signsInWithGitHub()),
	})

	var warnings []webhookFault
	if c.values != nil {
		want := c.values.githubWebhookURL(c.values.appURL())
		relay := c.values.Webhooks == "relay" || c.a.webhooks == "relay"
		var hook githubHookConfig
		status, err := githubGet(ctx, client, api+"/app/hook/config", token, &hook)
		switch {
		case err != nil:
			problems = append(problems, "read the webhook of the App: "+err.Error())
			fixes = append(fixes, "check that the App private key is valid and that this machine can reach "+api)
		case status == http.StatusOK || status == http.StatusNotFound:
			for _, fault := range webhookFaults(hook, status, want, firstNonEmpty(c.values.GitHub.ExistingSecret, githubAppSecret), relay, c.values.facts.GitHubRelayForwardsDelivered) {
				if fault.status == statusWarn {
					warnings = append(warnings, fault)
					continue
				}
				problems, fixes = append(problems, fault.detail), append(fixes, fault.fix)
			}
			if relay {
				warnings = append(warnings, webhookFault{statusWarn, githubActiveNote, "check that Active is on (" + githubWebhookPlace + "): relay gets no event without it"})
			}
		default:
			warnings = append(warnings, webhookFault{statusWarn, fmt.Sprintf("GET %s/app/hook/config answered HTTP %d", api, status), "verify the GitHub App webhook settings in " + githubWebhookPlace})
		}
	}

	if len(problems) > 0 {
		r.add(checkResult{check: githubAppCheck, status: statusFail, detail: strings.Join(problems, "; "), fix: strings.Join(fixes, "; ")})
	} else {
		r.pass(githubAppCheck, fmt.Sprintf("GitHub accepts the key of App %s (%s)", c.a.githubAppID, app.Slug))
	}
	if len(warnings) > 0 {
		r.add(webhookResult(githubWebhookCheck, warnings))
	}
	checkGitHubInstallations(ctx, client, api, token, githubAppInstallURL(c.a.githubBaseURL, app.Slug, app.HTMLURL),
		[]installTenant{{ownerID: c.a.githubOwnerID, ownerType: c.a.githubOwnerType}}, len(missingPermissionsFor(app.Permissions, githubAppPermissions)) == 0, true, r)
}

// signsInWithGitHub reports whether people sign in with the GitHub App through
// Dex. Before the values are rendered, the answers say it.
func (c *setupCheck) signsInWithGitHub() bool {
	if c.values == nil {
		return c.a.identityMode != "oidc"
	}
	_, _, uses := dexGitHubConnectorSecret(c.values, !isGitHubCom(c.values.GitHub.BaseURL))
	return uses
}

// githubClient returns an HTTP client that trusts --scm-ca-file on GitHub
// Enterprise Server while preserving any RootCAs configured on http.DefaultTransport.
func (c *setupCheck) githubClient() (*http.Client, error) {
	extraCA := ""
	if c.a.scm == scmGitHubEnterprise {
		extraCA = c.a.scmCAFile
	}
	return githubHTTPClient(context.Background(), c.k, c.values, extraCA)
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

// githubAPIURL returns the REST API root of a GitHub web origin. GitHub
// Enterprise Cloud with data residency has the origin <name>.ghe.com and a host
// of its own for the API.
func githubAPIURL(baseURL string) string {
	base := strings.TrimSuffix(firstNonEmpty(baseURL, githubCom), "/")
	if strings.EqualFold(base, githubCom) {
		return "https://api.github.com"
	}
	if host, isHTTPS := strings.CutPrefix(base, "https://"); isHTTPS && strings.HasSuffix(strings.ToLower(host), ".ghe.com") {
		return "https://api." + host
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
