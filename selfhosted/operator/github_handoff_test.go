package operator

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

const (
	githubPageState  = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	githubOtherState = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
)

func writeHandoffPageFixture(t *testing.T, state string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "app.html")
	page, err := os.Create(path)
	require.NoError(t, err)
	require.NoError(t, writeManifestPage(page, resolvedGitHubCreate{name: "Nullify", baseURL: githubCom, org: "acme"}, state, []byte(`{}`)))
	require.NoError(t, page.Close())
	return path
}

func TestCheckedManifestCode(t *testing.T) {
	page := writeHandoffPageFixture(t, githubPageState)
	tests := []struct {
		name     string
		address  string
		pageFile string
		want     string
		wantErr  error
	}{
		{name: "the address of the page", address: "http://127.0.0.1:1/callback?code=c1&state=" + githubPageState, pageFile: page, want: "c1"},
		{name: "the address of another page", address: "http://127.0.0.1:1/callback?code=c1&state=" + githubOtherState, pageFile: page, wantErr: ErrInvalidOption},
		{name: "a code without its state", address: "c1", pageFile: page, wantErr: ErrInvalidOption},
		{name: "no page on this machine", address: "http://127.0.0.1:1/callback?code=c1&state=" + githubPageState, pageFile: filepath.Join(t.TempDir(), "none.html"), wantErr: ErrInvalidOption},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := checkedManifestCode(tt.address, tt.pageFile)

			require.ErrorIs(t, err, tt.wantErr)
			require.Equal(t, tt.want, got)
		})
	}
}

// fakeGitHubApps serves the App calls of github create and github repair and
// records the writes.
type fakeGitHubApps struct {
	pem         string
	hook        githubHookConfig
	installed   bool
	refusePatch bool
	writes      []string
	patched     githubHookConfig
}

func (f *fakeGitHubApps) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	path := strings.TrimPrefix(r.URL.Path, "/api/v3")
	if r.Method != http.MethodGet {
		f.writes = append(f.writes, r.Method+" "+path)
	}
	perms := requiredGitHubPermissions(false)
	inst := githubInstallation{ID: 101, Permissions: perms}
	inst.Account.ID, inst.Account.Login, inst.Account.Type = 7, "acme", "Organization"
	switch {
	case r.Method == http.MethodPost && path == "/app-manifests/good/conversions":
		w.WriteHeader(http.StatusCreated)
		_ = json.NewEncoder(w).Encode(map[string]any{"id": 999, "slug": "nullify-acme", "client_id": "Iv1.new", "client_secret": "made-client-secret",
			"webhook_secret": "made-webhook-secret", "pem": f.pem, "owner": map[string]any{"id": 7, "login": "acme", "type": "Organization"}})
	case r.Method == http.MethodPatch && path == "/app/hook/config" && f.refusePatch:
		w.WriteHeader(http.StatusInternalServerError)
	case r.Method == http.MethodPatch && path == "/app/hook/config":
		raw, _ := io.ReadAll(r.Body)
		_ = json.Unmarshal(raw, &f.patched)
		f.hook = f.patched
		_, _ = w.Write(raw)
	case path == "/app/hook/config":
		_ = json.NewEncoder(w).Encode(f.hook)
	case path == "/app":
		app := githubApp{Slug: "nullify-acme", ClientID: "Iv1.new", Permissions: perms, Events: slices.Clone(githubAppEvents[1:])}
		app.Owner.Login, app.Owner.Type = "acme", "Organization"
		_ = json.NewEncoder(w).Encode(app)
	case path == "/app/installations" && f.installed:
		_ = json.NewEncoder(w).Encode([]githubInstallation{inst})
	case path == "/app/installations", path == "/app/hook/deliveries":
		_, _ = w.Write([]byte("[]"))
	default:
		w.WriteHeader(http.StatusNotFound)
	}
}

func TestGitHubCreateFromAnotherMachine(t *testing.T) {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)
	keyPEM := encodeRSAKeyPEM(t, key)
	app := map[string]string{"private-key": keyPEM, "webhook-secret": "w", "client-secret": "c", "app-id": "999", "app-slug": "nullify-acme", "client-id": "Iv1.new",
		"owner-id": "7", "owner-login": "acme", "owner-type": "Organization"}
	address := "http://127.0.0.1:1/callback?code=good&state="
	tests := []struct {
		name       string
		secret     map[string]string
		installed  bool
		refuse     bool
		code       string
		wantWrites []string
		wantAppID  string
		wantText   string
		wantErr    error
	}{
		{name: "nobody at a browser: the command ends and names the next step", wantText: "--code file:", wantErr: ErrPersonNeeded},
		{name: "the stop says how to change a name that is taken", wantText: "run the same command again with --name <another name>", wantErr: ErrPersonNeeded},
		{name: "the address of the browser gives the App", code: address + githubPageState, installed: true, wantAppID: "999",
			wantWrites: []string{"POST /app-manifests/good/conversions", "PATCH /app/hook/config"}},
		{name: "an App that nobody installed keeps its keys", code: address + githubPageState, wantAppID: "999", wantText: "/github-apps/nullify-acme/installations/new",
			wantWrites: []string{"POST /app-manifests/good/conversions", "PATCH /app/hook/config"}, wantErr: ErrPersonNeeded},
		{name: "the address of somebody else is refused", code: address + githubOtherState, wantText: "state differs", wantErr: ErrInvalidOption},
		{name: "a webhook that GitHub refuses does not stop the command", code: address + githubPageState, installed: true, refuse: true, wantAppID: "999",
			wantWrites: []string{"POST /app-manifests/good/conversions", "PATCH /app/hook/config"}},
		{name: "the same command with its --code continues with the App", secret: app, installed: true, code: address + githubPageState, wantAppID: "999"},
		{name: "a second run continues with the App of the Secret", secret: app, installed: true, wantAppID: "999"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			fake := &fakeGitHubApps{pem: keyPEM, installed: tt.installed, refusePatch: tt.refuse, hook: githubHookConfig{URL: "https://nullify.acme.example/api/core/github/webhook", ContentType: "json", Secret: "********"}}
			server := httptest.NewTLSServer(fake)
			t.Cleanup(server.Close)
			caFile, _ := writeServerCAPEM(t, server)
			stateDir := t.TempDir()
			seedStoredSecret(t, stateDir, githubAppSecret, tt.secret)
			fakeToolsStatefulSecrets(t, stateDir)
			t.Setenv("TEST_GITHUB_CODE", tt.code)
			args := []string{"--kube-context", "prod", "github", "create", "--org", "acme", "--domain", "nullify.acme.example", "--github-base-url", server.URL, "--scm-ca-file", caFile,
				"--identity-mode", "oidc", "--page-file", writeHandoffPageFixture(t, githubPageState), "--wait-browser", "1ms", "--no-browser", "--apply"}
			args = append(args, map[bool][]string{true: {"--code", "env:TEST_GITHUB_CODE"}}[tt.code != ""]...)

			stdout, stderr, err := runSelfhosted(t, Options{}, args...)

			require.ErrorIs(t, err, tt.wantErr)
			require.Contains(t, fmt.Sprint(err), tt.wantText)
			require.Equal(t, tt.wantWrites, fake.writes)
			require.Equal(t, tt.wantAppID, readStoredSecret(t, stateDir, githubAppSecret)["app-id"])
			for _, secret := range []string{"made-client-secret", "made-webhook-secret", "PRIVATE KEY", "code=good"} {
				require.NotContains(t, stdout+stderr+fmt.Sprint(err), secret)
			}
		})
	}
}

func TestGitHubCreateNeverLosesTheKeys(t *testing.T) {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)
	keyPEM := encodeRSAKeyPEM(t, key)
	register := []string{"POST /app-manifests/good/conversions", "PATCH /app/hook/config"}
	tests := []struct {
		name       string
		cluster    string
		org        string
		installed  bool
		wantWrites []string
		wantFiles  int
		wantValues bool
		wantErr    error
		wantText   string
	}{
		{name: "a cluster without the release namespace gets it", cluster: "no-namespace", org: "acme", installed: true, wantWrites: register, wantValues: true},
		{name: "a cluster that refuses the Secret: no App is made", cluster: "refuse-all", org: "acme", wantErr: ErrCommand, wantText: "No App was made"},
		{name: "a write that fails later keeps the keys in a file", cluster: "refuse-writes", org: "acme", wantWrites: register[:1], wantFiles: 1, wantErr: ErrCommand, wantText: "apply --server-side"},
		{name: "an App of another owner keeps its keys in a file", cluster: "ready", org: "other", wantWrites: register[:1], wantFiles: 1, wantErr: ErrInvalidOption, wantText: "apply --server-side"},
		{name: "an App that nobody installed yet is in the values file", cluster: "ready", org: "acme", wantWrites: register, wantValues: true, wantErr: ErrPersonNeeded},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			fake := &fakeGitHubApps{pem: keyPEM, installed: tt.installed, hook: githubHookConfig{URL: "https://nullify.acme.example/api/core/github/webhook", ContentType: "json", Secret: "********"}}
			server := httptest.NewTLSServer(fake)
			t.Cleanup(server.Close)
			caFile, _ := writeServerCAPEM(t, server)
			stateDir := t.TempDir()
			fakeToolsStatefulSecrets(t, stateDir)
			require.NoError(t, os.WriteFile(filepath.Join(stateDir, tt.cluster), nil, 0o600))
			t.Setenv("TEST_GITHUB_CODE", "http://127.0.0.1:1/callback?code=good&state="+githubPageState)
			page := writeHandoffPageFixture(t, githubPageState)
			valuesFile := filepath.Join(t.TempDir(), "values.yaml")

			_, _, err := runSelfhosted(t, Options{}, "--kube-context", "prod", "github", "create", "--org", tt.org, "--domain", "nullify.acme.example", "--github-base-url", server.URL,
				"--scm-ca-file", caFile, "--identity-mode", "oidc", "--page-file", page, "--wait-browser", "1ms", "--no-browser", "--apply", "--code", "env:TEST_GITHUB_CODE", "--values-output", valuesFile)

			require.ErrorIs(t, err, tt.wantErr)
			require.Contains(t, fmt.Sprint(err), tt.wantText)
			require.NotContains(t, fmt.Sprint(err), "made-client-secret")
			require.Equal(t, tt.wantWrites, fake.writes)
			files, err := filepath.Glob(filepath.Join(filepath.Dir(page), "nullify-github-app-keys-*.json"))
			require.NoError(t, err)
			require.Len(t, files, tt.wantFiles)
			for _, file := range files {
				info, err := os.Stat(file)
				require.NoError(t, err)
				require.Equal(t, os.FileMode(0o600), info.Mode().Perm())
				require.Contains(t, string(mustRead(t, file)), base64.StdEncoding.EncodeToString([]byte(keyPEM)))
			}
			_, err = os.Stat(valuesFile)
			require.Equal(t, tt.wantValues, err == nil)
		})
	}
}

func TestGitHubAppInstallURL(t *testing.T) {
	tests := []struct {
		name, base, html, want string
	}{
		{name: "github.com", base: "https://github.com", want: "https://github.com/apps/nullify-acme/installations/new"},
		{name: "no address is github.com", want: "https://github.com/apps/nullify-acme/installations/new"},
		{name: "an Enterprise Server", base: "https://ghes.acme.example/", want: "https://ghes.acme.example/github-apps/nullify-acme/installations/new"},
		{name: "the page that GitHub names", base: "https://ghes.acme.example", html: "https://ghes.acme.example/enterprise-apps/nullify-acme", want: "https://ghes.acme.example/enterprise-apps/nullify-acme/installations/new"},
		{name: "a page on another host", base: "https://ghes.acme.example", html: "https://other.example/apps/nullify-acme", want: "https://ghes.acme.example/github-apps/nullify-acme/installations/new"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			require.Equal(t, tt.want, githubAppInstallURL(tt.base, "nullify-acme", tt.html))
		})
	}
}

func TestWaitForGitHubInstallation(t *testing.T) {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)
	conv := &githubManifestConversion{ID: 999, Slug: "nullify-acme", PEM: encodeRSAKeyPEM(t, key)}
	tests := []struct {
		name    string
		handler http.HandlerFunc
		wantErr error
	}{
		{name: "nobody installed the App", handler: func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write([]byte("[]")) }, wantErr: ErrPersonNeeded},
		{name: "GitHub does not answer", handler: func(_ http.ResponseWriter, r *http.Request) { <-r.Context().Done() }, wantErr: context.DeadlineExceeded},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			server := httptest.NewServer(tt.handler)
			t.Cleanup(server.Close)

			_, err := waitForGitHubInstallation(t.Context(), server.Client(), server.URL, conv, 0)

			require.ErrorIs(t, err, tt.wantErr)
		})
	}
}

func TestGitHubRepair(t *testing.T) {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)
	const right = "https://hooks.acme.example/api/core/github/webhook"
	patch := []string{"PATCH /app/hook/config"}
	tests := []struct {
		name       string
		args       []string
		url        string
		refuse     bool
		cluster    []response
		wantWrites []string
		wantURL    string
		wantKept   bool
		wantText   string
		wantErr    error
	}{
		{name: "a preview changes nothing", url: "https://old.example/hook", wantURL: "https://old.example/hook", wantKept: true, wantText: "Preview only"},
		{name: "the webhook gets the address of the release", args: []string{"--apply"}, url: "https://old.example/hook", wantWrites: patch, wantURL: right, wantKept: true, wantText: "https://old.example/hook -> " + right},
		{name: "a right webhook stays", args: []string{"--apply"}, url: right, wantURL: right, wantKept: true, wantText: "The webhook is right"},
		{name: "a new webhook secret", args: []string{"--apply", "--rotate-webhook-secret"}, url: right, wantWrites: patch, wantURL: right, wantText: "a new one (not shown)"},
		{name: "a rotation that GitHub refuses keeps the earlier secret", args: []string{"--apply", "--rotate-webhook-secret"}, url: right, refuse: true, wantWrites: patch, wantURL: right, wantKept: true, wantErr: ErrCommand},
		{name: "a release that lost its encryption keys keeps its Pods and the secret", args: []string{"--apply", "--rotate-webhook-secret"}, url: right, cluster: lostKeysRelease, wantURL: right, wantKept: true, wantErr: ErrKeysLost},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			fake := &fakeGitHubApps{refusePatch: tt.refuse, hook: githubHookConfig{URL: tt.url, ContentType: "json", Secret: "********", InsecureSSL: "0"}}
			server := httptest.NewTLSServer(fake)
			t.Cleanup(server.Close)
			caFile, _ := writeServerCAPEM(t, server)
			stateDir := t.TempDir()
			seedStoredSecret(t, stateDir, githubAppSecret, map[string]string{"private-key": encodeRSAKeyPEM(t, key), "webhook-secret": "earlier-secret", "app-id": "999"})
			t.Setenv("SECRETS_KUBECTL", filepath.Join(filepath.Dir(fakeToolsStatefulSecrets(t, stateDir)), "kubectl"))
			calls := fakeTools(t, append(slices.Clone(tt.cluster), []response{
				{match: "helm*list*", out: installed},
				{match: "helm*get values*", out: `{"domain":"nullify.acme.example","identity":{"mode":"oidc"},"exposure":{"webhooks":{"host":"hooks.acme.example"}},"github":{"enabled":true,"appId":"999","existingSecret":"nullify-github-app","baseURL":"` + server.URL + `"}}`},
				{match: "helm*get metadata*", out: deployed},
				{match: "kubectl*get deployment*", out: "deployment.apps/nullify-api"},
			}...))
			addFakeTool(t, calls, "kubectl", secretsKubectl+fakeTool)

			stdout, stderr, err := runSelfhosted(t, Options{}, append([]string{"--kube-context", "prod", "github", "repair", "--scm-ca-file", caFile}, tt.args...)...)

			require.ErrorIs(t, err, tt.wantErr, stdout+stderr)
			require.Contains(t, stdout, tt.wantText)
			require.Equal(t, tt.wantErr == nil, strings.Contains(stdout, "/organizations/acme/settings/apps/nullify-acme/permissions"))
			require.Equal(t, tt.wantWrites, fake.writes)
			require.Equal(t, tt.wantURL, fake.hook.URL)
			stored := readStoredSecret(t, stateDir, githubAppSecret)["webhook-secret"]
			require.Equal(t, tt.wantKept, stored == "earlier-secret")
			require.NotContains(t, stdout+stderr+fmt.Sprint(err), stored)
		})
	}
}

func TestWebhookChanges(t *testing.T) {
	const want = "https://hooks.acme.example/api/core/github/webhook"
	right := githubHookConfig{URL: want, ContentType: "json", Secret: "********", InsecureSSL: "0"}
	tests := []struct {
		name   string
		hook   githubHookConfig
		rotate bool
		want   []string
	}{
		{name: "a right webhook", hook: right},
		{name: "no webhook", want: []string{"webhook URL: (none) -> " + want, "content type: (none) -> json", "webhook secret: the one of Secret nullify-github-app"}},
		{name: "form encoding and no TLS check", hook: githubHookConfig{URL: want, ContentType: "form", Secret: "********", InsecureSSL: "1"},
			want: []string{"content type: form -> json", "TLS verification: off -> on", "webhook secret: the one of Secret nullify-github-app"}},
		{name: "a new secret for a right webhook", hook: right, rotate: true,
			want: []string{"webhook secret: a new one (not shown), in the App and in Secret nullify-github-app; then the Deployments restart"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			require.Equal(t, tt.want, webhookChanges(tt.hook, want, "nullify-github-app", tt.rotate))
		})
	}
}
