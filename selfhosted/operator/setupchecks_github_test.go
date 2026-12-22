package operator

import (
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

// fakeGitHub serves /api/v3/app and /api/v3/app/installations/<id> of one
// App, and accepts only tokens that the key of the App signed.
type fakeGitHub struct {
	key          *rsa.PrivateKey
	appID        string
	app          githubApp
	installID    string
	installation githubInstallation
	hookURL      string
}

func (f *fakeGitHub) ServeHTTP(w http.ResponseWriter, req *http.Request) {
	token := strings.TrimPrefix(req.Header.Get("Authorization"), "Bearer ")
	parts := strings.Split(token, ".")
	if len(parts) != 3 {
		w.WriteHeader(http.StatusUnauthorized)
		return
	}
	signature, err := base64.RawURLEncoding.DecodeString(parts[2])
	digest := sha256.Sum256([]byte(parts[0] + "." + parts[1]))
	if err != nil || rsa.VerifyPKCS1v15(&f.key.PublicKey, crypto.SHA256, digest[:], signature) != nil {
		w.WriteHeader(http.StatusUnauthorized)
		return
	}
	raw, _ := base64.RawURLEncoding.DecodeString(parts[1])
	var claims struct {
		Iss string `json:"iss"`
	}
	if json.Unmarshal(raw, &claims) != nil || claims.Iss != f.appID {
		w.WriteHeader(http.StatusUnauthorized)
		return
	}
	switch req.URL.Path {
	case "/api/v3/app":
		_ = json.NewEncoder(w).Encode(f.app)
	case "/api/v3/app/hook/config":
		if f.hookURL == "" {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]string{"url": f.hookURL, "content_type": "json", "secret": "********"})
	case "/api/v3/app/installations/" + f.installID:
		_ = json.NewEncoder(w).Encode(f.installation)
	default:
		w.WriteHeader(http.StatusNotFound)
	}
}

func writeRSAKey(t *testing.T, key *rsa.PrivateKey) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "app.pem")
	require.NoError(t, os.WriteFile(path, pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(key)}), 0o600))
	return path
}

func TestCheckGitHubAppCredentials(t *testing.T) {
	appKey, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)
	otherKey, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)

	goodApp := githubApp{Slug: "nullify-acme", ClientID: "Iv1.acme", Permissions: map[string]string{}, Events: githubAppEvents}
	for name, level := range githubAppPermissions {
		goodApp.Permissions[name] = level
	}
	installation := githubInstallation{Permissions: goodApp.Permissions}
	installation.Account.ID, installation.Account.Login = 42, "acme"

	tests := []struct {
		name      string
		keyPath   func(t *testing.T) string
		change    func(a *answers, f *fakeGitHub)
		status    string
		detail    string
		fixSubstr string
	}{
		{name: "the App accepts the key", status: statusPass},
		{name: "a key of another App", keyPath: func(t *testing.T) string { return writeRSAKey(t, otherKey) },
			status: statusFail, detail: "refuses the key", fixSubstr: "--github-app-id"},
		{name: "a file that is not a key", keyPath: func(t *testing.T) string {
			path := filepath.Join(t.TempDir(), "app.pem")
			require.NoError(t, os.WriteFile(path, []byte("Iv1.acme"), 0o600))
			return path
		}, status: statusFail, detail: errGitHubAppKey.Error()},
		{name: "another App id", change: func(a *answers, _ *fakeGitHub) { a.githubAppID = "7" }, status: statusFail, detail: "refuses the key"},
		{name: "a wrong slug", change: func(a *answers, _ *fakeGitHub) { a.githubAppSlug = "nullify" }, status: statusFail, fixSubstr: "--github-app-slug nullify-acme"},
		{name: "a wrong client id", change: func(a *answers, _ *fakeGitHub) { a.githubClientID = "Iv1.other" }, status: statusFail, fixSubstr: "--github-client-id Iv1.acme"},
		{name: "an installation of another App", change: func(a *answers, _ *fakeGitHub) { a.githubInstallationID = "99" }, status: statusFail, detail: "not an installation of App"},
		{name: "an installation on another owner", change: func(a *answers, _ *fakeGitHub) { a.githubOwnerID = "43" }, status: statusFail, fixSubstr: "--github-owner-id 42"},
		{name: "a missing permission", change: func(_ *answers, f *fakeGitHub) {
			f.app.Permissions = map[string]string{"contents": "read", "metadata": "read"}
		}, status: statusFail, detail: "contents=write"},
		{name: "a missing event", change: func(_ *answers, f *fakeGitHub) { f.app.Events = []string{"push"} }, status: statusFail, detail: "pull_request_review_thread"},
		{name: "a webhook to another URL", change: func(_ *answers, f *fakeGitHub) { f.hookURL = "https://old.acme.example/api/core/github/webhook" },
			status: statusFail, fixSubstr: "https://nullify.acme.example/api/core/github/webhook"},
		{name: "no webhook", change: func(_ *answers, f *fakeGitHub) { f.hookURL = "" }, status: statusFail, detail: "the GitHub App has no webhook URL"},
		{name: "relay without a webhook gets no event", change: func(a *answers, f *fakeGitHub) {
			a.webhooks, f.hookURL = "relay", ""
		}, status: statusFail, detail: "GitHub records no event", fixSubstr: "https://nullify.acme.example/api/core/github/webhook"},
		{name: "relay with the webhook of another server", change: func(a *answers, f *fakeGitHub) {
			a.webhooks, f.hookURL = "relay", "https://user:hook-token@old.acme.example/hook?token=hook-token"
		}, status: statusFail, detail: "the App sends webhooks to https://old.acme.example/hook, not to", fixSubstr: "its own GitHub App"},
		{name: "permissions that the installation has not accepted", change: func(_ *answers, f *fakeGitHub) {
			f.installation.Permissions = map[string]string{"metadata": "read"}
		}, status: statusFail, detail: "has not accepted"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			app := goodApp
			app.Permissions = map[string]string{}
			for name, level := range goodApp.Permissions {
				app.Permissions[name] = level
			}
			fake := &fakeGitHub{key: appKey, appID: "1234", app: app, installID: "5678", installation: installation,
				hookURL: "https://nullify.acme.example/api/core/github/webhook"}
			server := httptest.NewTLSServer(fake)
			t.Cleanup(server.Close)
			caFile := filepath.Join(t.TempDir(), "ca.pem")
			require.NoError(t, os.WriteFile(caFile, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: server.Certificate().Raw}), 0o600))

			keyPath := writeRSAKey(t, appKey)
			if tt.keyPath != nil {
				keyPath = tt.keyPath(t)
			}
			a := &answers{scm: scmGitHubEnterprise, githubBaseURL: server.URL, scmCAFile: caFile, githubAppID: "1234",
				githubAppSlug: "nullify-acme", githubClientID: "Iv1.acme", githubOwnerID: "42", githubInstallationID: "5678",
				secretInputs: map[string]*string{"github-private-key": &keyPath}}
			if tt.change != nil {
				tt.change(a, fake)
			}
			values := &chartValues{}
			values.facts.PublicURL = map[string]string{"ui": "https://nullify.acme.example", "api": "https://nullify.acme.example/api"}
			c := &setupCheck{a: a, values: values, now: time.Now()}
			r := &report{table: true}

			c.checkGitHubAppCredentials(t.Context(), r)

			require.Len(t, r.results, 1)
			require.Equal(t, tt.status, r.results[0].status, r.results[0].detail)
			require.Contains(t, r.results[0].detail, tt.detail)
			require.Contains(t, r.results[0].fix, tt.fixSubstr)
		})
	}
}

func TestCheckGitHubAppCredentialsSkipsWithoutAKey(t *testing.T) {
	for _, a := range []*answers{
		{scm: scmGitHub, githubAppID: "1234"},
		{scm: scmGitHub},
		{scm: scmGitLab, githubAppID: "1234"},
	} {
		c := &setupCheck{a: a, now: time.Now()}
		r := &report{table: true}
		c.checkGitHubAppCredentials(t.Context(), r)
		require.Empty(t, r.results)
	}
}

func TestGitHubAPIURL(t *testing.T) {
	require.Equal(t, "https://api.github.com", githubAPIURL(""))
	require.Equal(t, "https://api.github.com", githubAPIURL("https://github.com/"))
	require.Equal(t, "https://github.acme.example/api/v3", githubAPIURL("https://github.acme.example"))
}
