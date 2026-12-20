package operator

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/rsa"
	"encoding/base64"
	"encoding/json"
	"html"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	"gopkg.in/yaml.v3"
)

func TestGitHubCommand_RejectsUnknownSubcommand(t *testing.T) {
	cmd := New(Options{})
	var out, errBuf bytes.Buffer
	cmd.SetOut(&out)
	cmd.SetErr(&errBuf)
	cmd.SetArgs([]string{"github", "unknown-verb"})

	err := cmd.Execute()
	require.Error(t, err)
	require.Contains(t, err.Error(), "unknown command")
}

func TestBuildGitHubAppManifest_PrivateAndModes(t *testing.T) {
	dexCfg := resolvedGitHubCreate{
		name:         "Nullify",
		baseURL:      githubCom,
		domain:       "nullify.acme.example",
		webhookHost:  "hooks.acme.example",
		webhooks:     "direct",
		identityMode: "dex",
	}
	dexManifest := buildGitHubAppManifest(dexCfg, "http://127.0.0.1:43210/callback")
	require.False(t, dexManifest.Public, "GitHub App manifest must always be private")
	require.Equal(t, "Nullify", dexManifest.Name)
	require.Equal(t, "https://nullify.acme.example", dexManifest.URL)
	require.Equal(t, "https://nullify.acme.example", dexManifest.SetupURL)
	require.Equal(t, "https://hooks.acme.example/api/core/github/webhook", dexManifest.HookAttributes.URL)
	require.True(t, dexManifest.HookAttributes.Active)
	require.Equal(t, []string{"https://dex.nullify.acme.example/dex/callback"}, dexManifest.CallbackURLs)
	require.Equal(t, "read", dexManifest.DefaultPermissions["emails"])
	require.Equal(t, "write", dexManifest.DefaultPermissions["contents"])
	require.Equal(t, "write", dexManifest.DefaultPermissions["pull_requests"])
	require.Equal(t, "write", dexManifest.DefaultPermissions["workflows"])
	require.Len(t, dexManifest.DefaultPermissions, 10)
	require.Len(t, dexManifest.DefaultEvents, 12)

	oidcCfg := dexCfg
	oidcCfg.identityMode = "oidc"
	oidcCfg.webhookHost = ""
	oidcManifest := buildGitHubAppManifest(oidcCfg, "http://127.0.0.1:43210/callback")
	require.False(t, oidcManifest.Public)
	require.Empty(t, oidcManifest.CallbackURLs)
	_, hasEmails := oidcManifest.DefaultPermissions["emails"]
	require.False(t, hasEmails)
	require.Len(t, oidcManifest.DefaultPermissions, 9)
	require.Equal(t, "https://nullify.acme.example/api/core/github/webhook", oidcManifest.HookAttributes.URL)
}

func TestResolveGitHubCreateConfig_Validation(t *testing.T) {
	tests := []struct {
		name    string
		opts    githubCreateOptions
		wantErr string
	}{
		{
			name:    "name over 34 chars",
			opts:    githubCreateOptions{name: strings.Repeat("a", 35), domain: "nullify.acme.example", webhookHost: "hooks.acme.example"},
			wantErr: "at most 34",
		},
		{
			name:    "http base url refused",
			opts:    githubCreateOptions{name: "Nullify", githubBaseURL: "http://ghes.acme.example", domain: "nullify.acme.example"},
			wantErr: "https://",
		},
		{
			name:    "github.com direct requires webhook-host",
			opts:    githubCreateOptions{name: "Nullify", domain: "nullify.acme.example", webhooks: "direct"},
			wantErr: "--webhook-host",
		},
		{
			name:    "github.com relay allows empty webhook-host",
			opts:    githubCreateOptions{name: "Nullify", domain: "nullify.acme.example", webhooks: "relay"},
			wantErr: "",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, err := resolveGitHubCreateConfig(&tt.opts, nil)
			if tt.wantErr == "" {
				require.NoError(t, err)
			} else {
				require.ErrorIs(t, err, ErrInvalidOption)
				require.ErrorContains(t, err, tt.wantErr)
			}
		})
	}
}

func TestGitHubCreate_PreviewAndKubeContextGuard(t *testing.T) {
	fakeTools(t, []response{
		{match: "kubectl config current-context", out: "dev-ctx\n"},
		{match: "helm*status nullify*", exit: 1, stderr: "Error: release: not found\n"},
		secretNotFoundResponse(githubAppSecret),
	})

	t.Run("preview JSON without --apply makes no cluster writes", func(t *testing.T) {
		cmd := New(Options{})
		var out, errBuf bytes.Buffer
		cmd.SetOut(&out)
		cmd.SetErr(&errBuf)
		cmd.SetArgs([]string{
			"github", "create",
			"--org", "acme",
			"--domain", "nullify.acme.example",
			"--webhook-host", "hooks.acme.example",
			"--output", "json",
		})

		require.NoError(t, cmd.Execute())
		var env Envelope
		require.NoError(t, json.Unmarshal(out.Bytes(), &env))
		require.Equal(t, EnvelopeSchema, env.Schema)
		require.True(t, env.OK)

		rawData, err := json.Marshal(env.Data)
		require.NoError(t, err)
		var summary GitHubCreateSummary
		require.NoError(t, json.Unmarshal(rawData, &summary))
		require.False(t, summary.Apply)
		require.False(t, summary.Public)
		require.Equal(t, "https://hooks.acme.example/api/core/github/webhook", summary.WebhookURL)
		require.Equal(t, "https://dex.nullify.acme.example/dex/callback", summary.DexCallbackURL)
		require.Equal(t, githubAppSecret, summary.SecretName)
		require.Equal(t, githubSecretCanonicalKeys, summary.SecretKeys)
		require.NotNil(t, summary.SecretExists)
		require.False(t, *summary.SecretExists)
		require.Equal(t, dexConnectorSecret, summary.DexSecretName)
		require.Equal(t, "GITHUB_CLIENT_SECRET", summary.DexSecretKey)
	})

	t.Run("--apply without --kube-context is refused", func(t *testing.T) {
		cmd := New(Options{})
		var out, errBuf bytes.Buffer
		cmd.SetOut(&out)
		cmd.SetErr(&errBuf)
		cmd.SetArgs([]string{
			"github", "create",
			"--domain", "nullify.acme.example",
			"--webhook-host", "hooks.acme.example",
			"--apply",
		})

		err := cmd.Execute()
		require.ErrorIs(t, err, ErrNoKubeContext)
	})
}

func TestGitHubCreate_FullLoopbackFlow_SecretsDexValuesAndNoLeak(t *testing.T) {
	appKey, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)
	appKeyPEM := encodeRSAKeyPEM(t, appKey)

	const (
		convCode      = "manifest-code-xyz"
		webhookSecret = "whsec-super-secret-do-not-print"
		clientSecret  = "ghcs-super-secret-do-not-print"
	)

	perms := requiredGitHubPermissions(true)
	var installCalls atomic.Int32
	var convertedCode atomic.Value

	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodPost && strings.HasPrefix(r.URL.Path, "/api/v3/app-manifests/") && strings.HasSuffix(r.URL.Path, "/conversions"):
			code := strings.TrimSuffix(strings.TrimPrefix(r.URL.Path, "/api/v3/app-manifests/"), "/conversions")
			convertedCode.Store(code)
			w.WriteHeader(http.StatusCreated)
			_ = json.NewEncoder(w).Encode(map[string]any{
				"id":             123456,
				"slug":           "nullify-acme",
				"name":           "Nullify",
				"client_id":      "Iv1.acme123",
				"client_secret":  clientSecret,
				"webhook_secret": webhookSecret,
				"pem":            appKeyPEM,
				"html_url":       "https://ghes.acme.example/apps/nullify-acme",
				"owner": map[string]any{
					"id":    42,
					"login": "acme",
					"type":  "Organization",
				},
			})
		case r.Method == http.MethodGet && r.URL.Path == "/api/v3/app":
			_ = json.NewEncoder(w).Encode(githubApp{
				Slug:        "nullify-acme",
				ClientID:    "Iv1.acme123",
				Permissions: perms,
				Events:      githubAppEvents,
			})
		case r.Method == http.MethodGet && r.URL.Path == "/api/v3/app/hook/config":
			_ = json.NewEncoder(w).Encode(githubHookConfig{
				URL:         "https://hooks.acme.example/api/core/github/webhook",
				ContentType: "json",
				Secret:      "********",
			})
		case r.Method == http.MethodGet && r.URL.Path == "/api/v3/app/installations":
			if installCalls.Add(1) < 2 {
				_ = json.NewEncoder(w).Encode([]githubInstallation{})
				return
			}
			inst := githubInstallation{ID: 8888, Permissions: perms}
			inst.Account.ID, inst.Account.Login, inst.Account.Type = 42, "acme", "Organization"
			_ = json.NewEncoder(w).Encode([]githubInstallation{inst})
		case r.Method == http.MethodGet && r.URL.Path == "/api/v3/app/installations/8888":
			inst := githubInstallation{ID: 8888, Permissions: perms}
			inst.Account.ID, inst.Account.Login, inst.Account.Type = 42, "acme", "Organization"
			_ = json.NewEncoder(w).Encode(inst)
		case r.Method == http.MethodGet && r.URL.Path == "/api/v3/app/hook/deliveries":
			_ = json.NewEncoder(w).Encode([]githubHookDelivery{})
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()
	caFile, _ := writeServerCAPEM(t, srv)

	origPoll := githubInstallPollInterval
	githubInstallPollInterval = 10 * time.Millisecond
	t.Cleanup(func() { githubInstallPollInterval = origPoll })

	origBrowser := githubOpenBrowser
	var startHeaders http.Header
	var startBody string
	var badStateStatus int
	githubOpenBrowser = func(startURL string) error {
		go func() {
			resp, err := http.Get(startURL)
			if err != nil {
				return
			}
			startHeaders = resp.Header.Clone()
			raw, _ := io.ReadAll(resp.Body)
			_ = resp.Body.Close()
			startBody = string(raw)

			re := regexp.MustCompile(`action="([^"]+)"`)
			m := re.FindStringSubmatch(startBody)
			if len(m) != 2 {
				return
			}
			actionURL, err := url.Parse(html.UnescapeString(m[1]))
			if err != nil {
				return
			}
			state := actionURL.Query().Get("state")

			cbBase := strings.Replace(startURL, "/start", "/callback", 1)
			badResp, err := http.Get(cbBase + "?code=" + convCode + "&state=wrong-state")
			if err == nil {
				badStateStatus = badResp.StatusCode
				_ = badResp.Body.Close()
			}
			okResp, err := http.Get(cbBase + "?code=" + convCode + "&state=" + url.QueryEscape(state))
			if err == nil {
				_ = okResp.Body.Close()
			}
		}()
		return nil
	}
	t.Cleanup(func() { githubOpenBrowser = origBrowser })

	stateDir := t.TempDir()
	callsPath := fakeToolsStatefulSecrets(t, stateDir)

	valuesFile := filepath.Join(t.TempDir(), "values.yaml")
	require.NoError(t, os.WriteFile(valuesFile, []byte("domain: nullify.acme.example\nexposure:\n  webhooks:\n    host: hooks.acme.example\nplatform: eks\n"), 0o600))

	cmd := New(Options{})
	var out, errBuf bytes.Buffer
	cmd.SetOut(&out)
	cmd.SetErr(&errBuf)
	cmd.SetArgs([]string{
		"--kube-context", "prod-ctx",
		"-f", valuesFile,
		"github", "create",
		"--org", "acme",
		"--github-base-url", srv.URL,
		"--scm-ca-file", caFile,
		"--values-output", valuesFile,
		"--apply",
		"--output", "json",
	})

	require.NoError(t, cmd.Execute())

	// 1. Verify /start security headers and private manifest JSON.
	require.Equal(t, "no-store", startHeaders.Get("Cache-Control"))
	require.Equal(t, "no-referrer", startHeaders.Get("Referrer-Policy"))
	require.Contains(t, startHeaders.Get("Content-Security-Policy"), "default-src 'none'")
	require.Contains(t, startHeaders.Get("Content-Security-Policy"), "form-action "+srv.URL)
	require.Contains(t, startHeaders.Get("Content-Security-Policy"), "frame-ancestors 'none'")
	require.Contains(t, startBody, "/organizations/acme/settings/apps/new?state=")
	require.Contains(t, html.UnescapeString(startBody), `"public":false`)
	require.Equal(t, http.StatusBadRequest, badStateStatus)
	require.Equal(t, convCode, convertedCode.Load())

	// 2. Verify JSON envelope & summary.
	var env Envelope
	require.NoError(t, json.Unmarshal(out.Bytes(), &env))
	require.Equal(t, EnvelopeSchema, env.Schema)
	require.True(t, env.OK)
	require.NotEmpty(t, env.Checks)
	for _, chk := range env.Checks {
		require.Equal(t, statusPass, chk.Status, "post-create check %+v", chk)
	}

	rawData, err := json.Marshal(env.Data)
	require.NoError(t, err)
	var summary GitHubCreateSummary
	require.NoError(t, json.Unmarshal(rawData, &summary))
	require.Equal(t, "123456", summary.AppID)
	require.Equal(t, "nullify-acme", summary.AppSlug)
	require.Equal(t, "Iv1.acme123", summary.ClientID)
	require.Equal(t, "42", summary.OwnerID)
	require.Equal(t, "8888", summary.InstallationID)

	// 3. Verify all 9 canonical keys in Secret and Dex client secret sync.
	storedApp := readStoredSecret(t, stateDir, githubAppSecret)
	for _, k := range githubSecretCanonicalKeys {
		require.NotEmpty(t, storedApp[k], "missing canonical key %s", k)
	}
	require.Equal(t, appKeyPEM, storedApp["private-key"])
	require.Equal(t, webhookSecret, storedApp["webhook-secret"])
	require.Equal(t, clientSecret, storedApp["client-secret"])
	require.Equal(t, "123456", storedApp["app-id"])
	require.Equal(t, "nullify-acme", storedApp["app-slug"])
	require.Equal(t, "Iv1.acme123", storedApp["client-id"])
	require.Equal(t, "42", storedApp["owner-id"])
	require.Equal(t, "acme", storedApp["owner-login"])
	require.Equal(t, "Organization", storedApp["owner-type"])

	storedDex := readStoredSecret(t, stateDir, dexConnectorSecret)
	require.Equal(t, clientSecret, storedDex["GHES_CLIENT_SECRET"])

	// 4. Verify --values-output YAML has non-secret github: fields and preserves existing keys.
	yamlRaw, err := os.ReadFile(valuesFile)
	require.NoError(t, err)
	var parsedYAML map[string]any
	require.NoError(t, yaml.Unmarshal(yamlRaw, &parsedYAML))
	require.Equal(t, "eks", parsedYAML["platform"])
	ghMap, ok := parsedYAML["github"].(map[string]any)
	require.True(t, ok)
	require.Equal(t, true, ghMap["enabled"])
	require.Equal(t, "123456", ghMap["appId"])
	require.Equal(t, "nullify-acme", ghMap["appSlug"])
	require.Equal(t, "Iv1.acme123", ghMap["clientId"])
	require.Equal(t, githubAppSecret, ghMap["existingSecret"])
	require.Equal(t, "42", ghMap["ownerId"])
	require.Equal(t, "Organization", ghMap["ownerType"])
	require.Equal(t, srv.URL, ghMap["baseURL"])
	require.Equal(t, "8888", ghMap["installationId"])

	// 5. Verify ZERO secret leakage across stdout, stderr, YAML, and kubectl argv.
	callsRaw, err := os.ReadFile(callsPath)
	require.NoError(t, err)
	for _, secret := range []string{webhookSecret, clientSecret, "BEGIN RSA PRIVATE KEY"} {
		require.NotContains(t, out.String(), secret, "secret leaked to stdout")
		require.NotContains(t, errBuf.String(), secret, "secret leaked to stderr")
		require.NotContains(t, string(yamlRaw), secret, "secret leaked to values YAML")
		require.NotContains(t, string(callsRaw), secret, "secret leaked to kubectl argv")
	}
}

func TestGitHubCreate_ReplaceGuardAndNoBrowserStdinPaste(t *testing.T) {
	appKey, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)
	appKeyPEM := encodeRSAKeyPEM(t, appKey)

	perms := requiredGitHubPermissions(false)
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodPost && strings.HasSuffix(r.URL.Path, "/conversions"):
			w.WriteHeader(http.StatusCreated)
			_ = json.NewEncoder(w).Encode(map[string]any{
				"id":             999,
				"slug":           "nullify-replaced",
				"name":           "Nullify",
				"client_id":      "Iv1.new",
				"client_secret":  "new-client-secret",
				"webhook_secret": "new-webhook-secret",
				"pem":            appKeyPEM,
				"owner":          map[string]any{"id": 7, "login": "acme", "type": "Organization"},
			})
		case r.URL.Path == "/api/v3/app":
			_ = json.NewEncoder(w).Encode(githubApp{Slug: "nullify-replaced", ClientID: "Iv1.new", Permissions: perms, Events: githubAppEvents})
		case r.URL.Path == "/api/v3/app/hook/config":
			_ = json.NewEncoder(w).Encode(githubHookConfig{URL: "https://nullify.acme.example/api/core/github/webhook", ContentType: "json", Secret: "********"})
		case r.URL.Path == "/api/v3/app/installations":
			inst := githubInstallation{ID: 101, Permissions: perms}
			inst.Account.ID, inst.Account.Login, inst.Account.Type = 7, "acme", "Organization"
			_ = json.NewEncoder(w).Encode([]githubInstallation{inst})
		case r.URL.Path == "/api/v3/app/hook/deliveries":
			_ = json.NewEncoder(w).Encode([]githubHookDelivery{})
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()
	caFile, _ := writeServerCAPEM(t, srv)

	stateDir := t.TempDir()
	seedStoredSecret(t, stateDir, githubAppSecret, map[string]string{
		"private-key": "existing-pem-placeholder",
	})
	fakeToolsStatefulSecrets(t, stateDir)

	t.Run("refuses overwriting existing private-key without --replace", func(t *testing.T) {
		cmd := New(Options{})
		cmd.SetOut(&bytes.Buffer{})
		cmd.SetErr(&bytes.Buffer{})
		cmd.SetArgs([]string{
			"--kube-context", "prod-ctx",
			"github", "create",
			"--domain", "nullify.acme.example",
			"--github-base-url", srv.URL,
			"--scm-ca-file", caFile,
			"--identity-mode", "oidc",
			"--code", "unused-code",
			"--apply",
		})
		err := cmd.Execute()
		require.ErrorIs(t, err, ErrInvalidOption)
		require.ErrorContains(t, err, "--replace")
	})

	t.Run("--replace with --no-browser stdin paste updates Secret via patch-file", func(t *testing.T) {
		cmd := New(Options{})
		var out, errBuf bytes.Buffer
		cmd.SetOut(&out)
		cmd.SetErr(&errBuf)
		cmd.SetIn(strings.NewReader("http://127.0.0.1:12345/callback?code=pasted-code\n"))
		cmd.SetArgs([]string{
			"--kube-context", "prod-ctx",
			"github", "create",
			"--domain", "nullify.acme.example",
			"--github-base-url", srv.URL,
			"--scm-ca-file", caFile,
			"--identity-mode", "oidc",
			"--no-browser",
			"--wait-install=false",
			"--replace",
			"--apply",
		})

		require.NoError(t, cmd.Execute())
		stored := readStoredSecret(t, stateDir, githubAppSecret)
		require.Equal(t, appKeyPEM, stored["private-key"])
		require.Equal(t, "999", stored["app-id"])
		require.NotContains(t, out.String(), "new-webhook-secret")
		require.NotContains(t, out.String(), "new-client-secret")
		require.NotContains(t, errBuf.String(), "new-webhook-secret")
		require.NotContains(t, errBuf.String(), "new-client-secret")

		// OIDC mode must not create Dex connector Secret.
		_, err := os.Stat(filepath.Join(stateDir, dexConnectorSecret+".json"))
		require.ErrorIs(t, err, os.ErrNotExist)
	})
}

func TestGitHubVerifyCommand_JSONOutput(t *testing.T) {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)
	keyPEM := encodeRSAKeyPEM(t, key)
	perms := requiredGitHubPermissions(false)
	inst := githubInstallation{ID: 44, Permissions: perms}
	inst.Account.ID, inst.Account.Login, inst.Account.Type = 42, "acme", "Organization"

	fake := &fakeGitHubDoctorServer{
		key:           key,
		appID:         "555",
		app:           githubApp{Slug: "nullify-acme", ClientID: "Iv1.acme", Permissions: perms, Events: githubAppEvents},
		hook:          githubHookConfig{URL: "https://nullify.acme.example/api/core/github/webhook", ContentType: "json", Secret: "********"},
		installations: []githubInstallation{inst},
		deliveries:    []githubHookDelivery{{ID: 1, Event: "push", Status: "OK", StatusCode: 200}},
	}
	srv := httptest.NewTLSServer(fake)
	defer srv.Close()
	caFile, _ := writeServerCAPEM(t, srv)

	stateDir := t.TempDir()
	seedStoredSecret(t, stateDir, githubAppSecret, map[string]string{
		"private-key":    keyPEM,
		"webhook-secret": "whsec-verify",
		"client-secret":  "ghcs-verify",
		"app-id":         "555",
		"app-slug":       "nullify-acme",
		"client-id":      "Iv1.acme",
		"owner-id":       "42",
	})
	fakeToolsStatefulSecrets(t, stateDir)

	cmd := New(Options{})
	var out, errBuf bytes.Buffer
	cmd.SetOut(&out)
	cmd.SetErr(&errBuf)
	cmd.SetArgs([]string{
		"github", "verify",
		"--github-base-url", srv.URL,
		"--domain", "nullify.acme.example",
		"--identity-mode", "oidc",
		"--scm-ca-file", caFile,
		"--output", "json",
	})

	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	cmd.SetContext(ctx)

	require.NoError(t, cmd.Execute())
	var env Envelope
	require.NoError(t, json.Unmarshal(out.Bytes(), &env))
	require.Equal(t, EnvelopeSchema, env.Schema)
	require.True(t, env.OK)
	require.NotEmpty(t, env.Checks)
	for _, chk := range env.Checks {
		require.Equal(t, statusPass, chk.Status, "check %+v", chk)
	}
	require.NotContains(t, out.String(), "whsec-verify")
	require.NotContains(t, out.String(), "ghcs-verify")
}

func fakeToolsStatefulSecrets(t *testing.T, stateDir string) string {
	t.Helper()
	dir := t.TempDir()
	callsPath := filepath.Join(dir, "calls.log")

	kubectlScript := `#!/usr/bin/env python3
import json, os, sys

state_dir = os.environ["FAKE_SECRET_STATE_DIR"]
calls_path = os.environ["FAKE_CALLS_LOG"]
args = sys.argv[1:]
with open(calls_path, "a") as f:
    f.write("kubectl " + " ".join(args) + "\n")

def strip_global(a):
    out = []
    i = 0
    while i < len(a):
        if a[i] in ("--context", "--kubeconfig", "--namespace", "-n"):
            i += 2
            continue
        out.append(a[i])
        i += 1
    return out

clean = strip_global(args)
if clean[:2] == ["config", "current-context"]:
    print("prod-ctx")
    sys.exit(0)

if clean[:2] == ["get", "secret"] and len(clean) >= 3:
    name = clean[2]
    path = os.path.join(state_dir, name + ".json")
    if not os.path.exists(path):
        if "--ignore-not-found" in clean:
            sys.exit(0)
        sys.stderr.write("Error from server (NotFound): secrets \"" + name + "\" not found\n")
        sys.exit(1)
    with open(path) as f:
        sys.stdout.write(f.read())
    sys.exit(0)

if clean[:2] == ["create", "-f"] and len(clean) >= 3 and clean[2] == "-":
    obj = json.loads(sys.stdin.read())
    name = obj["metadata"]["name"]
    path = os.path.join(state_dir, name + ".json")
    with open(path, "w") as f:
        json.dump(obj, f)
    print("secret/" + name + " created")
    sys.exit(0)

if clean[:2] == ["patch", "secret"] and len(clean) >= 3:
    name = clean[2]
    patch_file = clean[clean.index("--patch-file") + 1]
    with open(patch_file) as f:
        patch = json.load(f)
    path = os.path.join(state_dir, name + ".json")
    obj = {"apiVersion": "v1", "kind": "Secret", "metadata": {"name": name}, "data": {}}
    if os.path.exists(path):
        with open(path) as f:
            obj = json.load(f)
    obj.setdefault("data", {}).update(patch.get("data", {}))
    with open(path, "w") as f:
        json.dump(obj, f)
    print("secret/" + name + " patched")
    sys.exit(0)

sys.stderr.write("unexpected kubectl call: " + " ".join(args) + "\n")
sys.exit(1)
`
	helmScript := `#!/bin/sh
echo "helm $*" >> "$FAKE_CALLS_LOG"
echo "Error: release: not found" >&2
exit 1
`
	require.NoError(t, os.WriteFile(filepath.Join(dir, "kubectl"), []byte(kubectlScript), 0o700))
	require.NoError(t, os.WriteFile(filepath.Join(dir, "helm"), []byte(helmScript), 0o700))
	t.Setenv("FAKE_SECRET_STATE_DIR", stateDir)
	t.Setenv("FAKE_CALLS_LOG", callsPath)
	t.Setenv("PATH", dir+string(os.PathListSeparator)+os.Getenv("PATH"))
	return callsPath
}

func seedStoredSecret(t *testing.T, stateDir, name string, data map[string]string) {
	t.Helper()
	encoded := make(map[string]string, len(data))
	for k, v := range data {
		encoded[k] = base64.StdEncoding.EncodeToString([]byte(v))
	}
	raw, err := json.Marshal(map[string]any{
		"apiVersion": "v1",
		"kind":       "Secret",
		"metadata":   map[string]any{"name": name},
		"data":       encoded,
	})
	require.NoError(t, err)
	require.NoError(t, os.WriteFile(filepath.Join(stateDir, name+".json"), raw, 0o600))
}

func readStoredSecret(t *testing.T, stateDir, name string) map[string]string {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join(stateDir, name+".json"))
	require.NoError(t, err)
	var obj struct {
		Data map[string]string `json:"data"`
	}
	require.NoError(t, json.Unmarshal(raw, &obj))
	out := make(map[string]string, len(obj.Data))
	for k, v := range obj.Data {
		dec, err := base64.StdEncoding.DecodeString(v)
		require.NoError(t, err)
		out[k] = string(dec)
	}
	return out
}
