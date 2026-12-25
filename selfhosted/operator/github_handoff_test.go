package operator

import (
	"cmp"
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
	pem       string
	hook      githubHookConfig
	installed bool
	// refusePatch is the status of the answer to a change of the webhook.
	refusePatch int
	// losePatch ends the connection before the answer to a write.
	losePatch   bool
	fewerEvents bool
	// listDown makes the list of the installations fail.
	listDown bool
	writes   []string
	patched  githubHookConfig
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
	case r.Method == http.MethodPatch && path == "/app/hook/config" && f.refusePatch != 0:
		w.WriteHeader(f.refusePatch)
	case r.Method == http.MethodPatch && path == "/app/hook/config" && f.losePatch:
		panic(http.ErrAbortHandler)
	case r.Method == http.MethodPatch && path == "/app/hook/config":
		raw, _ := io.ReadAll(r.Body)
		_ = json.Unmarshal(raw, &f.patched)
		f.hook = f.patched
		_, _ = w.Write(raw)
	case path == "/app/hook/config":
		_ = json.NewEncoder(w).Encode(f.hook)
	case path == "/app":
		app := githubApp{Slug: "nullify-acme", ClientID: "Iv1.new", Permissions: requiredGitHubPermissions(true), Events: githubAppEvents}
		if f.fewerEvents {
			app.Events = githubAppEvents[1:]
		}
		app.Owner.Login, app.Owner.Type = "acme", "Organization"
		_ = json.NewEncoder(w).Encode(app)
	case path == "/app/installations" && f.listDown:
		w.WriteHeader(http.StatusServiceUnavailable)
	case path == "/app/installations" && f.installed:
		_ = json.NewEncoder(w).Encode([]githubInstallation{inst})
	case path == "/app/installations/101" && f.installed:
		_ = json.NewEncoder(w).Encode(inst)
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
		refuse     int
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
		{name: "a webhook that GitHub refuses does not stop the command", code: address + githubPageState, installed: true, refuse: http.StatusUnprocessableEntity, wantAppID: "999",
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

// TestGitHubCreateForAnInstalledRelease runs github create for a release that
// has a GitHub App already.
func TestGitHubCreateForAnInstalledRelease(t *testing.T) {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)
	keyPEM := encodeRSAKeyPEM(t, key)
	const (
		earlier = `"appId":"111","appSlug":"nullify-old","clientId":"Iv1.old","installationId":"55"`
		same    = `"appId":"999","appSlug":"nullify-acme","clientId":"Iv1.new","installationId":"101"`
		dex     = `{"mode":"dex","dex":{"connectors":[{"type":"ldap","id":"l"},{"type":"github","id":"github","config":{"clientID":"Iv1.old","clientSecret":"$GITHUB_CLIENT_SECRET"}}]}}`
		dexSet  = `'identity.dex.connectors=[{"id":"l","type":"ldap"},{"config":{"clientID":"Iv1.new","clientSecret":"$GITHUB_CLIENT_SECRET"},"id":"github","type":"github"}]'`
		dexKey  = `{"mode":"dex","dex":{"connectors":[{"type":"ldap","config":{"bindPW":"made-dex-value"}},{"type":"github","config":{"clientID":"Iv1.old","clientSecret":"$GITHUB_CLIENT_SECRET"}}]}}`
		literal = `{"mode":"dex","dex":{"connectors":[{"type":"github","config":{"clientID":"Iv1.old","clientSecret":"made-dex-value"}}]}}`
		fromEnv = `{"mode":"dex","dex":{"connectors":[{"type":"github","config":{"clientID":"$GITHUB_CLIENT_ID","clientSecret":"${GITHUB_CLIENT_SECRET}"}}]}}`
		folded  = `{"mode":"dex","dex":{"connectors":[{"type":"github","config":{"clientId":"Iv1.new","clientSecret":"$GITHUB_CLIENT_SECRET"}}]}}`
		again   = "Next: nullify selfhosted github create --apply --kube-context prod --no-browser --org acme"
		adopt   = `config set --kube-context prod 'github.appId="999"' 'github.appSlug="nullify-acme"' 'github.clientId="Iv1.new"' 'github.installationId="101"' --apply`
	)
	made := []string{"POST /app-manifests/good/conversions", "PATCH /app/hook/config"}
	for _, tt := range []struct {
		name        string
		release     string
		identity    string
		list        response
		args        []string
		values      string
		notYet      bool
		listDown    bool
		fewerEvents bool
		wantWrites  []string
		wantExit    int
		wantText    string
	}{
		{name: "a new App", release: earlier, args: []string{"--replace"}, wantWrites: made, wantExit: ExitFailed, wantText: adopt},
		{name: "a new App with a values file", release: earlier, args: []string{"--replace"}, values: "domain: nullify.acme.example\nidentity: {mode: oidc}\n", wantWrites: made, wantExit: ExitFailed, wantText: adopt},
		{name: "a first install with a connector in its values file", list: response{out: "[]"}, args: []string{"--replace"}, wantWrites: made, wantText: "<nil>",
			values: "domain: nullify.acme.example\nidentity: {mode: dex, dex: {connectors: [{type: github, config: {clientID: Iv1.old, clientSecret: $GHES_CLIENT_SECRET}}]}}\n"},
		{name: "the sign-in of the release names the earlier App", release: same, identity: dex, wantExit: ExitFailed, wantText: "config set --kube-context prod " + dexSet + " --apply"},
		{name: "the sign-in of the release holds a credential", release: same, identity: dexKey, wantExit: ExitFailed, wantText: "First set clientID of the GitHub connector in identity.dex.connectors to Iv1.new in a values file"},
		{name: "the client secret is a value of the release", release: same, identity: literal, args: []string{"--replace"}, wantExit: ExitUsage, wantText: "Set it to $GHES_CLIENT_SECRET first. Nothing changed"},
		{name: "the release reads another Dex Secret", release: same, identity: dex, args: []string{"--replace", "--dex-secret-name", "other"}, wantExit: ExitUsage, wantText: "Add --identity-mode dex --dex-secret-name nullify-dex-connectors"},
		{name: "the release has no Dex in the run", release: same, identity: dex, args: []string{"--replace", "--identity-mode", "oidc"}, wantExit: ExitUsage, wantText: "Nothing changed"},
		{name: "the client id of the sign-in in another letter case", release: same, identity: folded, wantText: "<nil>"},
		{name: "Dex reads the client id from its environment", release: same, identity: fromEnv, wantText: "<nil>"},
		{name: "Dex reads the client id of the earlier App", release: earlier, identity: fromEnv, args: []string{"--replace"}, wantWrites: made, wantExit: ExitFailed, wantText: "identity.dex.connectors=["},
		{name: "nobody installed the App of the release", release: same, notYet: true, wantExit: ExitNeedsPerson, wantText: "Run the same command again: it continues with this App"},
		{name: "the release names the App already", release: same, wantText: "<nil>"},
		{name: "nobody installed the new App", release: earlier, args: []string{"--replace"}, notYet: true, wantWrites: made, wantExit: ExitNeedsPerson, wantText: again},
		{name: "GitHub does not list the installations", release: earlier, args: []string{"--replace"}, listDown: true, wantWrites: made, wantExit: ExitFailed, wantText: again},
		{name: "the installation is not known", release: earlier, args: []string{"--replace", "--wait-install=false"}, notYet: true, wantWrites: made, wantExit: ExitFailed, wantText: again},
		{name: "a check of the App fails", release: same, fewerEvents: true, wantExit: ExitFailed, wantText: "its checks did not pass"},
		{name: "the release cannot be read", list: response{exit: 1, stderr: "forbidden"}, args: []string{"--replace"}, wantExit: ExitFailed, wantText: "Nothing changed"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			fake := &fakeGitHubApps{pem: keyPEM, installed: !tt.notYet, listDown: tt.listDown, fewerEvents: tt.fewerEvents, hook: githubHookConfig{URL: "https://nullify.acme.example/api/core/github/webhook", ContentType: "json", Secret: "********"}}
			server := httptest.NewTLSServer(fake)
			t.Cleanup(server.Close)
			caFile, _ := writeServerCAPEM(t, server)
			stateDir := t.TempDir()
			seedStoredSecret(t, stateDir, githubAppSecret, map[string]string{"private-key": keyPEM, "webhook-secret": "w", "client-secret": "c", "app-id": "999", "app-slug": "nullify-acme",
				"client-id": "Iv1.new", "owner-id": "7", "owner-login": "acme", "owner-type": "Organization"})
			t.Setenv("SECRETS_KUBECTL", filepath.Join(filepath.Dir(fakeToolsStatefulSecrets(t, stateDir)), "kubectl"))
			tt.list.match, tt.list.out = "helm*list*", cmp.Or(tt.list.out, installed)
			calls := fakeTools(t, []response{
				tt.list,
				{match: "helm*get values*", out: `{"domain":"nullify.acme.example","identity":` + cmp.Or(tt.identity, `{"mode":"oidc"}`) + `,"github":{"enabled":true,` + tt.release + `,"ownerId":"7","ownerType":"Organization","existingSecret":"nullify-github-app","baseURL":"` + server.URL + `"}}`},
				{match: "helm*get metadata*", out: deployed},
			})
			addFakeTool(t, calls, "kubectl", secretsKubectl+fakeTool)
			t.Setenv("TEST_GITHUB_CODE", "http://127.0.0.1:1/callback?code=good&state="+githubPageState)
			valuesFile := filepath.Join(t.TempDir(), "values.yaml")
			require.NoError(t, os.WriteFile(valuesFile, []byte(tt.values), 0o600))
			args := append(tt.args, map[bool][]string{true: {"-f", valuesFile, "--github-base-url", server.URL}}[tt.values != ""]...)

			_, _, err := runSelfhosted(t, Options{}, append([]string{"--kube-context", "prod", "github", "create", "--org", "acme", "--scm-ca-file", caFile,
				"--page-file", writeHandoffPageFixture(t, githubPageState), "--wait-browser", "1ms", "--no-browser", "--code", "env:TEST_GITHUB_CODE", "--apply"}, args...)...)

			require.Equal(t, tt.wantExit, exitCode(err), "%v", err)
			require.Contains(t, fmt.Sprint(err), tt.wantText)
			require.NotContains(t, fmt.Sprint(err), "made-dex-value")
			require.Equal(t, tt.wantWrites, fake.writes)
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

func TestUpdateValuesOutputGitHub(t *testing.T) {
	summary := GitHubCreateSummary{GitHubBaseURL: githubCom, AppID: "999", AppSlug: "nullify-acme", ClientID: "Iv1.new", OwnerID: "7", OwnerType: "Organization", SecretName: githubAppSecret, IdentityMode: "dex"}
	const settings = "  appSlug: nullify-acme\n  clientId: Iv1.new\n  existingSecret: nullify-github-app\n  ownerId: \"7\"\n  ownerType: Organization\n"
	for _, tt := range []struct {
		name, before, want string
		wantErr            error
	}{
		{name: "an empty file", want: "github:\n  enabled: true\n  appId: \"999\"\n" + settings},
		{name: "comments and other settings stay", before: "# our install\nplatform: eks # EKS\ngithub:\n  # the App\n  appId: \"111\" # old\n  installationId: \"55\"\n  baseURL: https://ghes.example\n  custom: 1\n",
			want: "# our install\nplatform: eks # EKS\ngithub:\n  # the App\n  appId: \"999\" # old\n  custom: 1\n  enabled: true\n" + settings},
		{name: "the installation of the same App stays", before: "github:\n  appId: \"999\"\n  installationId: \"55\"\n", want: "github:\n  appId: \"999\"\n  installationId: \"55\"\n  enabled: true\n" + settings},
		{name: "an alias is refused", before: "a: &a {enabled: true}\ngithub: *a\n", want: "a: &a {enabled: true}\ngithub: *a\n", wantErr: ErrInvalidOption},
		{name: "the sign-in gets the client id", before: "identity:\n  dex:\n    connectors:\n      - type: github\n        config:\n          clientID: Iv1.old # App\n",
			want: "identity:\n  dex:\n    connectors:\n      - type: github\n        config:\n          clientID: Iv1.new # App\ngithub:\n  enabled: true\n  appId: \"999\"\n" + settings},
		{name: "the client id in another letter case", before: "identity:\n  dex:\n    connectors:\n      - type: github\n        config:\n          clientId: Iv1.old\n",
			want: "identity:\n  dex:\n    connectors:\n      - type: github\n        config:\n          clientId: Iv1.new\ngithub:\n  enabled: true\n  appId: \"999\"\n" + settings},
		{name: "an alias in the sign-in is refused", before: "a: &a []\nidentity: {dex: {connectors: *a}}\n", want: "a: &a []\nidentity: {dex: {connectors: *a}}\n", wantErr: ErrInvalidOption},
		{name: "a client secret in the file is refused", before: "identity: {dex: {connectors: [{type: github, config: {clientSecret: s}}]}}\n", want: "identity: {dex: {connectors: [{type: github, config: {clientSecret: s}}]}}\n", wantErr: ErrInvalidOption},
		{name: "an alias of the App id follows it", before: "github:\n  appId: &app \"111\"\ncustom: *app\n", want: "github:\n  appId: &app \"999\"\n  enabled: true\n" + settings + "custom: *app\n"},
		{name: "an alias of a setting that goes away is refused", before: "github:\n  baseURL: &url https://ghes.example\ncustom: *url\n", want: "github:\n  baseURL: &url https://ghes.example\ncustom: *url\n", wantErr: ErrInvalidOption},
	} {
		t.Run(tt.name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "values.yaml")
			require.NoError(t, os.WriteFile(path, []byte(tt.before), 0o640))

			require.ErrorIs(t, updateValuesOutputGitHub(path, summary), tt.wantErr)

			raw, err := os.ReadFile(path)
			require.NoError(t, err)
			require.Equal(t, tt.want, string(raw))
			info, err := os.Stat(path)
			require.NoError(t, err)
			require.Equal(t, os.FileMode(0o640), info.Mode().Perm())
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
	const right = "https://nullify.acme.example/api/core/github/webhook"
	patch := []string{"PATCH /app/hook/config"}
	tests := []struct {
		name       string
		args       []string
		url        string
		refuse     int
		lose       bool
		cluster    []response
		wantWrites []string
		wantURL    string
		wantKept   bool
		wantFreed  int
		wantText   string
		wantErr    error
	}{
		{name: "a preview changes nothing", url: "https://old.example/hook", wantURL: "https://old.example/hook", wantKept: true, wantText: "Preview only"},
		{name: "the webhook gets the address of the release", args: []string{"--apply"}, url: "https://old.example/hook", wantWrites: patch, wantURL: right, wantKept: true, wantText: "https://old.example/hook -> " + right},
		{name: "a right webhook stays", args: []string{"--apply"}, url: right, wantURL: right, wantKept: true, wantText: "The webhook is right"},
		{name: "a new webhook secret", args: []string{"--apply", "--rotate-webhook-secret"}, wantFreed: 1, url: right, wantWrites: patch, wantURL: right, wantText: "a new one (not shown)"},
		{name: "a rotation that GitHub refuses keeps the earlier secret", args: []string{"--apply", "--rotate-webhook-secret"}, wantFreed: 1, url: right, refuse: http.StatusUnprocessableEntity, wantWrites: patch, wantURL: right, wantKept: true, wantErr: ErrCommand},
		{name: "a rotation that a proxy answers for GitHub keeps the new secret", args: []string{"--apply", "--rotate-webhook-secret"}, wantFreed: 1, url: right, refuse: http.StatusBadGateway, wantWrites: patch, wantURL: right, wantText: "github repair --rotate-webhook-secret --apply --kube-context prod again", wantErr: errAnswerLost},
		{name: "a rotation whose answer is lost keeps the new secret", args: []string{"--apply", "--rotate-webhook-secret"}, wantFreed: 1, url: right, lose: true, wantWrites: patch, wantURL: right, wantText: "github repair --rotate-webhook-secret --apply --kube-context prod again", wantErr: io.EOF},
		{name: "a rotation after a failed upgrade", args: []string{"--apply", "--rotate-webhook-secret"}, wantFreed: 1, url: right, wantWrites: patch, wantURL: right, wantText: "a new one (not shown)",
			cluster: []response{{match: "kubectl*get configmap nullify-maintenance*", out: journalConfigMap(t, journal{Operation: operationUpgrade, Holder: "op@laptop/run-0", State: journalFailed})}}},
		{name: "a release that lost its encryption keys keeps its Pods and the secret", args: []string{"--apply", "--rotate-webhook-secret"}, wantFreed: 1, url: right, cluster: lostKeysRelease, wantURL: right, wantKept: true, wantErr: ErrKeysLost},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			fake := &fakeGitHubApps{refusePatch: tt.refuse, losePatch: tt.lose, fewerEvents: true, hook: githubHookConfig{URL: tt.url, ContentType: "json", Secret: "********", InsecureSSL: "0"}}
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
			addFakeTool(t, calls, "kubectl", leaseKubectl+secretsKubectl+fakeTool)

			stdout, stderr, err := runSelfhosted(t, Options{}, append([]string{"--kube-context", "prod", "github", "repair", "--scm-ca-file", caFile}, tt.args...)...)

			require.ErrorIs(t, err, tt.wantErr, stdout+stderr)
			require.Contains(t, stdout+fmt.Sprint(err), tt.wantText)
			require.Equal(t, tt.wantErr == nil, strings.Contains(stdout, "/organizations/acme/settings/apps/nullify-acme/permissions"))
			require.Equal(t, tt.wantWrites, fake.writes)
			require.Len(t, callsWith(t, calls, "delete lease nullify-maintenance"), tt.wantFreed)
			require.Equal(t, tt.wantURL, fake.hook.URL)
			stored := readStoredSecret(t, stateDir, githubAppSecret)["webhook-secret"]
			require.Equal(t, tt.wantKept, stored == "earlier-secret")
			require.NotContains(t, stdout+stderr+fmt.Sprint(err), stored)
		})
	}
}

// TestPatchGitHubWebhookNotSent asks a server that is gone: GitHub cannot have
// the change.
func TestPatchGitHubWebhookNotSent(t *testing.T) {
	server := httptest.NewServer(http.NotFoundHandler())
	server.Close()

	err := patchGitHubWebhook(t.Context(), server.Client(), server.URL, "token", "https://hooks.example", "secret")

	require.Error(t, err)
	require.NotErrorIs(t, err, errAnswerLost)
}

func TestWebhookChanges(t *testing.T) {
	const want = "https://nullify.acme.example/api/core/github/webhook"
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
