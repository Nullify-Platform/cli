package operator

import (
	"bytes"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"html"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/spf13/cobra"
	"github.com/stretchr/testify/require"
)

// fakeGitHubInstallations is fakeGitHub that also lists the installations
// of the App.
type fakeGitHubInstallations struct {
	*fakeGitHub
	installations []githubInstallation
}

func (f *fakeGitHubInstallations) ServeHTTP(w http.ResponseWriter, req *http.Request) {
	if req.URL.Path == "/api/v3/app/installations" {
		recorder := httptest.NewRecorder()
		probe := req.Clone(req.Context())
		probe.URL.Path = "/api/v3/app"
		f.fakeGitHub.ServeHTTP(recorder, probe)
		if recorder.Code != http.StatusOK {
			w.WriteHeader(recorder.Code)
			return
		}
		_ = json.NewEncoder(w).Encode(f.installations)
		return
	}
	f.fakeGitHub.ServeHTTP(w, req)
}

func installationOn(id, ownerID int64, login, ownerType string) githubInstallation {
	var inst githubInstallation
	inst.ID = id
	inst.Account.ID, inst.Account.Login, inst.Account.Type = ownerID, login, ownerType
	return inst
}

// gitHubAppFields are the App answers that setup completes.
type gitHubAppFields struct {
	slug, clientID, ownerID, ownerType, installationID string
}

func appFields(a *answers) gitHubAppFields {
	return gitHubAppFields{a.githubAppSlug, a.githubClientID, a.githubOwnerID, a.githubOwnerType, a.githubInstallationID}
}

func TestCompleteGitHubAppReadsTheAppAsTheApp(t *testing.T) {
	appKey, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)
	acme := installationOn(5678, 42, "acme", "Organization")
	other := installationOn(9999, 43, "other", "Organization")

	tests := []struct {
		name          string
		installations []githubInstallation
		given         gitHubAppFields
		want          gitHubAppFields
	}{
		{name: "the App id and the key give the rest", installations: []githubInstallation{acme},
			want: gitHubAppFields{"nullify-acme", "Iv1.acme", "42", "Organization", "5678"}},
		{name: "several installations leave the choice to the operator", installations: []githubInstallation{acme, other},
			want: gitHubAppFields{slug: "nullify-acme", clientID: "Iv1.acme"}},
		{name: "the owner of a flag chooses the installation", installations: []githubInstallation{acme, other},
			given: gitHubAppFields{ownerID: "43"},
			want:  gitHubAppFields{"nullify-acme", "Iv1.acme", "43", "Organization", "9999"}},
		{name: "the installation of a flag gives its owner", installations: []githubInstallation{acme, other},
			given: gitHubAppFields{installationID: "5678"},
			want:  gitHubAppFields{"nullify-acme", "Iv1.acme", "42", "Organization", "5678"}},
		{name: "no installation", want: gitHubAppFields{slug: "nullify-acme", clientID: "Iv1.acme"}},
		{name: "a flag wins over GitHub, and the github app check compares it", installations: []githubInstallation{acme},
			given: gitHubAppFields{slug: "nullify-old"},
			want:  gitHubAppFields{"nullify-old", "Iv1.acme", "42", "Organization", "5678"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			fake := &fakeGitHubInstallations{fakeGitHub: &fakeGitHub{key: appKey, appID: "1234", app: githubApp{Slug: "nullify-acme", ClientID: "Iv1.acme"}}, installations: tt.installations}
			server := httptest.NewTLSServer(fake)
			t.Cleanup(server.Close)
			caFile := filepath.Join(t.TempDir(), "ca.pem")
			require.NoError(t, os.WriteFile(caFile, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: server.Certificate().Raw}), 0o600))
			keyPath := writeRSAKey(t, appKey)
			a := &answers{scm: scmGitHubEnterprise, githubBaseURL: server.URL, scmCAFile: caFile, githubAppID: "1234",
				githubAppSlug: tt.given.slug, githubOwnerID: tt.given.ownerID, githubInstallationID: tt.given.installationID,
				secretInputs: map[string]*string{"github-private-key": &keyPath}}
			cmd := &cobra.Command{}
			cmd.SetOut(&bytes.Buffer{})
			r := &setupRun{cmd: cmd, s: &settings{}, a: a}

			require.NoError(t, r.completeGitHubApp(t.Context()))

			require.Equal(t, tt.want, appFields(a))
		})
	}
}

func TestGitHubAppFromTheClusterSecret(t *testing.T) {
	createdSecret := map[string]string{"app-id": "1234", "app-slug": "nullify-acme", "client-id": "Iv1.acme", "owner-id": "42", "owner-type": "Organization",
		"owner-login": "acme", "private-key": "PEM", "webhook-secret": "hook", "client-secret": "client"}
	tests := []struct {
		name string
		// secret is the Secret of the cluster under the name secretName.
		secretName string
		secret     map[string]string
		appID      string
		want       gitHubAppFields
		wantAppID  string
		wantKnown  map[string]string
	}{
		{name: "the Secret of github create answers the App questions", secretName: githubAppSecret, secret: createdSecret, wantAppID: "1234",
			want:      gitHubAppFields{slug: "nullify-acme", clientID: "Iv1.acme", ownerID: "42", ownerType: "Organization"},
			wantKnown: map[string]string{"github-private-key": "PEM", "github-webhook-secret": "hook", "github-client-secret": "client"}},
		{name: "a Secret of another App than the flag is not used", secretName: githubAppSecret, secret: createdSecret, appID: "7", wantAppID: "7"},
		{name: "a Secret without the App id is not used", secretName: githubAppSecret, secret: map[string]string{"private-key": "PEM", "webhook-secret": "hook", "client-secret": "client"}},
		{name: "no Secret", secretName: "other", secret: createdSecret},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			stateDir := t.TempDir()
			fakeToolsStatefulSecrets(t, stateDir)
			seedStoredSecret(t, stateDir, tt.secretName, tt.secret)
			cmd := &cobra.Command{}
			cmd.SetOut(&bytes.Buffer{})
			a := &answers{scm: scmGitHub, githubAppID: tt.appID}
			r := &setupRun{cmd: cmd, s: &settings{}, a: a, k: &kube{context: "prod-ctx", namespace: "nullify", release: "nullify", stdout: &bytes.Buffer{}, stderr: &bytes.Buffer{}}}

			require.NoError(t, r.githubAppFromCluster(t.Context()))

			require.Equal(t, tt.wantAppID, a.githubAppID)
			require.Equal(t, tt.want, appFields(a))
			require.Equal(t, tt.wantKnown, a.knownSecrets)
		})
	}
}

func TestKnownGitHubSecretsAreNotAsked(t *testing.T) {
	tests := []struct {
		name      string
		a         *answers
		wantFlags []string
	}{
		{name: "an App without keys asks for each key", a: &answers{scm: scmGitHub, identityMode: "dex"},
			wantFlags: []string{"github-private-key", "github-webhook-secret", "github-client-secret"}},
		{name: "the keys of the App Secret are not asked", a: &answers{scm: scmGitHub, identityMode: "dex", githubAppID: "1234",
			knownSecrets: map[string]string{"github-private-key": "PEM", "github-webhook-secret": "hook", "github-client-secret": "client"}}},
		{name: "an App that setup creates gives its keys", a: &answers{scm: scmGitHub, identityMode: "dex", githubCreate: true}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var flags []string
			for _, q := range tt.a.secretQuestions() {
				flags = append(flags, q.flag)
			}

			require.Equal(t, tt.wantFlags, flags)
		})
	}
}

func TestSecretDataTakesTheKnownSecrets(t *testing.T) {
	a := &answers{scm: scmGitHub, identityMode: "dex", knownSecrets: map[string]string{"github-private-key": "PEM\n", "github-webhook-secret": "hook", "github-client-secret": "client"}}
	specs := a.secrets()
	app := specs[slices.IndexFunc(specs, func(spec secretSpec) bool { return spec.name == githubAppSecret })]

	data, err := a.secretData(app)

	require.ErrorIs(t, err, nil)
	require.Equal(t, map[string]string{"private-key": "PEM\n", "webhook-secret": "hook", "client-secret": "client"}, data)
}

func TestGitHubCreatePlannedSkipsTheAppQuestions(t *testing.T) {
	tests := []struct {
		name     string
		a        *answers
		flagOnly bool
	}{
		{name: "an App that exists", a: &answers{scm: scmGitHub, identityMode: "dex"}},
		{name: "an App that setup creates", a: &answers{scm: scmGitHub, identityMode: "dex", githubCreate: true}, flagOnly: true},
		{name: "an App that setup created", a: &answers{scm: scmGitHub, identityMode: "dex", githubCreate: true, githubAppID: "1234"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			flagOnly := map[string]bool{}
			for _, q := range tt.a.questions() {
				flagOnly[q.flag] = q.flagOnly
			}

			want := map[string]bool{"github-app-id": tt.flagOnly, "github-owner-id": tt.flagOnly, "github-installation-id": tt.flagOnly}
			require.Equal(t, want, map[string]bool{"github-app-id": flagOnly["github-app-id"], "github-owner-id": flagOnly["github-owner-id"], "github-installation-id": flagOnly["github-installation-id"]})
		})
	}
}

func TestCheckGitHubAppCredentialsWithTheKnownKey(t *testing.T) {
	appKey, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)
	app := githubApp{Slug: "nullify-acme", ClientID: "Iv1.acme", Permissions: map[string]string{}, Events: githubAppEvents}
	for name, level := range githubAppPermissions {
		app.Permissions[name] = level
	}
	installation := installationOn(5678, 42, "acme", "Organization")
	installation.Permissions = app.Permissions

	tests := []struct {
		name      string
		ownerType string
		status    string
		fixSubstr string
	}{
		{name: "the key of the App Secret signs in", ownerType: "Organization", status: statusPass},
		{name: "an owner type that is not the one of the installation", ownerType: "User", status: statusFail, fixSubstr: "--github-owner-type Organization"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			fake := &fakeGitHub{key: appKey, appID: "1234", app: app, installID: "5678", installation: installation, hookURL: "https://nullify.acme.example/api/core/github/webhook"}
			server := httptest.NewTLSServer(fake)
			t.Cleanup(server.Close)
			caFile := filepath.Join(t.TempDir(), "ca.pem")
			require.NoError(t, os.WriteFile(caFile, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: server.Certificate().Raw}), 0o600))
			key := string(pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(appKey)}))
			a := &answers{scm: scmGitHubEnterprise, githubBaseURL: server.URL, scmCAFile: caFile, githubAppID: "1234", githubAppSlug: "nullify-acme",
				githubClientID: "Iv1.acme", githubOwnerID: "42", githubOwnerType: tt.ownerType, githubInstallationID: "5678",
				knownSecrets: map[string]string{"github-private-key": key}}
			values := &chartValues{}
			values.facts.PublicURL = map[string]string{"ui": "https://nullify.acme.example", "api": "https://nullify.acme.example/api"}
			r := &report{table: true}

			(&setupCheck{a: a, values: values, now: time.Now()}).checkGitHubAppCredentials(t.Context(), r)

			require.Len(t, r.results, 1)
			require.Equal(t, tt.status, r.results[0].status, r.results[0].detail)
			require.Contains(t, r.results[0].fix, tt.fixSubstr)
		})
	}
}

func TestPlannedResult(t *testing.T) {
	pending := map[string]bool{githubAppSecret: true}
	tests := []struct {
		name   string
		result checkResult
		want   bool
	}{
		{name: "a Secret that setup makes", result: checkResult{check: "github.existingSecret", status: statusFail, detail: "Secret nullify-github-app does not exist"}, want: true},
		{name: "a key that secrets init adds", result: checkResult{check: "Secret nullify-generated", status: statusFail, detail: "Secret nullify-generated: no key install-id", fix: secretsInitFix, remedy: remedySecretsInit}, want: true},
		{name: "a Secret of setup that exists without a key", result: checkResult{check: "github.existingSecret", status: statusFail, detail: "Secret nullify-github-app has no key private-key"}},
		{name: "a Secret that setup does not make", result: checkResult{check: "ai", status: statusFail, detail: "Secret nullify-ai does not exist"}},
		{name: "a check that passes", result: checkResult{check: "github.existingSecret", status: statusPass, detail: "Secret nullify-github-app does not exist"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			require.Equal(t, tt.want, plannedResult(tt.result, pending))
		})
	}
}

func TestGitHubAppOwner(t *testing.T) {
	tests := []struct {
		name      string
		flag, dex string
		wantOrg   string
		wantNamed bool
	}{
		{name: "the organization of --github-org", flag: "acme", dex: "other", wantOrg: "acme", wantNamed: true},
		{name: "the organization of --dex-github-org", dex: "acme", wantOrg: "acme", wantNamed: true},
		{name: "the personal account, named", flag: "@me", dex: "acme", wantNamed: true},
		{name: "no owner"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			org, named := githubAppOwner(tt.flag, tt.dex)

			require.Equal(t, tt.wantOrg, org)
			require.Equal(t, tt.wantNamed, named)
		})
	}
}

func TestCreateGitHubAppWithoutAnOwnerStops(t *testing.T) {
	cmd := &cobra.Command{}
	cmd.SetOut(&bytes.Buffer{})
	r := &setupRun{cmd: cmd, s: &settings{}, a: &answers{scm: scmGitHub, githubCreate: true}, apply: true}

	err := r.createGitHubApp(t.Context())

	require.ErrorIs(t, err, ErrInvalidOption)
	require.ErrorContains(t, err, "--github-org")
}

func TestSetupPreviewNamesTheGitHubApp(t *testing.T) {
	for _, tt := range []struct {
		name, org, flag, want string
		wantErr               error
	}{
		{name: "the organization", org: "acme", want: "the private GitHub App Nullify acme in your browser"},
		{name: "a personal account", org: githubPersonal, want: "the private GitHub App Nullify acme-example in your browser"},
		{name: "no owner yet", want: "the private GitHub App (its name comes from the owner) in your browser"},
		{name: "a name without an owner", flag: "Acme Security", want: "the private GitHub App Acme Security in your browser"},
		{name: "a name that is too long", org: "acme", flag: strings.Repeat("a", 35), wantErr: ErrInvalidOption},
	} {
		t.Run(tt.name, func(t *testing.T) {
			fakeTools(t, []response{{match: "kubectl*get secret *", out: ""}})
			out := &bytes.Buffer{}
			cmd := &cobra.Command{}
			cmd.SetOut(out)
			cmd.SetErr(out)
			r := &setupRun{cmd: cmd, s: &settings{}, k: testKube(),
				a: &answers{scm: scmGitHub, githubCreate: true, githubOrg: tt.org, githubAppName: tt.flag, domain: "nullify.acme.example"}}

			err := r.githubAppAnswers(t.Context())

			require.ErrorIs(t, err, tt.wantErr)
			require.Contains(t, out.String(), tt.want)
		})
	}
}

// TestSetupNamesTheGitHubApp runs setup without a browser and reads the page
// that a person opens.
func TestSetupNamesTheGitHubApp(t *testing.T) {
	for _, tt := range []struct{ name, flag, want string }{
		{name: "the organization", want: "Nullify acme"},
		{name: "--github-app-name", flag: "Acme Security", want: "Acme Security"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			fakeTools(t, nil)
			t.Chdir(t.TempDir())
			nobody, err := os.Open(os.DevNull)
			require.NoError(t, err)
			t.Cleanup(func() { _ = nobody.Close() })
			cmd := &cobra.Command{}
			cmd.SetIn(nobody)
			cmd.SetOut(&bytes.Buffer{})
			cmd.SetErr(&bytes.Buffer{})
			r := &setupRun{cmd: cmd, s: &settings{}, k: testKube(), apply: true,
				a: &answers{scm: scmGitHub, githubCreate: true, githubOrg: "acme", githubAppName: tt.flag, domain: "nullify.acme.example", webhooks: "relay"}}

			err = r.createGitHubApp(t.Context())

			require.ErrorIs(t, err, ErrPersonNeeded)
			require.ErrorContains(t, err, "--github-app-name <another name>")
			page, err := os.ReadFile("nullify-github-app.html")
			require.NoError(t, err)
			require.Contains(t, string(page), "<code>"+tt.want+"</code>")
			require.Contains(t, string(page), html.EscapeString(`"name":"`+tt.want+`"`))
		})
	}
}
