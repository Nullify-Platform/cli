package operator

import (
	"bytes"
	"cmp"
	"encoding/base64"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/spf13/cobra"
	"github.com/stretchr/testify/require"
	"gopkg.in/yaml.v3"
)

// licenseSecretJSON is a licence Secret with a bundle of the claims.
func licenseSecretJSON(t *testing.T, claims LicenseClaims) string {
	t.Helper()
	raw, err := LicenseBundle{License: licenseDocument(t, claims), Credential: "token"}.encode()
	require.NoError(t, err)
	return secretJSON(t, map[string]string{licenseSecretKey: string(raw)})
}

// setupSecretJSON is a setup Secret with the stored values.
func setupSecretJSON(t *testing.T, values string) string {
	t.Helper()
	return secretJSON(t, map[string]string{setupStateKey: `{"schema":1,"clusterId":"c-1","complete":true}`, setupValuesKey: values})
}

func secretJSON(t *testing.T, data map[string]string) string {
	t.Helper()
	encoded := map[string]string{}
	for key, value := range data {
		encoded[key] = base64.StdEncoding.EncodeToString([]byte(value))
	}
	raw, err := json.Marshal(map[string]any{"data": encoded})
	require.NoError(t, err)
	return string(raw)
}

// euGatewayLicense decides the billing mode, the EU region and the AI mode.
var euGatewayLicense = LicenseClaims{ID: "lic-1", Customer: "acme", Region: "eu", BillingModes: []string{"remote"}, AISource: aiSourceGateway}

// valuesSeenHelm installs a helm that records the content of each values
// file of a helm upgrade with --timeout in values.seen, before the CLI removes it.
func valuesSeenHelm(t *testing.T, calls string) string {
	t.Helper()
	dir := filepath.Dir(calls)
	script := "#!/usr/bin/env bash\n" +
		"if [[ \"$*\" == *\" --timeout \"* ]]; then prev=; for a in \"$@\"; do if [[ $prev == --values ]]; then cat \"$a\" >>\"$FAKE_DIR/values.seen\"; printf '\\n---\\n' >>\"$FAKE_DIR/values.seen\"; fi; prev=$a; done; fi\n" +
		strings.TrimPrefix(fakeToolWithInput, "#!/usr/bin/env bash\n")
	require.NoError(t, os.WriteFile(filepath.Join(dir, "helm"), []byte(script), 0o700))
	return filepath.Join(dir, "values.seen")
}

func TestUpgradeWithValuesFilesKeepsTheLicenceSettings(t *testing.T) {
	tests := []struct {
		name      string
		setup     string
		secret    string
		wantValue map[string]any
	}{
		{name: "the licence of the release Secret", secret: "nullify-license",
			wantValue: map[string]any{"billing": map[string]any{"mode": "remote", "cloud": map[string]any{"region": "eu", "url": ""}},
				"ai": map[string]any{"mode": "nullifyGateway"}, "license": map[string]any{"existingSecret": "nullify-license"}}},
		{name: "the licence Secret that the setup Secret names", setup: "license:\n  existingSecret: acme-license\n", secret: "acme-license",
			wantValue: map[string]any{"billing": map[string]any{"mode": "remote", "cloud": map[string]any{"region": "eu", "url": ""}},
				"ai": map[string]any{"mode": "nullifyGateway"}, "license": map[string]any{"existingSecret": "acme-license"}}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			values := filepath.Join(t.TempDir(), "values.yaml")
			require.NoError(t, os.WriteFile(values, []byte("domain: a.example\n"), 0o600))
			responses := []response{{match: "helm*list*", out: installed}, {match: "helm*get values*", out: "{}"}, {match: "helm*get metadata*", out: deployed},
				{match: "helm*--dry-run=client*", out: plannedExternal},
				{match: "kubectl*get secret " + tt.secret + " *", out: licenseSecretJSON(t, euGatewayLicense)},
				{match: "kubectl*get secret nullify-generated*", out: generatedSecret(t, secretLabels("nullify"))}}
			if tt.setup != "" {
				responses = append(responses, response{match: "kubectl*get secret nullify-setup*", out: setupSecretJSON(t, tt.setup)})
			}
			calls := fakeToolsWithInput(t, responses)
			seen := valuesSeenHelm(t, calls)
			root := &cobra.Command{Use: "nullify", SilenceUsage: true, SilenceErrors: true}
			root.AddCommand(New(Options{}))
			root.SetOut(new(bytes.Buffer))
			root.SetErr(new(bytes.Buffer))
			root.SetArgs([]string{"selfhosted", "upgrade", "--apply", "--yes", "--confirm-release", testConfirmation, "--no-backup", "--no-maintenance", "--skip-verify", "--skip-preflight",
				"--kube-context", "prod", "--chart", "/chart", "-f", values})

			require.NoError(t, root.Execute())

			var upgrade string
			for _, call := range loggedCalls(t, calls) {
				if strings.Contains(call, " upgrade ") && strings.Contains(call, " --timeout ") {
					upgrade = call
				}
			}
			require.Regexp(t, `upgrade nullify /chart --values `+values+` --values \S+/license-values\.yaml --timeout`, upgrade)
			raw, err := os.ReadFile(seen)
			require.NoError(t, err)
			documents := strings.Split(strings.TrimSpace(string(raw)), "\n---")
			require.Len(t, documents, 3)
			var got map[string]any
			require.NoError(t, yaml.Unmarshal([]byte(documents[1]), &got))
			require.Equal(t, tt.wantValue, got)
		})
	}
}

func TestAddLicenseValues(t *testing.T) {
	tests := []struct {
		name      string
		values    string
		set       []string
		responses []response
		wantFile  bool
		wantErr   error
	}{
		{name: "a release without a licence Secret gets no licence values",
			responses: []response{{match: "helm*get values*", out: "{}"}}},
		{name: "a release with a licence Secret gets the licence values", values: "domain: a.example\n", wantFile: true,
			responses: []response{{match: "helm*get values*", out: "{}"}, {match: "kubectl*get secret nullify-license*", out: licenseSecretJSON(t, euGatewayLicense)}}},
		{name: "a values file that sets another region is refused", values: "billing:\n  cloud:\n    region: us\n", wantErr: ErrLicenseConflict,
			responses: []response{{match: "helm*get values*", out: "{}"}, {match: "kubectl*get secret nullify-license*", out: licenseSecretJSON(t, euGatewayLicense)}}},
		{name: "a --set of another AI mode is refused", set: []string{"ai.mode=byo"}, wantErr: ErrLicenseConflict,
			responses: []response{{match: "helm*get values*", out: "{}"}, {match: "kubectl*get secret nullify-license*", out: licenseSecretJSON(t, euGatewayLicense)}}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			fakeToolsWithInput(t, tt.responses)
			o := releaseOptions{set: tt.set}
			if tt.values != "" {
				file := filepath.Join(t.TempDir(), "values.yaml")
				require.NoError(t, os.WriteFile(file, []byte(tt.values), 0o600))
				o.values = []string{file}
			}

			remove, err := addLicenseValues(t.Context(), testKube(), "", &o, o.values)
			defer remove()

			require.ErrorIs(t, err, tt.wantErr)
			require.Equal(t, tt.wantFile, o.licenseValues != "")
		})
	}
}

func TestReapplyLicenseValues(t *testing.T) {
	const (
		without  = `{"billing":{"mode":"","cloud":{"region":"","url":""}},"ai":{"mode":"byo"},"license":{"existingSecret":""}}`
		with     = `{"billing":{"mode":"remote","cloud":{"region":"eu","url":""}},"ai":{"mode":"nullifyGateway"},"license":{"existingSecret":"nullify-license"}}`
		deployed = `[{"revision":3,"status":"superseded","chart":"nullify-1.2.0"},{"revision":4,"status":"deployed","chart":"nullify-1.3.0"}]`
	)
	tests := []struct {
		name         string
		computed     string
		history      string
		facts        string
		wantErr      error
		wantUpgrades int
	}{
		{name: "a revision without the licence settings is upgraded with them", computed: without, history: deployed, wantUpgrades: 1},
		{name: "a revision with the licence settings is kept", computed: with, history: deployed},
		{name: "a failed revision of the same chart is upgraded with them", computed: without, wantUpgrades: 1,
			history: `[{"revision":3,"status":"deployed","chart":"nullify-1.2.0"},{"revision":4,"status":"failed","chart":"nullify-1.2.0"}]`},
		{name: "a first install that failed is upgraded with them", computed: without, wantUpgrades: 1,
			history: `[{"revision":1,"status":"failed","chart":"nullify-1.2.0"}]`},
		{name: "a failed upgrade to another chart version is not continued", computed: without, wantErr: ErrUnfinishedUpgrade,
			history: `[{"revision":3,"status":"deployed","chart":"nullify-1.2.0"},{"revision":4,"status":"failed","chart":"nullify-1.3.0"}]`},
		{name: "a failed upgrade whose migrations finished is upgraded with them", computed: without, facts: "1.3.0", wantUpgrades: 1,
			history: `[{"revision":3,"status":"deployed","chart":"nullify-1.2.0"},{"revision":4,"status":"failed","chart":"nullify-1.3.0"}]`},
		{name: "a killed upgrade to another chart version is not continued", computed: without, wantErr: ErrUnfinishedUpgrade,
			history: `[{"revision":3,"status":"deployed","chart":"nullify-1.2.0"},{"revision":4,"status":"pending-upgrade","chart":"nullify-1.3.0"}]`},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			calls := fakeToolsWithInput(t, []response{{match: "helm*get values*", out: tt.computed}, {match: "helm*history*", out: tt.history},
				{match: "kubectl*get configmap nullify-operator*", out: `{"data":{"facts.json":"{\"version\":\"` + cmp.Or(tt.facts, "1.2.0") + `\"}"}}`},
				{match: "kubectl*get secret nullify-license*", out: licenseSecretJSON(t, euGatewayLicense)}})
			s := &settings{chart: "/chart", timeout: "45m"}
			cmd := &cobra.Command{}
			cmd.SetContext(t.Context())

			require.ErrorIs(t, s.reapplyLicenseValues(t.Context(), cmd, testKube()), tt.wantErr)

			var upgrades []string
			for _, call := range loggedCalls(t, calls) {
				if strings.Contains(call, " upgrade ") {
					upgrades = append(upgrades, call)
				}
			}
			require.Len(t, upgrades, tt.wantUpgrades)
			for _, upgrade := range upgrades {
				require.Regexp(t, `upgrade nullify /chart --reset-then-reuse-values --values \S+/license-values\.yaml --timeout 45m$`, upgrade)
			}
		})
	}
}

func TestLicenseInstallSaysThatTheLicenceIsStoredWhenItsSettingsFail(t *testing.T) {
	claims := euGatewayLicense
	claims.InstallID = "install-a"
	file, _ := licenseBundleFile(t, claims, "credential")
	fakeToolsWithInput(t, []response{
		{match: "helm*list*", out: installed},
		{match: "helm*get values*", out: `{"billing":{"mode":"","cloud":{"region":"","url":""}},"ai":{"mode":"byo"},"license":{"existingSecret":""}}`},
		{match: "helm*history nullify*", out: `[{"revision":3,"status":"deployed","chart":"nullify-1.2.0"}]`},
		{match: "helm* upgrade *", exit: 1, stderr: "Error: timed out"},
		{match: "kubectl*get secret nullify-generated*", out: generatedSecretJSON("install-a")},
		{match: "kubectl*get secret nullify-license*", out: licenseSecretJSON(t, claims)},
	})
	cmd := licenseInstallCommand(&settings{kubeContext: "fixture", namespace: "nullify", release: "nullify", chart: "/chart", timeout: "45m",
		opts: Options{License: &fakeAuthority{summary: LicenseSummary{ID: claims.ID}}}})
	cmd.SetOut(new(strings.Builder))
	cmd.SetErr(new(strings.Builder))
	cmd.SetArgs([]string{file, "--apply"})

	err := cmd.ExecuteContext(t.Context())

	require.ErrorContains(t, err, "the licence is stored in Secret nullify-license and stays there")
	require.ErrorContains(t, err, "helm upgrade nullify: exit 1")
	require.ErrorContains(t, err, "run the same license install command again")
}

// TestCurrentValuesTakesTheValuesOfTheRelease checks that a config change
// keeps a setting of the release that the setup state does not hold, such as
// after a config set that was stopped while it waited.
func TestCurrentValuesTakesTheValuesOfTheRelease(t *testing.T) {
	const release = `{"domain":"a.example","identity":{"mode":"oidc","scopes":["openid"]}}`
	for _, tt := range []struct {
		name, stored, source, note string
	}{
		{name: "the same values", stored: "domain: a.example\nidentity: {mode: oidc, scopes: [openid]}\n", source: "setup"},
		{name: "older values", stored: "domain: a.example\nidentity: {mode: oidc}\n", source: "release", note: "identity.scopes"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			fakeTools(t, []response{
				{match: "kubectl*get secret nullify-setup*", out: setupSecretJSON(t, tt.stored)},
				{match: "helm*get values*", out: release},
			})
			var stderr bytes.Buffer

			values, source, err := currentValues(t.Context(), &kube{context: "prod", namespace: "nullify", release: "nullify", stdout: &bytes.Buffer{}, stderr: &stderr})

			require.NoError(t, err)
			require.Equal(t, tt.source, source)
			require.Equal(t, map[string]any{"mode": "oidc", "scopes": []any{"openid"}}, values["identity"])
			require.Contains(t, stderr.String(), tt.note)
		})
	}
}

func TestReleaseLicensePrefersTheInstalledLicence(t *testing.T) {
	installed := euGatewayLicense
	installed.ID, installed.InstallID, installed.Serial = "lic-2", "install-a", 2
	older, newer, download := installed, installed, installed
	older.ID, older.Serial = "lic-1", 1
	newer.ID, newer.Serial = "lic-3", 3
	download.ID, download.InstallID, download.Serial = "lic-download", "", 9
	for _, tt := range []struct {
		name   string
		file   LicenseClaims
		secret string
		want   string
	}{
		{name: "the file of a profile is the licence before the renewal", file: older, secret: licenseSecretJSON(t, installed), want: "lic-2"},
		{name: "a newer file of the same install", file: newer, secret: licenseSecretJSON(t, installed), want: "lic-3"},
		{name: "a download licence", file: download, secret: licenseSecretJSON(t, installed), want: "lic-2"},
		{name: "no installed licence", file: older, want: "lic-1"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			fakeToolsWithInput(t, []response{{match: "kubectl*get secret nullify-license*", out: tt.secret}})
			file, _ := licenseBundleFile(t, tt.file, "credential")

			claims, found, err := releaseLicense(t.Context(), testKube(), file, "nullify-license")

			require.NoError(t, err)
			require.True(t, found)
			require.Equal(t, tt.want, claims.ID)
		})
	}
}
