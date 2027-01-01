package operator

import (
	"bytes"
	"cmp"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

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
// file of a helm command with flag in values.seen, before the CLI removes it.
func valuesSeenHelm(t *testing.T, calls, flag string) string {
	t.Helper()
	t.Setenv("HELM_RECORD_FLAG", flag)
	dir := filepath.Dir(calls)
	script := "#!/usr/bin/env bash\n" +
		"if [[ \"$*\" == *\" $HELM_RECORD_FLAG \"* ]]; then prev=; for a in \"$@\"; do if [[ $prev == --values ]]; then cat \"$a\" >>\"$FAKE_DIR/values.seen\"; printf '\\n---\\n' >>\"$FAKE_DIR/values.seen\"; fi; prev=$a; done; fi\n" +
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
			seen := valuesSeenHelm(t, calls, "--timeout")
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

func TestConfigSetAndUnsetLicenseValues(t *testing.T) {
	connected := LicenseClaims{InstallID: "install-a", Connectivity: "connected", BillingModes: []string{"remote"}}
	offline := LicenseClaims{InstallID: "install-a", Connectivity: "airgapped"}
	for _, tt := range []struct {
		name     string
		command  string
		key      string
		current  LicenseClaims
		target   LicenseClaims
		wantMode string
	}{
		{"connected to air-gapped", "set", "observability.mode=off", connected, offline, "offline"},
		{"air-gapped to connected", "set", "observability.mode=off", offline, connected, "remote"},
		{"unset keeps the installed settings", "unset", "observability.mode", connected, offline, "remote"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			testHome(t)
			tt.current.ID, tt.target.ID = "lic-1", "lic-2"
			file := writeLicenseFile(t, tt.target)
			responses := []response{
				{match: "kubectl*get secret nullify-license *", out: licenseSecretJSON(t, tt.current)},
				{match: "helm*--dry-run=client*", exit: 1, stderr: "render stopped"},
			}
			calls := fakeToolsWithInput(t, append(responses, healthyRelease(t, "{}")...))
			seen := valuesSeenHelm(t, calls, "--dry-run=client")

			_, _, err := runSelfhosted(t, Options{}, "--kube-context", "prod", "config", tt.command, tt.key, "--chart", "/chart", "--license", file)

			require.ErrorContains(t, err, "render stopped")
			raw, err := os.ReadFile(seen)
			require.NoError(t, err)
			documents := strings.Split(strings.TrimSpace(string(raw)), "\n---")
			require.Len(t, documents, 3)
			var overlay map[string]any
			require.NoError(t, yaml.Unmarshal([]byte(documents[1]), &overlay))
			require.Equal(t, tt.wantMode, stringAt(overlay, "billing", "mode"))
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
		{name: "a killed upgrade to another chart version is not continued", computed: without, wantErr: ErrUnfinishedUpgrade,
			history: `[{"revision":3,"status":"deployed","chart":"nullify-1.2.0"},{"revision":4,"status":"pending-upgrade","chart":"nullify-1.3.0"}]`},
		{name: "a failed upgrade after a first install that failed is not continued", computed: without, wantErr: ErrUnfinishedUpgrade,
			history: `[{"revision":1,"status":"failed","chart":"nullify-1.2.0"},{"revision":2,"status":"failed","chart":"nullify-1.3.0"}]`},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			calls := fakeToolsWithInput(t, []response{{match: "helm*get values*", out: tt.computed}, {match: "helm*history*", out: tt.history},
				{match: "helm*status nullify*", out: `{"version":4,"info":{"status":"deployed"}}`},
				{match: "kubectl*get secret nullify-license*", out: licenseSecretJSON(t, euGatewayLicense)}})
			s := &settings{chart: "/chart", timeout: "45m"}
			cmd := &cobra.Command{}
			cmd.SetContext(t.Context())

			err := s.reapplyLicenseValues(t.Context(), cmd, testKube())

			require.ErrorIs(t, err, tt.wantErr)
			require.Equal(t, tt.wantErr != nil, strings.Contains(fmt.Sprint(err), "upgrade --to 1.3.0 --apply"))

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
	for _, tt := range []struct {
		name     string
		lease    string
		wantExit int
		want     []string
	}{
		{name: "helm fails", wantExit: ExitFailed, want: []string{"and stays there", "helm upgrade nullify: exit 1"}},
		{name: "another operation holds the release", lease: leaseJSON(t, "other@laptop/run-0", time.Now()), wantExit: ExitBusy, want: []string{"but its settings are not applied to the release", "other@laptop/run-0"}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			fakeToolsWithInput(t, []response{
				{match: "kubectl*get lease*", out: tt.lease},
				{match: "helm*list*", out: installed},
				{match: "helm*get values*", out: `{"billing":{"mode":"","cloud":{"region":"","url":""}},"ai":{"mode":"byo"},"license":{"existingSecret":""}}`},
				{match: "helm*status nullify*", out: `{"version":4,"info":{"status":"deployed"}}`},
				{match: "helm*history nullify*", out: `[{"revision":4,"status":"deployed","chart":"nullify-1.2.0"}]`},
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

			s := &settings{}
			require.Equal(t, tt.wantExit, exitCode(s.failed(cmd, nil, err)), err)
			for _, want := range append(tt.want, "the licence is stored in Secret nullify-license", "run the same command again") {
				require.ErrorContains(t, err, want)
			}
		})
	}
}

// TestLicenseInstallPendingAgain repeats the command after a run that stored
// the pending licence.
func TestLicenseInstallPendingAgain(t *testing.T) {
	claims := euGatewayLicense
	claims.InstallID = "install-a"
	file, _ := licenseBundleFile(t, claims, "credential")
	decided, err := licenseSettings(claims)
	require.NoError(t, err)
	applied := licenseValues(append(decided, licenseSetting{path: licenseSecretPath, value: "nullify-license"}))
	const (
		sameChart = `[{"revision":3,"status":"deployed","chart":"nullify-1.2.0"},{"revision":4,"status":"failed","chart":"nullify-1.2.0"}]`
		newChart  = `[{"revision":3,"status":"deployed","chart":"nullify-1.2.0"},{"revision":4,"status":"failed","chart":"nullify-1.3.0"}]`
	)
	for _, tt := range []struct {
		name    string
		values  string
		status  string
		history string
		before  string
		lease   string
		file    string
		wantErr error
		want    string
	}{
		{name: "the settings are not applied", values: `{"ai":{"mode":"byo"}}`, history: `[{"revision":4,"status":"deployed","chart":"nullify-1.2.0"}]`, wantErr: ErrCommand, want: "helm upgrade nullify: exit 1"},
		{name: "another operation holds the release", values: `{"ai":{"mode":"byo"}}`, lease: leaseJSON(t, "other@laptop/run-0", time.Now()), wantErr: ErrMaintenanceLocked, want: "Nothing changed"},
		{name: "helm upgrade failed with the settings", values: string(mustJSON(t, applied)), status: "failed", history: sameChart, before: `{"ai":{"mode":"byo"}}`, wantErr: ErrCommand, want: "helm upgrade nullify: exit 1"},
		{name: "helm upgrade failed with the settings of a file", values: string(mustJSON(t, applied)), status: "failed", history: sameChart, before: `{"ai":{"mode":"byo"}}`, file: file, wantErr: ErrCommand, want: "helm upgrade nullify: exit 1"},
		{name: "a version upgrade failed", values: string(mustJSON(t, applied)), status: "failed", history: newChart, before: `{"ai":{"mode":"byo"}}`, file: file, wantErr: ErrUnfinishedUpgrade, want: "upgrade --to 1.3.0 --apply"},
		{name: "a version upgrade failed and the settings are applied", values: string(mustJSON(t, applied)), status: "failed", history: newChart, before: string(mustJSON(t, applied)), wantErr: errNoPendingLicense, want: "Secret nullify-license"},
		{name: "the settings are applied", values: string(mustJSON(t, applied)), status: "deployed", wantErr: errNoPendingLicense, want: "Secret nullify-license"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			fakeToolsWithInput(t, []response{
				{match: "kubectl*get lease*", out: tt.lease},
				{match: "helm*list*", out: installed},
				{match: "helm*get values*--revision 3*", out: tt.before},
				{match: "helm*get values*", out: tt.values},
				{match: "helm*history nullify*", out: tt.history},
				{match: "helm*status nullify*", out: `{"version":4,"info":{"status":"` + tt.status + `"}}`},
				{match: "helm* upgrade *", exit: 1, stderr: "Error: timed out"},
				{match: "kubectl*get secret nullify-generated*", out: generatedSecretJSON("install-a")},
				{match: "kubectl*get secret nullify-license*", out: licenseSecretJSON(t, claims)},
			})
			cmd := licenseInstallCommand(&settings{kubeContext: "fixture", namespace: "nullify", release: "nullify", chart: "/chart", timeout: "45m",
				opts: Options{License: &fakeAuthority{summary: LicenseSummary{ID: claims.ID}}}})
			cmd.SetOut(new(strings.Builder))
			cmd.SetErr(new(strings.Builder))
			cmd.SetArgs([]string{cmp.Or(tt.file, "--pending"), "--apply"})

			err := cmd.ExecuteContext(t.Context())

			require.ErrorIs(t, err, tt.wantErr)
			require.ErrorContains(t, err, tt.want)
		})
	}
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
	installed.ID, installed.InstallID = "lic-2", "install-a"
	older, newer, download := installed, installed, installed
	older.ID = "lic-1"
	newer.ID = "lic-3"
	download.ID, download.InstallID = "lic-download", ""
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
