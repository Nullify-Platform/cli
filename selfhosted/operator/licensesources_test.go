package operator

import (
	"encoding/json"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/spf13/cobra"
	"github.com/stretchr/testify/require"
)

const (
	gitlabRefused = "the values conflict with the licence: the licence of this installation does not allow the source code provider gitlab; it allows github; ask Nullify to extend the licence"
	gitlabValues  = `{"github":{"enabled":false},"advanced":{"scm":{"gitlab":{"enabled":true}},"tenant":{"provider":"GitLab"}}}`
)

func sourceLicense(providers ...any) LicenseClaims {
	return LicenseClaims{ID: "lic-1", InstallID: "install-a", Customer: "acme", Region: "eu", Connectivity: "connected",
		Products: []string{"sast"}, BillingModes: []string{"remote"}, Limits: map[string]any{"scm_providers": providers}}
}

func TestSetupChecksTheSourceControlOfTheLicence(t *testing.T) {
	const licence = "lic-1 for acme: connected, region eu, products sast"
	refused := func(provider, allowed string) checkResult {
		return checkResult{check: "licence source control", status: statusFail,
			detail: strings.NewReplacer("gitlab;", provider+";", "allows github;", "allows "+allowed+";").Replace(gitlabRefused),
			fix:    "run the same command again with the extended licence file, or with a source control system that the licence allows"}
	}
	for _, tt := range []struct {
		name   string
		claims LicenseClaims
		values string
		want   []checkResult
	}{
		{name: "a licence without the limit", claims: sourceLicense(), values: gitlabValues,
			want: []checkResult{{check: "licence", status: statusPass, detail: licence}}},
		{name: "an allowed provider", claims: sourceLicense("github", "gitlab"), values: gitlabValues,
			want: []checkResult{{check: "licence", status: statusPass, detail: licence + ", source control github, gitlab"}}},
		{name: "GitLab with a GitHub licence", claims: sourceLicense("github"), values: gitlabValues,
			want: []checkResult{{check: "licence", status: statusPass, detail: licence + ", source control github"}, refused("gitlab", "github")}},
		{name: "GitHub with a GitLab licence", claims: sourceLicense("gitlab"), values: `{"github":{"enabled":true}}`,
			want: []checkResult{{check: "licence", status: statusPass, detail: licence + ", source control gitlab"}, refused("github", "gitlab")}},
		{name: "Bitbucket Data Center", claims: sourceLicense("github"), values: `{"advanced":{"tenant":{"provider":"Bitbucket"}}}`,
			want: []checkResult{{check: "licence", status: statusPass, detail: licence + ", source control github"}, refused("bitbucket", "github")}},
		{name: "Azure DevOps", claims: sourceLicense("github"), values: `{"advanced":{"scm":{"azureDevOps":{"enabled":true}}}}`,
			want: []checkResult{{check: "licence", status: statusPass, detail: licence + ", source control github"}, refused("azure", "github")}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			r := &report{table: true}

			(&setupCheck{values: valuesFrom(t, tt.values), lic: &installLicenseFile{parsedLicense: parsedLicense{claims: tt.claims}}, now: time.Now()}).checkLicense(r)

			require.Equal(t, tt.want, r.results)
		})
	}
}

func TestCheckLicenseNamesASourceControlThatTheLicenceDoesNotAllow(t *testing.T) {
	const (
		notInstalled = "[]"
		installed    = `[{"name":"nullify"}]`
	)
	for _, tt := range []struct {
		name     string
		allowed  []any
		releases string
		opts     Options
		want     []checkResult
	}{
		{name: "an installed release gets a warning", allowed: []any{"github"}, releases: installed, opts: Options{License: &fakeAuthority{}},
			want: []checkResult{{check: "licence source control", status: statusWarn,
				detail: gitlabRefused + ". Existing connections stop new scans and refuse new repositories while stored findings remain",
				fix:    "install the extended licence with nullify selfhosted license install <license.json> --apply, or turn that source control system off in the values"}}},
		{name: "a first install fails", allowed: []any{"github"}, releases: notInstalled,
			want: []checkResult{{check: "licence source control", status: statusFail, detail: gitlabRefused,
				fix: "run the same command again with the extended licence file, or with a source control system that the licence allows"}}},
		{name: "an allowed provider", allowed: []any{"gitlab"}, releases: installed, opts: Options{License: &fakeAuthority{}}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			fakeTools(t, []response{
				{match: "helm*list*", out: tt.releases},
				{match: "kubectl*get secret nullify-license *", out: secretObject(t, licenceSecret(t, sourceLicense(tt.allowed...), testCredential, false))},
				{match: "kubectl*get secret nullify-generated *", out: secretObject(t, map[string][]byte{"install-id": []byte("install-a")})},
			})
			k := testKube()
			k.opts = tt.opts
			r := &report{table: true}

			checkLicense(t.Context(), k, valuesFrom(t, gitlabValues), r)

			require.ElementsMatch(t, tt.want, slices.DeleteFunc(r.results, func(result checkResult) bool { return result.check != "licence source control" }))
		})
	}
}

func TestConfigValidateChecksTheSourceControlOfTheLicence(t *testing.T) {
	const defaults = "github: {enabled: true}\nadvanced: {scm: {gitlab: {enabled: false}}}\n"
	rendered := Check{Check: "chart render", Status: statusPass, Detail: "the chart accepts the values"}
	accepted := []Check{{Check: "licence", Status: statusPass, Detail: "no value conflicts with licence lic-1"}, rendered}
	refused := []Check{{Check: "licence source control", Status: statusFail, Detail: gitlabRefused,
		Fix: "run the same command again with the extended licence file, or with a source control system that the licence allows"}, rendered}
	for _, tt := range []struct {
		name    string
		allowed []any
		values  string
		set     []string
		want    []Check
		wantErr error
	}{
		{name: "the default of the chart", allowed: []any{"github"}, values: "{}\n", want: accepted},
		{name: "a licence without the limit", values: gitlabValues, want: accepted},
		{name: "a values file with GitLab", allowed: []any{"github"}, values: gitlabValues, want: refused, wantErr: ErrChecksFailed},
		{name: "--set with GitLab", allowed: []any{"github"}, values: "{}\n", set: []string{"--set", "platform=eks,advanced.scm.gitlab.enabled=true"}, want: refused, wantErr: ErrChecksFailed},
		{name: "--set that turns GitLab off", allowed: []any{"github"}, values: gitlabValues, set: []string{"--set", "advanced.scm.gitlab.enabled=false"}, want: accepted},
	} {
		t.Run(tt.name, func(t *testing.T) {
			testHome(t)
			fakeTools(t, []response{{match: "helm show values ./chart", out: defaults}, {match: "helm template *", out: "kind: ConfigMap\n"}})
			license := writeLicenseFile(t, sourceLicense(tt.allowed...))
			values := writeFile(t, t.TempDir(), "values.yaml", tt.values)

			out, _, err := runSelfhosted(t, Options{}, append([]string{"config", "validate", "--chart", "./chart", "-f", values, "--license", license, "--output", "json"}, tt.set...)...)

			require.ErrorIs(t, err, tt.wantErr)
			require.Equal(t, tt.want, decodeEnvelope(t, out).Checks)
		})
	}
}

func TestInstallRefusesASourceControlThatTheLicenceDoesNotAllow(t *testing.T) {
	plan := func(t *testing.T) string {
		var planned map[string]any
		require.NoError(t, json.Unmarshal([]byte(plannedExternal), &planned))
		values := planned["chart"].(map[string]any)["values"].(map[string]any)
		values["advanced"] = map[string]any{"scm": map[string]any{"gitlab": map[string]any{"enabled": true}}}
		return string(mustJSON(t, planned))
	}
	for _, tt := range []struct {
		name string
		args []string
	}{
		{name: "the preview"},
		{name: "--apply", args: []string{"--apply"}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			testHome(t)
			calls := fakeTools(t, []response{{match: "helm*list*", out: "[]"}, {match: "helm*--dry-run=client*", out: plan(t)}})
			license := writeLicenseFile(t, sourceLicense("github"))
			values := writeFile(t, t.TempDir(), "values.yaml", "{}\n")

			_, _, err := runSelfhosted(t, Options{}, append([]string{"install", "--kube-context", "prod", "--license", license,
				"--chart", "/chart", "--skip-preflight", "-f", values}, tt.args...)...)

			require.ErrorIs(t, err, ErrLicenseConflict)
			require.ErrorContains(t, err, gitlabRefused)
			for _, call := range loggedCalls(t, calls) {
				require.NotRegexp(t, ` (create|apply|patch|replace|label) `, call)
			}
		})
	}
}

func TestSetupCreatesNoGitHubAppThatTheLicenceDoesNotAllow(t *testing.T) {
	t.Chdir(t.TempDir())
	fakeTools(t, []response{{match: "kubectl*get secret *"}})
	cmd := &cobra.Command{}
	cmd.SetIn(strings.NewReader(""))
	cmd.SetOut(testKube().stdout)
	cmd.SetErr(testKube().stderr)
	r := &setupRun{cmd: cmd, s: &settings{}, k: testKube(), apply: true, lic: &installLicenseFile{parsedLicense: parsedLicense{claims: sourceLicense("gitlab")}},
		a: &answers{scm: scmGitHub, githubCreate: true, githubOrg: "acme", domain: "nullify.acme.example", webhooks: "relay"}}

	err := r.githubAppAnswers(t.Context())

	require.ErrorIs(t, err, ErrLicenseConflict)
	require.ErrorContains(t, err, "does not allow the source code provider github; it allows gitlab")
	require.NoFileExists(t, "nullify-github-app.html")
}
