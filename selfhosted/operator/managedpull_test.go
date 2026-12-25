package operator

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/nullify-platform/cli/selfhosted/profile"
)

func TestManagedPullValues(t *testing.T) {
	f := newReleaseFixture(t)
	f.cacheRelease(t, "1.0.0")
	const tokenService = "https://distribution.example.com"
	enabled := map[string]any{"advanced": map[string]any{"images": map[string]any{"pullCredentials": map[string]any{
		"enabled": true, "tokenServiceURL": tokenService,
	}}}}

	for _, tt := range []struct {
		name         string
		registry     string
		pullSecret   string
		files        map[string]any
		ownChart     string
		connectivity string
		want         map[string]any
	}{
		{name: "the released chart pulls from the Nullify registry", registry: "registry.example.com", want: enabled},
		{name: "a values file turns them off", registry: "registry.example.com",
			files: map[string]any{"advanced": map[string]any{"images": map[string]any{"pullCredentials": map[string]any{"enabled": false}}}}},
		{name: "a mirror", registry: "mirror.example.com/nullify"},
		{name: "a pull Secret of the values", registry: "registry.example.com", pullSecret: "nullify-registry-own"},
		{name: "the chart of --chart", registry: "registry.example.com", ownChart: "./nullify-1.0.0.tgz"},
		{name: "an air-gapped licence", registry: "registry.example.com", connectivity: profile.Airgapped},
	} {
		t.Run(tt.name, func(t *testing.T) {
			s := &settings{opts: f.options(), chart: tt.ownChart}
			s.g.distURL = tokenService
			values := &chartValues{chartVersion: "1.0.0"}
			values.Advanced.Images.Registry = tt.registry
			if tt.pullSecret != "" {
				values.Advanced.Images.PullSecrets = append(values.Advanced.Images.PullSecrets, struct {
					Name string `json:"name"`
				}{Name: tt.pullSecret})
			}

			got, err := s.managedPullValues(LicenseClaims{Connectivity: tt.connectivity}, values, tt.files)

			require.NoError(t, err)
			require.Equal(t, tt.want, got)
		})
	}
}

// TestInstallOfAConfigInitFileHasItsPullCredentials installs a release with the
// file that config init writes. The install of helm fails, so the test ends there.
func TestInstallOfAConfigInitFileHasItsPullCredentials(t *testing.T) {
	planned := func(images string) string {
		return strings.Replace(plannedExternal, `"chart":{"values":{`, `"chart":{"metadata":{"version":"1.2.0"},"values":{"advanced":{"images":{"registry":"registry.example.com"`+images+`}},`, 1)
	}
	const preview = "dry run: would write a registry login of the licence to the image pull Secret nullify-registry"
	tests := []struct {
		name       string
		args       []string
		extra      string
		wantErr    error
		wantLogins int
		wantOut    string
		wantSteps  []string
		wantValues string
	}{
		{name: "install writes the pull Secret", args: []string{"--apply"}, extra: "{}", wantErr: ErrCommand, wantLogins: 1,
			wantSteps:  []string{"write the pull Secret", "read the install keys", "install the release with the pull credentials"},
			wantValues: "advanced: {images: {pullCredentials: {enabled: true, tokenServiceURL: %s}}}"},
		{name: "the preview names it", extra: "{}", wantOut: preview + "\n" + strings.Replace(preview, "nullify-registry", "nullify-jobs/nullify-registry", 1), wantValues: "advanced: {images: {pullCredentials: {enabled: true, tokenServiceURL: %s}}}",
			wantSteps: []string{"read the install keys"}},
		{name: "a file that turns the credentials off", args: []string{"--apply"}, extra: "advanced: {images: {pullCredentials: {enabled: false}}}", wantErr: ErrCommand,
			wantSteps: []string{"read the install keys", "install the release"}, wantValues: "{}"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			testHome(t)
			f := newReleaseFixture(t)
			f.cacheRelease(t, "1.2.0")
			f.loginRegistry = "registry.example.com"
			license, _ := licenseBundleFile(t, LicenseClaims{ID: "lic-1", InstallID: "install-a", Customer: "acme", Region: "eu", Connectivity: "connected", BillingModes: []string{"remote"}}, testCredential)
			calls := fakeToolsWithInput(t, []response{
				{match: "helm*list*", out: "[]"},
				{match: "helm*pull-credentials.yaml*--dry-run=client*", out: planned(`,"pullCredentials":{"enabled":true,"tokenServiceURL":"` + f.server.URL + `"}`)},
				{match: "helm*--dry-run=client*", out: planned("")},
				{match: "helm*--timeout 45m*", exit: 1},
				{match: "kubectl*get secret nullify-generated *", out: generatedSecret(t, secretLabels("nullify"))},
				{match: "kubectl*get namespace nullify-jobs *", out: "namespace/nullify-jobs"},
			})
			kept := keepPullValues(t, filepath.Dir(calls))
			dir := t.TempDir()
			values, extra := filepath.Join(dir, "values.yaml"), filepath.Join(dir, "extra.yaml")
			require.NoError(t, os.WriteFile(extra, []byte(tt.extra), 0o600))
			_, _, err := runSelfhosted(t, f.options(), "config", "init", "--license", license, "--values-output", values, "--kube-api-cidrs", "10.96.0.1/32", "--platform", "onprem",
				"--domain", "nullify.acme.example", "--tls-issuer", "letsencrypt", "--admin-email", "admin@acme.example", "--postgres-mode", "internal",
				"--scm", "gitlab", "--gitlab-base-url", "https://gitlab.acme.example", "--gitlab-group-id", "9", "--gitlab-group-name", "acme", "--gitlab-signin-client-id", "signin-app")
			require.NoError(t, err)
			chartLogins := f.requests["token"]

			out, _, err := runSelfhosted(t, f.options(), append([]string{"install", "--kube-context", "prod", "--license", license, "--dist-url", f.server.URL,
				"--skip-preflight", "-f", values, "-f", extra}, tt.args...)...)

			require.ErrorIs(t, err, tt.wantErr)
			require.Contains(t, out, tt.wantOut)
			require.Equal(t, tt.wantLogins, f.requests["token"]-chartLogins)
			require.Equal(t, tt.wantSteps, pullSteps(t, calls))
			require.YAMLEq(t, strings.ReplaceAll(tt.wantValues, "%s", f.server.URL), string(mustRead(t, kept)))
		})
	}
}

// keepPullValues makes the fake helm keep a copy of the pull-credentials.yaml
// that it gets, which the command deletes. It returns the path of the copy.
func keepPullValues(t *testing.T, dir string) string {
	t.Helper()
	kept := filepath.Join(dir, "kept.yaml")
	require.NoError(t, os.WriteFile(kept, []byte("{}"), 0o600))
	keep := `for arg in "$@"; do if [[ "$arg" == */pull-credentials.yaml ]]; then cat "$arg" >"$FAKE_DIR/kept.yaml"; fi; done` + "\ni=0\n"
	require.NoError(t, os.WriteFile(filepath.Join(dir, "helm"), []byte(strings.Replace(fakeToolWithInput, "i=0\n", keep, 1)), 0o700))
	return kept
}

// pullSteps returns the steps of an install that decide whether its Pods can
// pull their images, in the order of the calls.
func pullSteps(t *testing.T, calls string) []string {
	t.Helper()
	var steps []string
	for i, call := range loggedCalls(t, calls) {
		switch {
		case strings.HasSuffix(call, "--namespace nullify create -f -") && strings.Contains(string(callInput(t, calls, i+1)), `"name":"nullify-registry"`):
			steps = append(steps, "write the pull Secret")
		case strings.Contains(call, "get secret nullify-generated "):
			steps = append(steps, "read the install keys")
		case strings.Contains(call, "/pull-credentials.yaml") && strings.Contains(call, "--timeout 45m"):
			steps = append(steps, "install the release with the pull credentials")
		case strings.Contains(call, "--timeout 45m"):
			steps = append(steps, "install the release")
		}
	}
	return slices.Compact(steps)
}

// TestInstallPreviewOfAFailedPreflight previews an install on a cluster that
// has the licence and the install keys and that the preflight cannot reach.
// The failure stands unless install first makes what the preflight reads. A
// new login in a pull Secret that exists is no such thing.
func TestInstallPreviewOfAFailedPreflight(t *testing.T) {
	file := LicenseClaims{ID: "lic-1", Serial: 1, InstallID: "install-a", Customer: "acme", Region: "eu", Connectivity: "connected", BillingModes: []string{"remote"}}
	newer := file
	newer.ID, newer.Serial = "lic-2", 2
	planned := strings.Replace(plannedExternal, `"values":{`, `"values":{"advanced":{"images":{"pullCredentials":{"enabled":true,"tokenServiceURL":"https://distribution.example.com"}}},`, 1)
	tests := []struct {
		name       string
		pullSecret string
		wantErr    error
		wantOut    string
	}{
		{name: "the pull Secret exists", pullSecret: "secret/nullify-registry", wantErr: ErrChecksFailed, wantOut: "dry run: the install would stop here; nothing changed"},
		{name: "install makes the pull Secret first", wantOut: "install --apply runs it again after them"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			testHome(t)
			fakeTools(t, []response{
				{match: "helm*list*", out: "[]"},
				{match: "helm*install*--dry-run*", out: planned},
				{match: "kubectl*version --output=json", exit: 1},
				{match: "kubectl*get namespace nullify --ignore-not-found -o name", out: "namespace/nullify"},
				{match: "kubectl*get secret nullify-license *", out: secretObject(t, licenceSecret(t, newer, "cred", true))},
				{match: "kubectl*get secret nullify-generated *", out: generatedSecret(t, secretLabels("nullify"))},
				{match: "kubectl*get secret nullify-registry *", out: tt.pullSecret},
			})
			license, _ := licenseBundleFile(t, file, "cred")
			values := filepath.Join(t.TempDir(), "values.yaml")
			require.NoError(t, os.WriteFile(values, []byte("{}\n"), 0o600))

			out, _, err := runSelfhosted(t, Options{}, "install", "--kube-context", "prod", "--chart", "/chart", "-f", values, "--license", license)

			require.ErrorIs(t, err, tt.wantErr)
			require.Contains(t, out, tt.wantOut)
		})
	}
}
