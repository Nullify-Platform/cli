package operator

import (
	"os"
	"path/filepath"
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
		ownChart     bool
		connectivity string
		want         map[string]any
	}{
		{name: "the released chart pulls from the Nullify registry", registry: "registry.example.com", want: enabled},
		{name: "a values file turns them off", registry: "registry.example.com",
			files: map[string]any{"advanced": map[string]any{"images": map[string]any{"pullCredentials": map[string]any{"enabled": false}}}}},
		{name: "a mirror", registry: "mirror.example.com/nullify"},
		{name: "a pull Secret of the values", registry: "registry.example.com", pullSecret: "nullify-registry-own"},
		{name: "the chart of --chart", registry: "registry.example.com", ownChart: true},
		{name: "an air-gapped licence", registry: "registry.example.com", connectivity: profile.Airgapped},
	} {
		t.Run(tt.name, func(t *testing.T) {
			s := &settings{opts: f.options(), signedChart: !tt.ownChart}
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
// file that config init writes. It stops after the Secrets of the licence.
func TestInstallOfAConfigInitFileHasItsPullCredentials(t *testing.T) {
	planned := func(images string) string {
		return strings.Replace(plannedExternal, `"chart":{"values":{`, `"chart":{"metadata":{"version":"1.2.0"},"values":{"advanced":{"images":{"registry":"registry.example.com"`+images+`}},`, 1)
	}
	const preview = "dry run: would write a registry login of the licence to the image pull Secret nullify-registry"
	tests := []struct {
		name       string
		args       []string
		extra      string
		keysExit   int
		wantErr    error
		wantLogins int
		wantOut    string
		wantSecret bool
	}{
		{name: "install writes the pull Secret", args: []string{"--apply"}, extra: "{}", keysExit: 1, wantErr: ErrCommand, wantLogins: 1, wantSecret: true},
		{name: "the preview names it", extra: "{}", wantOut: preview},
		{name: "a file that turns the credentials off", args: []string{"--apply"}, extra: "advanced: {images: {pullCredentials: {enabled: false}}}", keysExit: 1, wantErr: ErrCommand},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			testHome(t)
			f := newReleaseFixture(t)
			f.cacheRelease(t, "1.2.0")
			f.loginRegistry = "registry.example.com"
			license, _ := licenseBundleFile(t, LicenseClaims{ID: "lic-1", InstallID: "install-a", Customer: "acme", Region: "eu", Connectivity: "connected", BillingModes: []string{"remote"}}, testCredential)
			calls := fakeTools(t, []response{
				{match: "helm*list*", out: "[]"},
				{match: "helm*pull-credentials.yaml*--dry-run=client*", out: planned(`,"pullCredentials":{"enabled":true,"tokenServiceURL":"` + f.server.URL + `"}`)},
				{match: "helm*--dry-run=client*", out: planned("")},
				{match: "kubectl*get secret nullify-generated *", exit: tt.keysExit},
			})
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
			require.Equal(t, tt.wantSecret, strings.Contains(string(allInput(t, filepath.Dir(calls))), `"name":"nullify-registry"`))
		})
	}
}
