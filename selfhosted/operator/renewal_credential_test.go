package operator

import (
	"encoding/base64"
	"os"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/nullify-platform/cli/selfhosted/release"
)

// TestPullSecretRefreshWithARenewalFile checks that a renewal file, which has
// no credential, logs in to the registry with the credential of the licence
// Secret of the release, and that a command with no cluster names the first
// licence file in its refusal.
func TestPullSecretRefreshWithARenewalFile(t *testing.T) {
	testHome(t)
	f := newReleaseFixture(t)
	installedFile := writeLicenseFile(t, LicenseClaims{ID: "lic-1", Region: "eu"})
	installed, err := os.ReadFile(installedFile)
	require.NoError(t, err)
	renewal, _ := licenseBundleFile(t, LicenseClaims{ID: "lic-2", Region: "eu"}, "")
	secret := mustJSON(t, map[string]any{"data": map[string]string{licenseSecretKey: base64.StdEncoding.EncodeToString(installed)}})
	calls := fakeTools(t, []response{
		{match: "kubectl*config current-context*", exit: 1, stderr: "error: current-context is not set"},
		{match: "helm*list*", out: "[]"},
		{match: "kubectl * get secret nullify-license *-o json", out: string(secret)},
		{match: "kubectl * get namespace nullify-jobs *", out: "namespace/nullify-jobs\n"},
	})

	_, _, err = runSelfhosted(t, f.options(), "registry", "pull-secret", "refresh", "--kube-context", "c", "--jobs-namespace", "nullify-jobs",
		"--apply", "--license", renewal, "--dist-url", f.server.URL)

	require.NoError(t, err)
	require.Contains(t, loggedCalls(t, calls), "kubectl --context c --namespace nullify-jobs create -f -")

	_, _, err = runSelfhosted(t, f.options(), "registry", "login", "--tool", "none", "--license", renewal, "--dist-url", f.server.URL)

	require.ErrorIs(t, err, ErrLicenseInvalid)
	require.ErrorContains(t, err, "the credential of the first licence file of this installation stays valid")
}

func TestUpgradeCheckRenewalCredential(t *testing.T) {
	testHome(t)
	installedFile := writeLicenseFile(t, LicenseClaims{ID: "lic-1", InstallID: "install-a", Region: "eu"})
	installedRaw, err := os.ReadFile(installedFile)
	require.NoError(t, err)
	installedSecret := string(mustJSON(t, map[string]any{
		"data": map[string]string{licenseSecretKey: base64.StdEncoding.EncodeToString(installedRaw)},
	}))

	renewalFile, _ := licenseBundleFile(t, LicenseClaims{ID: "lic-2", InstallID: "install-a", Region: "eu"}, "")
	otherInstallRenewal, _ := licenseBundleFile(t, LicenseClaims{ID: "lic-3", InstallID: "install-b", Region: "eu"}, "")
	wrongFile, _ := licenseBundleFile(t, LicenseClaims{ID: "lic-2", InstallID: "install-a", Region: "eu"}, "wrong-credential")

	tests := []struct {
		name           string
		license        string
		wantErr        error
		wantSecretRead bool
		wantRequests   int
	}{
		{
			name:           "upgrade --check inherits cluster Secret credential for renewal file",
			license:        renewalFile,
			wantSecretRead: true,
			wantRequests:   1,
		},
		{
			name:           "upgrade --check does not inherit cluster Secret credential for another install ID",
			license:        otherInstallRenewal,
			wantErr:        ErrLicenseInvalid,
			wantSecretRead: true,
			wantRequests:   0,
		},
		{
			name:           "upgrade --check fails with wrong non-empty --license credential",
			license:        wrongFile,
			wantErr:        release.ErrUnauthorized,
			wantSecretRead: false,
			wantRequests:   1,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			f := newReleaseFixture(t)
			calls := fakeTools(t, []response{
				{match: "helm*list*", out: "[]"},
				{match: "kubectl*get configmap nullify-operator*", out: factsVersion("1.2.0")},
				{match: "kubectl * get secret nullify-license * -o json", out: installedSecret},
			})

			_, _, err := runSelfhosted(t, f.options(), "upgrade", "--check", "--kube-context", "c", "--license", tt.license, "--dist-url", f.server.URL)

			require.ErrorIs(t, err, tt.wantErr)
			require.Equal(t, tt.wantSecretRead, hasLoggedCall(t, calls, "get secret nullify-license"))
			require.Equal(t, tt.wantRequests, f.requests["releases"])
		})
	}
}

func TestRegistryStatusClusterLicenseAndRenewal(t *testing.T) {
	connectedFile := writeLicenseFile(t, LicenseClaims{ID: "lic-1", InstallID: "install-a", Region: "eu"})
	connectedRaw, err := os.ReadFile(connectedFile)
	require.NoError(t, err)

	airgappedFile := writeLicenseFile(t, LicenseClaims{
		ID:         "lic-air",
		InstallID:  "install-a",
		Region:     "eu",
		Deployment: &LicenseDeployment{Connectivity: "airgapped"},
	})
	airgappedRaw, err := os.ReadFile(airgappedFile)
	require.NoError(t, err)

	renewalFile, _ := licenseBundleFile(t, LicenseClaims{ID: "lic-2", InstallID: "install-a", Region: "eu"}, "")
	otherInstallRenewal, _ := licenseBundleFile(t, LicenseClaims{ID: "lic-3", InstallID: "install-b", Region: "eu"}, "")
	wrongFile, _ := licenseBundleFile(t, LicenseClaims{ID: "lic-2", InstallID: "install-a", Region: "eu"}, "wrong-credential")

	secretOf := func(raw []byte) string {
		return string(mustJSON(t, map[string]any{
			"data": map[string]string{licenseSecretKey: base64.StdEncoding.EncodeToString(raw)},
		}))
	}

	tests := []struct {
		name           string
		secretOut      string
		licenseFlag    string
		wantErr        error
		wantContains   []string
		wantTokenCalls int
		wantSecretRead bool
	}{
		{
			name:           "fresh air-gapped cluster skips registry login without calling distribution",
			secretOut:      secretOf(airgappedRaw),
			wantContains:   []string{"SKIP", "registry login", "the install is air-gapped"},
			wantTokenCalls: 0,
			wantSecretRead: true,
		},
		{
			name:           "fresh connected cluster checks registry login using cluster Secret",
			secretOut:      secretOf(connectedRaw),
			wantContains:   []string{"PASS", "registry login"},
			wantTokenCalls: 1,
			wantSecretRead: true,
		},
		{
			name:           "connected cluster with renewal file inherits cluster Secret credential",
			secretOut:      secretOf(connectedRaw),
			licenseFlag:    renewalFile,
			wantContains:   []string{"PASS", "registry login"},
			wantTokenCalls: 1,
			wantSecretRead: true,
		},
		{
			name:           "connected cluster with mismatched install ID renewal does not inherit cluster Secret credential",
			secretOut:      secretOf(connectedRaw),
			licenseFlag:    otherInstallRenewal,
			wantErr:        ErrChecksFailed,
			wantContains:   []string{"FAIL", "registry login", "has no credential"},
			wantTokenCalls: 0,
			wantSecretRead: true,
		},
		{
			name:           "connected cluster with wrong non-empty --license credential fails without reading Secret",
			secretOut:      secretOf(connectedRaw),
			licenseFlag:    wrongFile,
			wantErr:        ErrChecksFailed,
			wantContains:   []string{"FAIL", "registry login"},
			wantTokenCalls: 1,
			wantSecretRead: false,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			testHome(t)
			f := newReleaseFixture(t)
			calls := fakeTools(t, []response{
				{match: "helm*list*", out: "[]"},
				{match: "helm * get values nullify --all --output json", out: "{}"},
				{match: "kubectl * get secret nullify-license * -o json", out: tt.secretOut},
			})

			args := []string{"registry", "status", "--kube-context", "c", "--dist-url", f.server.URL}
			if tt.licenseFlag != "" {
				args = append(args, "--license", tt.licenseFlag)
			}
			out, _, err := runSelfhosted(t, f.options(), args...)

			require.ErrorIs(t, err, tt.wantErr)
			for _, want := range tt.wantContains {
				require.Contains(t, out, want)
			}
			require.Equal(t, tt.wantTokenCalls, f.requests["token"])
			require.Equal(t, tt.wantSecretRead, hasLoggedCall(t, calls, "get secret nullify-license"))
		})
	}
}

// TestRegistryStatusSendsALocalLicenceOnlyToItsOwnInstall checks that the address
// of the release in the cluster gets a local licence only when both are one install.
func TestRegistryStatusSendsALocalLicenceOnlyToItsOwnInstall(t *testing.T) {
	const release, region = "https://127.0.0.1:1/dist", "https://distribution.eu.nullify.ai"
	values := &chartValues{}
	values.Advanced.Images.PullCredentials.TokenServiceURL = release
	secret := func(installID string) string {
		raw, err := os.ReadFile(writeLicenseFile(t, LicenseClaims{ID: "lic-1", InstallID: installID, Region: "eu"}))
		require.NoError(t, err)
		return string(mustJSON(t, map[string]any{"data": map[string]string{licenseSecretKey: base64.StdEncoding.EncodeToString(raw)}}))
	}
	tests := []struct {
		name    string
		license string
		secret  response
		want    string
	}{
		{name: "the licence of the release", license: "file", secret: response{out: secret("install-a")}, want: release},
		{name: "the licence of another install", license: "file", secret: response{out: secret("install-b")}, want: region},
		{name: "a release whose licence cannot be read", license: "file", secret: response{exit: 1, stderr: "Forbidden"}, want: region},
		{name: "no local licence", secret: response{exit: 1, stderr: "not read"}, want: release},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			tt.secret.match = "kubectl*get secret nullify-license*"
			fakeTools(t, []response{tt.secret, {match: "helm*list*", out: installed}, {match: "helm*get values*", out: "{}"}})
			s := &settings{g: globalOptions{license: tt.license}}
			claims := LicenseClaims{InstallID: "install-a", Region: "eu"}

			got, err := s.distributionFor(claims, s.releaseOfLicence(t.Context(), testKube(), claims, values))

			require.NoError(t, err)
			require.Equal(t, tt.want, got.url)
		})
	}
}

func TestRegistryStatusWithoutClusterAccess(t *testing.T) {
	connectedFile := writeLicenseFile(t, LicenseClaims{ID: "lic-1", InstallID: "install-a", Region: "eu"})
	airgappedFile := writeLicenseFile(t, LicenseClaims{
		ID:         "lic-air",
		InstallID:  "install-a",
		Region:     "eu",
		Deployment: &LicenseDeployment{Connectivity: "airgapped"},
	})

	tests := []struct {
		name           string
		licenseFlag    string
		wantContains   []string
		wantTokenCalls int
	}{
		{
			name:           "with connected --license passes registry login and skips image pull credentials",
			licenseFlag:    connectedFile,
			wantContains:   []string{"PASS", "registry login", "SKIP", "image pull credentials", "read the kubeconfig context"},
			wantTokenCalls: 1,
		},
		{
			name:           "with air-gapped --license skips registry login and image pull credentials",
			licenseFlag:    airgappedFile,
			wantContains:   []string{"SKIP", "registry login", "the install is air-gapped", "image pull credentials"},
			wantTokenCalls: 0,
		},
		{
			name:           "without --license skips both registry login and image pull credentials",
			wantContains:   []string{"SKIP", "registry login", "no readable cluster licence Secret", "image pull credentials", "read the kubeconfig context"},
			wantTokenCalls: 0,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			testHome(t)
			t.Setenv("K8S_CONTEXT", "")
			f := newReleaseFixture(t)
			fakeTools(t, []response{
				{match: "kubectl*config current-context*", exit: 1, stderr: "error: current-context is not set"},
			})

			args := []string{"registry", "status", "--dist-url", f.server.URL}
			if tt.licenseFlag != "" {
				args = append(args, "--license", tt.licenseFlag)
			}
			out, _, err := runSelfhosted(t, f.options(), args...)

			require.NoError(t, err)
			for _, want := range tt.wantContains {
				require.Contains(t, out, want)
			}
			require.Equal(t, tt.wantTokenCalls, f.requests["token"])
		})
	}
}
