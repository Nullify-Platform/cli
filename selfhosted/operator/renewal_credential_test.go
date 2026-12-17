package operator

import (
	"encoding/base64"
	"os"
	"testing"

	"github.com/stretchr/testify/require"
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
	renewal, _ := licenseBundleFile(t, LicenseClaims{ID: "lic-2", Serial: 2, Region: "eu"}, "")
	secret := mustJSON(t, map[string]any{"data": map[string]string{licenseSecretKey: base64.StdEncoding.EncodeToString(installed)}})
	calls := fakeTools(t, []response{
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
