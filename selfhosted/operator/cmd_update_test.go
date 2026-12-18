package operator

import (
	"encoding/base64"
	"os"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/nullify-platform/cli/selfhosted/release"
)

func TestUpdateCommandsReadClusterLicenseSecret(t *testing.T) {
	testHome(t)
	validFile := writeLicenseFile(t, LicenseClaims{ID: "lic-1", Region: "eu"})
	validRaw, err := os.ReadFile(validFile)
	require.NoError(t, err)
	validSecret := mustJSON(t, map[string]any{
		"data": map[string]string{licenseSecretKey: base64.StdEncoding.EncodeToString(validRaw)},
	})

	t.Run("update check reads licence from cluster Secret", func(t *testing.T) {
		f := newReleaseFixture(t)
		f.entitled = []string{"1.0.0", "1.1.0"}
		calls := fakeTools(t, []response{
			{match: "helm*list*", out: "[]"},
			{match: "helm * get values nullify --all --output json", out: "{}"},
			{match: "kubectl * get secret nullify-license * -o json", out: string(validSecret)},
		})

		out, _, err := runSelfhosted(t, f.options(), "update", "check", "--kube-context", "fixture", "--dist-url", f.server.URL, "--installed", "1.0.0", "--output", "json")
		require.NoError(t, err)

		var check UpdateCheck
		dataOf(t, decodeEnvelope(t, out), &check)
		require.Equal(t, "distribution", check.Source)
		require.Equal(t, "1.1.0", check.Latest)
		require.Equal(t, 1, f.requests["releases"])
		require.True(t, hasLoggedCall(t, calls, "get secret nullify-license"))
	})

	t.Run("update notes reads licence from cluster Secret", func(t *testing.T) {
		f := newReleaseFixture(t)
		calls := fakeTools(t, []response{
			{match: "helm*list*", out: "[]"},
			{match: "helm * get values nullify --all --output json", out: "{}"},
			{match: "kubectl * get secret nullify-license * -o json", out: string(validSecret)},
		})

		out, _, err := runSelfhosted(t, f.options(), "update", "notes", "--kube-context", "fixture", "--dist-url", f.server.URL, "--from", "1.0.0", "--output", "json")
		require.NoError(t, err)

		var notes UpdateNotes
		dataOf(t, decodeEnvelope(t, out), &notes)
		require.Equal(t, "1.2.0", notes.To)
		require.Len(t, notes.Releases, 2)
		require.True(t, hasLoggedCall(t, calls, "get secret nullify-license"))
	})
}

func TestUpdateCommandsLicenseFlagPrecedence(t *testing.T) {
	testHome(t)
	validFile := writeLicenseFile(t, LicenseClaims{ID: "lic-1", Region: "eu"})
	validRaw, err := os.ReadFile(validFile)
	require.NoError(t, err)
	validSecret := mustJSON(t, map[string]any{
		"data": map[string]string{licenseSecretKey: base64.StdEncoding.EncodeToString(validRaw)},
	})

	wrongFile, _ := licenseBundleFile(t, LicenseClaims{ID: "lic-1", Region: "eu"}, "wrong-credential")
	wrongRaw, err := os.ReadFile(wrongFile)
	require.NoError(t, err)
	wrongSecret := mustJSON(t, map[string]any{
		"data": map[string]string{licenseSecretKey: base64.StdEncoding.EncodeToString(wrongRaw)},
	})

	tests := []struct {
		name      string
		args      []string
		license   string
		secretOut string
		wantErr   error
	}{
		{
			name:      "update check prefers valid --license over wrong cluster Secret",
			args:      []string{"update", "check", "--installed", "1.0.0", "--output", "json"},
			license:   validFile,
			secretOut: string(wrongSecret),
		},
		{
			name:      "update notes prefers valid --license over wrong cluster Secret",
			args:      []string{"update", "notes", "--from", "1.0.0", "--output", "json"},
			license:   validFile,
			secretOut: string(wrongSecret),
		},
		{
			name:      "update check fails with wrong --license instead of falling back to valid cluster Secret",
			args:      []string{"update", "check", "--installed", "1.0.0", "--output", "json"},
			license:   wrongFile,
			secretOut: string(validSecret),
			wantErr:   release.ErrUnauthorized,
		},
		{
			name:      "update notes fails with wrong --license instead of falling back to valid cluster Secret",
			args:      []string{"update", "notes", "--from", "1.0.0", "--output", "json"},
			license:   wrongFile,
			secretOut: string(validSecret),
			wantErr:   release.ErrUnauthorized,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			f := newReleaseFixture(t)
			calls := fakeTools(t, []response{
				{match: "helm*list*", out: "[]"},
				{match: "helm * get values nullify --all --output json", out: "{}"},
				{match: "kubectl * get secret nullify-license * -o json", out: tt.secretOut},
			})

			args := append(append([]string{}, tt.args...), "--license", tt.license, "--kube-context", "fixture", "--dist-url", f.server.URL)
			_, _, err := runSelfhosted(t, f.options(), args...)
			require.ErrorIs(t, err, tt.wantErr)
			require.False(t, hasLoggedCall(t, calls, "get secret nullify-license"))
		})
	}
}

func TestUpdateCommandsMissingLicenseSources(t *testing.T) {
	tests := []struct {
		name string
		args []string
	}{
		{
			name: "update check names all three licence sources when unavailable",
			args: []string{"update", "check", "--installed", "1.0.0"},
		},
		{
			name: "update notes names all three licence sources when unavailable",
			args: []string{"update", "notes", "--from", "1.0.0"},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			testHome(t)
			f := newReleaseFixture(t)
			fakeTools(t, []response{
				{match: "helm*list*", out: "[]"},
				{match: "helm * get values nullify --all --output json", out: "{}"},
				{match: "kubectl * get secret nullify-license * -o json", out: ""},
			})

			args := append(append([]string{}, tt.args...), "--kube-context", "fixture", "--dist-url", f.server.URL)
			_, _, err := runSelfhosted(t, f.options(), args...)
			require.ErrorIs(t, err, ErrInvalidOption)
			require.Contains(t, err.Error(), "--license "+LicenseFileName)
			require.Contains(t, err.Error(), "nullify selfhosted install add")
			require.Contains(t, err.Error(), "licence Secret")
		})
	}
}

func hasLoggedCall(t *testing.T, callsFile, substr string) bool {
	t.Helper()
	for _, line := range loggedCalls(t, callsFile) {
		if strings.Contains(line, substr) {
			return true
		}
	}
	return false
}
