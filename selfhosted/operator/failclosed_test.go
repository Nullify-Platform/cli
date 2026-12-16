package operator

import (
	"bytes"
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestCheckReleaseHostRefusesUnreadableFacts(t *testing.T) {
	const configMap = "kubectl --namespace nullify get configmap nullify-operator -o json"
	for _, tt := range []struct {
		name    string
		resp    response
		wantErr bool
	}{
		{name: "not installed", resp: response{match: configMap, exit: 1, stderr: `Error from server (NotFound): configmaps "nullify-operator" not found`}},
		{name: "same address", resp: response{match: configMap, out: `{"data":{"facts.json":"{\"publicURL\":{\"api\":\"https://nullify.example.com/api\"}}"}}`}},
		{name: "other address", resp: response{match: configMap, out: `{"data":{"facts.json":"{\"publicURL\":{\"api\":\"https://other.example.com/api\"}}"}}`}, wantErr: true},
		{name: "forbidden", resp: response{match: configMap, exit: 1, stderr: `Error from server (Forbidden): configmaps "nullify-operator" is forbidden`}, wantErr: true},
		{name: "malformed facts", resp: response{match: configMap, out: `{"data":{"facts.json":"{"}}`}, wantErr: true},
	} {
		t.Run(tt.name, func(t *testing.T) {
			fakeTools(t, []response{tt.resp})
			k := &kube{namespace: "nullify", release: "nullify", stdout: new(bytes.Buffer), stderr: new(bytes.Buffer)}
			s := &settings{g: globalOptions{host: "https://nullify.example.com/api"}}

			err := s.checkReleaseHost(t.Context(), k)
			if !tt.wantErr {
				require.NoError(t, err)
				return
			}
			require.ErrorIs(t, err, ErrInvalidOption)
		})
	}
}

func TestCheckHostRefusesAnAddressItCannotCompare(t *testing.T) {
	s := &settings{g: globalOptions{host: "nullify.example.com/api"}}
	require.ErrorIs(t, s.checkHost("http://nullify.example.com/api"), ErrInvalidOption)
}

func TestRefuseLicenseKeysFailsClosed(t *testing.T) {
	k := &kube{namespace: "nullify", release: "nullify", stdout: new(bytes.Buffer), stderr: new(bytes.Buffer)}
	corrupt := filepath.Join(t.TempDir(), "license.json")
	require.NoError(t, os.WriteFile(corrupt, []byte("not a licence"), 0o600))
	missing := filepath.Join(t.TempDir(), "absent.json")
	airgapped := writeLicenseFile(t, LicenseClaims{ID: "lic-1", Region: "eu", Deployment: &LicenseDeployment{Connectivity: "airgapped"}})
	connected := writeLicenseFile(t, LicenseClaims{ID: "lic-2", Region: "eu"})

	for _, path := range []string{corrupt, missing} {
		s := &settings{g: globalOptions{license: path}}
		require.ErrorIs(t, refuseLicenseKeys(t.Context(), s, k, []string{"domain"}), ErrLicenseInvalid, path)
	}

	s := &settings{g: globalOptions{license: airgapped}}
	require.ErrorIs(t, refuseLicenseKeys(t.Context(), s, k, []string{"billing.mode"}), ErrLicenseConflict)
	require.NoError(t, refuseLicenseKeys(t.Context(), s, k, []string{"domain"}))

	s = &settings{g: globalOptions{license: connected}}
	require.NoError(t, refuseLicenseKeys(t.Context(), s, k, []string{"domain"}))
}
