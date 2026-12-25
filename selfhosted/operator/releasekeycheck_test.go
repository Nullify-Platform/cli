package operator

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/nullify-platform/cli/selfhosted/release"
	"github.com/nullify-platform/cli/selfhosted/trust"
)

// TestReleaseKeyFileShowsAndChecksTheServedKey checks that --release-key-file
// prints the fingerprint of each key of the file, and that the release
// channel refuses a distribution service that publishes another key.
func TestReleaseKeyFileShowsAndChecksTheServedKey(t *testing.T) {
	testHome(t)
	keyFile := writeReleaseKeyFile(t)
	raw, err := os.ReadFile(keyFile)
	require.NoError(t, err)
	set, err := trust.ParseKeys(raw)
	require.NoError(t, err)
	fingerprint := set[0].Fingerprint

	var out strings.Builder
	s := &settings{g: globalOptions{releaseKeyFile: keyFile}, errOut: &out}
	keys, err := s.releaseKeys()
	require.NoError(t, err)
	require.Contains(t, out.String(), "release key "+fingerprint+" of "+keyFile)

	tests := []struct {
		name    string
		served  string
		wantErr error
		want    string
	}{
		{name: "the service publishes a key of the file", served: strings.ToUpper(fingerprint), want: "publishes release key " + strings.ToUpper(fingerprint)},
		{name: "the service publishes another key", served: strings.Repeat("ab", 32), wantErr: ErrReleaseKeyMismatch},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				require.Equal(t, "GET /v1/release-key", r.Method+" "+r.URL.Path)
				require.Empty(t, r.Header.Get("Authorization"), "the release key route needs no credential")
				require.NoError(t, json.NewEncoder(w).Encode(release.ServedReleaseKey{Fingerprint: tt.served, Algorithm: release.SigningAlgorithm}))
			}))
			defer server.Close()
			client, err := release.NewClient(server.URL, release.Credentials{Credential: "credential"}, server.Client())
			require.NoError(t, err)
			var log strings.Builder
			s := &settings{errOut: &log}

			err = s.checkServedReleaseKey(t.Context(), client, keys)

			require.ErrorIs(t, err, tt.wantErr)
			require.Contains(t, log.String(), tt.want)
		})
	}
}

// TestUpgradeSourceDoesNotCallReleaseKeyWhenStaleProfileIsConnected checks that
// an upgrade without --license on an air-gapped cluster ignores a stale
// connected install profile and never calls GET /v1/release-key.
func TestUpgradeSourceDoesNotCallReleaseKeyWhenStaleProfileIsConnected(t *testing.T) {
	testHome(t)
	keyFile := writeReleaseKeyFile(t)
	connectedLic, _ := licenseBundleFile(t, LicenseClaims{
		ID: "lic-old-connected", InstallID: "install-1",
		Deployment: &LicenseDeployment{Connectivity: "connected", Region: "au", StaffTestStack: true},
	}, "cred-old")
	airgapLic, _ := licenseBundleFile(t, LicenseClaims{
		ID: "lic-new-airgap", InstallID: "install-1",
		Deployment: &LicenseDeployment{Connectivity: "airgapped", Region: "au", StaffTestStack: true},
	}, "")
	airgapRaw, err := os.ReadFile(airgapLic)
	require.NoError(t, err)

	called := false
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		called = true
		w.WriteHeader(http.StatusInternalServerError)
	}))
	defer server.Close()

	fakeTools(t, []response{
		{match: "helm*get values*", out: `{"billing":{"mode":"offline"},"license":{"existingSecret":"nullify-license"}}`},
		{match: "kubectl * get secret nullify-license*", out: secretJSON(t, map[string]string{licenseSecretKey: string(airgapRaw)})},
	})

	s := &settings{
		g: globalOptions{
			distURL:            server.URL,
			distURLFromProfile: true,
			license:            connectedLic,
			licenseFromProfile: true,
			releaseKeyFile:     keyFile,
			hasProfile:         true,
		},
		opts: Options{Distribution: &DistributionOptions{HTTPClient: server.Client()}},
	}
	var sf sourceFlags
	src, err := sf.source(t.Context(), s, testKube())
	require.NoError(t, err)
	require.NotNil(t, src)
	require.False(t, called, "air-gapped upgrade without --license must not call /v1/release-key even when saved profile is stale connected")
}
