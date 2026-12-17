package operator

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/pem"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/spf13/cobra"
	"github.com/stretchr/testify/require"

	"github.com/nullify-platform/cli/selfhosted/trust"
)

func writeReleaseKeyFile(t *testing.T) string {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	der, err := x509.MarshalPKIXPublicKey(&key.PublicKey)
	require.NoError(t, err)
	path := filepath.Join(t.TempDir(), "release-keys.pem")
	block := &pem.Block{Type: "PUBLIC KEY", Headers: map[string]string{trust.HeaderNotBefore: "2026-01-01T00:00:00Z"}, Bytes: der}
	require.NoError(t, os.WriteFile(path, pem.EncodeToMemory(block), 0o600))
	return path
}

// TestReleaseKeyFile proves that --release-key-file replaces the keys of the
// build with a warning on every use, and only with no licence or a Nullify
// test licence.
func TestReleaseKeyFile(t *testing.T) {
	testHome(t)
	keyFile := writeReleaseKeyFile(t)
	empty := filepath.Join(t.TempDir(), "empty.pem")
	require.NoError(t, os.WriteFile(empty, []byte("no key\n"), 0o600))
	customer := writeLicenseFile(t, LicenseClaims{ID: "lic-customer", Region: "eu"})
	staff := writeLicenseFile(t, LicenseClaims{ID: "lic-test", Region: "eu", Deployment: &LicenseDeployment{StaffTestStack: true}})

	tests := []struct {
		name    string
		flag    string
		env     string
		license string
		wantErr error
	}{
		{name: "flag with no licence", flag: keyFile},
		{name: "environment variable", env: keyFile},
		{name: "Nullify test licence", flag: keyFile, license: staff},
		{name: "customer licence", flag: keyFile, license: customer, wantErr: ErrInvalidOption},
		{name: "file with no key", flag: empty, wantErr: trust.ErrNoReleaseKeys},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Setenv(EnvReleaseKeyFile, tt.env)
			var warnings strings.Builder
			s := &settings{g: globalOptions{releaseKeyFile: tt.flag, license: tt.license}, errOut: &warnings}

			keys, err := s.releaseKeys()

			require.ErrorIs(t, err, tt.wantErr)
			require.Contains(t, warnings.String(), "WARNING: the release keys of", "every use warns")
			if tt.wantErr == nil {
				require.NotNil(t, keys)
			}
		})
	}
}

// TestReleaseKeyFileNeedsATestLicenseFromTheCluster proves that a command with
// no --license, which reads the licence from the cluster, also refuses
// --release-key-file for a customer licence.
func TestReleaseKeyFileNeedsATestLicenseFromTheCluster(t *testing.T) {
	testHome(t)
	s := &settings{g: globalOptions{releaseKeyFile: writeReleaseKeyFile(t)}}
	customer := LicenseClaims{ID: "lic-customer", Region: "eu"}

	_, err := s.channelFor(t.Context(), LicenseBundle{Credential: "credential"}, customer)
	require.ErrorIs(t, err, ErrInvalidOption)
	require.ErrorContains(t, err, "only for a Nullify test licence")

	err = s.licensedChart(&cobra.Command{}, &installLicenseFile{claims: customer})
	require.ErrorIs(t, err, ErrInvalidOption)
	require.ErrorContains(t, err, "only for a Nullify test licence")

	require.NoError(t, s.checkReleaseKeyFileLicense(LicenseClaims{Deployment: &LicenseDeployment{StaffTestStack: true}}))
	require.NoError(t, (&settings{}).checkReleaseKeyFileLicense(customer))
}
