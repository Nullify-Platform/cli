package operator

import (
	"encoding/base64"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

// TestDoctorLicenseFixWritesTheSecretOfTheReleaseInLicenceOrder checks that
// doctor --fix --license writes to the licence Secret that the release reads
// (license.existingSecret), and that it orders licences as the install does:
// by serial and issue time, not by expiry. A renewal that changes only limits
// keeps the expiry date.
func TestDoctorLicenseFixWritesTheSecretOfTheReleaseInLicenceOrder(t *testing.T) {
	issued := time.Date(2026, 6, 1, 0, 0, 0, 0, time.UTC)
	expires := time.Date(2027, 6, 1, 0, 0, 0, 0, time.UTC)
	installedClaims := LicenseClaims{ID: "lic-1", Serial: 1, IssuedAt: issued, ExpiresAt: expires}
	installedFile := writeLicenseFile(t, installedClaims)
	installedRaw, err := os.ReadFile(installedFile)
	require.NoError(t, err)
	secret := mustJSON(t, map[string]any{"data": map[string]string{licenseSecretKey: base64.StdEncoding.EncodeToString(installedRaw)}})

	tests := []struct {
		name    string
		claims  LicenseClaims
		wantFix bool
	}{
		{name: "a renewal of the limits with the same expiry", claims: LicenseClaims{ID: "lic-2", Serial: 2, IssuedAt: issued.AddDate(0, 3, 0), ExpiresAt: expires}, wantFix: true},
		{name: "an older licence with a later expiry", claims: LicenseClaims{ID: "lic-0", Serial: 0, IssuedAt: issued.AddDate(-1, 0, 0), ExpiresAt: expires.AddDate(1, 0, 0)}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			fakeTools(t, []response{
				{match: "helm*get values*", out: `{"license":{"existingSecret":"own-license"}}`},
				{match: "kubectl*get secret own-license*", out: string(secret)},
			})
			s := &settings{}
			s.g.license = writeLicenseFile(t, tt.claims)

			fix, _ := s.licenseFix(t.Context(), testKube())

			if !tt.wantFix {
				require.Nil(t, fix)
				return
			}
			require.NotNil(t, fix)
			require.Contains(t, fix.Detail, "renew: write")
			require.Contains(t, fix.Detail, "to Secret own-license")
		})
	}
}

func TestCheckLicenseFileWarnsAboutAnUnreadableFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "license.json")
	require.NoError(t, os.WriteFile(path, []byte("not a licence"), 0o600))
	r := &report{table: true}

	(&settings{}).checkLicenseFile(r)
	require.Empty(t, r.results)

	(&settings{g: globalOptions{license: path}}).checkLicenseFile(r)
	require.Len(t, r.results, 1)
	require.Equal(t, statusWarn, r.results[0].status)
	require.Contains(t, r.results[0].detail, path)
}
