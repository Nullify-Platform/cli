package operator

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestSecretsInitAddsTheValuesThatTheLicenceDecides(t *testing.T) {
	gateway := LicenseClaims{ID: "lic-1", Connectivity: "connected", AISource: aiSourceGateway, CloudURL: "https://billing.example.com"}
	write := func(t *testing.T, body string) string {
		t.Helper()
		file := filepath.Join(t.TempDir(), "values.yaml")
		require.NoError(t, os.WriteFile(file, []byte(body), 0o600))
		return file
	}

	t.Run("a gateway licence sets the AI mode, the billing mode and the billing URL", func(t *testing.T) {
		got, err := missingLicenseSettings(gateway, []string{write(t, "domain: nullify.example.com\n")})
		require.NoError(t, err)
		require.Equal(t, map[string]any{
			"ai":      map[string]any{"mode": "nullifyGateway"},
			"billing": map[string]any{"mode": "remote", "cloud": map[string]any{"url": "https://billing.example.com"}},
		}, licenseValues(got))
	})

	t.Run("a value that the values files set stays", func(t *testing.T) {
		got, err := missingLicenseSettings(gateway, []string{write(t, "ai:\n  mode: nullifyGateway\nbilling:\n  mode: remote\n")})
		require.NoError(t, err)
		require.Equal(t, map[string]any{"billing": map[string]any{"cloud": map[string]any{"url": "https://billing.example.com"}}}, licenseValues(got))
	})

	t.Run("a value that contradicts the licence is refused", func(t *testing.T) {
		_, err := missingLicenseSettings(gateway, []string{write(t, "ai:\n  mode: byo\n")})
		require.ErrorIs(t, err, ErrLicenseConflict)
	})
}
