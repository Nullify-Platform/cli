package operator

import (
	"encoding/json"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestInfoShowsTheLicensedProductsAndLimits(t *testing.T) {
	doc := []byte(`{"license_id":"lic-1","plan":"enterprise","expires_at":"2027-01-01T00:00:00Z","grace_days":14,
		"products":["sca","sast","secrets"],"limits":{"seats":3,"repositories":2,"scm_providers":["github"]}}`)
	var claims LicenseClaims
	require.NoError(t, json.Unmarshal(doc, &claims))

	info := ReleaseInfo{Products: []string{"dast", "sast", "sca"}, BillingMode: "remote", AIMode: "nullifyGateway"}
	got := withLicense(info, claims)

	require.Equal(t, []string{"sast", "sca"}, got.Products)
	require.Equal(t, []string{"dast"}, got.UnlicensedProducts)
	require.NotNil(t, got.License)
	require.Equal(t, "lic-1", got.License.ID)
	require.Equal(t, []string{"sast", "sca", "secrets"}, got.License.Products)
	require.False(t, got.License.Verified)

	out, err := json.Marshal(got.License.Limits)
	require.NoError(t, err)
	require.JSONEq(t, `{"seats":3,"repositories":2,"scm_providers":["github"]}`, string(out))
}

func TestInfoGrantsNoProductWithoutALicensedOne(t *testing.T) {
	got := withLicense(ReleaseInfo{Products: []string{"dast"}}, LicenseClaims{ID: "lic-2"})
	require.Empty(t, got.Products)
	require.NotNil(t, got.Products)
	require.Equal(t, []string{"dast"}, got.UnlicensedProducts)
}
