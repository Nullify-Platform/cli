package pkgpolicy

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestPolicySettingsNotFound(t *testing.T) {
	for _, tc := range []struct {
		name, body    string
		want, exclude error
	}{
		{"disabled", `{"context":{"reason":"package_firewall_disabled"}}`, ErrNoPolicy, ErrNoFirewall},
		{"route missing", "404 page not found", ErrNoFirewall, ErrNoPolicy},
		{"other reason", `{"context":{"reason":"unknown"}}`, ErrNoFirewall, ErrNoPolicy},
	} {
		t.Run(tc.name, func(t *testing.T) {
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.WriteHeader(http.StatusNotFound)
				_, _ = w.Write([]byte(tc.body))
			}))
			defer srv.Close()

			c, err := explainerFor(srv).Client(t.Context())
			require.NoError(t, err)
			settings, err := FetchPolicySettings(t.Context(), c)
			require.ErrorIs(t, err, ErrFirewall)
			require.ErrorIs(t, err, tc.want)
			require.NotErrorIs(t, err, tc.exclude)
			require.Equal(t, TierHardBlock, settings.EnforcementTier)
		})
	}
}
