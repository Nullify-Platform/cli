package release

import (
	"net/http"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestStatusErrorExplainsTheDailyLimit(t *testing.T) {
	const answer = `{"error":"the daily request limit of the licence is reached; try again tomorrow (UTC)"}`

	downloads := statusError("/v1/downloads", http.StatusTooManyRequests, []byte(answer))
	require.ErrorIs(t, downloads, ErrQuotaExceeded)
	require.ErrorContains(t, downloads, "00:00 UTC")
	require.ErrorContains(t, downloads, "The install keeps running")
	require.ErrorContains(t, downloads, "vulnerability data")

	login := statusError(registryTokenPath, http.StatusTooManyRequests, []byte(answer))
	require.ErrorIs(t, login, ErrQuotaExceeded)
	require.ErrorContains(t, login, "image pull login")

	throttled := statusError("/v1/downloads", http.StatusTooManyRequests, []byte(`{"message":"Too Many Requests"}`))
	require.NotErrorIs(t, throttled, ErrQuotaExceeded)
	require.ErrorContains(t, throttled, "in a minute")
}
