package gateway

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	"go.uber.org/goleak"
)

func TestMain(m *testing.M) {
	goleak.VerifyTestMain(m)
}

func TestTokenManagerMintCacheRefreshAndSingleflight(t *testing.T) {
	var calls atomic.Int32
	now := time.Date(2026, 12, 19, 12, 0, 0, 0, time.UTC)
	var nowMu sync.Mutex
	currentNow := func() time.Time {
		nowMu.Lock()
		defer nowMu.Unlock()
		return now
	}

	release := make(chan struct{})
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		require.Equal(t, http.MethodPost, r.Method)
		require.Equal(t, tokenMintEndpointPath, r.URL.Path)
		require.Equal(t, "Bearer nullify-user-token", r.Header.Get("Authorization"))
		require.Equal(t, "inst-123", r.URL.Query().Get("installationId"))

		n := calls.Add(1)
		if n == 1 {
			<-release
		}

		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(GatewayToken{
			Token:         "gw-jwt-" + string(rune('0'+n)),
			ExpiresAt:     currentNow().Add(10 * time.Minute),
			GatewayURL:    "https://gateway.example.test",
			AllowedModels: []string{"claude-sonnet-4-5", "gpt-5"},
			UserID:        "user-1",
			TenantID:      "tenant-1",
		})
	}))
	defer srv.Close()

	mgr, err := NewTokenManager(TokenManagerConfig{
		BaseURL:     srv.URL,
		AuthToken:   func(context.Context) (string, error) { return "nullify-user-token", nil },
		QueryParams: map[string]string{"installationId": "inst-123"},
		HTTPClient:  srv.Client(),
		RefreshSkew: 2 * time.Minute,
		Now:         currentNow,
	})
	require.NoError(t, err)

	const callers = 8
	var wg sync.WaitGroup
	results := make([]GatewayToken, callers)
	errs := make([]error, callers)
	for i := range callers {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			results[idx], errs[idx] = mgr.Token(t.Context())
		}(i)
	}
	close(release)
	wg.Wait()

	require.Equal(t, int32(1), calls.Load(), "concurrent callers must collapse into one singleflight mint")
	for i := range callers {
		require.NoError(t, errs[i])
		require.Equal(t, "gw-jwt-1", results[i].Token)
		require.Equal(t, "https://gateway.example.test", results[i].GatewayURL)
	}

	// Cached hit well before skew.
	tok, err := mgr.Token(t.Context())
	require.NoError(t, err)
	require.Equal(t, "gw-jwt-1", tok.Token)
	require.Equal(t, int32(1), calls.Load())

	// Advance inside refresh skew (8m30s elapsed -> 1m30s left < 2m skew) -> proactive refresh.
	nowMu.Lock()
	now = now.Add(8*time.Minute + 30*time.Second)
	nowMu.Unlock()

	tok, err = mgr.Token(t.Context())
	require.NoError(t, err)
	require.Equal(t, "gw-jwt-2", tok.Token)
	require.Equal(t, int32(2), calls.Load())

	// Forced Refresh bypasses cache.
	tok, err = mgr.Refresh(t.Context())
	require.NoError(t, err)
	require.Equal(t, "gw-jwt-3", tok.Token)
	require.Equal(t, int32(3), calls.Load())
}

func TestTokenManagerErrorsNotCached(t *testing.T) {
	var calls atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch calls.Add(1) {
		case 1:
			w.WriteHeader(http.StatusUnauthorized)
			_, _ = w.Write([]byte(`{"message":"expired session"}`))
		case 2:
			w.Header().Set("X-Nullify-User-Daily-Remaining-Usd", "0.00")
			w.WriteHeader(http.StatusPaymentRequired)
			_, _ = w.Write([]byte(`{"message":"daily budget reached","resetAt":"2026-12-20T00:00:00Z"}`))
		default:
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(GatewayToken{
				Token:     "recovered-jwt",
				ExpiresAt: time.Now().Add(time.Hour),
			})
		}
	}))
	defer srv.Close()

	mgr, err := NewTokenManager(TokenManagerConfig{
		BaseURL:    srv.URL,
		AuthToken:  func(context.Context) (string, error) { return "tok", nil },
		HTTPClient: srv.Client(),
	})
	require.NoError(t, err)

	_, err = mgr.Token(t.Context())
	require.ErrorIs(t, err, ErrUnauthorized)

	_, err = mgr.Token(t.Context())
	require.ErrorIs(t, err, ErrBudgetExceeded)
	require.ErrorContains(t, err, "2026-12-20T00:00:00Z")

	tok, err := mgr.Token(t.Context())
	require.NoError(t, err)
	require.Equal(t, "recovered-jwt", tok.Token)
	require.Equal(t, srv.URL, tok.GatewayURL)
}
