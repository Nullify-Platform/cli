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
			w.Header().Set("X-Nullify-User-Daily-Remaining-Credits", "0")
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

func TestTokenManagerZeroExpiryAnd403ClassificationAndDeadlineRetry(t *testing.T) {
	t.Run("zero ExpiresAt is never valid forever and gets fallback TTL on mint", func(t *testing.T) {
		now := time.Date(2026, 12, 19, 12, 0, 0, 0, time.UTC)
		require.False(t, GatewayToken{Token: "abc"}.ValidAt(now, time.Minute))

		var calls atomic.Int32
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			calls.Add(1)
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"token":"no-exp-jwt"}`))
		}))
		defer srv.Close()

		cur := now
		var mu sync.Mutex
		mgr, err := NewTokenManager(TokenManagerConfig{
			BaseURL:     srv.URL,
			AuthToken:   func(context.Context) (string, error) { return "tok", nil },
			HTTPClient:  srv.Client(),
			RefreshSkew: 2 * time.Minute,
			Now: func() time.Time {
				mu.Lock()
				defer mu.Unlock()
				return cur
			},
		})
		require.NoError(t, err)

		tok, err := mgr.Token(t.Context())
		require.NoError(t, err)
		require.Equal(t, "no-exp-jwt", tok.Token)
		require.False(t, tok.ExpiresAt.IsZero())
		require.Equal(t, int32(1), calls.Load())

		// Advance past fallback TTL -> must re-mint instead of staying valid forever.
		mu.Lock()
		cur = cur.Add(defaultFallbackTokenTTL)
		mu.Unlock()
		_, err = mgr.Token(t.Context())
		require.NoError(t, err)
		require.Equal(t, int32(2), calls.Load())
	})

	t.Run("403 classified separately from 401 including model not allowed", func(t *testing.T) {
		var calls atomic.Int32
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			switch calls.Add(1) {
			case 1:
				w.WriteHeader(http.StatusForbidden)
				_, _ = w.Write([]byte(`{"code":"model_not_allowed","message":"model claude-opus-4 is not allowed by tenant policy"}`))
			default:
				w.WriteHeader(http.StatusForbidden)
				_, _ = w.Write([]byte(`{"message":"user is blocked by organization policy"}`))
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
		require.ErrorIs(t, err, ErrForbidden)
		require.ErrorIs(t, err, ErrModelNotAllowed)
		require.NotErrorIs(t, err, ErrUnauthorized)

		_, err = mgr.Token(t.Context())
		require.ErrorIs(t, err, ErrForbidden)
		require.NotErrorIs(t, err, ErrModelNotAllowed)
		require.NotErrorIs(t, err, ErrUnauthorized)
	})

	t.Run("singleflight coalesced caller retries when leader hits DeadlineExceeded", func(t *testing.T) {
		var calls atomic.Int32
		firstStarted := make(chan struct{})
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if calls.Add(1) == 1 {
				close(firstStarted)
				<-r.Context().Done()
				return
			}
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(GatewayToken{
				Token:     "second-caller-jwt",
				ExpiresAt: time.Now().Add(time.Hour),
			})
		}))
		defer srv.Close()

		mgr, err := NewTokenManager(TokenManagerConfig{
			BaseURL:    srv.URL,
			AuthToken:  func(context.Context) (string, error) { return "tok", nil },
			HTTPClient: srv.Client(),
		})
		require.NoError(t, err)

		shortCtx, cancel := context.WithTimeout(t.Context(), 80*time.Millisecond)
		defer cancel()

		var wg sync.WaitGroup
		wg.Add(2)
		var err1, err2 error
		var tok2 GatewayToken
		go func() {
			defer wg.Done()
			_, err1 = mgr.Token(shortCtx)
		}()
		go func() {
			defer wg.Done()
			<-firstStarted
			tok2, err2 = mgr.Token(t.Context())
		}()
		wg.Wait()

		require.ErrorIs(t, err1, context.DeadlineExceeded)
		require.NoError(t, err2)
		require.Equal(t, "second-caller-jwt", tok2.Token)
		require.Equal(t, int32(2), calls.Load())
	})
}

func TestTokenOfAnInstallationWithoutTheGateway(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusNotImplemented)
		_, _ = w.Write([]byte(`{"message":"the direct AI gateway is not available on this installation: use the default chat backend"}`))
	}))
	defer srv.Close()
	mgr, err := NewTokenManager(TokenManagerConfig{BaseURL: srv.URL, AuthToken: func(context.Context) (string, error) { return "tok", nil }})
	require.NoError(t, err)

	_, err = mgr.Token(t.Context())

	require.ErrorIs(t, err, ErrUnavailable)
	require.ErrorContains(t, err, "use the default chat backend")
	answer := httptest.NewRecorder()
	writeTokenError(answer, err)
	require.Equal(t, http.StatusNotImplemented, answer.Code)
}
