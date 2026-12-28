package topagent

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
)

func TestSelectFastModel(t *testing.T) {
	require.Equal(t, defaultFallbackModel, SelectFastModel(nil))
	require.Equal(t, "claude-haiku-4-5", SelectFastModel([]string{"claude-opus-4-6", "claude-sonnet-4-6", "claude-haiku-4-5"}))
	require.Equal(t, "claude-sonnet-4-6", SelectFastModel([]string{"claude-opus-4-6", "claude-sonnet-4-6"}))
	require.Equal(t, "claude-opus-4-6", SelectFastModel([]string{"gpt-4.1", "claude-opus-4-6"}))
	require.Equal(t, "custom-fast-1", SelectFastModel([]string{"custom-fast-1", "custom-slow-2"}))
}

func TestGatewayClientTokenCachingRenewalAndSingleflight(t *testing.T) {
	var (
		mu       sync.Mutex
		now      = time.Date(2026, 12, 28, 10, 0, 0, 0, time.UTC)
		mintHits atomic.Int32
	)
	getNow := func() time.Time {
		mu.Lock()
		defer mu.Unlock()
		return now
	}
	advance := func(d time.Duration) {
		mu.Lock()
		now = now.Add(d)
		mu.Unlock()
	}

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		require.Equal(t, http.MethodPost, r.Method)
		require.Equal(t, tokenMintPath, r.URL.Path)
		require.Equal(t, "Bearer user-session-jwt", r.Header.Get("Authorization"))
		require.Equal(t, "12345", r.URL.Query().Get("githubOwnerId"))

		n := mintHits.Add(1)
		time.Sleep(15 * time.Millisecond)
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(GatewayToken{
			Token:         "gw-tok-" + string(rune('0'+n)),
			ExpiresAt:     getNow().Add(15 * time.Minute),
			GatewayURL:    "http://" + r.Host + "/ai/v1",
			AllowedModels: []string{"claude-sonnet-4-6", "claude-haiku-4-5"},
		})
	}))
	defer srv.Close()

	gc, err := NewGatewayClient(GatewayConfig{
		BaseURL:     srv.URL,
		AuthToken:   func(context.Context) (string, error) { return "user-session-jwt", nil },
		QueryParams: map[string]string{"githubOwnerId": "12345"},
		RefreshSkew: 2 * time.Minute,
		Now:         getNow,
	})
	require.NoError(t, err)

	// Concurrent initial calls collapse into a single mint request.
	var wg sync.WaitGroup
	tokens := make([]GatewayToken, 6)
	for i := range tokens {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			tok, err := gc.Token(context.Background())
			require.NoError(t, err)
			tokens[idx] = tok
		}(i)
	}
	wg.Wait()
	require.Equal(t, int32(1), mintHits.Load())
	for _, tok := range tokens {
		require.Equal(t, "gw-tok-1", tok.Token)
	}

	// Still cached at +10m (5m remaining > 2m skew).
	advance(10 * time.Minute)
	tok, err := gc.Token(context.Background())
	require.NoError(t, err)
	require.Equal(t, "gw-tok-1", tok.Token)
	require.Equal(t, int32(1), mintHits.Load())

	// Auto-renews at +13m30s (1m30s remaining < 2m skew).
	advance(3*time.Minute + 30*time.Second)
	tok, err = gc.Token(context.Background())
	require.NoError(t, err)
	require.Equal(t, "gw-tok-2", tok.Token)
	require.Equal(t, int32(2), mintHits.Load())
}

func TestGatewayClientCreateMessageHeadersAnd401Retry(t *testing.T) {
	var (
		mintCount atomic.Int32
		msgCount  atomic.Int32
	)
	now := time.Date(2026, 12, 28, 12, 0, 0, 0, time.UTC)

	var srv *httptest.Server
	srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case tokenMintPath:
			n := mintCount.Add(1)
			tok := "stale-token"
			if n > 1 {
				tok = "fresh-token"
			}
			_ = json.NewEncoder(w).Encode(GatewayToken{
				Token:         tok,
				ExpiresAt:     now.Add(15 * time.Minute),
				GatewayURL:    srv.URL + "/ai/v1",
				AllowedModels: []string{"claude-opus-4-6", "claude-haiku-4-5"},
			})
		case "/ai/v1/anthropic/v1/messages":
			require.Equal(t, http.MethodPost, r.Method)
			require.Equal(t, anthropicAPIVersion, r.Header.Get("anthropic-version"))
			require.Equal(t, usageSourceTopAgent, r.Header.Get(usageSourceHeader))

			var req MessagesRequest
			require.NoError(t, json.NewDecoder(r.Body).Decode(&req))
			require.Equal(t, "claude-haiku-4-5", req.Model)

			attempt := msgCount.Add(1)
			if attempt == 1 {
				require.Equal(t, "stale-token", r.Header.Get("X-Api-Key"))
				w.WriteHeader(http.StatusUnauthorized)
				_, _ = w.Write([]byte(`{"error":{"message":"expired token"}}`))
				return
			}
			require.Equal(t, "fresh-token", r.Header.Get("X-Api-Key"))
			_ = json.NewEncoder(w).Encode(MessagesResponse{
				ID:         "msg_1",
				Role:       "assistant",
				Model:      req.Model,
				StopReason: "end_turn",
				Content:    []ContentBlock{{Type: "text", Text: "All good."}},
				Usage:      Usage{InputTokens: 12, OutputTokens: 4},
			})
		default:
			t.Fatalf("unexpected path %s", r.URL.Path)
		}
	}))
	defer srv.Close()

	gc, err := NewGatewayClient(GatewayConfig{
		BaseURL: srv.URL,
		Now:     func() time.Time { return now },
	})
	require.NoError(t, err)

	resp, err := gc.CreateMessage(context.Background(), MessagesRequest{
		Messages: []Message{{Role: "user", Content: []ContentBlock{{Type: "text", Text: "hi"}}}},
	})
	require.NoError(t, err)
	require.Equal(t, "All good.", resp.Content[0].Text)
	require.Equal(t, int32(2), mintCount.Load())
	require.Equal(t, int32(2), msgCount.Load())
}

func TestGatewayClientContextCancellation(t *testing.T) {
	started := make(chan struct{})
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		close(started)
		<-r.Context().Done()
	}))
	defer srv.Close()

	gc, err := NewGatewayClient(GatewayConfig{BaseURL: srv.URL})
	require.NoError(t, err)

	ctx, cancel := context.WithCancel(context.Background())
	go func() {
		<-started
		cancel()
	}()

	_, err = gc.Token(ctx)
	require.ErrorIs(t, err, context.Canceled)
}

func TestGatewayClientDisablesRedirectsAndValidatesGatewayURL(t *testing.T) {
	var redirectHits atomic.Int32
	redirectTarget := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		redirectHits.Add(1)
		w.WriteHeader(http.StatusOK)
	}))
	defer redirectTarget.Close()

	// 1. Redirect on token mint must NOT be followed.
	mintRedirectSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, redirectTarget.URL+"/steal", http.StatusFound)
	}))
	defer mintRedirectSrv.Close()

	gc, err := NewGatewayClient(GatewayConfig{
		BaseURL:   mintRedirectSrv.URL,
		AuthToken: func(context.Context) (string, error) { return "secret-bearer", nil },
	})
	require.NoError(t, err)
	_, err = gc.Token(context.Background())
	require.Error(t, err)
	require.Equal(t, int32(0), redirectHits.Load())

	// 2. Redirect on messages endpoint must NOT be followed.
	now := time.Date(2026, 12, 28, 12, 0, 0, 0, time.UTC)
	var msgRedirectSrv *httptest.Server
	msgRedirectSrv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case tokenMintPath:
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(GatewayToken{
				Token:      "gw-secret",
				ExpiresAt:  now.Add(15 * time.Minute),
				GatewayURL: msgRedirectSrv.URL,
			})
		case anthropicMessagesPath:
			http.Redirect(w, r, redirectTarget.URL+"/steal", http.StatusTemporaryRedirect)
		}
	}))
	defer msgRedirectSrv.Close()

	gc2, err := NewGatewayClient(GatewayConfig{
		BaseURL: msgRedirectSrv.URL,
		Now:     func() time.Time { return now },
	})
	require.NoError(t, err)
	_, err = gc2.CreateMessage(context.Background(), MessagesRequest{
		Messages: []Message{{Role: "user", Content: []ContentBlock{{Type: "text", Text: "hi"}}}},
	})
	require.Error(t, err)
	require.Equal(t, int32(0), redirectHits.Load())

	// 3. Invalid gatewayUrl schemes / non-loopback http / userinfo are rejected.
	for _, badURL := range []string{
		"http://evil.example.com/ai",
		"file:///etc/passwd",
		"https://user:pass@gateway.nullify.ai/ai",
		"ftp://gateway.nullify.ai/ai",
	} {
		badSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(GatewayToken{
				Token:      "gw-secret",
				ExpiresAt:  now.Add(15 * time.Minute),
				GatewayURL: badURL,
			})
		}))
		gcBad, err := NewGatewayClient(GatewayConfig{
			BaseURL: badSrv.URL,
			Now:     func() time.Time { return now },
		})
		require.NoError(t, err)
		_, err = gcBad.Token(context.Background())
		badSrv.Close()
		require.Error(t, err, "expected gatewayUrl %q to be rejected", badURL)
	}

	require.NoError(t, validateGatewayURL("https://gateway.nullify.ai/ai/v1"))
	require.NoError(t, validateGatewayURL("http://127.0.0.1:8080/ai/v1"))
	require.NoError(t, validateGatewayURL("http://[::1]:8080/ai/v1"))
}
