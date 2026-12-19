package gateway

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

func TestProxyRejectsNonLoopbackAndUnauthorizedRequests(t *testing.T) {
	mgr, err := NewTokenManager(TokenManagerConfig{
		BaseURL:   "https://api.example.test",
		AuthToken: func(context.Context) (string, error) { return "user-tok", nil },
	})
	require.NoError(t, err)

	_, err = StartProxy(t.Context(), ProxyConfig{Tokens: mgr, ListenAddr: "0.0.0.0:0"})
	require.ErrorIs(t, err, ErrNonLoopbackListen)

	proxy, err := StartProxy(t.Context(), ProxyConfig{Tokens: mgr})
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, proxy.Close()) })

	client := &http.Client{Timeout: 5 * time.Second}
	for _, tt := range []struct {
		name       string
		path       string
		authHeader string
		apiKey     string
		origin     string
		host       string
		wantStatus int
	}{
		{"missing auth", "/v1/messages", "", "", "", "", http.StatusUnauthorized},
		{"wrong bearer", "/v1/messages", "Bearer wrong", "", "", "", http.StatusUnauthorized},
		{"wrong api key", "/v1/messages", "", "wrong", "", "", http.StatusUnauthorized},
		{"browser origin rejected", "/v1/messages", "Bearer " + proxy.Secret(), "", "https://evil.example", "", http.StatusForbidden},
		{"host rebinding rejected", "/v1/messages", "Bearer " + proxy.Secret(), "", "", "evil.example", http.StatusForbidden},
		{"unknown path rejected", "/v1/unknown", "Bearer " + proxy.Secret(), "", "", "", http.StatusNotFound},
	} {
		t.Run(tt.name, func(t *testing.T) {
			req, err := http.NewRequestWithContext(t.Context(), http.MethodPost, proxy.BaseURL()+tt.path, strings.NewReader(`{}`))
			require.NoError(t, err)
			if tt.authHeader != "" {
				req.Header.Set("Authorization", tt.authHeader)
			}
			if tt.apiKey != "" {
				req.Header.Set("X-Api-Key", tt.apiKey)
			}
			if tt.origin != "" {
				req.Header.Set("Origin", tt.origin)
			}
			if tt.host != "" {
				req.Host = tt.host
			}
			resp, err := client.Do(req)
			require.NoError(t, err)
			defer resp.Body.Close()
			require.Equal(t, tt.wantStatus, resp.StatusCode)
		})
	}
}

func TestProxyStripsLocalSecretAttachesJWTAndStreams(t *testing.T) {
	var mints atomic.Int32
	chunkGate := make(chan struct{})

	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == tokenMintEndpointPath {
			n := mints.Add(1)
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(GatewayToken{
				Token:      fmt.Sprintf("upstream-jwt-%d", n),
				ExpiresAt:  time.Now().Add(time.Hour),
				GatewayURL: "http://" + r.Host,
			})
			return
		}

		// Local secret must be stripped; X-Api-Key must be stripped; fresh JWT and usage source must be set.
		require.Empty(t, r.Header.Get("X-Api-Key"))
		require.True(t, strings.HasPrefix(r.Header.Get("Authorization"), "Bearer upstream-jwt-"))
		require.Equal(t, defaultUsageSourceProxy, r.Header.Get(usageSourceHeader))

		switch r.URL.Path {
		case "/ai/v1/anthropic/v1/messages":
			w.Header().Set("Content-Type", "text/event-stream")
			w.Header().Set("X-Nullify-Gateway-Metered", "true")
			flusher := w.(http.Flusher)
			_, _ = w.Write([]byte("data: chunk-1\n\n"))
			flusher.Flush()
			<-chunkGate
			_, _ = w.Write([]byte("data: chunk-2\n\n"))
			flusher.Flush()
		case "/ai/v1/anthropic/v1/messages/count_tokens":
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"input_tokens":12}`))
		case "/ai/v1/openai/v1/responses":
			if r.Header.Get("Authorization") == "Bearer upstream-jwt-1" {
				w.WriteHeader(http.StatusUnauthorized)
				return
			}
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"id":"resp_ok"}`))
		case "/ai/v1/openai/v1/chat/completions":
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"id":"chatcmpl_ok"}`))
		default:
			t.Errorf("unexpected upstream path: %s", r.URL.Path)
			http.NotFound(w, r)
		}
	}))
	defer upstream.Close()

	mgr, err := NewTokenManager(TokenManagerConfig{
		BaseURL:    upstream.URL,
		AuthToken:  func(context.Context) (string, error) { return "raw-nullify-user-token", nil },
		HTTPClient: upstream.Client(),
	})
	require.NoError(t, err)

	proxy, err := StartProxy(t.Context(), ProxyConfig{
		Tokens:    mgr,
		Transport: upstream.Client().Transport,
	})
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, proxy.Close()) })

	// EnvForChild must never leak raw Nullify token or JWT.
	allEnv := proxy.EnvForChild("all")
	require.Equal(t, proxy.BaseURL(), allEnv["ANTHROPIC_BASE_URL"])
	require.Equal(t, proxy.Secret(), allEnv["ANTHROPIC_AUTH_TOKEN"])
	require.Equal(t, "", allEnv["ANTHROPIC_API_KEY"])
	require.Equal(t, proxy.BaseURL()+"/v1", allEnv["OPENAI_BASE_URL"])
	require.Equal(t, proxy.Secret(), allEnv["OPENAI_API_KEY"])
	for _, v := range allEnv {
		require.NotContains(t, v, "raw-nullify-user-token")
		require.NotContains(t, v, "upstream-jwt")
	}

	// Verify Anthropic SSE streaming flushes chunk-1 BEFORE chunk-2 is released.
	httpClient := &http.Client{Timeout: 5 * time.Second}
	req, err := http.NewRequestWithContext(t.Context(), http.MethodPost, proxy.BaseURL()+"/v1/messages", strings.NewReader(`{"stream":true}`))
	require.NoError(t, err)
	req.Header.Set("X-Api-Key", proxy.Secret())
	resp, err := httpClient.Do(req)
	require.NoError(t, err)
	require.Equal(t, http.StatusOK, resp.StatusCode)
	require.Equal(t, "true", resp.Header.Get("X-Nullify-Gateway-Metered"))

	br := bufio.NewReader(resp.Body)
	line1, err := br.ReadString('\n')
	require.NoError(t, err)
	require.Equal(t, "data: chunk-1\n", line1)
	close(chunkGate)
	rest, err := io.ReadAll(br)
	require.NoError(t, err)
	require.Contains(t, string(rest), "data: chunk-2")
	require.NoError(t, resp.Body.Close())

	// Verify count_tokens route.
	req, err = http.NewRequestWithContext(t.Context(), http.MethodPost, proxy.BaseURL()+"/v1/messages/count_tokens", strings.NewReader(`{}`))
	require.NoError(t, err)
	req.Header.Set("Authorization", "Bearer "+proxy.Secret())
	resp, err = httpClient.Do(req)
	require.NoError(t, err)
	body, _ := io.ReadAll(resp.Body)
	require.NoError(t, resp.Body.Close())
	require.Equal(t, http.StatusOK, resp.StatusCode)
	require.JSONEq(t, `{"input_tokens":12}`, string(body))

	// Verify upstream 401 transparently refreshes token and retries once, returning 200 immediately.
	req, err = http.NewRequestWithContext(t.Context(), http.MethodPost, proxy.BaseURL()+"/v1/responses", strings.NewReader(`{"input":"hello"}`))
	require.NoError(t, err)
	req.Header.Set("Authorization", "Bearer "+proxy.Secret())
	resp, err = httpClient.Do(req)
	require.NoError(t, err)
	body, _ = io.ReadAll(resp.Body)
	require.NoError(t, resp.Body.Close())
	require.Equal(t, http.StatusOK, resp.StatusCode)
	require.JSONEq(t, `{"id":"resp_ok"}`, string(body))
	require.Equal(t, int32(2), mints.Load())

	// Verify chat/completions route.
	req, err = http.NewRequestWithContext(t.Context(), http.MethodPost, proxy.BaseURL()+"/v1/chat/completions", strings.NewReader(`{}`))
	require.NoError(t, err)
	req.Header.Set("Authorization", "Bearer "+proxy.Secret())
	resp, err = httpClient.Do(req)
	require.NoError(t, err)
	body, _ = io.ReadAll(resp.Body)
	require.NoError(t, resp.Body.Close())
	require.Equal(t, http.StatusOK, resp.StatusCode)
	require.JSONEq(t, `{"id":"chatcmpl_ok"}`, string(body))
}

func TestProxyNormalizesGatewayURL(t *testing.T) {
	for _, tt := range []struct {
		name         string
		gatewayURLFn func(host string) string
		wantPrefix   string
	}{
		{
			name:         "origin only",
			gatewayURLFn: func(host string) string { return "http://" + host },
			wantPrefix:   "",
		},
		{
			name:         "origin with /ai/v1",
			gatewayURLFn: func(host string) string { return "http://" + host + "/ai/v1" },
			wantPrefix:   "",
		},
		{
			name:         "origin with trailing slash /ai/v1/",
			gatewayURLFn: func(host string) string { return "http://" + host + "/ai/v1/" },
			wantPrefix:   "",
		},
		{
			name:         "custom mount prefix ending in /ai/v1",
			gatewayURLFn: func(host string) string { return "http://" + host + "/tenant/ai/v1" },
			wantPrefix:   "/tenant",
		},
	} {
		t.Run(tt.name, func(t *testing.T) {
			var gotPaths []string
			upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path == tokenMintEndpointPath {
					w.Header().Set("Content-Type", "application/json")
					_ = json.NewEncoder(w).Encode(GatewayToken{
						Token:      "upstream-jwt",
						ExpiresAt:  time.Now().Add(time.Hour),
						GatewayURL: tt.gatewayURLFn(r.Host),
					})
					return
				}
				gotPaths = append(gotPaths, r.URL.Path)
				w.Header().Set("Content-Type", "application/json")
				_, _ = w.Write([]byte(`{"ok":true}`))
			}))
			defer upstream.Close()

			mgr, err := NewTokenManager(TokenManagerConfig{
				BaseURL:    upstream.URL,
				AuthToken:  func(context.Context) (string, error) { return "user-tok", nil },
				HTTPClient: upstream.Client(),
			})
			require.NoError(t, err)

			proxy, err := StartProxy(t.Context(), ProxyConfig{
				Tokens:    mgr,
				Transport: upstream.Client().Transport,
			})
			require.NoError(t, err)
			t.Cleanup(func() { require.NoError(t, proxy.Close()) })

			httpClient := &http.Client{Timeout: 5 * time.Second}
			for _, route := range []string{
				"/v1/messages",
				"/v1/messages/count_tokens",
				"/v1/responses",
				"/v1/chat/completions",
			} {
				req, err := http.NewRequestWithContext(t.Context(), http.MethodPost, proxy.BaseURL()+route, strings.NewReader(`{}`))
				require.NoError(t, err)
				req.Header.Set("Authorization", "Bearer "+proxy.Secret())
				resp, err := httpClient.Do(req)
				require.NoError(t, err)
				_, _ = io.Copy(io.Discard, resp.Body)
				require.NoError(t, resp.Body.Close())
				require.Equal(t, http.StatusOK, resp.StatusCode)
			}

			require.Equal(t, []string{
				tt.wantPrefix + "/ai/v1/anthropic/v1/messages",
				tt.wantPrefix + "/ai/v1/anthropic/v1/messages/count_tokens",
				tt.wantPrefix + "/ai/v1/openai/v1/responses",
				tt.wantPrefix + "/ai/v1/openai/v1/chat/completions",
			}, gotPaths)
		})
	}
}

func TestProxyModelsFireworksLocalhostAndStrippedEnvKeys(t *testing.T) {
	var gotFireworksPath string
	var gotRetryBody string
	var attempts atomic.Int32

	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == tokenMintEndpointPath {
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(GatewayToken{
				Token:         fmt.Sprintf("jwt-%d", attempts.Add(1)),
				ExpiresAt:     time.Now().Add(time.Hour),
				GatewayURL:    "http://" + r.Host,
				AllowedModels: []string{"claude-sonnet-4-5", "gpt-5"},
			})
			return
		}
		if r.URL.Path == "/ai/v1/fireworks/v1/messages" {
			gotFireworksPath = r.URL.Path
			b, _ := io.ReadAll(r.Body)
			if r.Header.Get("Authorization") == "Bearer jwt-1" {
				w.WriteHeader(http.StatusUnauthorized)
				return
			}
			gotRetryBody = string(b)
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"ok":true}`))
			return
		}
		http.NotFound(w, r)
	}))
	defer upstream.Close()

	mgr, err := NewTokenManager(TokenManagerConfig{
		BaseURL:    upstream.URL,
		AuthToken:  func(context.Context) (string, error) { return "user-tok", nil },
		HTTPClient: upstream.Client(),
	})
	require.NoError(t, err)

	proxy, err := StartProxy(t.Context(), ProxyConfig{
		Tokens:    mgr,
		Transport: upstream.Client().Transport,
	})
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, proxy.Close()) })

	// EnvForChild strips all leaked direct provider keys.
	env := proxy.EnvForChild("anthropic")
	for _, key := range []string{
		"ANTHROPIC_API_KEY",
		"CLAUDE_CODE_OAUTH_TOKEN",
		"OPENAI_API_KEY",
		"CURSOR_API_KEY",
		"ANTIGRAVITY_API_KEY",
		"GEMINI_API_KEY",
		"GOOGLE_API_KEY",
		"FIREWORKS_API_KEY",
	} {
		val, exists := env[key]
		require.True(t, exists, "expected key %s to be explicitly stripped", key)
		require.Empty(t, val, "expected key %s to be empty", key)
	}

	httpClient := &http.Client{Timeout: 5 * time.Second}

	// Accept localhost:<port> as well as 127.0.0.1:<port> for /v1/models.
	_, port, ok := strings.Cut(proxy.Addr(), ":")
	require.True(t, ok)
	req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, proxy.BaseURL()+"/v1/models", nil)
	require.NoError(t, err)
	req.Host = "localhost:" + port
	req.Header.Set("Authorization", "Bearer "+proxy.Secret())
	resp, err := httpClient.Do(req)
	require.NoError(t, err)
	var modelsResp struct {
		Object string `json:"object"`
		Data   []struct {
			ID string `json:"id"`
		} `json:"data"`
	}
	require.NoError(t, json.NewDecoder(resp.Body).Decode(&modelsResp))
	require.NoError(t, resp.Body.Close())
	require.Equal(t, http.StatusOK, resp.StatusCode)
	require.Equal(t, "list", modelsResp.Object)
	require.Len(t, modelsResp.Data, 2)
	require.Equal(t, "claude-sonnet-4-5", modelsResp.Data[0].ID)

	// Wrong port on localhost must still be rejected.
	reqBadPort, err := http.NewRequestWithContext(t.Context(), http.MethodGet, proxy.BaseURL()+"/v1/models", nil)
	require.NoError(t, err)
	reqBadPort.Host = "localhost:1"
	reqBadPort.Header.Set("Authorization", "Bearer "+proxy.Secret())
	respBadPort, err := httpClient.Do(reqBadPort)
	require.NoError(t, err)
	require.NoError(t, respBadPort.Body.Close())
	require.Equal(t, http.StatusForbidden, respBadPort.StatusCode)

	// /fireworks/v1/messages preserves body across 401 refresh-and-retry.
	reqFW, err := http.NewRequestWithContext(t.Context(), http.MethodPost, proxy.BaseURL()+"/fireworks/v1/messages", strings.NewReader(`{"model":"accounts/fireworks/models/deepseek-v3"}`))
	require.NoError(t, err)
	reqFW.Header.Set("Authorization", "Bearer "+proxy.Secret())
	respFW, err := httpClient.Do(reqFW)
	require.NoError(t, err)
	require.NoError(t, respFW.Body.Close())
	require.Equal(t, http.StatusOK, respFW.StatusCode)
	require.Equal(t, "/ai/v1/fireworks/v1/messages", gotFireworksPath)
	require.JSONEq(t, `{"model":"accounts/fireworks/models/deepseek-v3"}`, gotRetryBody)
}
