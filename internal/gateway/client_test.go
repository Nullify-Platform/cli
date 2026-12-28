package gateway

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

func TestClientStreamAnthropicTextToolUseAndBudgetHeaders(t *testing.T) {
	var tokenMints atomic.Int32
	var gwCalls atomic.Int32

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case tokenMintEndpointPath:
			n := tokenMints.Add(1)
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(GatewayToken{
				Token:      fmt.Sprintf("jwt-%d", n),
				ExpiresAt:  time.Now().Add(time.Hour),
				GatewayURL: "http://" + r.Host,
			})
		case anthropicMessagesPath:
			require.Equal(t, anthropicVersion, r.Header.Get("anthropic-version"))
			if gwCalls.Add(1) == 1 {
				require.Equal(t, "Bearer jwt-1", r.Header.Get("Authorization"))
				w.WriteHeader(http.StatusUnauthorized)
				_, _ = w.Write([]byte(`{"message":"token expired"}`))
				return
			}
			require.Equal(t, "Bearer jwt-2", r.Header.Get("Authorization"))

			w.Header().Set("Content-Type", "text/event-stream")
			w.Header().Set("X-Nullify-Gateway-Metered", "true")
			w.Header().Set("X-Nullify-User-Budget-Warning", "true")
			w.Header().Set("X-Nullify-User-Daily-Remaining-Credits", "1.25")
			w.Header().Set("X-Nullify-User-Monthly-Remaining-Credits", "18.5")

			flusher := w.(http.Flusher)
			frames := []string{
				"event: message_start\ndata: {\"type\":\"message_start\",\"message\":{\"id\":\"msg_1\",\"usage\":{\"input_tokens\":42}}}\n\n",
				"event: content_block_start\ndata: {\"type\":\"content_block_start\",\"index\":0,\"content_block\":{\"type\":\"text\",\"text\":\"\"}}\n\n",
				"event: content_block_delta\ndata: {\"type\":\"content_block_delta\",\"index\":0,\"delta\":{\"type\":\"text_delta\",\"text\":\"Hello \"}}\n\n",
				"event: content_block_delta\ndata: {\"type\":\"content_block_delta\",\"index\":0,\"delta\":{\"type\":\"text_delta\",\"text\":\"world!\"}}\n\n",
				"event: content_block_stop\ndata: {\"type\":\"content_block_stop\",\"index\":0}\n\n",
				"event: content_block_start\ndata: {\"type\":\"content_block_start\",\"index\":1,\"content_block\":{\"type\":\"tool_use\",\"id\":\"toolu_1\",\"name\":\"read\"}}\n\n",
				"event: content_block_delta\ndata: {\"type\":\"content_block_delta\",\"index\":1,\"delta\":{\"type\":\"input_json_delta\",\"partial_json\":\"{\\\"path\\\":\"}}\n\n",
				"event: content_block_delta\ndata: {\"type\":\"content_block_delta\",\"index\":1,\"delta\":{\"type\":\"input_json_delta\",\"partial_json\":\"\\\"main.go\\\"}\"}}\n\n",
				"event: content_block_stop\ndata: {\"type\":\"content_block_stop\",\"index\":1}\n\n",
				"event: message_delta\ndata: {\"type\":\"message_delta\",\"delta\":{\"stop_reason\":\"tool_use\"},\"usage\":{\"output_tokens\":17}}\n\n",
				"event: message_stop\ndata: {\"type\":\"message_stop\"}\n\n",
			}
			for _, f := range frames {
				_, _ = w.Write([]byte(f))
				flusher.Flush()
			}
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	mgr, err := NewTokenManager(TokenManagerConfig{
		BaseURL:    srv.URL,
		AuthToken:  func(context.Context) (string, error) { return "user-tok", nil },
		HTTPClient: srv.Client(),
	})
	require.NoError(t, err)

	client, err := NewClient(ClientConfig{Tokens: mgr, HTTPClient: srv.Client()})
	require.NoError(t, err)

	var deltas []string
	var seenTool *ToolCall
	res, err := client.StreamAnthropic(t.Context(), AnthropicRequest{
		Model: "claude-sonnet-4-5",
		Messages: []AnthropicMessage{{
			Role:    "user",
			Content: []AnthropicContentBlock{{Type: "text", Text: "Hi"}},
		}},
	}, func(ev StreamEvent) {
		switch ev.Type {
		case EventTextDelta:
			deltas = append(deltas, ev.Text)
		case EventToolUse:
			seenTool = ev.ToolCall
		}
	})
	require.NoError(t, err)
	require.Equal(t, int32(2), tokenMints.Load(), "should refresh once on 401")
	require.Equal(t, []string{"Hello ", "world!"}, deltas)
	require.Equal(t, "Hello world!", res.Text)
	require.Equal(t, "tool_use", res.StopReason)
	require.Equal(t, Usage{InputTokens: 42, OutputTokens: 17}, res.Usage)
	require.True(t, res.Budget.Metered)
	require.True(t, res.Budget.Warning)
	require.Equal(t, "1.25", res.Budget.DailyRemainingCredits)
	require.Equal(t, "18.5", res.Budget.MonthlyRemainingCredits)
	require.NotNil(t, seenTool)
	require.Len(t, res.ToolCalls, 1)
	require.Equal(t, "toolu_1", res.ToolCalls[0].ID)
	require.Equal(t, "read", res.ToolCalls[0].Name)
	require.JSONEq(t, `{"path":"main.go"}`, string(res.ToolCalls[0].Input))
}

func TestClientStreamOpenAIResponsesAndToolCalls(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case tokenMintEndpointPath:
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(GatewayToken{
				Token:      "jwt-openai",
				ExpiresAt:  time.Now().Add(time.Hour),
				GatewayURL: "http://" + r.Host,
			})
		case openaiResponsesPath:
			require.Equal(t, "Bearer jwt-openai", r.Header.Get("Authorization"))
			w.Header().Set("Content-Type", "text/event-stream")
			w.Header().Set("X-Nullify-Gateway-Metered", "true")
			w.Header().Set("X-Nullify-User-Budget-Warning", "false")
			frames := []string{
				"event: response.output_text.delta\ndata: {\"type\":\"response.output_text.delta\",\"delta\":\"Checking \"}\n\n",
				"event: response.output_text.delta\ndata: {\"type\":\"response.output_text.delta\",\"delta\":\"findings.\"}\n\n",
				"event: response.output_item.added\ndata: {\"type\":\"response.output_item.added\",\"output_index\":1,\"item\":{\"id\":\"fc_1\",\"type\":\"function_call\",\"call_id\":\"call_abc\",\"name\":\"nullify_search_findings\"}}\n\n",
				"event: response.function_call_arguments.delta\ndata: {\"type\":\"response.function_call_arguments.delta\",\"item_id\":\"fc_1\",\"output_index\":1,\"delta\":\"{\\\"type\\\":\\\"sast\\\"\"}\n\n",
				"event: response.function_call_arguments.delta\ndata: {\"type\":\"response.function_call_arguments.delta\",\"item_id\":\"fc_1\",\"output_index\":1,\"delta\":\"}\"}\n\n",
				"event: response.function_call_arguments.done\ndata: {\"type\":\"response.function_call_arguments.done\",\"item_id\":\"fc_1\",\"output_index\":1,\"arguments\":\"{\\\"type\\\":\\\"sast\\\"}\"}\n\n",
				"event: response.completed\ndata: {\"type\":\"response.completed\",\"response\":{\"id\":\"resp_1\",\"status\":\"completed\",\"usage\":{\"input_tokens\":100,\"output_tokens\":25}}}\n\n",
			}
			_, _ = w.Write([]byte(strings.Join(frames, "")))
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	mgr, err := NewTokenManager(TokenManagerConfig{
		BaseURL:    srv.URL,
		AuthToken:  func(context.Context) (string, error) { return "user-tok", nil },
		HTTPClient: srv.Client(),
	})
	require.NoError(t, err)

	client, err := NewClient(ClientConfig{Tokens: mgr, HTTPClient: srv.Client()})
	require.NoError(t, err)

	var deltas []string
	res, err := client.StreamOpenAI(t.Context(), OpenAIRequest{
		Model: "gpt-5",
		Input: []any{map[string]any{"role": "user", "content": "check"}},
	}, func(ev StreamEvent) {
		if ev.Type == EventTextDelta {
			deltas = append(deltas, ev.Text)
		}
	})
	require.NoError(t, err)
	require.Equal(t, []string{"Checking ", "findings."}, deltas)
	require.Equal(t, "Checking findings.", res.Text)
	require.Equal(t, "resp_1", res.ResponseID)
	require.Equal(t, Usage{InputTokens: 100, OutputTokens: 25}, res.Usage)
	require.Len(t, res.ToolCalls, 1)
	require.Equal(t, "call_abc", res.ToolCalls[0].ID)
	require.Equal(t, "nullify_search_findings", res.ToolCalls[0].Name)
	require.JSONEq(t, `{"type":"sast"}`, string(res.ToolCalls[0].Input))
}

func TestClientBudgetAndRateLimitErrors(t *testing.T) {
	for _, tt := range []struct {
		name        string
		status      int
		retryAfter  string
		body        string
		wantErr     error
		wantContain string
	}{
		{
			name:        "402 daily budget exceeded",
			status:      http.StatusPaymentRequired,
			body:        `{"message":"daily spend cap reached","dailyResetAt":"2026-12-20T00:00:00Z"}`,
			wantErr:     ErrBudgetExceeded,
			wantContain: "2026-12-20T00:00:00Z",
		},
		{
			name:        "429 rate limited with retry-after",
			status:      http.StatusTooManyRequests,
			retryAfter:  "45",
			body:        `{"message":"too many requests"}`,
			wantErr:     ErrRateLimited,
			wantContain: "retry after 45s",
		},
	} {
		t.Run(tt.name, func(t *testing.T) {
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path == tokenMintEndpointPath {
					w.Header().Set("Content-Type", "application/json")
					_ = json.NewEncoder(w).Encode(GatewayToken{
						Token:      "jwt",
						ExpiresAt:  time.Now().Add(time.Hour),
						GatewayURL: "http://" + r.Host,
					})
					return
				}
				if tt.retryAfter != "" {
					w.Header().Set("Retry-After", tt.retryAfter)
				}
				w.Header().Set("X-Nullify-User-Daily-Remaining-Credits", "0")
				w.WriteHeader(tt.status)
				_, _ = w.Write([]byte(tt.body))
			}))
			defer srv.Close()

			mgr, err := NewTokenManager(TokenManagerConfig{
				BaseURL:    srv.URL,
				AuthToken:  func(context.Context) (string, error) { return "user-tok", nil },
				HTTPClient: srv.Client(),
			})
			require.NoError(t, err)
			client, err := NewClient(ClientConfig{Tokens: mgr, HTTPClient: srv.Client()})
			require.NoError(t, err)

			_, err = client.StreamAnthropic(t.Context(), AnthropicRequest{Model: "claude-sonnet-4-5"}, nil)
			require.ErrorIs(t, err, tt.wantErr)
			require.ErrorContains(t, err, tt.wantContain)
		})
	}
}

func TestBuildGatewayEndpoint(t *testing.T) {
	for _, tt := range []struct {
		name       string
		gatewayURL string
		path       string
		want       string
	}{
		{
			name:       "origin only anthropic",
			gatewayURL: "https://example.com",
			path:       anthropicMessagesPath,
			want:       "https://example.com/ai/v1/anthropic/v1/messages",
		},
		{
			name:       "origin with /ai/v1 anthropic",
			gatewayURL: "https://example.com/ai/v1",
			path:       anthropicMessagesPath,
			want:       "https://example.com/ai/v1/anthropic/v1/messages",
		},
		{
			name:       "origin with /ai/v1/ trailing slash openai",
			gatewayURL: "https://example.com/ai/v1/",
			path:       openaiResponsesPath,
			want:       "https://example.com/ai/v1/openai/v1/responses",
		},
		{
			name:       "origin with trailing slash openai",
			gatewayURL: "https://example.com/",
			path:       openaiResponsesPath,
			want:       "https://example.com/ai/v1/openai/v1/responses",
		},
	} {
		t.Run(tt.name, func(t *testing.T) {
			got, err := buildGatewayEndpoint(tt.gatewayURL, tt.path)
			require.NoError(t, err)
			require.Equal(t, tt.want, got)
		})
	}
}

func TestClientNormalizesGatewayURL(t *testing.T) {
	for _, tt := range []struct {
		name   string
		suffix string
	}{
		{name: "origin only", suffix: ""},
		{name: "with /ai/v1 suffix", suffix: "/ai/v1"},
		{name: "with /ai/v1/ suffix", suffix: "/ai/v1/"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			var gotPaths []string
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				switch r.URL.Path {
				case tokenMintEndpointPath:
					w.Header().Set("Content-Type", "application/json")
					_ = json.NewEncoder(w).Encode(GatewayToken{
						Token:      "jwt-1",
						ExpiresAt:  time.Now().Add(time.Hour),
						GatewayURL: "http://" + r.Host + tt.suffix,
					})
				case anthropicMessagesPath:
					gotPaths = append(gotPaths, r.URL.Path)
					w.Header().Set("Content-Type", "text/event-stream")
					_, _ = w.Write([]byte("event: message_stop\ndata: {\"type\":\"message_stop\"}\n\n"))
				case openaiResponsesPath:
					gotPaths = append(gotPaths, r.URL.Path)
					w.Header().Set("Content-Type", "text/event-stream")
					_, _ = w.Write([]byte("event: response.completed\ndata: {\"type\":\"response.completed\",\"response\":{\"id\":\"resp_1\",\"status\":\"completed\"}}\n\n"))
				default:
					t.Errorf("unexpected gateway request path: %s", r.URL.Path)
					http.NotFound(w, r)
				}
			}))
			defer srv.Close()

			mgr, err := NewTokenManager(TokenManagerConfig{
				BaseURL:    srv.URL,
				AuthToken:  func(context.Context) (string, error) { return "user-tok", nil },
				HTTPClient: srv.Client(),
			})
			require.NoError(t, err)

			client, err := NewClient(ClientConfig{Tokens: mgr, HTTPClient: srv.Client()})
			require.NoError(t, err)

			_, err = client.StreamAnthropic(t.Context(), AnthropicRequest{Model: "claude-sonnet-4-5"}, nil)
			require.NoError(t, err)

			_, err = client.StreamOpenAI(t.Context(), OpenAIRequest{Model: "gpt-5"}, nil)
			require.NoError(t, err)

			require.Equal(t, []string{anthropicMessagesPath, openaiResponsesPath}, gotPaths)
		})
	}
}

func TestClientPromptCachingThinkingTruncatedJSONFireworksAndRetries(t *testing.T) {
	t.Run("ProviderForModel routes fireworks, gemini, openai, and anthropic", func(t *testing.T) {
		require.Equal(t, ProviderFireworks, ProviderForModel("accounts/fireworks/models/deepseek-v3"))
		require.Equal(t, ProviderFireworks, ProviderForModel("fireworks/llama-v3p3-70b"))
		require.Equal(t, ProviderGemini, ProviderForModel("gemini-2.5-pro"))
		require.Equal(t, ProviderGemini, ProviderForModel("google/gemini-2.5-flash"))
		require.Equal(t, ProviderOpenAI, ProviderForModel("gpt-5"))
		require.Equal(t, ProviderOpenAI, ProviderForModel("o3-mini"))
		require.Equal(t, ProviderAnthropic, ProviderForModel("claude-sonnet-4-5"))
	})

	t.Run("Anthropic prompt caching, cache tokens, thinking blocks, truncated JSON, and usage source", func(t *testing.T) {
		var capturedReq map[string]any
		var gotUsageSource string

		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path == tokenMintEndpointPath {
				w.Header().Set("Content-Type", "application/json")
				_ = json.NewEncoder(w).Encode(GatewayToken{
					Token:      "jwt-cache",
					ExpiresAt:  time.Now().Add(time.Hour),
					GatewayURL: "http://" + r.Host,
				})
				return
			}
			gotUsageSource = r.Header.Get(usageSourceHeader)
			require.NoError(t, json.NewDecoder(r.Body).Decode(&capturedReq))

			w.Header().Set("Content-Type", "text/event-stream")
			frames := []string{
				`event: message_start` + "\n" + `data: {"type":"message_start","message":{"id":"msg_cache","usage":{"input_tokens":100,"cache_creation_input_tokens":500,"cache_read_input_tokens":2000}}}` + "\n\n",
				`event: content_block_start` + "\n" + `data: {"type":"content_block_start","index":0,"content_block":{"type":"thinking","thinking":""}}` + "\n\n",
				`event: content_block_delta` + "\n" + `data: {"type":"content_block_delta","index":0,"delta":{"type":"thinking_delta","thinking":"step 1"}}` + "\n\n",
				`event: content_block_delta` + "\n" + `data: {"type":"content_block_delta","index":0,"delta":{"type":"signature_delta","signature":"sig-abc"}}` + "\n\n",
				`event: content_block_stop` + "\n" + `data: {"type":"content_block_stop","index":0}` + "\n\n",
				`event: content_block_start` + "\n" + `data: {"type":"content_block_start","index":1,"content_block":{"type":"redacted_thinking","data":"opaque-data"}}` + "\n\n",
				`event: content_block_stop` + "\n" + `data: {"type":"content_block_stop","index":1}` + "\n\n",
				`event: content_block_start` + "\n" + `data: {"type":"content_block_start","index":2,"content_block":{"type":"tool_use","id":"tool_bad","name":"read"}}` + "\n\n",
				`event: content_block_delta` + "\n" + `data: {"type":"content_block_delta","index":2,"delta":{"type":"input_json_delta","partial_json":"{\"file_path\":\"unterminated"}}` + "\n\n",
				`event: content_block_stop` + "\n" + `data: {"type":"content_block_stop","index":2}` + "\n\n",
				`event: message_delta` + "\n" + `data: {"type":"message_delta","delta":{"stop_reason":"tool_use"},"usage":{"output_tokens":33}}` + "\n\n",
				`event: message_stop` + "\n" + `data: {"type":"message_stop"}` + "\n\n",
			}
			_, _ = w.Write([]byte(strings.Join(frames, "")))
		}))
		defer srv.Close()

		mgr, err := NewTokenManager(TokenManagerConfig{
			BaseURL:    srv.URL,
			AuthToken:  func(context.Context) (string, error) { return "user-tok", nil },
			HTTPClient: srv.Client(),
		})
		require.NoError(t, err)
		client, err := NewClient(ClientConfig{Tokens: mgr, HTTPClient: srv.Client()})
		require.NoError(t, err)

		origMsgs := []AnthropicMessage{
			{Role: "user", Content: []AnthropicContentBlock{{Type: "text", Text: "first"}}},
			{Role: "assistant", Content: []AnthropicContentBlock{{Type: "text", Text: "reply"}}},
			{Role: "user", Content: []AnthropicContentBlock{{Type: "text", Text: "second"}}},
		}
		res, err := client.StreamAnthropic(t.Context(), AnthropicRequest{
			Model:    "claude-sonnet-4-5",
			System:   "You are helpful.",
			Messages: origMsgs,
			Tools: []ToolDefinition{
				{Name: "read", Description: "Read file"},
				{Name: "grep", Description: "Search files"},
			},
		}, nil)
		require.NoError(t, err)
		require.Equal(t, "cli_chat", gotUsageSource)

		// Verify caller slice was not mutated.
		require.Nil(t, origMsgs[0].Content[0].CacheControl)

		// Verify system block has ephemeral cache_control.
		sysBlocks, ok := capturedReq["system"].([]any)
		require.True(t, ok)
		require.Len(t, sysBlocks, 1)
		sysBlock := sysBlocks[0].(map[string]any)
		require.Equal(t, map[string]any{"type": "ephemeral"}, sysBlock["cache_control"])

		// Verify last tool definition has ephemeral cache_control (not first).
		tools := capturedReq["tools"].([]any)
		require.Len(t, tools, 2)
		require.Nil(t, tools[0].(map[string]any)["cache_control"])
		require.Equal(t, map[string]any{"type": "ephemeral"}, tools[1].(map[string]any)["cache_control"])

		// Verify second-to-last user turn block has ephemeral cache_control.
		msgs := capturedReq["messages"].([]any)
		firstUser := msgs[0].(map[string]any)["content"].([]any)[0].(map[string]any)
		require.Equal(t, map[string]any{"type": "ephemeral"}, firstUser["cache_control"])
		lastUser := msgs[2].(map[string]any)["content"].([]any)[0].(map[string]any)
		require.Nil(t, lastUser["cache_control"])

		// Verify cache token tracking.
		require.Equal(t, Usage{
			InputTokens:              100,
			OutputTokens:             33,
			CacheCreationInputTokens: 500,
			CacheReadInputTokens:     2000,
		}, res.Usage)

		// Verify thinking and redacted_thinking blocks.
		require.Len(t, res.ThinkingBlocks, 2)
		require.Equal(t, ThinkingBlock{Type: "thinking", Thinking: "step 1", Signature: "sig-abc"}, res.ThinkingBlocks[0])
		require.Equal(t, ThinkingBlock{Type: "redacted_thinking", Data: "opaque-data"}, res.ThinkingBlocks[1])

		// Verify truncated tool JSON yields InputError and safe empty JSON object.
		require.Len(t, res.ToolCalls, 1)
		require.Equal(t, "tool_bad", res.ToolCalls[0].ID)
		require.NotEmpty(t, res.ToolCalls[0].InputError)
		require.True(t, json.Valid(res.ToolCalls[0].Input))
	})

	t.Run("Fireworks routes to /ai/v1/fireworks/v1/messages", func(t *testing.T) {
		var gotPath string
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path == tokenMintEndpointPath {
				w.Header().Set("Content-Type", "application/json")
				_ = json.NewEncoder(w).Encode(GatewayToken{
					Token:      "jwt-fw",
					ExpiresAt:  time.Now().Add(time.Hour),
					GatewayURL: "http://" + r.Host,
				})
				return
			}
			gotPath = r.URL.Path
			w.Header().Set("Content-Type", "text/event-stream")
			_, _ = w.Write([]byte("event: content_block_delta\ndata: {\"type\":\"content_block_delta\",\"index\":0,\"delta\":{\"type\":\"text_delta\",\"text\":\"fw ok\"}}\n\nevent: message_stop\ndata: {\"type\":\"message_stop\"}\n\n"))
		}))
		defer srv.Close()

		mgr, err := NewTokenManager(TokenManagerConfig{
			BaseURL:    srv.URL,
			AuthToken:  func(context.Context) (string, error) { return "user-tok", nil },
			HTTPClient: srv.Client(),
		})
		require.NoError(t, err)
		client, err := NewClient(ClientConfig{Tokens: mgr, HTTPClient: srv.Client()})
		require.NoError(t, err)

		res, err := client.StreamAnthropic(t.Context(), AnthropicRequest{Model: "accounts/fireworks/models/deepseek-v3"}, nil)
		require.NoError(t, err)
		require.Equal(t, fireworksMessagesPath, gotPath)
		require.Equal(t, "fw ok", res.Text)
	})

	t.Run("transient 429/503/529 retries with Retry-After and stops at max retries", func(t *testing.T) {
		var attempts atomic.Int32
		var slept []time.Duration

		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path == tokenMintEndpointPath {
				w.Header().Set("Content-Type", "application/json")
				_ = json.NewEncoder(w).Encode(GatewayToken{
					Token:      "jwt-retry",
					ExpiresAt:  time.Now().Add(time.Hour),
					GatewayURL: "http://" + r.Host,
				})
				return
			}
			switch attempts.Add(1) {
			case 1:
				w.Header().Set("Retry-After", "2")
				w.WriteHeader(http.StatusTooManyRequests)
				_, _ = w.Write([]byte(`{"message":"slow down"}`))
			case 2:
				w.WriteHeader(http.StatusServiceUnavailable)
				_, _ = w.Write([]byte(`{"message":"upstream busy"}`))
			case 3:
				w.WriteHeader(529)
				_, _ = w.Write([]byte(`{"message":"overloaded"}`))
			default:
				w.Header().Set("Content-Type", "text/event-stream")
				_, _ = w.Write([]byte("event: content_block_delta\ndata: {\"type\":\"content_block_delta\",\"index\":0,\"delta\":{\"type\":\"text_delta\",\"text\":\"recovered\"}}\n\nevent: message_stop\ndata: {\"type\":\"message_stop\"}\n\n"))
			}
		}))
		defer srv.Close()

		mgr, err := NewTokenManager(TokenManagerConfig{
			BaseURL:    srv.URL,
			AuthToken:  func(context.Context) (string, error) { return "user-tok", nil },
			HTTPClient: srv.Client(),
		})
		require.NoError(t, err)
		client, err := NewClient(ClientConfig{
			Tokens:         mgr,
			HTTPClient:     srv.Client(),
			RetryBaseDelay: 100 * time.Millisecond,
			sleep: func(_ context.Context, d time.Duration) error {
				slept = append(slept, d)
				return nil
			},
		})
		require.NoError(t, err)

		res, err := client.StreamAnthropic(t.Context(), AnthropicRequest{Model: "claude-sonnet-4-5"}, nil)
		require.NoError(t, err)
		require.Equal(t, "recovered", res.Text)
		require.Equal(t, int32(4), attempts.Load())
		require.Equal(t, []time.Duration{2 * time.Second, 200 * time.Millisecond, 400 * time.Millisecond}, slept)
	})
}

func TestClientSendsModelCallsToTheModelRelayWithoutACredential(t *testing.T) {
	anthropicReply := "event: message_stop\ndata: {\"type\":\"message_stop\"}\n\n"
	openaiReply := "event: response.completed\ndata: {\"type\":\"response.completed\",\"response\":{\"id\":\"resp_1\",\"status\":\"completed\"}}\n\n"
	for _, tt := range []struct {
		name      string
		relays    []Provider
		stream    func(*Client) error
		wantPath  string
		wantCalls int32
		wantErr   error
	}{
		{
			name:   "claude goes to the anthropic relay",
			relays: []Provider{ProviderAnthropic, ProviderFireworks},
			stream: func(c *Client) error {
				_, err := c.StreamAnthropic(t.Context(), AnthropicRequest{Model: "claude-sonnet-4-5"}, nil)
				return err
			},
			wantPath:  "/anthropic/v1/messages",
			wantCalls: 1,
		},
		{
			name:   "glm goes to the fireworks relay",
			relays: []Provider{ProviderAnthropic, ProviderFireworks},
			stream: func(c *Client) error {
				_, err := c.StreamAnthropic(t.Context(), AnthropicRequest{Model: "accounts/fireworks/models/glm-5p3-flash"}, nil)
				return err
			},
			wantPath:  "/fireworks/v1/messages",
			wantCalls: 1,
		},
		{
			name:   "openai goes to the openai relay",
			relays: []Provider{ProviderOpenAI},
			stream: func(c *Client) error {
				_, err := c.StreamOpenAI(t.Context(), OpenAIRequest{Model: "gpt-5"}, nil)
				return err
			},
			wantPath:  "/openai/v1/responses",
			wantCalls: 1,
		},
		{
			name:   "a provider with no relay is refused before any call",
			relays: []Provider{ProviderAnthropic},
			stream: func(c *Client) error {
				_, err := c.StreamOpenAI(t.Context(), OpenAIRequest{Model: "gpt-5"}, nil)
				return err
			},
			wantErr: ErrInvalidProvider,
		},
		{
			name:   "a refused call is not retried with a new token",
			relays: []Provider{ProviderAnthropic},
			stream: func(c *Client) error {
				_, err := c.StreamAnthropic(t.Context(), AnthropicRequest{Model: "claude-unauthorized"}, nil)
				return err
			},
			wantPath:  "/anthropic/v1/messages",
			wantCalls: 1,
			wantErr:   ErrUnauthorized,
		},
	} {
		t.Run(tt.name, func(t *testing.T) {
			var calls atomic.Int32
			var gotPath, gotAuth, gotKey string
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				calls.Add(1)
				gotPath, gotAuth, gotKey = r.URL.Path, r.Header.Get("Authorization"), r.Header.Get("X-Api-Key")
				body := map[string]any{}
				_ = json.NewDecoder(r.Body).Decode(&body)
				w.Header().Set("Content-Type", "text/event-stream")
				switch {
				case body["model"] == "claude-unauthorized":
					w.WriteHeader(http.StatusUnauthorized)
				case strings.HasPrefix(r.URL.Path, "/openai/"):
					_, _ = w.Write([]byte(openaiReply))
				default:
					_, _ = w.Write([]byte(anthropicReply))
				}
			}))
			defer srv.Close()

			urls := map[Provider]string{}
			for _, p := range tt.relays {
				urls[p] = srv.URL + "/" + string(p)
			}
			client, err := NewClient(ClientConfig{ModelURLs: urls, HTTPClient: srv.Client()})
			require.NoError(t, err)

			require.ErrorIs(t, tt.stream(client), tt.wantErr)
			require.Equal(t, tt.wantCalls, calls.Load())
			require.Equal(t, tt.wantPath, gotPath)
			require.Empty(t, gotAuth)
			require.Empty(t, gotKey)
		})
	}
}
