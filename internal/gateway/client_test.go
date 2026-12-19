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
			w.Header().Set("X-Nullify-User-Daily-Remaining-Usd", "1.25")
			w.Header().Set("X-Nullify-User-Monthly-Remaining-Usd", "18.50")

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
	require.Equal(t, "1.25", res.Budget.DailyRemainingUSD)
	require.Equal(t, "18.50", res.Budget.MonthlyRemainingUSD)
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
				w.Header().Set("X-Nullify-User-Daily-Remaining-Usd", "0.00")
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
