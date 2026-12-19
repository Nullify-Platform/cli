package agentbackend

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/nullify-platform/cli/internal/chat"
	"github.com/nullify-platform/cli/internal/gateway"
)

func streamProviderFixture(name, prompt string) {
	if prompt == "" {
		_, _ = io.ReadAll(os.Stdin)
	}
	args := strings.Join(os.Args[1:], "\n")

	if os.Getenv("NULLIFY_TOKEN") != "" {
		os.Exit(97)
	}

	switch name {
	case "claude":
		if strings.Contains(args, "--resume\nsess-claude-1") {
			fmt.Println(`{"type":"stream_event","event":{"type":"content_block_delta","delta":{"type":"text_delta","text":"Resumed "}}}`)
			fmt.Println(`{"type":"stream_event","event":{"type":"content_block_delta","delta":{"type":"text_delta","text":"ok."}}}`)
			fmt.Println(`{"type":"result","result":"Resumed ok.","session_id":"sess-claude-1"}`)
			os.Exit(0)
		}
		if os.Getenv("ANTHROPIC_BASE_URL") != "" {
			if os.Getenv("ANTHROPIC_API_KEY") != "" || os.Getenv("ANTHROPIC_AUTH_TOKEN") == "" {
				os.Exit(96)
			}
		}
		fmt.Println(`{"type":"system","session_id":"sess-claude-1"}`)
		fmt.Println(`{"type":"stream_event","event":{"type":"content_block_start","content_block":{"type":"tool_use","name":"nullify_get_finding"}}}`)
		fmt.Println(`{"type":"stream_event","event":{"type":"content_block_delta","delta":{"type":"text_delta","text":"Hello "}}}`)
		fmt.Println(`{"type":"stream_event","event":{"type":"content_block_delta","delta":{"type":"text_delta","text":"from claude"}}}`)
		fmt.Println(`{"type":"result","result":"Hello from claude","session_id":"sess-claude-1"}`)

	case "codex":
		if os.Getenv("OPENAI_BASE_URL") != "" && os.Getenv("OPENAI_API_KEY") == "" {
			os.Exit(95)
		}
		fmt.Println(`{"type":"thread.started","thread_id":"thr-1"}`)
		fmt.Println(`{"type":"item.started","item":{"type":"mcp_tool_call","tool":"nullify_search_findings"}}`)
		fmt.Println(`{"type":"item.delta","delta":"Part 1 "}`)
		fmt.Println(`{"type":"item.delta","delta":"Part 2"}`)
		fmt.Println(`{"type":"item.completed","item":{"type":"agent_message","text":"Part 1 Part 2"}}`)
		fmt.Println(`{"type":"turn.completed"}`)

	case "cursor-agent", "agent":
		if !strings.Contains(args, "--print") || !strings.Contains(args, "stream-json") {
			os.Exit(94)
		}
		fmt.Println(`{"type":"system","session_id":"cur-1"}`)
		fmt.Println(`{"type":"tool_call","tool_call":{"name":"nullify_search_findings"}}`)
		fmt.Println(`{"type":"text_delta","delta":"Cursor "}`)
		fmt.Println(`{"type":"text_delta","delta":"stream"}`)
		fmt.Println(`{"type":"result","result":"Cursor stream","session_id":"cur-1"}`)

	case "antigravity", "agy":
		if !strings.Contains(args, "--print") || !strings.Contains(args, "stream-json") {
			os.Exit(93)
		}
		fmt.Println(`{"type":"system","session_id":"agy-1"}`)
		fmt.Println(`{"type":"status","status":"Inspecting repo"}`)
		fmt.Println(`{"type":"delta","text":"Antigravity "}`)
		fmt.Println(`{"type":"delta","text":"live"}`)
		fmt.Println(`{"type":"result","result":"Antigravity live","session_id":"agy-1"}`)
	}
	os.Exit(0)
}

func TestStreamParsersAllProviders(t *testing.T) {
	t.Run("claude-code stream-json deltas and session_id", func(t *testing.T) {
		var updates []StreamUpdate
		p := newStreamParser("claude-code", func(u StreamUpdate) { updates = append(updates, u) })
		lines := []string{
			`{"type":"system","session_id":"s-1"}`,
			`{"type":"stream_event","event":{"type":"content_block_start","content_block":{"type":"tool_use","name":"read"}}}`,
			`{"type":"stream_event","event":{"type":"content_block_delta","delta":{"type":"text_delta","text":"Alpha "}}}`,
			`{"type":"stream_event","event":{"type":"content_block_delta","delta":{"type":"text_delta","text":"Beta"}}}`,
			`{"type":"assistant","message":{"content":[{"type":"text","text":"Alpha Beta"}]}}`,
			`{"type":"result","result":"Alpha Beta","session_id":"s-1"}`,
		}
		for _, line := range lines {
			require.NoError(t, p.FeedLine(line))
		}
		res, err := p.Finalize()
		require.NoError(t, err)
		require.Equal(t, "Alpha Beta", res.Answer)
		require.Equal(t, "s-1", res.SessionID)

		var fullTexts []string
		for _, u := range updates {
			if u.FullText != "" {
				fullTexts = append(fullTexts, u.FullText)
			}
		}
		require.Equal(t, []string{"Alpha ", "Alpha Beta"}, fullTexts)
	})

	t.Run("codex stream deltas", func(t *testing.T) {
		var updates []StreamUpdate
		p := newStreamParser("codex", func(u StreamUpdate) { updates = append(updates, u) })
		lines := []string{
			`{"type":"thread.started","thread_id":"t-1"}`,
			`{"type":"item.delta","delta":"One "}`,
			`{"type":"item.delta","delta":"Two"}`,
			`{"type":"item.completed","item":{"type":"agent_message","text":"One Two"}}`,
			`{"type":"turn.completed"}`,
		}
		for _, line := range lines {
			require.NoError(t, p.FeedLine(line))
		}
		res, err := p.Finalize()
		require.NoError(t, err)
		require.Equal(t, "One Two", res.Answer)
		require.Equal(t, "t-1", res.SessionID)
		require.NotEmpty(t, updates)
	})

	t.Run("cursor-agent stream-json", func(t *testing.T) {
		var deltas []string
		p := newStreamParser("cursor-agent", func(u StreamUpdate) {
			if u.TextDelta != "" {
				deltas = append(deltas, u.TextDelta)
			}
		})
		for _, line := range []string{
			`{"type":"system","session_id":"c-1"}`,
			`{"type":"text_delta","delta":"Fix "}`,
			`{"type":"text_delta","delta":"applied"}`,
			`{"type":"result","result":"Fix applied","session_id":"c-1"}`,
		} {
			require.NoError(t, p.FeedLine(line))
		}
		res, err := p.Finalize()
		require.NoError(t, err)
		require.Equal(t, "Fix applied", res.Answer)
		require.Equal(t, "c-1", res.SessionID)
		require.Equal(t, []string{"Fix ", "applied"}, deltas)
	})

	t.Run("antigravity jsonl and plain text fallback", func(t *testing.T) {
		p := newStreamParser("antigravity", nil)
		require.NoError(t, p.FeedLine("plain line 1"))
		require.NoError(t, p.FeedLine("plain line 2"))
		res, err := p.Finalize()
		require.NoError(t, err)
		require.Equal(t, "plain line 1\nplain line 2", res.Answer)

		p2 := newStreamParser("antigravity", nil)
		require.NoError(t, p2.FeedLine(`{"type":"delta","text":"JSON "}`))
		require.NoError(t, p2.FeedLine(`{"type":"delta","text":"mode"}`))
		require.NoError(t, p2.FeedLine(`{"type":"result","result":"JSON mode","conversation_id":"conv-9"}`))
		res2, err := p2.Finalize()
		require.NoError(t, err)
		require.Equal(t, "JSON mode", res2.Answer)
		require.Equal(t, "conv-9", res2.SessionID)
	})
}

func TestLiveStreamingSessionAndViaGatewayAndCodingMode(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("executable symlink fixture uses Unix command names")
	}

	binDir := t.TempDir()
	executable, err := os.Executable()
	require.NoError(t, err)
	for _, bin := range []string{"claude", "codex", "agent", "agy"} {
		require.NoError(t, os.Symlink(executable, filepath.Join(binDir, bin)))
	}
	t.Setenv("PATH", binDir)
	t.Setenv("HOME", t.TempDir())
	t.Setenv("NULLIFY_TOKEN", "must-never-leak")
	t.Setenv("ANTHROPIC_API_KEY", "ambient-should-be-cleared-by-proxy")
	t.Setenv("OPENAI_API_KEY", "ambient-openai")

	// Start a mock upstream + real loopback gateway.Proxy.
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(gateway.GatewayToken{
			Token:      "jwt-1",
			ExpiresAt:  time.Now().Add(time.Hour),
			GatewayURL: "http://" + r.Host,
		})
	}))
	defer upstream.Close()
	mgr, err := gateway.NewTokenManager(gateway.TokenManagerConfig{
		BaseURL:    upstream.URL,
		AuthToken:  func(context.Context) (string, error) { return "user-tok", nil },
		HTTPClient: upstream.Client(),
	})
	require.NoError(t, err)
	proxy, err := gateway.StartProxy(t.Context(), gateway.ProxyConfig{Tokens: mgr})
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, proxy.Close()) })

	workDir := t.TempDir()

	for _, tt := range []struct {
		name       string
		backend    string
		codingMode bool
		wantAnswer string
	}{
		{"claude-code coding + via-gateway", "claude-code", true, "Hello from claude"},
		{"codex streaming + via-gateway", "codex", false, "Part 1 Part 2"},
		{"cursor-agent fallback binary agent", "cursor-agent", false, "Cursor stream"},
		{"antigravity fallback binary agy", "antigravity", false, "Antigravity live"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			s := NewSession(Config{
				Name:         tt.backend,
				Handler:      http.NotFoundHandler(),
				ViaGateway:   true,
				GatewayProxy: proxy,
				CodingMode:   tt.codingMode,
				WorkDir:      workDir,
			})
			t.Cleanup(s.Close)
			<-s.Events() // Connected

			require.NoError(t, s.SendMessage(t.Context(), chat.Message{RequestID: "req-1", Text: "stream-fixture hello"}))

			var inProgress []string
			var final chat.ResponseFrame
			deadline := time.After(10 * time.Second)
			for {
				select {
				case ev := <-s.Events():
					fe, ok := ev.(chat.FrameEvent)
					if !ok {
						continue
					}
					if rf, ok := fe.Frame.(chat.ResponseFrame); ok {
						if rf.Status == chat.StatusInProgress {
							inProgress = append(inProgress, rf.Message)
						} else {
							final = rf
							goto finished
						}
					}
				case <-deadline:
					t.Fatal("timed out waiting for streaming provider turn")
				}
			}
		finished:
			require.Equal(t, chat.StatusFinished, final.Status)
			require.Equal(t, tt.wantAnswer, final.Message)
			require.GreaterOrEqual(t, len(inProgress), 2, "expected live streaming InProgress response frames")

			// Verify claude-code session continuity (--resume) on turn 2 in coding mode.
			if tt.backend == "claude-code" && tt.codingMode {
				require.NoError(t, s.SendMessage(t.Context(), chat.Message{RequestID: "req-2", Text: "stream-fixture follow-up"}))
				for {
					ev := <-s.Events()
					if fe, ok := ev.(chat.FrameEvent); ok {
						if rf, ok := fe.Frame.(chat.ResponseFrame); ok && rf.Status != chat.StatusInProgress {
							require.Equal(t, chat.StatusFinished, rf.Status)
							require.Equal(t, "Resumed ok.", rf.Message)
							break
						}
					}
				}
			}
		})
	}
}

func TestStartBridgeWithExpandedToolProvider(t *testing.T) {
	called := false
	provider := NewStaticToolProvider(
		http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			called = true
			w.WriteHeader(http.StatusOK)
		}),
		[]string{"tool_a", "tool_b", "tool_c", "tool_d", "tool_e", "tool_f", "tool_g"},
	)

	bridge, err := StartBridgeWithProvider(t.Context(), provider)
	require.NoError(t, err)
	t.Cleanup(bridge.Close)

	require.Len(t, bridge.Tools, 7)

	// Origin header rejected even with valid bearer token.
	req, err := http.NewRequestWithContext(t.Context(), http.MethodPost, bridge.URL, strings.NewReader(`{}`))
	require.NoError(t, err)
	req.Header.Set("Authorization", "Bearer "+bridge.Token)
	req.Header.Set("Origin", "https://attacker.example")
	resp, err := http.DefaultClient.Do(req)
	require.NoError(t, err)
	require.NoError(t, resp.Body.Close())
	require.Equal(t, http.StatusForbidden, resp.StatusCode)
	require.False(t, called)

	// Valid loopback request succeeds.
	req, err = http.NewRequestWithContext(t.Context(), http.MethodPost, bridge.URL, strings.NewReader(`{}`))
	require.NoError(t, err)
	req.Header.Set("Authorization", "Bearer "+bridge.Token)
	resp, err = http.DefaultClient.Do(req)
	require.NoError(t, err)
	require.NoError(t, resp.Body.Close())
	require.Equal(t, http.StatusOK, resp.StatusCode)
	require.True(t, called)
}
