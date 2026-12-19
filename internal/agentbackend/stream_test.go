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
		if strings.Contains(prompt, "budget-402") {
			fmt.Println(`{"type":"turn.failed","status_code":402,"error":{"message":"AI budget limit reached (HTTP 402)"}}`)
			os.Exit(1)
		}
		if strings.Contains(args, "resume\n--json") && strings.Contains(args, "thr-1") {
			fmt.Println(`{"type":"thread.started","thread_id":"thr-1"}`)
			fmt.Println(`{"type":"item.delta","delta":"Codex resumed ok."}`)
			fmt.Println(`{"type":"item.completed","item":{"type":"agent_message","text":"Codex resumed ok."}}`)
			fmt.Println(`{"type":"turn.completed"}`)
			os.Exit(0)
		}
		if os.Getenv("OPENAI_BASE_URL") != "" && os.Getenv("OPENAI_API_KEY") == "" {
			os.Exit(95)
		}
		fmt.Println(`{"type":"thread.started","thread_id":"thr-1"}`)
		fmt.Println(`{"type":"item.started","item":{"id":"mc-1","type":"mcp_tool_call","tool":"nullify_search_findings"}}`)
		fmt.Println(`{"type":"item.completed","item":{"id":"mc-1","type":"mcp_tool_call","tool":"nullify_search_findings","status":"completed"}}`)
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
		viaGateway bool
		wantAnswer string
	}{
		{"claude-code coding + via-gateway", "claude-code", true, true, "Hello from claude"},
		{"codex coding + via-gateway + resume", "codex", true, true, "Part 1 Part 2"},
		{"codex defensive + via-gateway", "codex", false, true, "Part 1 Part 2"},
		{"cursor-agent coding fallback binary agent", "cursor-agent", true, false, "Cursor stream"},
		{"antigravity coding fallback binary agy", "antigravity", true, false, "Antigravity live"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			var gwProxy *gateway.Proxy
			if tt.viaGateway {
				gwProxy = proxy
			}
			s := NewSession(Config{
				Name:         tt.backend,
				Handler:      http.NotFoundHandler(),
				ViaGateway:   tt.viaGateway,
				GatewayProxy: gwProxy,
				CodingMode:   tt.codingMode,
				WorkDir:      workDir,
			})
			t.Cleanup(s.Close)
			<-s.Events() // Connected

			require.NoError(t, s.SendMessage(t.Context(), chat.Message{RequestID: "req-1", Text: "stream-fixture hello"}))

			var inProgress []string
			var sawToolStart, sawToolResult bool
			var final chat.ResponseFrame
			deadline := time.After(10 * time.Second)
			for {
				select {
				case ev := <-s.Events():
					fe, ok := ev.(chat.FrameEvent)
					if !ok {
						continue
					}
					switch f := fe.Frame.(type) {
					case chat.ToolStartFrame:
						sawToolStart = true
					case chat.ToolResultFrame:
						sawToolResult = true
					case chat.ResponseFrame:
						if f.Status == chat.StatusInProgress {
							inProgress = append(inProgress, f.Message)
						} else {
							final = f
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
			if tt.backend == "codex" {
				require.True(t, sawToolStart, "expected structured ToolStartFrame from codex")
				require.True(t, sawToolResult, "expected structured ToolResultFrame from codex")
			}

			// Verify claude-code and codex session continuity (resume) on turn 2 in coding mode.
			if (tt.backend == "claude-code" || tt.backend == "codex") && tt.codingMode {
				wantResume := "Resumed ok."
				if tt.backend == "codex" {
					wantResume = "Codex resumed ok."
				}
				require.NoError(t, s.SendMessage(t.Context(), chat.Message{RequestID: "req-2", Text: "stream-fixture follow-up"}))
				for {
					ev := <-s.Events()
					if fe, ok := ev.(chat.FrameEvent); ok {
						if rf, ok := fe.Frame.(chat.ResponseFrame); ok && rf.Status != chat.StatusInProgress {
							require.Equal(t, chat.StatusFinished, rf.Status)
							require.Equal(t, wantResume, rf.Message)
							break
						}
					}
				}
			}
		})
	}

	// Verify 402 budget-exceeded error surfaces cleanly for codex (not just claude-code).
	t.Run("codex 402 budget error surfaces ErrBudgetExceeded", func(t *testing.T) {
		_, err := Run(t.Context(), Config{
			Name:         "codex",
			Handler:      http.NotFoundHandler(),
			ViaGateway:   true,
			GatewayProxy: proxy,
		}, "stream-fixture budget-402")
		require.ErrorIs(t, err, gateway.ErrBudgetExceeded)
		require.ErrorContains(t, err, "HTTP 402")
	})

	// Verify defensive-mode and --via-gateway security fail-closed guards.
	t.Run("defensive mode and via-gateway fail closed for unsupported backends", func(t *testing.T) {
		for _, backend := range []string{"cursor-agent", "antigravity"} {
			_, err := Run(t.Context(), Config{
				Name:       backend,
				Handler:    http.NotFoundHandler(),
				CodingMode: false,
			}, "hello")
			require.Error(t, err)
			require.ErrorContains(t, err, "defensive read-only mode")

			_, err = Run(t.Context(), Config{
				Name:         backend,
				Handler:      http.NotFoundHandler(),
				CodingMode:   true,
				ViaGateway:   true,
				GatewayProxy: proxy,
			}, "hello")
			require.Error(t, err)
			require.ErrorContains(t, err, "cannot route requests through the Nullify AI Gateway")
		}

		// ViaGateway without a proxy fails closed.
		_, err := Run(t.Context(), Config{
			Name:       "claude-code",
			Handler:    http.NotFoundHandler(),
			ViaGateway: true,
		}, "hello")
		require.Error(t, err)
		require.ErrorContains(t, err, "no gateway proxy is configured")

		// gatewayEnvOverrides strips all direct provider keys.
		overrides := gatewayEnvOverrides(proxy, "claude-code")
		for _, k := range []string{"CURSOR_API_KEY", "ANTIGRAVITY_API_KEY", "GEMINI_API_KEY", "GOOGLE_API_KEY", "FIREWORKS_API_KEY"} {
			v, ok := overrides[k]
			require.True(t, ok, "expected %s in overrides", k)
			require.Empty(t, v)
		}
	})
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

func TestBackendSecurityGuardsCodexResumeStructuredToolsAnd402Parsing(t *testing.T) {
	t.Run("defensive mode and via-gateway fail closed for unsupported backends", func(t *testing.T) {
		for _, backend := range []string{"cursor-agent", "antigravity"} {
			err := validateBackendConfig(Config{Name: backend, CodingMode: false})
			require.Error(t, err)
			require.ErrorContains(t, err, "defensive read-only mode")

			err = validateBackendConfig(Config{Name: backend, CodingMode: true, ViaGateway: true})
			require.Error(t, err)
			require.ErrorContains(t, err, "cannot route requests through the Nullify AI Gateway")
		}

		err := validateBackendConfig(Config{Name: "claude-code", ViaGateway: true, GatewayProxy: nil})
		require.Error(t, err)
		require.ErrorContains(t, err, "no gateway proxy is configured")
	})

	t.Run("codex coding mode invocation includes resume subcommand when SessionID is set", func(t *testing.T) {
		b := &Bridge{URL: "http://127.0.0.1:9999/mcp", Token: "tok"}
		args, err := invocation(Config{Name: "codex", CodingMode: true, SessionID: "thr-42"}, b, t.TempDir())
		require.NoError(t, err)
		require.Contains(t, args, "resume")
		require.Contains(t, args, "thr-42")
		require.Contains(t, args, "--json")
		require.Equal(t, "-", args[len(args)-1])
	})

	t.Run("structured tool start and result events across all providers", func(t *testing.T) {
		// Claude-code
		var claudeTools []*ToolEvent
		cp := newStreamParser("claude-code", func(u StreamUpdate) {
			if u.Tool != nil {
				claudeTools = append(claudeTools, u.Tool)
			}
		})
		require.NoError(t, cp.FeedLine(`{"type":"stream_event","event":{"type":"content_block_start","content_block":{"type":"tool_use","id":"tu-1","name":"read"}}}`))
		require.NoError(t, cp.FeedLine(`{"type":"user","message":{"content":[{"type":"tool_result","tool_use_id":"tu-1","content":"ok","is_error":false}]}}`))
		require.Len(t, claudeTools, 2)
		require.Equal(t, "read", claudeTools[0].Name)
		require.False(t, claudeTools[0].Done)
		require.True(t, claudeTools[1].Done)
		require.True(t, claudeTools[1].Success)
		require.Equal(t, "read", claudeTools[1].Name)

		// Codex
		var codexTools []*ToolEvent
		xp := newStreamParser("codex", func(u StreamUpdate) {
			if u.Tool != nil {
				codexTools = append(codexTools, u.Tool)
			}
		})
		require.NoError(t, xp.FeedLine(`{"type":"item.started","item":{"id":"cmd-1","type":"command_execution","command":"go test ./..."}}`))
		require.NoError(t, xp.FeedLine(`{"type":"item.completed","item":{"id":"cmd-1","type":"command_execution","status":"completed","exit_code":0}}`))
		require.Len(t, codexTools, 2)
		require.Equal(t, "shell", codexTools[0].Name)
		require.True(t, codexTools[1].Done)
		require.True(t, codexTools[1].Success)

		// Cursor
		var curTools []*ToolEvent
		curp := newStreamParser("cursor-agent", func(u StreamUpdate) {
			if u.Tool != nil {
				curTools = append(curTools, u.Tool)
			}
		})
		require.NoError(t, curp.FeedLine(`{"type":"tool_call","tool_call":{"id":"tc-1","name":"grep"}}`))
		require.NoError(t, curp.FeedLine(`{"type":"tool_call","subtype":"completed","tool_call":{"id":"tc-1","name":"grep","success":true}}`))
		require.Len(t, curTools, 2)
		require.False(t, curTools[0].Done)
		require.True(t, curTools[1].Done)
		require.True(t, curTools[1].Success)

		// Antigravity
		var agyTools []*ToolEvent
		agyp := newStreamParser("antigravity", func(u StreamUpdate) {
			if u.Tool != nil {
				agyTools = append(agyTools, u.Tool)
			}
		})
		require.NoError(t, agyp.FeedLine(`{"type":"tool_call","tool_id":"ag-1","tool_name":"read_file"}`))
		require.NoError(t, agyp.FeedLine(`{"type":"tool_result","tool_id":"ag-1","tool_name":"read_file","is_error":true}`))
		require.Len(t, agyTools, 2)
		require.False(t, agyTools[0].Done)
		require.True(t, agyTools[1].Done)
		require.False(t, agyTools[1].Success)
	})

	t.Run("402 budget errors parsed across all providers", func(t *testing.T) {
		for _, tc := range []struct {
			name string
			line string
		}{
			{"claude-code", `{"type":"result","is_error":true,"api_error_status":402,"result":"budget exceeded"}`},
			{"codex", `{"type":"turn.failed","error":{"status_code":402,"message":"AI budget limit reached"}}`},
			{"cursor-agent", `{"type":"error","status_code":402,"error":"payment required"}`},
			{"antigravity", `{"type":"error","message":"HTTP 402 Payment Required: budget exceeded"}`},
		} {
			p := newStreamParser(tc.name, nil)
			_ = p.FeedLine(tc.line)
			require.Equal(t, http.StatusPaymentRequired, p.APIErrorStatus(), tc.name)
			err := formatProviderAPIError(tc.name, p.APIErrorStatus())
			require.ErrorIs(t, err, gateway.ErrBudgetExceeded, tc.name)
		}
	})
}
