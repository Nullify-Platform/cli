package gateway

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/mark3labs/mcp-go/mcp"
	"github.com/mark3labs/mcp-go/server"
	"github.com/stretchr/testify/require"

	"github.com/nullify-platform/cli/internal/chat"
	"github.com/nullify-platform/cli/internal/localtools"
)

type stubLocalRunner struct {
	needApproval bool
	calls        int
}

func (r *stubLocalRunner) BeginTurn(string) {}

func (r *stubLocalRunner) Handle(ctx context.Context, call localtools.Call, asker localtools.Asker, _ func(string)) localtools.Result {
	r.calls++
	if r.needApproval && asker != nil {
		ans, err := asker.Ask(ctx, localtools.Prompt{
			Preview: localtools.Preview{
				Title:   "Run tool",
				Subject: call.Name,
				Label:   call.Name + "()",
			},
		})
		if err != nil || !ans.Allow {
			return localtools.Result{Output: "denied by user", Outcome: localtools.OutcomeDenied, Summary: "Denied"}
		}
	}
	return localtools.Result{Output: "local-file-contents", Outcome: localtools.OutcomeOK, Summary: "Read file", Ran: true}
}

func TestSessionStreamsDeltasRunsInProcessToolsAndApprovals(t *testing.T) {
	var step atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == tokenMintEndpointPath {
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(GatewayToken{
				Token:      "jwt-session",
				ExpiresAt:  time.Now().Add(time.Hour),
				GatewayURL: "http://" + r.Host,
			})
			return
		}
		require.Equal(t, anthropicMessagesPath, r.URL.Path)
		w.Header().Set("Content-Type", "text/event-stream")
		w.Header().Set("X-Nullify-Gateway-Metered", "true")
		w.Header().Set("X-Nullify-User-Budget-Warning", "true")
		w.Header().Set("X-Nullify-User-Daily-Remaining-Credits", "2.5")

		switch step.Add(1) {
		case 1:
			// Emit text delta + both a local tool call and a platform MCP tool call.
			_, _ = w.Write([]byte(strings.Join([]string{
				`event: content_block_delta` + "\n" + `data: {"type":"content_block_delta","index":0,"delta":{"type":"text_delta","text":"Investigating..."}}` + "\n\n",
				`event: content_block_start` + "\n" + `data: {"type":"content_block_start","index":1,"content_block":{"type":"tool_use","id":"local_1","name":"read"}}` + "\n\n",
				`event: content_block_delta` + "\n" + `data: {"type":"content_block_delta","index":1,"delta":{"type":"input_json_delta","partial_json":"{\"path\":\"app.go\"}"}}` + "\n\n",
				`event: content_block_stop` + "\n" + `data: {"type":"content_block_stop","index":1}` + "\n\n",
				`event: content_block_start` + "\n" + `data: {"type":"content_block_start","index":2,"content_block":{"type":"tool_use","id":"plat_1","name":"nullify_get_finding"}}` + "\n\n",
				`event: content_block_delta` + "\n" + `data: {"type":"content_block_delta","index":2,"delta":{"type":"input_json_delta","partial_json":"{\"id\":\"f-1\"}"}}` + "\n\n",
				`event: content_block_stop` + "\n" + `data: {"type":"content_block_stop","index":2}` + "\n\n",
				`event: message_delta` + "\n" + `data: {"type":"message_delta","delta":{"stop_reason":"tool_use"}}` + "\n\n",
				`event: message_stop` + "\n" + `data: {"type":"message_stop"}` + "\n\n",
			}, "")))
		default:
			var reqBody struct {
				Messages []AnthropicMessage `json:"messages"`
			}
			require.NoError(t, json.NewDecoder(r.Body).Decode(&reqBody))
			last := reqBody.Messages[len(reqBody.Messages)-1]
			require.Equal(t, "user", last.Role)
			require.Len(t, last.Content, 2)
			require.Equal(t, "local-file-contents", last.Content[0].Content)
			require.Equal(t, "finding-f-1-details", last.Content[1].Content)

			_, _ = w.Write([]byte(strings.Join([]string{
				`event: content_block_delta` + "\n" + `data: {"type":"content_block_delta","index":0,"delta":{"type":"text_delta","text":"All "}}` + "\n\n",
				`event: content_block_delta` + "\n" + `data: {"type":"content_block_delta","index":0,"delta":{"type":"text_delta","text":"fixed."}}` + "\n\n",
				`event: message_stop` + "\n" + `data: {"type":"message_stop"}` + "\n\n",
			}, "")))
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

	mcpSrv := server.NewMCPServer("test-nullify", "1")
	mcpSrv.AddTool(mcp.NewTool("nullify_get_finding", mcp.WithDescription("Get a finding")), func(_ context.Context, req mcp.CallToolRequest) (*mcp.CallToolResult, error) {
		id, _ := req.GetArguments()["id"].(string)
		return mcp.NewToolResultText(fmt.Sprintf("finding-%s-details", id)), nil
	})
	platExec, err := NewMCPPlatformExecutor(t.Context(), mcpSrv)
	require.NoError(t, err)

	localRunner := &stubLocalRunner{needApproval: true}
	sess, err := NewSession(SessionConfig{
		Client:        client,
		Model:         "claude-sonnet-4-5",
		LocalRunner:   localRunner,
		LocalTools:    []localtools.Definition{{Name: "read", Description: "Read file", InputSchema: json.RawMessage(`{"type":"object"}`)}},
		PlatformTools: platExec,
	})
	require.NoError(t, err)
	t.Cleanup(sess.Close)

	// Drain initial Connected event.
	ev := <-sess.Events()
	require.IsType(t, chat.Connected{}, ev)

	require.NoError(t, sess.SendMessage(t.Context(), chat.Message{
		RequestID: "req-1",
		Text:      "Inspect app.go and finding f-1",
	}))

	var (
		inProgressMsgs []string
		budgetNotice   string
		toolStarts     int
		toolResults    int
		approvedAction string
		finalFrame     chat.ResponseFrame
	)

	deadline := time.After(5 * time.Second)
	for {
		select {
		case raw := <-sess.Events():
			fe, ok := raw.(chat.FrameEvent)
			if !ok {
				continue
			}
			switch f := fe.Frame.(type) {
			case chat.StatusMessageFrame:
				if strings.Contains(f.Message, "budget warning") {
					budgetNotice = f.Message
				}
			case chat.PendingActionFrame:
				approvedAction = f.ActionID
				require.NoError(t, sess.Approve(t.Context(), f.ActionID))
			case chat.ToolStartFrame:
				toolStarts++
			case chat.ToolResultFrame:
				toolResults++
			case chat.ResponseFrame:
				if f.Status == chat.StatusInProgress {
					inProgressMsgs = append(inProgressMsgs, f.Message)
				} else {
					finalFrame = f
					goto done
				}
			}
		case <-deadline:
			t.Fatal("timed out waiting for gateway session turn")
		}
	}

done:
	require.Equal(t, chat.StatusFinished, finalFrame.Status)
	require.Contains(t, finalFrame.Message, "Investigating...")
	require.Contains(t, finalFrame.Message, "All fixed.")
	require.GreaterOrEqual(t, len(inProgressMsgs), 3, "must stream live in-progress deltas")
	require.Contains(t, budgetNotice, "daily credits remaining: 2.5")
	require.Equal(t, 2, toolStarts)
	require.Equal(t, 2, toolResults)
	require.NotEmpty(t, approvedAction)
	require.Equal(t, 1, localRunner.calls)

	turns, bytesUsed, limit := sess.ContextUsage()
	require.Equal(t, 1, turns)
	require.Greater(t, bytesUsed, 0)
	require.Equal(t, defaultContextLimitByte, limit)

	require.NoError(t, sess.ClearContext())
	turns, bytesUsed, _ = sess.ContextUsage()
	require.Zero(t, turns)
	require.Zero(t, bytesUsed)

	// Switch model to OpenAI and verify model state updates.
	sess.SetModel("gpt-5")
	require.Equal(t, "gpt-5", sess.Model())
}

func TestSessionHardBudgetErrorAndCancel(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == tokenMintEndpointPath {
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(GatewayToken{
				Token:      "jwt-budget",
				ExpiresAt:  time.Now().Add(time.Hour),
				GatewayURL: "http://" + r.Host,
			})
			return
		}
		w.Header().Set("X-Nullify-User-Daily-Remaining-Credits", "0")
		w.WriteHeader(http.StatusPaymentRequired)
		_, _ = w.Write([]byte(`{"message":"daily budget exceeded","resetAt":"2026-12-20T00:00:00Z"}`))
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

	sess, err := NewSession(SessionConfig{Client: client, Model: "claude-sonnet-4-5"})
	require.NoError(t, err)
	t.Cleanup(sess.Close)
	<-sess.Events()

	require.NoError(t, sess.SendMessage(t.Context(), chat.Message{RequestID: "r-budget", Text: "hello"}))
	ev := (<-sess.Events()).(chat.FrameEvent).Frame.(chat.ResponseFrame)
	require.Equal(t, chat.StatusErrored, ev.Status)
	require.Contains(t, ev.Message, "daily budget exceeded")
	require.Contains(t, ev.Message, "2026-12-20T00:00:00Z")
}

type funcAsker func(ctx context.Context, p localtools.Prompt) (localtools.Answer, error)

func (f funcAsker) Ask(ctx context.Context, p localtools.Prompt) (localtools.Answer, error) {
	return f(ctx, p)
}

func TestSessionPlatformToolApprovalGateAndAnnotations(t *testing.T) {
	var readCalls, writeCalls, unannotatedCalls atomic.Int32
	var step atomic.Int32
	var lastToolResults []AnthropicContentBlock

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == tokenMintEndpointPath {
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(GatewayToken{
				Token:      "jwt-gate",
				ExpiresAt:  time.Now().Add(time.Hour),
				GatewayURL: "http://" + r.Host,
			})
			return
		}
		w.Header().Set("Content-Type", "text/event-stream")
		switch step.Add(1) {
		case 1:
			_, _ = w.Write([]byte(strings.Join([]string{
				`event: content_block_start` + "\n" + `data: {"type":"content_block_start","index":0,"content_block":{"type":"tool_use","id":"c_ro","name":"ro_tool"}}` + "\n\n",
				`event: content_block_stop` + "\n" + `data: {"type":"content_block_stop","index":0}` + "\n\n",
				`event: content_block_start` + "\n" + `data: {"type":"content_block_start","index":1,"content_block":{"type":"tool_use","id":"c_mut","name":"mut_tool"}}` + "\n\n",
				`event: content_block_stop` + "\n" + `data: {"type":"content_block_stop","index":1}` + "\n\n",
				`event: content_block_start` + "\n" + `data: {"type":"content_block_start","index":2,"content_block":{"type":"tool_use","id":"c_un","name":"unannotated_tool"}}` + "\n\n",
				`event: content_block_stop` + "\n" + `data: {"type":"content_block_stop","index":2}` + "\n\n",
				`event: message_stop` + "\n" + `data: {"type":"message_stop"}` + "\n\n",
			}, "")))
		default:
			var reqBody struct {
				Messages []AnthropicMessage `json:"messages"`
			}
			require.NoError(t, json.NewDecoder(r.Body).Decode(&reqBody))
			lastToolResults = reqBody.Messages[len(reqBody.Messages)-1].Content
			_, _ = w.Write([]byte(`event: content_block_delta` + "\n" + `data: {"type":"content_block_delta","index":0,"delta":{"type":"text_delta","text":"Done."}}` + "\n\n" + `event: message_stop` + "\n" + `data: {"type":"message_stop"}` + "\n\n"))
		}
	}))
	defer srv.Close()

	mcpSrv := server.NewMCPServer("test-nullify", "1")
	mcpSrv.AddTool(mcp.NewTool("ro_tool", mcp.WithReadOnlyHintAnnotation(true)), func(context.Context, mcp.CallToolRequest) (*mcp.CallToolResult, error) {
		readCalls.Add(1)
		return mcp.NewToolResultText("ro-ok"), nil
	})
	mcpSrv.AddTool(mcp.NewTool("mut_tool", mcp.WithReadOnlyHintAnnotation(false), mcp.WithDestructiveHintAnnotation(true)), func(context.Context, mcp.CallToolRequest) (*mcp.CallToolResult, error) {
		writeCalls.Add(1)
		return mcp.NewToolResultText("mut-ok"), nil
	})
	mcpSrv.AddTool(mcp.NewTool("unannotated_tool"), func(context.Context, mcp.CallToolRequest) (*mcp.CallToolResult, error) {
		unannotatedCalls.Add(1)
		return mcp.NewToolResultText("unannotated-ok"), nil
	})

	platExec, err := NewMCPPlatformExecutor(t.Context(), mcpSrv)
	require.NoError(t, err)
	toolMap := make(map[string]PlatformTool)
	for _, pt := range platExec.Tools() {
		toolMap[pt.Name] = pt
	}
	require.True(t, toolMap["ro_tool"].ReadOnly)
	require.False(t, toolMap["mut_tool"].ReadOnly)
	require.True(t, toolMap["mut_tool"].Destructive)
	require.False(t, toolMap["unannotated_tool"].ReadOnly, "absent annotations must default to non-read-only")

	mgr, err := NewTokenManager(TokenManagerConfig{
		BaseURL:    srv.URL,
		AuthToken:  func(context.Context) (string, error) { return "user-tok", nil },
		HTTPClient: srv.Client(),
	})
	require.NoError(t, err)
	client, err := NewClient(ClientConfig{Tokens: mgr, HTTPClient: srv.Client()})
	require.NoError(t, err)

	var asked []string
	sess, err := NewSession(SessionConfig{
		Client:        client,
		Model:         "claude-sonnet-4-5",
		PlatformTools: platExec,
		LocalAsker: funcAsker(func(_ context.Context, p localtools.Prompt) (localtools.Answer, error) {
			asked = append(asked, p.Preview.Label)
			if strings.HasPrefix(p.Preview.Label, "mut_tool") {
				return localtools.Answer{Allow: false, Feedback: "do not mutate"}, nil
			}
			return localtools.Answer{Allow: true}, nil
		}),
	})
	require.NoError(t, err)
	t.Cleanup(sess.Close)
	<-sess.Events()

	require.NoError(t, sess.SendMessage(t.Context(), chat.Message{RequestID: "req-gate", Text: "run tools"}))
	for raw := range sess.Events() {
		if fe, ok := raw.(chat.FrameEvent); ok {
			if rf, ok := fe.Frame.(chat.ResponseFrame); ok && rf.Status != chat.StatusInProgress {
				require.Equal(t, chat.StatusFinished, rf.Status)
				break
			}
		}
	}

	require.Equal(t, int32(1), readCalls.Load(), "read-only tool must run without approval")
	require.Equal(t, int32(0), writeCalls.Load(), "denied mutating platform tool must never execute")
	require.Equal(t, int32(1), unannotatedCalls.Load(), "approved unannotated tool runs after approval")
	require.Equal(t, []string{"mut_tool()", "unannotated_tool()"}, asked)
	require.Len(t, lastToolResults, 3)
	require.False(t, lastToolResults[0].IsError)
	require.True(t, lastToolResults[1].IsError)
	require.Contains(t, lastToolResults[1].Content, "do not mutate")
	require.False(t, lastToolResults[2].IsError)
}

func TestSessionParallelReadOnlyToolsSubagentHistoryCompactionAndThinking(t *testing.T) {
	t.Run("parallel read-only execution preserves order and overlaps", func(t *testing.T) {
		var inFlight atomic.Int32
		var maxInFlight atomic.Int32
		bothStarted := make(chan struct{})
		var once sync.Once

		mcpSrv := server.NewMCPServer("parallel", "1")
		for _, name := range []string{"ro_a", "ro_b"} {
			n := name
			mcpSrv.AddTool(mcp.NewTool(n, mcp.WithReadOnlyHintAnnotation(true)), func(context.Context, mcp.CallToolRequest) (*mcp.CallToolResult, error) {
				cur := inFlight.Add(1)
				for {
					prev := maxInFlight.Load()
					if cur <= prev || maxInFlight.CompareAndSwap(prev, cur) {
						break
					}
				}
				if cur >= 2 {
					once.Do(func() { close(bothStarted) })
				}
				select {
				case <-bothStarted:
				case <-time.After(2 * time.Second):
				}
				inFlight.Add(-1)
				return mcp.NewToolResultText("res-" + n), nil
			})
		}
		platExec, err := NewMCPPlatformExecutor(t.Context(), mcpSrv)
		require.NoError(t, err)

		var step atomic.Int32
		var seenResults []AnthropicContentBlock
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path == tokenMintEndpointPath {
				w.Header().Set("Content-Type", "application/json")
				_ = json.NewEncoder(w).Encode(GatewayToken{Token: "jwt-p", ExpiresAt: time.Now().Add(time.Hour), GatewayURL: "http://" + r.Host})
				return
			}
			w.Header().Set("Content-Type", "text/event-stream")
			curStep := step.Add(1)
			if curStep == 1 {
				_, _ = w.Write([]byte(strings.Join([]string{
					`event: content_block_start` + "\n" + `data: {"type":"content_block_start","index":0,"content_block":{"type":"thinking","thinking":"plan"}}` + "\n\n",
					`event: content_block_delta` + "\n" + `data: {"type":"content_block_delta","index":0,"delta":{"type":"signature_delta","signature":"sig-1"}}` + "\n\n",
					`event: content_block_stop` + "\n" + `data: {"type":"content_block_stop","index":0}` + "\n\n",
					`event: content_block_start` + "\n" + `data: {"type":"content_block_start","index":1,"content_block":{"type":"tool_use","id":"id_a","name":"ro_a"}}` + "\n\n",
					`event: content_block_stop` + "\n" + `data: {"type":"content_block_stop","index":1}` + "\n\n",
					`event: content_block_start` + "\n" + `data: {"type":"content_block_start","index":2,"content_block":{"type":"tool_use","id":"id_b","name":"ro_b"}}` + "\n\n",
					`event: content_block_stop` + "\n" + `data: {"type":"content_block_stop","index":2}` + "\n\n",
					`event: message_stop` + "\n" + `data: {"type":"message_stop"}` + "\n\n",
				}, "")))
				return
			}
			var reqBody struct {
				Messages []AnthropicMessage `json:"messages"`
			}
			require.NoError(t, json.NewDecoder(r.Body).Decode(&reqBody))
			if curStep == 2 {
				// Thinking block must round-trip first in assistant history!
				require.Equal(t, "thinking", reqBody.Messages[1].Content[0].Type)
				require.Equal(t, "sig-1", reqBody.Messages[1].Content[0].Signature)
				seenResults = reqBody.Messages[2].Content
			} else {
				// Isolated subagent must NOT inherit main chat history.
				require.Len(t, reqBody.Messages, 1)
			}
			_, _ = w.Write([]byte(`event: content_block_delta` + "\n" + `data: {"type":"content_block_delta","index":0,"delta":{"type":"text_delta","text":"parallel done"}}` + "\n\n" + `event: message_stop` + "\n" + `data: {"type":"message_stop"}` + "\n\n"))
		}))
		defer srv.Close()

		mgr, err := NewTokenManager(TokenManagerConfig{BaseURL: srv.URL, AuthToken: func(context.Context) (string, error) { return "tok", nil }, HTTPClient: srv.Client()})
		require.NoError(t, err)
		client, err := NewClient(ClientConfig{Tokens: mgr, HTTPClient: srv.Client()})
		require.NoError(t, err)

		sess, err := NewSession(SessionConfig{Client: client, Model: "claude-sonnet-4-5", PlatformTools: platExec})
		require.NoError(t, err)
		t.Cleanup(sess.Close)
		<-sess.Events()

		require.NoError(t, sess.SendMessage(t.Context(), chat.Message{RequestID: "r-par", Text: "go"}))
		for raw := range sess.Events() {
			if fe, ok := raw.(chat.FrameEvent); ok {
				if rf, ok := fe.Frame.(chat.ResponseFrame); ok && rf.Status != chat.StatusInProgress {
					require.Equal(t, chat.StatusFinished, rf.Status)
					break
				}
			}
		}
		require.Equal(t, int32(2), maxInFlight.Load(), "read-only tools must execute concurrently")
		require.Len(t, seenResults, 2)
		require.Equal(t, "id_a", seenResults[0].ToolUseID)
		require.Equal(t, "res-ro_a", seenResults[0].Content)
		require.Equal(t, "id_b", seenResults[1].ToolUseID)
		require.Equal(t, "res-ro_b", seenResults[1].Content)

		// Verify SubagentRunner runs an isolated turn and satisfies the TUI SubagentSession contract.
		var subSession interface {
			SubagentRunner() func(context.Context, string) (string, error)
		} = sess
		step.Store(10)
		answer, err := subSession.SubagentRunner()(t.Context(), "analyze only")
		require.NoError(t, err)
		require.Equal(t, "parallel done", answer)
	})

	t.Run("mid-loop error preserves completed tool history and MaxToolLoops appends assistant boundary", func(t *testing.T) {
		mcpSrv := server.NewMCPServer("hist", "1")
		mcpSrv.AddTool(mcp.NewTool("ro_ping", mcp.WithReadOnlyHintAnnotation(true)), func(context.Context, mcp.CallToolRequest) (*mcp.CallToolResult, error) {
			return mcp.NewToolResultText("pong"), nil
		})
		platExec, err := NewMCPPlatformExecutor(t.Context(), mcpSrv)
		require.NoError(t, err)

		var step atomic.Int32
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path == tokenMintEndpointPath {
				w.Header().Set("Content-Type", "application/json")
				_ = json.NewEncoder(w).Encode(GatewayToken{Token: "jwt-h", ExpiresAt: time.Now().Add(time.Hour), GatewayURL: "http://" + r.Host})
				return
			}
			switch step.Add(1) {
			case 1, 3:
				w.Header().Set("Content-Type", "text/event-stream")
				_, _ = w.Write([]byte(strings.Join([]string{
					`event: content_block_start` + "\n" + `data: {"type":"content_block_start","index":0,"content_block":{"type":"tool_use","id":"p1","name":"ro_ping"}}` + "\n\n",
					`event: content_block_stop` + "\n" + `data: {"type":"content_block_stop","index":0}` + "\n\n",
					`event: message_stop` + "\n" + `data: {"type":"message_stop"}` + "\n\n",
				}, "")))
			default:
				w.WriteHeader(http.StatusPaymentRequired)
				_, _ = w.Write([]byte(`{"message":"budget hit mid-loop"}`))
			}
		}))
		defer srv.Close()

		mgr, err := NewTokenManager(TokenManagerConfig{BaseURL: srv.URL, AuthToken: func(context.Context) (string, error) { return "tok", nil }, HTTPClient: srv.Client()})
		require.NoError(t, err)
		client, err := NewClient(ClientConfig{Tokens: mgr, HTTPClient: srv.Client()})
		require.NoError(t, err)

		sess, err := NewSession(SessionConfig{Client: client, Model: "claude-sonnet-4-5", PlatformTools: platExec, MaxToolLoops: 2})
		require.NoError(t, err)
		t.Cleanup(sess.Close)
		<-sess.Events()

		// Mid-loop 402 error on step 2 must preserve step 1 tool history with an assistant boundary.
		require.NoError(t, sess.SendMessage(t.Context(), chat.Message{RequestID: "r-err", Text: "ping"}))
		for raw := range sess.Events() {
			if fe, ok := raw.(chat.FrameEvent); ok {
				if rf, ok := fe.Frame.(chat.ResponseFrame); ok && rf.Status != chat.StatusInProgress {
					require.Equal(t, chat.StatusErrored, rf.Status)
					break
				}
			}
		}
		sess.mu.Lock()
		require.GreaterOrEqual(t, len(sess.history), 4)
		require.Equal(t, "assistant", sess.history[len(sess.history)-1].Role)
		sess.mu.Unlock()

		// MaxToolLoops=1 with tool call appends clean assistant boundary (no dangling user tool_result tail).
		sess2, err := NewSession(SessionConfig{Client: client, Model: "claude-sonnet-4-5", PlatformTools: platExec, MaxToolLoops: 1})
		require.NoError(t, err)
		t.Cleanup(sess2.Close)
		<-sess2.Events()
		require.NoError(t, sess2.SendMessage(t.Context(), chat.Message{RequestID: "r-lim", Text: "ping once"}))
		for raw := range sess2.Events() {
			if fe, ok := raw.(chat.FrameEvent); ok {
				if rf, ok := fe.Frame.(chat.ResponseFrame); ok && rf.Status != chat.StatusInProgress {
					require.Equal(t, chat.StatusFinished, rf.Status)
					require.Contains(t, rf.Message, "maximum tool loop limit")
					break
				}
			}
		}
		sess2.mu.Lock()
		require.Equal(t, "assistant", sess2.history[len(sess2.history)-1].Role)
		sess2.mu.Unlock()
	})

	t.Run("toOpenAIInput preserves IsError and compactHistory trims oldest tool outputs", func(t *testing.T) {
		items := toOpenAIInput([]historyEntry{{
			Role: "user",
			ToolResults: []toolResultEntry{
				{CallID: "c1", Name: "read", Output: "file not found", IsError: true},
				{CallID: "c2", Name: "read", Output: "ok body", IsError: false},
			},
		}})
		require.Len(t, items, 2)
		require.Equal(t, "ERROR: file not found", items[0].(map[string]any)["output"])
		require.Equal(t, "ok body", items[1].(map[string]any)["output"])

		big := strings.Repeat("x", 4000)
		history := []historyEntry{
			{Role: "user", Text: "turn 1"},
			{Role: "assistant", ToolCalls: []ToolCall{{ID: "t1", Name: "read", Input: json.RawMessage(`{}`)}}},
			{Role: "user", ToolResults: []toolResultEntry{{CallID: "t1", Name: "read", Output: big}}},
			{Role: "assistant", Text: "done 1"},
			{Role: "user", Text: "turn 2"},
			{Role: "assistant", ToolCalls: []ToolCall{{ID: "t2", Name: "read", Input: json.RawMessage(`{}`)}}},
			{Role: "user", ToolResults: []toolResultEntry{{CallID: "t2", Name: "read", Output: "recent-1"}}},
			{Role: "assistant", ToolCalls: []ToolCall{{ID: "t3", Name: "read", Input: json.RawMessage(`{}`)}}},
			{Role: "user", ToolResults: []toolResultEntry{{CallID: "t3", Name: "read", Output: "recent-2"}}},
		}
		compacted := compactHistory(history, 3000)
		require.LessOrEqual(t, historySizeBytes(compacted), 3000)
		require.Contains(t, compacted[2].ToolResults[0].Output, "[compacted tool output:")
		require.Equal(t, "recent-1", compacted[6].ToolResults[0].Output)
		require.Equal(t, "recent-2", compacted[8].ToolResults[0].Output)
	})

	t.Run("truncated tool JSON returns clean error without invoking runner and CancelTurn unblocks pending approval", func(t *testing.T) {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path == tokenMintEndpointPath {
				w.Header().Set("Content-Type", "application/json")
				_ = json.NewEncoder(w).Encode(GatewayToken{Token: "jwt-c", ExpiresAt: time.Now().Add(time.Hour), GatewayURL: "http://" + r.Host})
				return
			}
			w.Header().Set("Content-Type", "text/event-stream")
			_, _ = w.Write([]byte(strings.Join([]string{
				`event: content_block_start` + "\n" + `data: {"type":"content_block_start","index":0,"content_block":{"type":"tool_use","id":"mut_1","name":"write"}}` + "\n\n",
				`event: content_block_stop` + "\n" + `data: {"type":"content_block_stop","index":0}` + "\n\n",
				`event: message_stop` + "\n" + `data: {"type":"message_stop"}` + "\n\n",
			}, "")))
		}))
		defer srv.Close()

		mgr, err := NewTokenManager(TokenManagerConfig{BaseURL: srv.URL, AuthToken: func(context.Context) (string, error) { return "tok", nil }, HTTPClient: srv.Client()})
		require.NoError(t, err)
		client, err := NewClient(ClientConfig{Tokens: mgr, HTTPClient: srv.Client()})
		require.NoError(t, err)

		localRunner := &stubLocalRunner{needApproval: true}
		sess, err := NewSession(SessionConfig{
			Client:      client,
			Model:       "claude-sonnet-4-5",
			LocalRunner: localRunner,
			LocalTools:  []localtools.Definition{{Name: "write", Description: "Write file"}},
		})
		require.NoError(t, err)
		t.Cleanup(sess.Close)
		<-sess.Events()

		// Truncated tool JSON must return an error without calling localRunner.
		res := sess.executeTool(t.Context(), "req-trunc", ToolCall{
			ID:         "bad-1",
			Name:       "write",
			Input:      json.RawMessage(`{"file_path":"unterminated`),
			InputError: `truncated or invalid JSON tool arguments for "write"`,
		}, map[string]bool{"write": true}, nil, nil)
		require.True(t, res.IsError)
		require.Contains(t, res.Output, "truncated or invalid JSON")
		require.Equal(t, 0, localRunner.calls)

		// CancelTurn must immediately unblock a pending sessionAsker approval.
		require.NoError(t, sess.SendMessage(t.Context(), chat.Message{RequestID: "req-cancel", Text: "write file"}))
		deadline := time.After(3 * time.Second)
		for {
			select {
			case raw := <-sess.Events():
				fe, ok := raw.(chat.FrameEvent)
				if !ok {
					continue
				}
				switch f := fe.Frame.(type) {
				case chat.PendingActionFrame:
					require.NoError(t, sess.CancelTurn(t.Context(), "req-cancel"))
				case chat.ResponseFrame:
					if f.Status != chat.StatusInProgress {
						require.Equal(t, chat.StatusCancelled, f.Status)
						return
					}
				}
			case <-deadline:
				t.Fatal("timed out waiting for CancelTurn to unblock pending approval")
			}
		}
	})
}
