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
		w.Header().Set("X-Nullify-User-Daily-Remaining-Usd", "2.50")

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
	require.Contains(t, budgetNotice, "$2.50")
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
		w.Header().Set("X-Nullify-User-Daily-Remaining-Usd", "0.00")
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
