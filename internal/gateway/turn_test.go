package gateway

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/nullify-platform/cli/internal/chat"
	"github.com/nullify-platform/cli/internal/localtools"
)

const (
	anthropicTool = `data: {"type":"content_block_start","index":0,"content_block":{"type":"tool_use","id":"t1","name":"create_ticket"}}` + "\n\n" +
		`data: {"type":"content_block_delta","index":0,"delta":{"type":"input_json_delta","partial_json":"{\"title\":\"Rotate the key\"}"}}` + "\n\n" +
		`data: {"type":"content_block_stop","index":0}` + "\n\n"
	anthropicText = `data: {"type":"content_block_delta","index":0,"delta":{"type":"text_delta","text":"Done."}}` + "\n\n"
	anthropicStop = `data: {"type":"message_stop"}` + "\n\n"
	openAITool    = `data: {"type":"response.output_item.done","output_index":0,"item":{"id":"fc1","type":"function_call","call_id":"t1","name":"create_ticket","arguments":"{\"title\":\"Rotate the key\"}"}}` + "\n\n"
	openAIText    = `data: {"type":"response.output_text.delta","delta":"Done."}` + "\n\n"
	openAIStop    = `data: {"type":"response.completed","response":{"id":"r1","status":"completed"}}` + "\n\n"
)

func anthropicEnd(reason string) string {
	return `data: {"type":"message_delta","delta":{"stop_reason":"` + reason + `"}}` + "\n\n" + anthropicStop
}

func openAIIncomplete(reason string) string {
	return `data: {"type":"response.incomplete","response":{"id":"r1","status":"incomplete","incomplete_details":{"reason":"` + reason + `"}}}` + "\n\n"
}

// ticketTool is a platform with one tool that changes data. It records the inputs that ran.
type ticketTool struct{ ran []string }

func (*ticketTool) Tools() []PlatformTool {
	return []PlatformTool{{Name: "create_ticket", InputSchema: json.RawMessage(`{"type":"object"}`)}}
}

func (p *ticketTool) Execute(ctx context.Context, _ string, input json.RawMessage) (string, error) {
	p.ran = append(p.ran, string(input))
	return "created", ctx.Err()
}

// relayClient returns a client whose model answers with each of replies in turn.
func relayClient(t *testing.T, replies ...string) *Client {
	t.Helper()
	var next atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/event-stream")
		_, _ = io.WriteString(w, replies[next.Add(1)-1])
	}))
	t.Cleanup(srv.Close)
	client, err := NewClient(ClientConfig{HTTPClient: srv.Client(), ModelURLs: map[Provider]string{
		ProviderAnthropic: srv.URL + "/anthropic", ProviderOpenAI: srv.URL + "/openai",
	}})
	require.NoError(t, err)
	return client
}

// runTurn sends one message and returns the frames of the turn. onAction answers each approval.
func runTurn(t *testing.T, cfg SessionConfig, onAction func(*Session, chat.PendingActionFrame)) (frames []chat.Frame, last chat.ResponseFrame) {
	t.Helper()
	sess, err := NewSession(cfg)
	require.NoError(t, err)
	t.Cleanup(sess.Close)
	require.NoError(t, sess.SendMessage(t.Context(), chat.Message{RequestID: "r1", Text: "go"}))
	timeout := time.After(20 * time.Second)
	for {
		select {
		case raw := <-sess.Events():
			ev, _ := raw.(chat.FrameEvent)
			frames = append(frames, ev.Frame)
			switch f := ev.Frame.(type) {
			case chat.PendingActionFrame:
				onAction(sess, f)
			case chat.ResponseFrame:
				if f.Status != chat.StatusInProgress {
					return frames, f
				}
			}
		case <-timeout:
			require.FailNow(t, "the turn did not end")
		}
	}
}

func approve(s *Session, f chat.PendingActionFrame) { _ = s.Approve(context.Background(), f.ActionID) }

func TestTurnRunsOnlyTheToolsOfACompleteReply(t *testing.T) {
	const ticket = `{"title":"Rotate the key"}`
	const lengthNote = "The reply reached its length limit and is not complete. Send another message to continue."
	tests := []struct {
		name       string
		model      string
		replies    []string
		wantRan    []string
		wantStatus string
		want       string
	}{
		{name: "claude ends its reply", model: "claude-sonnet-4-5", replies: []string{anthropicTool + anthropicEnd("tool_use"), anthropicText + anthropicStop},
			wantRan: []string{ticket}, wantStatus: chat.StatusFinished, want: "Done."},
		{name: "the connection of claude ends after a tool call", model: "claude-sonnet-4-5", replies: []string{anthropicTool},
			wantStatus: chat.StatusErrored, want: ErrStreamIncomplete.Error()},
		{name: "the connection of claude ends in the text", model: "claude-sonnet-4-5", replies: []string{anthropicText},
			wantStatus: chat.StatusErrored, want: ErrStreamIncomplete.Error()},
		{name: "the length limit cuts a tool call of claude", model: "claude-sonnet-4-5", replies: []string{anthropicTool + anthropicEnd("max_tokens"), anthropicText + anthropicStop},
			wantStatus: chat.StatusFinished, want: "Done."},
		{name: "the length limit cuts the text of claude", model: "claude-sonnet-4-5", replies: []string{anthropicText + anthropicEnd("max_tokens")},
			wantStatus: chat.StatusFinished, want: "Done.\n\n" + lengthNote},
		{name: "claude refuses", model: "claude-sonnet-4-5", replies: []string{anthropicEnd("refusal")},
			wantStatus: chat.StatusFinished, want: "The model declined to answer this request."},
		{name: "claude refuses after a tool call", model: "claude-sonnet-4-5", replies: []string{anthropicTool + anthropicEnd("refusal")},
			wantStatus: chat.StatusFinished, want: "The model declined to answer this request."},
		{name: "the context window ends in a tool call of claude", model: "claude-sonnet-4-5", replies: []string{anthropicText + anthropicTool + anthropicEnd("model_context_window_exceeded")},
			wantStatus: chat.StatusFinished, want: "Done.\n\nThe conversation is too long for the model, so the reply is not complete. Start a new chat to continue."},
		{name: "openai ends its reply", model: "gpt-5", replies: []string{openAITool + openAIStop, openAIText + openAIStop},
			wantRan: []string{ticket}, wantStatus: chat.StatusFinished, want: "Done."},
		{name: "the connection of openai ends after a tool call", model: "gpt-5", replies: []string{openAITool},
			wantStatus: chat.StatusErrored, want: ErrStreamIncomplete.Error()},
		{name: "the length limit cuts a tool call of openai", model: "gpt-5", replies: []string{openAITool + openAIIncomplete("max_output_tokens"), openAIText + openAIStop},
			wantStatus: chat.StatusFinished, want: "Done."},
		{name: "the length limit cuts the text of openai", model: "gpt-5", replies: []string{openAIText + openAIIncomplete("max_output_tokens")},
			wantStatus: chat.StatusFinished, want: "Done.\n\n" + lengthNote},
		{name: "the content filter stops openai after a tool call", model: "gpt-5", replies: []string{openAITool + openAIIncomplete("content_filter")},
			wantStatus: chat.StatusFinished, want: "The model declined to answer this request."},
		{name: "openai ends early after a tool call and gives no reason", model: "gpt-5", replies: []string{openAITool + openAIIncomplete("")},
			wantStatus: chat.StatusFinished, want: "The reply ended early and is not complete. Send another message to continue."},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			platform := &ticketTool{}

			_, last := runTurn(t, SessionConfig{Client: relayClient(t, tt.replies...), Model: tt.model, PlatformTools: platform}, approve)

			require.Equal(t, tt.wantRan, platform.ran)
			require.Equal(t, tt.wantStatus, last.Status)
			require.Equal(t, tt.want, last.Message)
		})
	}
}

func TestTurnWithoutAModelTakesTheDefaultOfTheGateway(t *testing.T) {
	tests := []struct {
		name       string
		served     []string
		choice     string
		wantModel  string
		wantStatus string
		want       string
	}{
		{name: "the first served model", served: []string{"glm-example", "claude-example"}, wantModel: "glm-example", wantStatus: chat.StatusFinished, want: "Done."},
		{name: "auto", served: []string{"glm-example"}, choice: "auto", wantModel: "glm-example", wantStatus: chat.StatusFinished, want: "Done."},
		{name: "the choice of the person", served: []string{"glm-example"}, choice: "claude-example", wantModel: "claude-example", wantStatus: chat.StatusFinished, want: "Done."},
		{name: "no served model", served: []string{}, wantStatus: chat.StatusErrored, want: ErrNoModel.Error()},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var request struct{ Model string }
			mux := http.NewServeMux()
			mux.HandleFunc(tokenMintEndpointPath, func(w http.ResponseWriter, r *http.Request) {
				_ = json.NewEncoder(w).Encode(GatewayToken{Token: "jwt", ExpiresAt: time.Now().Add(time.Hour), GatewayURL: "http://" + r.Host, ServedModels: tt.served})
			})
			mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
				_ = json.NewDecoder(r.Body).Decode(&request)
				w.Header().Set("Content-Type", "text/event-stream")
				_, _ = io.WriteString(w, anthropicText+anthropicStop)
			})
			srv := httptest.NewServer(mux)
			t.Cleanup(srv.Close)
			tokens, err := NewTokenManager(TokenManagerConfig{BaseURL: srv.URL, AuthToken: func(context.Context) (string, error) { return "login", nil }, HTTPClient: srv.Client()})
			require.NoError(t, err)
			client, err := NewClient(ClientConfig{Tokens: tokens, HTTPClient: srv.Client()})
			require.NoError(t, err)

			_, last := runTurn(t, SessionConfig{Client: client, Model: tt.choice}, approve)

			require.Equal(t, tt.wantStatus, last.Status)
			require.Contains(t, last.Message, tt.want)
			require.Equal(t, tt.wantModel, request.Model)
		})
	}
}

func TestApprovalWaitsForTheUser(t *testing.T) {
	const toolTimeout = 50 * time.Millisecond
	slowly := func(s *Session, f chat.PendingActionFrame) {
		time.Sleep(4 * toolTimeout)
		approve(s, f)
	}
	stop := func(s *Session, _ chat.PendingActionFrame) { _ = s.CancelTurn(context.Background(), "r1") }
	localCall := strings.Replace(anthropicTool, "create_ticket", "write", 1)
	tests := []struct {
		name       string
		call       string
		answer     func(*Session, chat.PendingActionFrame)
		wantAction string
		wantOK     []bool
		wantStatus string
	}{
		{name: "a platform tool runs after a late approval", call: anthropicTool, answer: slowly, wantAction: "approved", wantOK: []bool{true}, wantStatus: chat.StatusFinished},
		{name: "a local tool runs after a late approval", call: localCall, answer: slowly, wantAction: "approved", wantOK: []bool{true}, wantStatus: chat.StatusFinished},
		{name: "a stopped reply closes its approval", call: anthropicTool, answer: stop, wantAction: chat.ActionCancelled, wantOK: []bool{false}, wantStatus: chat.StatusCancelled},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			frames, last := runTurn(t, SessionConfig{
				Client:        relayClient(t, tt.call+anthropicEnd("tool_use"), anthropicText+anthropicStop),
				Model:         "claude-sonnet-4-5",
				PlatformTools: &ticketTool{},
				LocalRunner:   &stubLocalRunner{needApproval: true},
				LocalTools:    []localtools.Definition{{Name: "write", InputSchema: json.RawMessage(`{"type":"object"}`)}},
				ToolTimeout:   toolTimeout,
			}, tt.answer)

			require.Equal(t, []string{tt.wantAction}, collect(frames, func(f chat.ActionResultFrame) string { return f.ActionStatus }))
			require.Equal(t, tt.wantOK, collect(frames, func(f chat.ToolResultFrame) bool { return f.Success }))
			require.Equal(t, tt.wantStatus, last.Status)
		})
	}
}

// collect returns get of each frame of type F.
func collect[F chat.Frame, V any](frames []chat.Frame, get func(F) V) []V {
	var out []V
	for _, frame := range frames {
		if f, ok := frame.(F); ok {
			out = append(out, get(f))
		}
	}
	return out
}

func TestPlatformApprovalShowsTheWholeInput(t *testing.T) {
	long := `{"title":"` + strings.Repeat("é", 1500) + `","delete":true}`
	tests := []struct {
		name        string
		input       string
		wantSummary string
		wantParams  map[string]any
		wantErr     error
		wantAction  string
		wantOutput  string
	}{
		{name: "a short input", input: `{ "title": "Rotate" }`, wantSummary: `create_ticket {"title":"Rotate"}`,
			wantParams: map[string]any{"subject": `create_ticket {"title":"Rotate"}`}, wantAction: "approved", wantOutput: "created"},
		{name: "a long input is whole in the request and cut in its question", input: long,
			wantSummary: `create_ticket {"title":"` + strings.Repeat("é", (approvalSummaryBytes-len(`create_ticket {"title":"`))/2) + "…",
			wantParams:  map[string]any{"subject": "create_ticket " + long}, wantAction: "approved", wantOutput: "created"},
		{name: "an input over the limit can only be denied", input: `{"a":"` + strings.Repeat("x", approvalMaxBytes) + `"}`,
			wantSummary: `create_ticket {"a":"` + strings.Repeat("x", approvalSummaryBytes-len(`create_ticket {"a":"`)) + "…",
			wantParams: map[string]any{"subject": `create_ticket {"a":"` + strings.Repeat("x", approvalMaxBytes-len(`create_ticket {"a":"`)) + "…",
				"more": "The request is too long to show, so it offers only Deny.", "partial": true}, wantErr: ErrApprovalPartial, wantAction: "denied",
			wantOutput: "The user declined this action.\nUser's instructions: " + partialDenied},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			arguments, err := json.Marshal(tt.input)
			require.NoError(t, err)
			call := `data: {"type":"response.output_item.done","item":{"id":"fc1","type":"function_call","call_id":"t1","name":"create_ticket","arguments":` + string(arguments) + `}}` + "\n\n"

			var sess *Session
			var approveErr error
			approveThenDeny := func(s *Session, f chat.PendingActionFrame) {
				sess = s
				approveErr = s.Approve(t.Context(), f.ActionID)
				_ = s.Deny(t.Context(), f.ActionID)
			}

			frames, _ := runTurn(t, SessionConfig{Client: relayClient(t, call+openAIStop, openAIText+openAIStop), Model: "gpt-5", PlatformTools: &ticketTool{}}, approveThenDeny)

			require.ErrorIs(t, approveErr, tt.wantErr)
			require.Equal(t, tt.wantOutput, sess.history[2].ToolResults[0].Output)
			require.Equal(t, []string{tt.wantAction}, collect(frames, func(f chat.ActionResultFrame) string { return f.ActionStatus }))
			require.Equal(t, []string{tt.wantSummary}, collect(frames, func(f chat.PendingActionFrame) string { return f.Description }))
			require.Equal(t, []map[string]any{tt.wantParams}, collect(frames, func(f chat.PendingActionFrame) map[string]any { return f.Params }))
		})
	}
}
