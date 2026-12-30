package daemon

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"os"
	"sync"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/nullify-platform/cli/internal/agentlink"
	"github.com/nullify-platform/cli/internal/chat"
)

// framedAgent is a NullifyAgent that plays recorded chat frames.
type framedAgent struct {
	events chan chat.Event
	mu     sync.Mutex
	calls  []string
	// sent holds the request id of each message.
	sent []string
}

func (a *framedAgent) Events() <-chan chat.Event { return a.events }

func (a *framedAgent) SendMessage(_ context.Context, m chat.Message) error {
	a.record("send " + m.Text)
	a.sent = append(a.sent, m.RequestID)
	return nil
}

func (a *framedAgent) Approve(_ context.Context, id string) error {
	a.record("approve " + id)
	return nil
}

func (a *framedAgent) Deny(_ context.Context, id string) error {
	a.record("deny " + id)
	return nil
}

func (a *framedAgent) Close() {}

func (a *framedAgent) record(c string) {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.calls = append(a.calls, c)
}

// chatFrame returns a recorded frame that belongs to the message requestID.
func chatFrame(t *testing.T, name, requestID string) chat.Event {
	data, err := os.ReadFile("../chat/testdata/frames/" + name + ".json")
	require.ErrorIs(t, err, nil)
	data = bytes.ReplaceAll(data, []byte("01JREQ"), []byte(requestID))
	var env chat.Envelope
	require.ErrorIs(t, json.Unmarshal(data, &env), nil)
	f, err := chat.Decode(env)
	require.ErrorIs(t, err, nil)
	return chat.FrameEvent{Frame: f}
}

var errSocketGone = errors.New("socket gone")

func TestNullifyDriverMapsRecordedFrames(t *testing.T) {
	tests := []struct {
		name       string
		frames     []string
		local      []chat.Event
		end        chat.Event
		answer     string
		wantEvents []string
		wantCalls  []string
		wantTurns  []bool
		wantErr    error
	}{
		{
			name:   "cumulative response becomes chunks and a tool result becomes a tool update",
			frames: []string{"response_streaming", "tool_result", "response_finished"},
			wantEvents: []string{
				"user_message_chunk hello",
				"agent_message_chunk You have three critical",
				"tool_call_update t1  completed ",
				"agent_message_chunk  findings.",
			},
			wantCalls: []string{"send hello"},
			wantTurns: []bool{false, true},
		},
		{
			name:   "pending action asks and the approve answer approves it",
			frames: []string{"pending_action"},
			answer: agentlink.OptionAllowOnce,
			wantEvents: []string{
				"user_message_chunk hello",
				"ask nx_act-1 Nullify wants to create ticket: Open a Jira ticket for the SQL injection (severity: medium) [allow_once,reject_once]",
			},
			wantCalls: []string{"send hello", "approve act-1"},
			wantTurns: []bool{false},
		},
		{
			name:   "pending action denied",
			frames: []string{"pending_action"},
			answer: agentlink.OptionRejectOnce,
			wantEvents: []string{
				"user_message_chunk hello",
				"ask nx_act-1 Nullify wants to create ticket: Open a Jira ticket for the SQL injection (severity: medium) [allow_once,reject_once]",
			},
			wantCalls: []string{"send hello", "deny act-1"},
			wantTurns: []bool{false},
		},
		{
			name: "a local change that the approval cuts offers only Deny",
			local: []chat.Event{chat.FrameEvent{Frame: chat.PendingActionFrame{ActionID: "act-2", ToolName: "local_write", DisplayName: "Create(Makefile)", Description: "Makefile",
				Params: map[string]any{"subject": "Makefile", "content": "all:", "partial": true,
					"more": "50 more lines are not shown, so this request offers only Deny."}}}},
			answer: agentlink.OptionRejectOnce,
			wantEvents: []string{
				"user_message_chunk hello",
				"ask nx_act-2 Nullify wants to create(makefile): Makefile\n50 more lines are not shown, so this request offers only Deny. [reject_once]",
			},
			wantCalls: []string{"send hello", "deny act-2"},
			wantTurns: []bool{false},
		},
		{
			name:   "an unanswered action is withdrawn when the agent stops with an error",
			frames: []string{"pending_action"},
			end:    chat.Fatal{Err: errSocketGone},
			answer: "unknown",
			wantEvents: []string{
				"user_message_chunk hello",
				"ask nx_act-1 Nullify wants to create ticket: Open a Jira ticket for the SQL injection (severity: medium) [allow_once,reject_once]",
				"withdraw nx_act-1",
			},
			wantCalls: []string{"send hello"},
			wantTurns: []bool{false},
			wantErr:   errSocketGone,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			agent := &framedAgent{events: make(chan chat.Event, len(tt.frames)+len(tt.local)+1)}
			drv := newNullifyChat(func(context.Context, NullifyStart) (NullifySetup, error) {
				return NullifySetup{Agent: agent}, nil
			}, NullifyStart{WorkDir: "/work/demo"}, newProcessHost(nil))
			r := &recordedReport{answer: tt.answer}

			require.ErrorIs(t, drv.Start(context.Background(), r), nil)
			require.ErrorIs(t, drv.Send(context.Background(), "hello", ""), nil)
			for _, name := range tt.frames {
				agent.events <- chatFrame(t, name, agent.sent[0])
			}
			for _, e := range tt.local {
				agent.events <- e
			}
			agent.events <- tt.end
			close(agent.events)

			require.ErrorIs(t, drv.Wait(), tt.wantErr)
			require.Equal(t, tt.wantEvents, r.events)
			require.Equal(t, tt.wantCalls, agent.calls)
			require.Equal(t, tt.wantTurns, r.turns)
		})
	}
}

// lateHooks sends more messages while its Stop hook runs.
type lateHooks struct {
	scriptedHooks
	send func()
}

func (h lateHooks) Stop(context.Context) []string {
	h.send()
	return nil
}

func TestNullifyDriverWaitsOnlyWithNoMessageLeft(t *testing.T) {
	first := func(t *testing.T, sent []string) chat.Event { return chatFrame(t, "response_finished", sent[0]) }
	second := func(t *testing.T, sent []string) chat.Event { return chatFrame(t, "response_finished", sent[1]) }
	unnamed := func(*testing.T, []string) chat.Event {
		return chat.FrameEvent{Frame: chat.ErrorFrame{Message: "no model"}}
	}
	tests := []struct {
		name   string
		sent   []string
		late   []string
		frames []func(*testing.T, []string) chat.Event
		want   []bool
	}{
		{name: "the answer to one of two messages ends", sent: []string{"one", "two"}, frames: []func(*testing.T, []string) chat.Event{first}, want: []bool{false}},
		{name: "both answers end", sent: []string{"one", "two"}, frames: []func(*testing.T, []string) chat.Event{second, first}, want: []bool{false, true}},
		{name: "a message comes while the Stop hooks run", sent: []string{"one"}, late: []string{"two"}, frames: []func(*testing.T, []string) chat.Event{first}, want: []bool{false}},
		{name: "a failure that names no message", sent: []string{"one", "two"}, frames: []func(*testing.T, []string) chat.Event{unnamed}, want: []bool{false, true}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			agent := &framedAgent{events: make(chan chat.Event, len(tt.frames))}
			var drv *nullifyDriver
			send := func(texts []string) {
				for _, text := range texts {
					require.ErrorIs(t, drv.Send(t.Context(), text, ""), nil)
				}
			}
			hooks := lateHooks{send: func() { send(tt.late) }}
			drv = newNullifyChat(func(context.Context, NullifyStart) (NullifySetup, error) {
				return NullifySetup{Agent: agent, Hooks: hooks}, nil
			}, NullifyStart{WorkDir: "/work/demo"}, newProcessHost(nil))
			r := &recordedReport{}
			require.ErrorIs(t, drv.Start(t.Context(), r), nil)

			send(tt.sent)
			for _, frame := range tt.frames {
				agent.events <- frame(t, agent.sent[:len(tt.sent)])
			}
			close(agent.events)

			require.ErrorIs(t, drv.Wait(), nil)
			require.Equal(t, tt.want, r.turns)
		})
	}
}

// scriptedHooks is a NullifyHooks with fixed results.
type scriptedHooks struct {
	text    string
	notices []string
	err     error
	stop    []string
}

func (h scriptedHooks) Submit(context.Context, string) (string, []string, error) {
	return h.text, h.notices, h.err
}

func (h scriptedHooks) Stop(context.Context) []string { return h.stop }

var errPromptBlocked = errors.New("a UserPromptSubmit hook blocked this prompt: no secrets")

func TestNullifyDriverShowsItsSetupAndRunsPromptHooks(t *testing.T) {
	tests := []struct {
		name       string
		setup      NullifySetup
		frames     []string
		wantSend   error
		wantEvents []string
		wantCalls  []string
	}{
		{name: "local tools on", wantEvents: []string{"user_message_chunk hello"}, wantCalls: []string{"send hello"}},
		{name: "no AI gateway", setup: NullifySetup{LocalToolsOff: "your organization does not use the AI gateway"}, wantEvents: []string{
			"agent_message_chunk Running without local tools: your organization does not use the AI gateway. Nullify cannot read or change files or run commands on this machine in this session. [local_tools_off]",
			"user_message_chunk hello",
		}, wantCalls: []string{"send hello"}},
		{name: "a folder that is not trusted", setup: NullifySetup{LocalToolsOff: "this folder is not trusted; run 'nullify' here once to trust it"}, wantEvents: []string{
			"agent_message_chunk Running without local tools: this folder is not trusted; run 'nullify' here once to trust it. Nullify cannot read or change files or run commands on this machine in this session. [local_tools_off]",
			"user_message_chunk hello",
		}, wantCalls: []string{"send hello"}},
		{name: "setup notices", setup: NullifySetup{Notices: []string{"Checkpoints are off, so /rewind cannot restore files: disk full"}}, wantEvents: []string{
			"agent_message_chunk Checkpoints are off, so /rewind cannot restore files: disk full [notice]",
			"user_message_chunk hello",
		}, wantCalls: []string{"send hello"}},
		{name: "a prompt hook adds context", setup: NullifySetup{Hooks: scriptedHooks{text: "hello\n\n<hook-context>\nbranch main\n</hook-context>", notices: []string{"The hook printed a warning."}}}, wantEvents: []string{
			"user_message_chunk hello",
			"agent_message_chunk The hook printed a warning. [notice]",
		}, wantCalls: []string{"send hello\n\n<hook-context>\nbranch main\n</hook-context>"}},
		{name: "a prompt hook blocks the prompt", setup: NullifySetup{Hooks: scriptedHooks{err: errPromptBlocked}}, wantSend: errPromptBlocked, wantEvents: []string{
			"user_message_chunk hello",
			"agent_message_chunk A UserPromptSubmit hook blocked this prompt: no secrets [notice]",
		}},
		{name: "a stop hook speaks when the reply ends", setup: NullifySetup{Hooks: scriptedHooks{text: "hello", stop: []string{"A Stop hook says: run the tests."}}},
			frames: []string{"response_finished"}, wantEvents: []string{
				"user_message_chunk hello",
				"agent_message_chunk You have three critical findings.",
				"agent_message_chunk A Stop hook says: run the tests. [notice]",
			}, wantCalls: []string{"send hello"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			agent := &framedAgent{events: make(chan chat.Event, len(tt.frames))}
			setup := tt.setup
			setup.Agent = agent
			drv := newNullifyChat(func(context.Context, NullifyStart) (NullifySetup, error) {
				return setup, nil
			}, NullifyStart{WorkDir: "/work/demo"}, newProcessHost(nil))
			r := &recordedReport{}

			require.ErrorIs(t, drv.Start(context.Background(), r), nil)
			require.ErrorIs(t, drv.Send(context.Background(), "hello", ""), tt.wantSend)
			for _, name := range tt.frames {
				agent.events <- chatFrame(t, name, agent.sent[0])
			}
			close(agent.events)

			require.ErrorIs(t, drv.Wait(), nil)
			require.Equal(t, tt.wantEvents, r.events)
			require.Equal(t, tt.wantCalls, agent.calls)
		})
	}
}
