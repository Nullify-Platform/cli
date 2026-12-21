package daemon

import (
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
}

func (a *framedAgent) Events() <-chan chat.Event { return a.events }

func (a *framedAgent) SendMessage(_ context.Context, m chat.Message) error {
	a.record("send " + m.Text)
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

func chatFrame(t *testing.T, name string) chat.Event {
	data, err := os.ReadFile("../chat/testdata/frames/" + name + ".json")
	require.ErrorIs(t, err, nil)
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
		end        chat.Event
		answer     string
		wantEvents []string
		wantCalls  []string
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
			wantErr:   errSocketGone,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			agent := &framedAgent{events: make(chan chat.Event, len(tt.frames)+1)}
			drv := newNullifyChat(func(context.Context, string, string, ProcessHost) (NullifyAgent, string, error) {
				return agent, "", nil
			}, "/work/demo", "", newProcessHost(nil))
			r := &recordedReport{answer: tt.answer}

			require.ErrorIs(t, drv.Start(context.Background(), r), nil)
			require.ErrorIs(t, drv.Send(context.Background(), "hello"), nil)
			for _, name := range tt.frames {
				agent.events <- chatFrame(t, name)
			}
			agent.events <- tt.end
			close(agent.events)

			require.ErrorIs(t, drv.Wait(), tt.wantErr)
			require.Equal(t, tt.wantEvents, r.events)
			require.Equal(t, tt.wantCalls, agent.calls)
		})
	}
}

func TestNullifyDriverSaysWhenItRunsWithoutLocalTools(t *testing.T) {
	tests := []struct {
		name       string
		off        string
		wantEvents []string
	}{
		{name: "local tools on", off: "", wantEvents: []string{"user_message_chunk hello"}},
		{name: "no AI gateway", off: "the AI gateway is not available to your organization", wantEvents: []string{
			"agent_message_chunk Running without local tools: the AI gateway is not available to your organization. Nullify cannot read or change files or run commands on this machine in this session.",
			"user_message_chunk hello",
		}},
		{name: "a folder that is not trusted", off: "this folder is not trusted; run 'nullify' here once to trust it", wantEvents: []string{
			"agent_message_chunk Running without local tools: this folder is not trusted; run 'nullify' here once to trust it. Nullify cannot read or change files or run commands on this machine in this session.",
			"user_message_chunk hello",
		}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			agent := &framedAgent{events: make(chan chat.Event)}
			drv := newNullifyChat(func(context.Context, string, string, ProcessHost) (NullifyAgent, string, error) {
				return agent, tt.off, nil
			}, "/work/demo", "", newProcessHost(nil))
			r := &recordedReport{}

			require.ErrorIs(t, drv.Start(context.Background(), r), nil)
			require.ErrorIs(t, drv.Send(context.Background(), "hello"), nil)
			close(agent.events)

			require.ErrorIs(t, drv.Wait(), nil)
			require.Equal(t, tt.wantEvents, r.events)
		})
	}
}
