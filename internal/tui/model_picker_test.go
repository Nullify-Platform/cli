package tui

import (
	"context"
	"testing"
	"time"

	tea "charm.land/bubbletea/v2"
	"github.com/stretchr/testify/require"

	"github.com/nullify-platform/cli/internal/chat"
)

func TestModelPickerKeepsHostAndSelectionAcrossResize(t *testing.T) {
	opts := chatOnly(t)
	opts.ModelID = "local/claude/"
	opts.Models = []chat.ModelOption{
		{ID: "office1/claude/opus", Name: "Opus · office server 1"},
		{ID: "office1/claude/", Name: "Claude Code default · office server 1"},
		{ID: "office2/claude/", Name: "Claude Code default · office server 2"},
		{ID: opts.ModelID, Name: "Claude Code default · this machine", Default: true},
	}
	v, _ := newTestModel(t, opts)
	v, _ = runModel(v.(model), "")
	require.Contains(t, v.View().Content, "local/claude/ · default · selected")

	v, _ = v.Update(tea.WindowSizeMsg{Width: 52, Height: 16})
	require.Contains(t, v.View().Content, "* Claude Code default · this machine")
	require.Contains(t, v.View().Content, "Claude Code default · office server 1")
	require.NotContains(t, v.View().Content, "local/claude/")
	require.Contains(t, v.View().Content, "Opus · office server 1")
	require.NotContains(t, v.View().Content, "office1/claude/opus")
	button := screenPosition(t, v, "office server 2")
	v, _ = v.Update(tea.MouseClickMsg(button))
	require.Equal(t, "local/claude/", v.(model).opts.ModelID)

	v, _ = v.Update(tea.WindowSizeMsg{Width: 110, Height: 32})
	require.Contains(t, v.View().Content, "❯ Claude Code default · office server 2 · office2/claude/")
	v, _ = v.Update(tea.KeyPressMsg{Code: tea.KeyEnter})
	require.Equal(t, "office2/claude/", v.(model).opts.ModelID)
}

func TestModelThatNeedsAnotherChat(t *testing.T) {
	tests := []struct {
		name         string
		before       []string
		wantModel    string
		wantStarting bool
	}{
		{name: "the chat for the model opens and holds new messages", wantModel: "elsewhere", wantStarting: true},
		{name: "a model chosen during a reply is refused", before: []string{"hi"}, wantModel: ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			opts := chatOnly(t)
			opts.Session = newStubSession("c1")
			opts.Models = []chat.ModelOption{{ID: "here", Default: true}, {ID: "elsewhere"}}
			opts.ChatForModel = func(context.Context, string, string) (string, error) { return "c9", nil }
			var m tea.Model = newModel(context.Background(), opts, &backgroundWork{})
			m, _ = m.Update(tea.WindowSizeMsg{Width: 90, Height: 30})
			for _, line := range tt.before {
				m, _ = send(m, line)
			}

			m, _ = send(m, "/model elsewhere")

			require.Equal(t, tt.wantModel, m.(model).opts.ModelID)
			require.Equal(t, tt.wantStarting, m.(model).startingChat)
		})
	}
}

func TestAgentApprovalKeepsTheTurn(t *testing.T) {
	approval := func(requestID string) []tea.Msg {
		return []tea.Msg{sessionEventMsg{event: chat.FrameEvent{Frame: chat.PendingActionFrame{RequestID: requestID, Status: chat.StatusInProgress, ActionID: "a1", DisplayName: "Run go test"}}}}
	}
	none := func(string) []tea.Msg { return nil }
	tests := []struct {
		name     string
		frames   func(requestID string) []tea.Msg
		wantTurn bool
	}{
		{name: "an open approval of an agent keeps its turn", frames: approval, wantTurn: true},
		{name: "an agent's turn without news stalls", frames: none, wantTurn: false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			now := viewNow
			session := agentStub{newStubSession("c1")}
			opts := chatOnly(t)
			opts.Session, opts.Now = session, func() time.Time { return now }
			var m tea.Model = newModel(context.Background(), opts, &backgroundWork{})
			m, _ = m.Update(tea.WindowSizeMsg{Width: 90, Height: 30})
			m, _ = send(m, "go")
			for _, msg := range tt.frames(m.(model).state.Turn.RequestID) {
				event := msg.(sessionEventMsg)
				event.session = session
				m, _ = m.Update(event)
			}

			now = now.Add(3 * time.Minute)
			m, _ = m.Update(tickMsg{})

			require.Equal(t, tt.wantTurn, m.(model).state.Turn != nil)
		})
	}
}

type locatedSession struct{ agentStub }

func (locatedSession) ChatLocation() (string, string, string) {
	return "agent/selected", "Selected model", "builder"
}

func TestChatLocationAfterSelection(t *testing.T) {
	opts := chatOnly(t)
	opts.Session = locatedSession{agentStub{newStubSession("c1")}}
	opts.Host = "original"
	m := newModel(t.Context(), opts, &backgroundWork{})
	for range 2 {
		updated, _ := m.newChatStarted(newChatMsg{})
		m = updated.(model)
		require.Equal(t, "builder", m.opts.Host)
		require.Equal(t, "agent/selected", m.opts.ModelID)
		require.Equal(t, "Selected model", m.modelLabel())
	}
	require.Len(t, m.opts.Models, len(opts.Models)+1)
}
