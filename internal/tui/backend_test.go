package tui

import (
	"context"
	"fmt"
	"strings"
	"testing"

	tea "charm.land/bubbletea/v2"
	"github.com/stretchr/testify/require"

	"github.com/nullify-platform/cli/internal/auth"
	"github.com/nullify-platform/cli/internal/chat"
	"github.com/nullify-platform/cli/internal/permissions"
	"github.com/nullify-platform/cli/internal/tui/transcript"
)

func TestExternalBackendCommandsAreDiscoverableAndBounded(t *testing.T) {
	m := newModel(context.Background(), Options{Backend: "adapter", Commands: []ExternalCommand{
		{Name: "backend", Usage: "/backend [name]", Description: "Choose backend"},
	}}, &backgroundWork{})
	_, found := m.findCommand("backend")
	require.True(t, found)
	for _, name := range []string{"history", "resume", "model", "approvals", "review", "btw"} {
		_, found := m.findCommand(name)
		require.False(t, found, name)
	}
	m.helpTab = 1
	require.Contains(t, strings.Join(m.helpLines(), "\n"), "/backend")
	m.helpTab = 0
	require.Contains(t, strings.Join(m.helpLines(), "\n"), "defensive")
}

type externalTestSession struct {
	*stubSession
	clears int
}

func (s *externalTestSession) ClearContext() error {
	s.clears++
	return nil
}

func (s *externalTestSession) ContextUsage() (int, int, int) {
	return 2, 125, 1 << 20
}

func TestExternalContextAndClear(t *testing.T) {
	for _, name := range []string{"clear", "new"} {
		t.Run(name, func(t *testing.T) {
			session := &externalTestSession{stubSession: newStubSession("external")}
			m := newModel(t.Context(), Options{Backend: "adapter", Session: session}, &backgroundWork{})
			action, found := m.findCommand(name)
			require.True(t, found)
			require.Contains(t, m.describe(action), "keep the current provider")
			_, cmd := m.runSlash("/context")
			info := fmt.Sprint(drain(cmd))
			require.Contains(t, info, "125 bytes")
			require.Contains(t, info, "1 MiB")
			require.NotContains(t, info, "compacts")

			m.state.Turn = &transcript.Turn{RequestID: "running"}
			m, _ = m.runSlash("/" + name)
			require.Zero(t, session.clears)
			require.NotNil(t, m.state.Turn)

			m.state.Turn = nil
			m.scrollback.lines = []string{"previous"}
			m.keep(transcript.UserItem{Text: "previous"})
			m.queue = []queuedPrompt{{text: "unsent"}}
			m.input.SetValue("draft")
			m, cmd = m.runSlash("/" + name)
			require.Contains(t, fmt.Sprint(drain(cmd)), "Conversation cleared. Still using adapter.")
			require.Equal(t, 1, session.clears)
			require.Empty(t, m.scrollback.lines)
			require.Empty(t, m.exported)
			require.Empty(t, m.queue)
			require.Equal(t, "unsent\ndraft", m.input.Value())
			require.Same(t, session, m.session)
		})
	}
}

func TestBackendSwitchStartsAChatWithoutTheStateOfTheOldBackend(t *testing.T) {
	gateway := func(t *testing.T) Options {
		opts := trusted(permissions.ModeDefault)(t)
		opts.Backend = auth.BackendGateway
		return opts
	}
	external := func(t *testing.T) Options {
		opts := chatOnly(t)
		opts.Backend = auth.BackendClaudeCode
		opts.Local = LocalTools{OffReason: "External backend"}
		return opts
	}
	untrustedGateway := func(t *testing.T) Options {
		opts := untrusted(t)
		opts.Backend = auth.BackendGateway
		return opts
	}
	tests := []struct {
		name        string
		from, to    func(*testing.T) Options
		typed       []string
		then        []tea.Msg
		wantCancels int
		wantInput   string
		wantHint    string
		wantTrust   bool
		wantLocalOn bool
	}{
		{name: "a command after a switch to a backend without local tools does not run", from: gateway, to: external, then: typeLine("!ls"),
			wantHint: "Commands with ! need local tools, which are off: External backend"},
		{name: "a switch during a reply stops it and gives the queued prompt back", from: gateway, to: external,
			typed: []string{"first", "second"}, wantCancels: 1, wantInput: "second", wantHint: "Your queued messages are back in the input. Press enter to send them."},
		{name: "a switch to a backend with local tools asks for folder trust", from: external, to: untrustedGateway, wantTrust: true},
		{name: "a switch to a backend with local tools in a trusted folder turns them on", from: external, to: gateway, wantLocalOn: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			old := quietSession("old")
			from, to := tt.from(t), tt.to(t)
			from.Session, to.Session = old, quietSession("new")
			m, _ := newTestModel(t, from)
			for _, line := range tt.typed {
				m, _ = send(m, line)
			}

			m, cmd := m.Update(externalDoneMsg{name: "backend", result: CommandResult{Text: "Switched.", SwitchOptions: &to}})
			for _, msg := range append(drain(cmd), tt.then...) {
				m, _ = m.Update(msg)
			}

			got := m.(model)
			require.Equal(t, "new", got.chatID)
			require.Contains(t, strings.Join(got.scrollback.lines, "\n"), "Switched.")
			require.Nil(t, got.state.Turn)
			require.Empty(t, got.queue)
			require.Len(t, old.cancels, tt.wantCancels)
			require.Equal(t, tt.wantInput, got.input.Value())
			require.Equal(t, tt.wantHint, got.hint)
			require.Equal(t, tt.wantTrust, got.trust != nil)
			require.Equal(t, tt.wantLocalOn, got.localOn)
		})
	}
}

func TestBackendSwitchWhileAnotherChatOpensSaysWhatIsSaved(t *testing.T) {
	tests := []struct {
		name  string
		setup func(*model)
	}{
		{name: "a new chat starts", setup: func(m *model) { m.startingChat = true }},
		{name: "a chat opens", setup: func(m *model) { m.reopening = true }},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			from, to := chatOnly(t), chatOnly(t)
			from.Session, to.Session = quietSession("old"), quietSession("new")
			base, _ := newTestModel(t, from)
			opening := base.(model)
			tt.setup(&opening)

			m, cmd := opening.Update(externalDoneMsg{name: "backend", result: CommandResult{Text: "Switched.", SwitchOptions: &to}})

			printed := fmt.Sprint(drain(cmd))
			require.Equal(t, "old", m.(model).chatID)
			require.Contains(t, printed, "The new backend is saved for your next start")
			require.NotContains(t, printed, "Switched.")
		})
	}
}

// turnEnderStub is a stubSession that ends its own turns.
type turnEnderStub struct{ *stubSession }

func (turnEnderStub) EndsTurns() {}

func TestLongTurnOfABackend(t *testing.T) {
	tests := []struct {
		name        string
		session     func(*stubSession) ChatSession
		wantRunning bool
	}{
		{name: "a coding agent works for longer than the turn limit", session: func(s *stubSession) ChatSession { return turnEnderStub{s} }, wantRunning: true},
		{name: "a hosted reply ends at the turn limit", session: func(s *stubSession) ChatSession { return s }},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			opts := chatOnly(t)
			opts.Session = tt.session(quietSession("c1"))
			m, c := newTestModel(t, opts)
			m, _ = send(m, "run the tests")
			status := chat.StatusMessageFrame{RequestID: m.(model).state.Turn.RequestID, Status: chat.StatusInProgress, Message: "Running go test"}
			c.now = c.now.Add(chat.TurnLimit)

			m, _ = m.Update(sessionEventMsg{session: opts.Session, event: chat.FrameEvent{Frame: status}})
			m, _ = m.Update(tickMsg{})

			require.Equal(t, tt.wantRunning, m.(model).state.Turn != nil)
		})
	}
}
