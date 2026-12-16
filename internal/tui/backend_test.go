package tui

import (
	"context"
	"fmt"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"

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
