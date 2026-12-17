package tui

import (
	"context"
	"strings"
	"testing"

	tea "charm.land/bubbletea/v2"
	"github.com/stretchr/testify/require"

	"github.com/nullify-platform/cli/internal/output"
)

func TestHomeNavigation(t *testing.T) {
	opts := chatOnly(t)
	opts.Commands = []ExternalCommand{{Name: "tickets", HomeLabel: "My tickets", Run: func(context.Context, string) (CommandResult, error) {
		return CommandResult{Work: &output.WorkPage{Items: []output.WorkItem{{Title: "Restore CI"}}}}, nil
	}}}
	m := newModel(t.Context(), opts, &backgroundWork{})
	m.width, m.height = 100, 30
	m.scrollback.lines = []string{"Previous conversation"}
	m, load := m.runSlash("/home")
	require.True(t, m.showWelcome())
	old := load()
	m, load = m.runSlash("/home")
	n, _ := m.Update(old)
	require.Equal(t, "Loading…", n.(model).home.rows[0].summary)
	n, _ = m.Update(load())
	m = n.(model)
	lines, _ := m.welcome(20)
	require.Contains(t, strings.Join(lines, " "), "Restore CI")
	n, _ = m.handleKey(tea.KeyPressMsg{Code: tea.KeyEsc})
	m = n.(model)
	require.False(t, m.showWelcome())
	require.Contains(t, strings.Join(m.scrollback.lines, " "), "Previous conversation")
	m, _ = m.runSlash("/tickets --help")
	require.Contains(t, strings.Join(m.helpLines(), " "), "/tickets")
	require.NotContains(t, strings.Join(m.helpLines(), " "), "/resume")
}
