package tui

import (
	"context"
	"fmt"
	"strings"
	"testing"
	"time"

	tea "charm.land/bubbletea/v2"
	"github.com/charmbracelet/x/ansi"
	"github.com/stretchr/testify/require"

	"github.com/nullify-platform/cli/internal/chat"
	"github.com/nullify-platform/cli/internal/permissions"
)

func TestTrustDuringConnection(t *testing.T) {
	for _, tt := range []struct {
		name, key      string
		changed, allow bool
	}{
		{name: "accepted", key: "1", allow: true},
		{name: "declined", key: "2"},
		{name: "directory changed", key: "1", changed: true},
	} {
		t.Run(tt.name, func(t *testing.T) {
			ready := untrustedRepository(t)
			saved := false
			ready.Local.Trust = func() error { saved = true; return nil }
			opts := Options{Repo: ready.Repo, Local: LocalTools{TrustRoot: ready.Local.TrustRoot}, Connect: func(context.Context) (Options, error) { return ready, nil }}
			m, c := newTestModel(t, opts)
			require.True(t, m.View().AltScreen)
			require.Contains(t, m.View().Content, "Do you trust")
			require.Contains(t, m.View().Content, "Connecting")
			require.NotContains(t, m.View().Content, "● connected")
			c.now = c.now.Add(time.Second)
			m, _ = m.Update(tea.KeyPressMsg{Code: rune(tt.key[0]), Text: tt.key})
			require.False(t, saved)
			require.Nil(t, m.(model).trust)
			require.False(t, m.(model).localOn)
			if tt.changed {
				ready.Local.TrustRoot = "/other"
			}
			m, _ = m.Update(m.Init()())
			require.Equal(t, tt.allow, saved)
			require.Equal(t, tt.allow, m.(model).localOn)
			require.Equal(t, tt.changed, m.(model).trust != nil)
		})
	}
}

func TestFullScreenTranscript(t *testing.T) {
	opts := chatOnly(t)
	opts.History = []chat.HistoryMessage{{Body: "earlier prompt"}, {Body: "earlier answer", IsNullify: true}}
	m, _ := newTestModel(t, opts)
	require.Contains(t, m.View().Content, "earlier prompt")
	require.Contains(t, m.View().Content, "earlier answer")
	for i := range 120 {
		m, _ = m.Update(m.(model).println(fmt.Sprintf("row %03d", i))())
	}
	for _, size := range []tea.WindowSizeMsg{{Width: 245, Height: 68}, {Width: 65, Height: 15}, {Width: 90, Height: 24}} {
		m, _ = m.Update(size)
		view := m.View()
		require.True(t, view.AltScreen)
		rows := strings.Split(view.Content, "\n")
		require.Len(t, rows, size.Height)
		for _, line := range rows {
			require.LessOrEqual(t, ansi.StringWidth(line), size.Width)
		}
		require.Contains(t, rows[size.Height-1], "connected")
		require.Contains(t, view.Content, "row 119")
		m, _ = m.Update(tea.KeyPressMsg{Code: tea.KeyPgUp})
		require.NotContains(t, m.View().Content, "row 119")
		m, _ = m.Update(tea.KeyPressMsg{Code: tea.KeyEnd})
		require.Contains(t, m.View().Content, "row 119")
	}
	m, _ = m.Update(tea.MouseWheelMsg{Button: tea.MouseWheelUp})
	require.NotContains(t, m.View().Content, "row 119")
	m, _ = m.Update(reopenedMsg{session: quietSession("new")})
	require.NotContains(t, m.View().Content, "row 118")
	require.Empty(t, m.(model).scrollback.lines)
}

func TestTrustNeedsVisibleChoices(t *testing.T) {
	opts := untrustedRepository(t)
	m, c := newTestModel(t, opts)
	m, _ = m.Update(tea.WindowSizeMsg{Width: 40, Height: 7})
	require.Contains(t, m.View().Content, "Enlarge")
	c.now = c.now.Add(time.Second)
	m, _ = m.Update(tea.KeyPressMsg{Code: tea.KeyEnter})
	require.False(t, m.(model).localOn)
	require.NotNil(t, m.(model).trust)
}

func TestNarrowTerminalShowsMode(t *testing.T) {
	opts := trusted(permissions.ModeDefault)(t)
	opts.Repo = chat.Repo{Remote: "github.com/acme/project", Branch: strings.Repeat("a", 90)}
	m, _ := newTestModel(t, opts)
	m, _ = m.Update(tea.WindowSizeMsg{Width: 70, Height: 20})
	require.Contains(t, m.View().Content, "ask before edits and commands")
}

func TestOpeningFailure(t *testing.T) {
	opts := Options{Connect: func(context.Context) (Options, error) { return Options{}, context.DeadlineExceeded }}
	m, _ := newTestModel(t, opts)
	m, _ = m.Update(m.Init()())
	require.ErrorIs(t, m.(model).openErr, context.DeadlineExceeded)
	require.True(t, m.(model).quitting)
}

func TestPostureTimeout(t *testing.T) {
	opts := chatOnly(t)
	opts.StatusLine = func(context.Context) (string, error) { return "", context.DeadlineExceeded }
	m, _ := newTestModel(t, opts)
	m, _ = m.Update(m.(model).refreshStatus()())
	require.Contains(t, m.View().Content, "posture timed out · /posture to retry")
}
