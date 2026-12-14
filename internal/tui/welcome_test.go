package tui

import (
	"strings"
	"testing"

	tea "charm.land/bubbletea/v2"
	"github.com/charmbracelet/x/ansi"
	"github.com/stretchr/testify/require"

	"github.com/nullify-platform/cli/internal/chat"
)

func screenPosition(t *testing.T, m tea.Model, label string) tea.Mouse {
	t.Helper()
	for y, line := range strings.Split(ansi.Strip(m.View().Content), "\n") {
		if before, _, ok := strings.Cut(line, label); ok {
			return tea.Mouse{X: ansi.StringWidth(before) + 1, Y: y, Button: tea.MouseLeft}
		}
	}
	t.Fatalf("missing %q in %s", label, m.View().Content)
	return tea.Mouse{}
}

func TestWelcomeShortcuts(t *testing.T) {
	for _, tt := range []struct {
		label, command string
		width, height  int
		color          bool
	}{
		{"Action items", "/inbox", 96, 24, true},
		{"Repo context", "/repo", 100, 24, true},
		{"Cloud network", "/network", 100, 24, true},
		{"/resume", "/resume", 73, 24, false},
		{"Continue a chat", "/resume", 245, 68, true},
		{"/inbox", "/inbox", 42, 16, false},
	} {
		t.Run(tt.label, func(t *testing.T) {
			opts := chatOnly(t)
			opts.Color = tt.color
			opts.Commands = []ExternalCommand{{Name: "inbox"}, {Name: "repo"}, {Name: "network"}}
			opts.Cwd = "/work/日本語"
			m, _ := newTestModel(t, opts)
			m, _ = m.Update(tea.WindowSizeMsg{Width: tt.width, Height: tt.height})
			require.NotContains(t, m.View().Content, "/campaigns")
			button := screenPosition(t, m, tt.label)
			m, cmd := m.Update(tea.MouseClickMsg(button))
			require.Nil(t, cmd)
			require.Empty(t, m.(model).input.Value())
			m, cmd = m.Update(tea.MouseReleaseMsg(button))
			require.Nil(t, cmd)
			require.Equal(t, tt.command+" ", m.(model).input.Value())
			require.Empty(t, m.(model).completions)
			require.Nil(t, m.(model).state.Turn)
			m, _ = m.Update(tea.KeyPressMsg{Code: '_', Mod: tea.ModCtrl})
			require.Empty(t, m.(model).input.Value())
		})
	}
}

func TestWelcomeSelectionAndDraft(t *testing.T) {
	m, _ := newTestModel(t, chatOnly(t))
	start := screenPosition(t, m, "/resume")
	end := start
	end.X += 6
	m, _ = m.Update(tea.MouseClickMsg(start))
	m, _ = m.Update(tea.MouseReleaseMsg(end))
	require.Equal(t, "resume", m.(model).pointer.text)
	require.Empty(t, m.(model).input.Value())
	m, _ = m.Update(tea.KeyPressMsg{Code: tea.KeyEscape})
	m, _ = m.Update(tea.PasteMsg{Content: "my draft"})
	m, _ = m.Update(tea.MouseClickMsg(start))
	m, _ = m.Update(tea.MouseReleaseMsg(start))
	require.Equal(t, "my draft", m.(model).input.Value())
}

func TestStatusFitsWholeFields(t *testing.T) {
	opts := chatOnly(t)
	opts.Repo = chat.Repo{Remote: "github.com/acme/payments", Branch: strings.Repeat("長", 50)}
	opts.Local = LocalTools{Runner: stubRunner{}}
	m, _ := newTestModel(t, opts)
	m, _ = m.Update(tea.WindowSizeMsg{Width: 54, Height: 18})
	require.Equal(t, "  acme · acme/payments · ask before edits and commands", m.(model).statusView())
}

func TestProgressFollowsPrompt(t *testing.T) {
	opts := chatOnly(t)
	opts.History = []chat.HistoryMessage{{Body: "First question"}}
	base, _ := newTestModel(t, opts)
	m := base.(model)
	m.external = 1
	prompt := screenPosition(t, m, "First question")
	progress := screenPosition(t, m, "Running the slash command")
	require.Equal(t, prompt.Y+2, progress.Y)
	require.Len(t, strings.Split(m.screen(), "\n"), m.height)
}

func TestThemeRedrawsExistingReplies(t *testing.T) {
	opts := chatOnly(t)
	opts.Color = true
	opts.StateDir = t.TempDir()
	opts.History = []chat.HistoryMessage{{Body: "Try `/inbox`", IsNullify: true}}
	m, _ := newTestModel(t, opts)
	dark := strings.Join(m.(model).scrollback.lines, "\n")
	require.NotEqual(t, ansi.Strip(dark), dark)
	m, _ = update(m, typeLine("/theme light")...)
	light := strings.Join(m.(model).scrollback.lines, "\n")
	require.NotEqual(t, dark, light)
	require.Contains(t, light, "/inbox")
	m, _ = update(m, typeLine("/theme none")...)
	plain := strings.Join(m.(model).scrollback.lines, "\n")
	require.Contains(t, plain, "/inbox")
	require.Equal(t, ansi.Strip(plain), plain)
}
