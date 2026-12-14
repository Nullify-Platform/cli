package tui

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	tea "charm.land/bubbletea/v2"
	"github.com/stretchr/testify/require"

	"github.com/nullify-platform/cli/internal/chat"
	"github.com/nullify-platform/cli/internal/tui/transcript"
)

func TestCompletionOwnsArrowsAndDoesNotExecute(t *testing.T) {
	for _, prefix := range []string{"/", "/i", "/c", "/e", "/he"} {
		t.Run(prefix, func(t *testing.T) {
			opts := chatOnly(t)
			opts.Folder = t.TempDir()
			m, _ := newTestModel(t, opts)
			original := m.(model)
			original.addHistory("previous message")
			m, _ = original.Update(tea.PasteMsg{Content: prefix})
			suggestions := m.(model).completions
			require.NotEmpty(t, suggestions)
			m, _ = m.Update(tea.KeyPressMsg{Code: tea.KeyDown})
			require.Equal(t, prefix, m.(model).input.Value())
			index := min(1, len(suggestions)-1)
			require.Equal(t, index, m.(model).choice)
			m, cmd := m.Update(tea.KeyPressMsg{Code: tea.KeyEnter})
			require.Nil(t, cmd)
			require.Equal(t, suggestions[index]+" ", m.(model).input.Value())
			require.False(t, m.(model).quitting)
			require.NoFileExists(t, filepath.Join(opts.Folder, "NULLIFY.md"))
		})
	}
}

func TestChatOnlyInitDoesNotWrite(t *testing.T) {
	opts := chatOnly(t)
	opts.Folder = t.TempDir()
	m, _ := newTestModel(t, opts)
	m, _ = send(m, "/init force")
	_, err := os.Stat(filepath.Join(opts.Folder, "NULLIFY.md"))
	require.ErrorIs(t, err, os.ErrNotExist)
	require.Contains(t, m.(model).hint, "trusted folder")
}

func TestMouseEditingAndSelection(t *testing.T) {
	var copied string
	base, _ := newTestModel(t, chatOnly(t))
	m := base.(model)
	m.writeClipboard = func(s string) error { copied = s; return nil }
	m.input.SetValue("abc")
	m = m.mouse(tea.MouseClickMsg{X: 3, Y: 26, Button: tea.MouseLeft})
	m = m.mouse(tea.MouseReleaseMsg{X: 3, Y: 26, Button: tea.MouseLeft})
	next, _ := m.Update(tea.KeyPressMsg{Code: 'd', Text: "d"})
	m = next.(model)
	require.Equal(t, "adbc", m.input.Value())
	m = m.mouse(tea.MouseClickMsg{X: 2, Y: 26, Button: tea.MouseLeft})
	m = m.mouse(tea.MouseReleaseMsg{X: 4, Y: 26, Button: tea.MouseLeft})
	m = m.copySelection()
	require.Equal(t, "ad", copied)
	require.Equal(t, "adbc", m.input.Value())
	next, _ = m.Update(m.println("first row\nsecond row")())
	m = next.(model).mouse(tea.MouseClickMsg{X: 3, Y: 1, Button: tea.MouseLeft})
	m = m.mouse(tea.MouseReleaseMsg{X: 6, Y: 0, Button: tea.MouseLeft})
	require.Equal(t, "row\nsec", m.pointer.text)
	next, _ = m.Update(tea.KeyPressMsg{Code: 'c', Mod: tea.ModCtrl})
	require.Equal(t, "row\nsec", copied)
	require.Empty(t, next.(model).pointer.text)
}

func TestMultilineDraftSurvivesResize(t *testing.T) {
	base, _ := newTestModel(t, chatOnly(t))
	m := base.(model)
	m.addHistory("previous message")
	text := strings.Repeat("line\n", 15) + "last line"
	var next tea.Model
	next, _ = m.Update(tea.PasteMsg{Content: text})
	next, _ = next.Update(tea.WindowSizeMsg{Width: 56, Height: 10})
	require.Contains(t, next.View().Content, "last line")
	next, _ = next.Update(tea.KeyPressMsg{Code: tea.KeyUp})
	require.Equal(t, text, next.(model).input.Value())
}

func TestSessionBoundaries(t *testing.T) {
	opts := chatOnly(t)
	opts.History = []chat.HistoryMessage{{Body: "answer one", IsNullify: true}}
	base, _ := newTestModel(t, opts)
	first := base.(model)
	require.Contains(t, first.markdown(), "answer one")
	old := first.println("late message")()
	cleared, _ := first.generalLoaded(generalMsg{general: chat.General{ChatID: first.chatID}})
	cleared, _ = cleared.Update(old)
	require.Empty(t, cleared.(model).exported)
	require.NotContains(t, cleared.View().Content, "late message")
	failed, _ := first.reopened(reopenedMsg{err: errors.New("offline")})
	require.Contains(t, failed.(model).markdown(), "answer one")
	resumed, _ := first.reopened(reopenedMsg{session: quietSession("c2"), history: []chat.HistoryMessage{{Body: "answer two", IsNullify: true}}})
	require.NotContains(t, resumed.(model).markdown(), "answer one")
	require.Contains(t, resumed.(model).markdown(), "answer two")
}

func TestModelPickerUsesOnlyServerOptions(t *testing.T) {
	opts := chatOnly(t)
	opts.Models = []chat.ModelOption{{ID: "one", Name: "First", Default: true}, {ID: "two", Name: "Second"}}
	m, _ := newTestModel(t, opts)
	m, _ = send(m, "/model")
	require.Contains(t, m.View().Content, "First")
	m, _ = m.Update(tea.KeyPressMsg{Code: tea.KeyDown})
	m, _ = m.Update(tea.KeyPressMsg{Code: tea.KeyDown})
	m, _ = m.Update(tea.KeyPressMsg{Code: tea.KeyEnter})
	require.Equal(t, "two", m.(model).opts.ModelID)
	m, _ = send(m, "/model unlisted")
	require.Equal(t, "two", m.(model).opts.ModelID)
	m, _ = send(m, "/model auto")
	require.Empty(t, m.(model).opts.ModelID)
}

func TestPostureRetryWinsOverSlowStartup(t *testing.T) {
	base, _ := newTestModel(t, chatOnly(t))
	m, _ := base.Update(externalDoneMsg{name: "posture", result: CommandResult{Posture: "1 urgent"}})
	m, _ = m.Update(postureMsg{err: errors.New("offline")})
	require.Equal(t, "1 urgent", m.(model).status.posture)
}

func TestReflowRestoresTruncatedTool(t *testing.T) {
	base, _ := newTestModel(t, chatOnly(t))
	m := base.(model)
	m.width = 22
	m, cmd := m.apply(transcript.Print{Item: transcript.ToolItem{Name: "An activity with a long title"}})
	next, _ := m.Update(cmd())
	require.NotContains(t, next.View().Content, "long title")
	next, _ = next.Update(tea.WindowSizeMsg{Width: 90, Height: 30})
	require.Contains(t, next.View().Content, "long title")
}

func TestReviewScope(t *testing.T) {
	s, err := reviewOptions("--staged -- src/ pkg/")
	require.NoError(t, err)
	require.True(t, s.Staged)
	require.Equal(t, []string{"src/", "pkg/"}, s.Paths)
	_, err = reviewOptions("--staged --base main")
	require.Error(t, err)
}
