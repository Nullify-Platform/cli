package tui

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	tea "charm.land/bubbletea/v2"
	"github.com/charmbracelet/x/ansi"
	"github.com/stretchr/testify/require"

	"github.com/nullify-platform/cli/internal/chat"
	"github.com/nullify-platform/cli/internal/tui/transcript"
)

func TestCompletionOwnsArrowsAndDoesNotExecute(t *testing.T) {
	for _, prefix := range []string{"/", "/i", "/c", "/e", "/h"} {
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
	m, _ = m.mouse(tea.MouseClickMsg{X: 3, Y: 26, Button: tea.MouseLeft})
	m, _ = m.mouse(tea.MouseReleaseMsg{X: 3, Y: 26, Button: tea.MouseLeft})
	next, _ := m.Update(tea.KeyPressMsg{Code: 'd', Text: "d"})
	m = next.(model)
	require.Equal(t, "adbc", m.input.Value())
	m, _ = m.mouse(tea.MouseClickMsg{X: 2, Y: 26, Button: tea.MouseLeft})
	m, _ = m.mouse(tea.MouseReleaseMsg{X: 4, Y: 26, Button: tea.MouseLeft})
	m = m.copySelection()
	require.Equal(t, "ad", copied)
	require.Equal(t, "adbc", m.input.Value())
	next, _ = m.Update(m.println("first row\nsecond row")())
	m, _ = next.(model).mouse(tea.MouseClickMsg{X: 3, Y: 1, Button: tea.MouseLeft})
	m, _ = m.mouse(tea.MouseReleaseMsg{X: 6, Y: 0, Button: tea.MouseLeft})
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

func TestUndoAfterMovingCaret(t *testing.T) {
	for _, method := range []string{"click", "arrow"} {
		t.Run(method, func(t *testing.T) {
			m, _ := newTestModel(t, chatOnly(t))
			for _, k := range typed("abcd") {
				m, _ = m.Update(k)
			}
			switch method {
			case "click":
				m, _ = m.Update(tea.MouseClickMsg{X: 3, Y: 26, Button: tea.MouseLeft})
				m, _ = m.Update(tea.MouseReleaseMsg{X: 3, Y: 26, Button: tea.MouseLeft})
			case "arrow":
				for range 3 {
					m, _ = m.Update(tea.KeyPressMsg{Code: tea.KeyLeft})
				}
			}
			m, _ = m.Update(typed("X")[0])
			require.Equal(t, "aXbcd", m.(model).input.Value())
			m, _ = m.Update(tea.KeyPressMsg{Code: '_', Mod: tea.ModCtrl})
			require.Equal(t, inputSnapshot{value: "abcd", col: 1}, m.(model).snapshot())
		})
	}
}

func TestUndoAfterReflow(t *testing.T) {
	for _, text := range []string{"", "ab", "日本語", "e\u0301", "👩‍💻"} {
		t.Run(text, func(t *testing.T) {
			m, _ := newTestModel(t, chatOnly(t))
			prefix := strings.Repeat("before ", 70) + "\n\n"
			value := prefix + text + "tail\nnext"
			m, _ = m.Update(tea.PasteMsg{Content: value})
			m, _ = m.Update(tea.KeyPressMsg{Code: tea.KeyUp})
			m, _ = m.Update(tea.KeyPressMsg{Code: 'e', Mod: tea.ModCtrl})
			for range 4 {
				m, _ = m.Update(tea.KeyPressMsg{Code: tea.KeyLeft})
			}
			require.Equal(t, 2, m.(model).input.Line())
			before := m.(model).snapshot()
			m, _ = m.Update(typed("X")[0])
			m, _ = m.Update(tea.WindowSizeMsg{Width: 42, Height: 10})
			m, _ = m.Update(tea.KeyPressMsg{Code: '_', Mod: tea.ModCtrl})
			require.Equal(t, before, m.(model).snapshot())
			m, _ = m.Update(typed("Y")[0])
			require.Equal(t, prefix+text+"Ytail\nnext", m.(model).input.Value())
			require.Contains(t, ansi.Strip(m.View().Content), "Ytail")
		})
	}
}

func TestSearchRetainsDraftCursor(t *testing.T) {
	for _, key := range []tea.KeyPressMsg{{Code: tea.KeyEscape}, {Code: 'g', Mod: tea.ModCtrl}, {Code: 'c', Mod: tea.ModCtrl}, {Code: tea.KeyEnter}} {
		t.Run(key.String(), func(t *testing.T) {
			m, _ := newTestModel(t, chatOnly(t))
			m, _ = m.Update(tea.PasteMsg{Content: "draft"})
			m, _ = m.Update(tea.KeyPressMsg{Code: tea.KeyLeft})
			m, _ = m.Update(tea.KeyPressMsg{Code: 'r', Mod: tea.ModCtrl})
			m, _ = m.Update(key)
			require.Nil(t, m.(model).search)
			require.Equal(t, inputSnapshot{value: "draft", col: 4}, m.(model).snapshot())
		})
	}
}

func TestSelectionHintTracksSelection(t *testing.T) {
	base, c := newTestModel(t, chatOnly(t))
	m, _ := base.Update(base.(model).println(strings.Repeat("a row\n", 60))())
	m, _ = m.Update(tea.KeyPressMsg{Code: tea.KeyPgUp})
	press := tea.MouseClickMsg{X: 0, Y: 1, Button: tea.MouseLeft}
	m, _ = m.Update(press)
	m, _ = m.Update(tea.MouseReleaseMsg{X: 5, Y: 1, Button: tea.MouseLeft})
	c.now = c.now.Add(10 * time.Second)
	require.Contains(t, m.View().Content, "Ctrl+C to copy")
	selection := m.(model)
	selection.writeClipboard = func(string) error { return errors.New("no clipboard") }
	m, _ = selection.Update(tea.KeyPressMsg{Code: 'c', Mod: tea.ModCtrl})
	require.Contains(t, m.View().Content, "Clipboard unavailable")
	require.Equal(t, "a row", m.(model).pointer.text)
	m, _ = m.Update(press)
	m, _ = m.Update(tea.MouseReleaseMsg(press))
	require.Contains(t, m.View().Content, "lines above latest")
	require.NotContains(t, m.View().Content, "Ctrl+C to copy")
}

func TestSelectionHintVisibleAtCompactWidthOverRecentHint(t *testing.T) {
	base, _ := newTestModel(t, chatOnly(t))
	m, _ := base.Update(tea.WindowSizeMsg{Width: 52, Height: 16})
	m, _ = m.Update(m.(model).println("Action items and findings\n")())
	// Simulate a recent welcome shortcut hint still within its 4s window.
	mod := m.(model)
	mod.setHint("Enter to run · Ctrl+U to clear")
	m = mod

	m, _ = m.Update(tea.MouseClickMsg{X: 2, Y: 0, Button: tea.MouseLeft})
	m, _ = m.Update(tea.MouseReleaseMsg{X: 8, Y: 0, Button: tea.MouseLeft})
	view := m.View().Content
	require.Contains(t, view, "Ctrl+C to copy")
	require.NotContains(t, view, "Enter to run · Ctrl+U to clear")
}

func TestUndoStaysWithinCurrentDraft(t *testing.T) {
	m, _ := newTestModel(t, chatOnly(t))
	undo := tea.KeyPressMsg{Code: '_', Mod: tea.ModCtrl}
	m, _ = m.Update(tea.PasteMsg{Content: "draft"})
	m, _ = m.Update(tea.KeyPressMsg{Code: tea.KeyLeft})
	before := m.(model).snapshot()
	m, _ = m.Update(tea.KeyPressMsg{Code: 'c', Mod: tea.ModCtrl})
	require.Empty(t, m.(model).input.Value())
	m, _ = m.Update(undo)
	require.Equal(t, before, m.(model).snapshot())

	m, _ = m.Update(typed("X")[0])
	m, _ = m.Update(tea.KeyPressMsg{Code: tea.KeyEnter})
	m, _ = m.Update(undo)
	require.Empty(t, m.(model).input.Value())
	require.Equal(t, "Nothing to undo.", m.(model).hint)
}

func TestUndoHistoryReplacement(t *testing.T) {
	base, _ := newTestModel(t, chatOnly(t))
	initial := base.(model)
	initial.addHistory("previous message")
	m, _ := initial.Update(tea.PasteMsg{Content: "draft"})
	m, _ = m.Update(tea.KeyPressMsg{Code: tea.KeyLeft})
	before := m.(model).snapshot()
	m, _ = m.Update(tea.KeyPressMsg{Code: 'r', Mod: tea.ModCtrl})
	m, _ = m.Update(tea.PasteMsg{Content: "previous"})
	m, _ = m.Update(tea.KeyPressMsg{Code: tea.KeyEnter})
	require.Equal(t, "previous message", m.(model).input.Value())

	m, _ = m.Update(tea.KeyPressMsg{Code: '_', Mod: tea.ModCtrl})
	require.Equal(t, before, m.(model).snapshot())
	m, _ = m.Update(tea.KeyPressMsg{Code: tea.KeyDown})
	require.Equal(t, "draft", m.(model).input.Value())
}
