package tui

import (
	"fmt"
	"os"
	"path/filepath"
	"testing"
	"time"

	tea "charm.land/bubbletea/v2"
	"github.com/stretchr/testify/require"

	"github.com/nullify-platform/cli/internal/chat"
)

func TestCompleteAtCursor(t *testing.T) {
	tests := []struct {
		name, left, right, choice, wantLeft, wantRight string
	}{
		{"file before text", "Read @gui", " before shipping", "@guide.md", "Read @guide.md ", "before shipping"},
		{"two references", "Compare @gui", " with @guide.md", "@guide.md", "Compare @guide.md ", "with @guide.md"},
		{"unicode and newline", "一\n二 @gui", "\n三", "@guide.md", "一\n二 @guide.md", "\n三"},
		{"caret inside a word", "See @g", "ui next", "@guide.md", "See @guide.md ", "next"},
		{"command before args", "/rev", " --staged", "/review", "/review ", "--staged"},
		{"file in a command", "/find @gui", "", "@guide.md", "/find @guide.md ", ""},
		{"path with spaces", "Open @docs", "", "@docs/new file.md", "Open @docs/new file.md ", ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			base, _ := newTestModel(t, chatOnly(t))
			m := base.(model)
			m.files = []string{"guide.md", "docs/new file.md"}
			m.setDraft(tt.left, tt.right)
			m.refreshCompletions()
			require.Equal(t, []string{tt.choice}, m.completions)
			next, cmd := m.Update(tea.KeyPressMsg{Code: tea.KeyEnter})
			require.Nil(t, cmd)
			require.Nil(t, next.(model).state.Turn)
			left, right := next.(model).snapshot().splitAtCursor()
			require.Equal(t, tt.wantLeft, left)
			require.Equal(t, tt.wantRight, right)
			next, _ = next.Update(tea.KeyPressMsg{Code: '_', Mod: tea.ModCtrl})
			require.Equal(t, m.snapshot(), next.(model).snapshot())
		})
	}
}

func TestFileMenuFollowsClickAndSelection(t *testing.T) {
	base, _ := newTestModel(t, chatOnly(t))
	m := base.(model)
	m.files = []string{"guide.md"}
	next, _ := m.Update(tea.PasteMsg{Content: "See @gui"})
	require.Equal(t, []string{"@guide.md"}, next.(model).completions)
	next, _ = next.Update(tea.MouseClickMsg{X: 3, Y: 25, Button: tea.MouseLeft})
	next, _ = next.Update(tea.MouseReleaseMsg{X: 3, Y: 25, Button: tea.MouseLeft})
	require.Empty(t, next.(model).completions)
	next, _ = next.Update(tea.MouseClickMsg{X: 10, Y: 26, Button: tea.MouseLeft})
	next, _ = next.Update(tea.MouseReleaseMsg{X: 10, Y: 26, Button: tea.MouseLeft})
	require.Equal(t, []string{"@guide.md"}, next.(model).completions)
	next, _ = next.Update(tea.MouseClickMsg{X: 6, Y: 25, Button: tea.MouseLeft})
	next, _ = next.Update(tea.MouseReleaseMsg{X: 10, Y: 25, Button: tea.MouseLeft})
	require.True(t, next.(model).input.HasSelection())
	require.Empty(t, next.(model).completions)
}

func TestFileMenuPagesPastFirstWindow(t *testing.T) {
	base, _ := newTestModel(t, chatOnly(t))
	m := base.(model)
	for i := range 12 {
		m.files = append(m.files, fmt.Sprintf("module%02d.go", i))
	}
	next, _ := m.Update(tea.PasteMsg{Content: "Review @module"})
	next, _ = next.Update(tea.KeyPressMsg{Code: tea.KeyPgDown})
	require.Contains(t, next.View().Content, "❯ @module08.go")
	next, _ = next.Update(tea.KeyPressMsg{Code: tea.KeyTab})
	require.Equal(t, "Review @module08.go ", next.(model).input.Value())
}

func TestEmptyFileIndexStopsLoading(t *testing.T) {
	dir := t.TempDir()
	opts := chatOnly(t)
	opts.Cwd = dir
	base, _ := newTestModel(t, opts)
	m := base.(model)
	m.input.SetValue("@")
	cmd := m.refreshCompletions()
	require.NotNil(t, cmd)
	next, cmd := m.Update(cmd())
	require.Nil(t, cmd)
	require.Empty(t, next.(model).completions)
}

func TestFileIndexFiltersUnsafeNames(t *testing.T) {
	dir := t.TempDir()
	require.NoError(t, os.WriteFile(filepath.Join(dir, "guide.md"), nil, 0o600))
	require.NoError(t, os.WriteFile(filepath.Join(dir, "hidden\u202efile.md"), nil, 0o600))
	files := loadFiles([]string{dir}, dir)().(filesMsg).files
	require.Equal(t, []string{"guide.md"}, files)
	base, _ := newTestModel(t, chatOnly(t))
	m := base.(model)
	m.files = files
	for _, s := range []string{"name@example.test", "trailing @gui ", "a\n@guide.md rest"} {
		m.input.SetValue(s)
		m.refreshCompletions()
		require.Empty(t, m.completions, s)
	}
}

func TestCompactChoices(t *testing.T) {
	base, _ := newTestModel(t, chatOnly(t))
	narrow, _ := base.Update(tea.WindowSizeMsg{Width: 42, Height: 10})
	m := narrow.(model)
	prefix := "services/payments/src/connectors/accounting/setup/"
	m.files = []string{prefix + "check.go", prefix + "check_test.go"}
	next, _ := m.Update(tea.PasteMsg{Content: "Explain @check"})
	require.Contains(t, next.View().Content, "check.go")
	require.Contains(t, next.View().Content, "check_test.go")
	require.Contains(t, next.View().Content, "@…/")
	require.Contains(t, next.View().Content, "Tab path · Esc")
	next, _ = next.Update(tea.KeyPressMsg{Code: tea.KeyTab})
	require.Equal(t, "Explain @"+prefix+"check.go ", next.(model).input.Value())

	m.picker = &sessionPicker{
		sessions: []chat.SessionSummary{
			{Title: "Demo chat 01"},
			{Title: "Demo chat 02", UpdatedAt: viewNow.Format(time.RFC3339)},
		},
		selected: 1,
	}
	m.overlay = overlayPicker
	require.Contains(t, m.View().Content, "Demo chat 01")
	require.Contains(t, m.View().Content, "❯ Demo chat 02")
	require.Contains(t, m.View().Content, "just now")

	m.overlay, m.helpTab = overlayHelp, 1
	require.Contains(t, m.View().Content, "Show what Nullify can do")
	require.Contains(t, m.View().Content, "Esc close")
	require.Contains(t, m.View().Content, "╰")
}
