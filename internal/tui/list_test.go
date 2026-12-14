package tui

import (
	"strings"
	"testing"

	tea "charm.land/bubbletea/v2"
	"github.com/charmbracelet/x/ansi"
	"github.com/stretchr/testify/require"

	"github.com/nullify-platform/cli/internal/chat"
)

func TestResumeFilter(t *testing.T) {
	v, _ := newTestModel(t, chatOnly(t))
	v, _ = v.Update(sessionsMsg{
		query: "jek",
		sessions: []chat.SessionSummary{
			{ID: "one", Title: "Project"},
			{ID: "two", Title: "Jekyll 東京"},
			{ID: "three", Title: "Jekyll"},
		},
		here: map[string]bool{"three": true},
	})
	p := v.(model).picker
	require.Equal(t, "three", p.sessions[0].ID)
	v, _ = v.Update(tea.KeyPressMsg{Code: tea.KeyDown})
	require.Equal(t, 1, p.selected)
	v, _ = v.Update(tea.PasteMsg{Content: "YLL\n東京"})
	require.Zero(t, p.selected)
	require.Len(t, p.sessions, 1)
	require.Equal(t, "two", p.sessions[0].ID)
	v, _ = v.Update(tea.KeyPressMsg{Code: tea.KeyBackspace})
	require.Equal(t, "jekYLL 東", p.query)
	v, _ = v.Update(tea.KeyPressMsg{Code: 'x', Text: "x"})
	require.Contains(t, v.View().Content, "No matching chats on this page.")
	require.NotContains(t, v.View().Content, "Enter open")
	v, cmd := v.Update(tea.KeyPressMsg{Code: tea.KeyEnter})
	require.Nil(t, cmd)
	v, _ = v.Update(tea.KeyPressMsg{Code: 'u', Mod: tea.ModCtrl})
	require.Len(t, p.sessions, 3)
	v, _ = v.Update(tea.PasteMsg{Content: "ONE"})
	require.Len(t, p.sessions, 1)
	require.Equal(t, "one", p.sessions[0].ID)
	v, _ = v.Update(tea.KeyPressMsg{Code: tea.KeyEsc})
	require.Nil(t, v.(model).picker)
	require.Empty(t, v.(model).input.Value())
}

func TestResumeFilterDuringPageLoad(t *testing.T) {
	opts := chatOnly(t)
	opts.API = &pagedChatAPI{}
	base, _ := newTestModel(t, opts)
	m, load := runResume(base.(model), "saved")
	v, _ := m.Update(load())
	v, load = v.Update(tea.KeyPressMsg{Code: tea.KeyRight})
	v, _ = v.Update(tea.KeyPressMsg{Code: 'u', Mod: tea.ModCtrl})
	v, cmd := v.Update(tea.KeyPressMsg{Code: tea.KeyEnter})
	require.Nil(t, cmd)
	v, _ = v.Update(tea.PasteMsg{Content: "old"})
	v, _ = v.Update(load())
	require.Equal(t, "old", v.(model).picker.query)
	require.Contains(t, v.View().Content, "second page")
	require.Contains(t, v.View().Content, "page 2")
}

func TestResumeDoesNotInterruptDraft(t *testing.T) {
	opts := chatOnly(t)
	opts.API = &pagedChatAPI{}
	base, _ := newTestModel(t, opts)
	m, load := runResume(base.(model), "")
	v, _ := m.Update(tea.PasteMsg{Content: "A new question"})
	v, _ = v.Update(load())
	require.Nil(t, v.(model).picker)
	require.Equal(t, "A new question", v.(model).input.Value())
}

func TestListPointer(t *testing.T) {
	opts := chatOnly(t)
	opts.API = &pagedChatAPI{}
	opts.Models = []chat.ModelOption{{ID: "swift", Name: "Swift"}, {ID: "deep", Name: "Deep"}}
	base, _ := newTestModel(t, opts)
	for _, size := range []tea.WindowSizeMsg{{Width: 42, Height: 10}, {Width: 180, Height: 35}} {
		v, _ := base.Update(size)
		m, load := runResume(v.(model), "")
		v, _ = m.Update(load())
		v, _ = v.Update(tea.KeyPressMsg{Code: tea.KeyEnd})
		row := func(text string) int {
			for i, s := range strings.Split(ansi.Strip(v.View().Content), "\n") {
				if strings.Contains(s, text) {
					return i
				}
			}
			t.Fatalf("missing %q in %s", text, v.View().Content)
			return -1
		}
		require.Equal(t, tea.MouseModeCellMotion, v.View().MouseMode)
		y := row("saved 18")
		v, _ = v.Update(tea.MouseClickMsg{X: size.Width - 1, Y: y, Button: tea.MouseLeft})
		require.Equal(t, 19, v.(model).picker.selected)
		v, cmd := v.Update(tea.MouseClickMsg{X: 5, Y: y, Button: tea.MouseLeft})
		require.Nil(t, cmd)
		require.Equal(t, 18, v.(model).picker.selected)
		require.Equal(t, y, row("❯ saved 18"))
		v, _ = v.Update(tea.MouseWheelMsg{X: 5, Y: y, Button: tea.MouseWheelDown})
		require.Equal(t, 19, v.(model).picker.selected)
		v, _ = v.Update(tea.KeyPressMsg{Code: tea.KeyEsc})
		v, _ = runModel(v.(model), "")
		v, _ = v.Update(tea.MouseClickMsg{X: 5, Y: row("Deep"), Button: tea.MouseLeft})
		require.Equal(t, 2, v.(model).info.selected)
		v, _ = v.Update(tea.KeyPressMsg{Code: tea.KeyHome})
		require.Zero(t, v.(model).info.selected)
		v, _ = v.Update(tea.KeyPressMsg{Code: tea.KeyPgDown})
		require.Equal(t, 2, v.(model).info.selected)
		require.Empty(t, v.(model).opts.ModelID)
		v, _ = v.Update(tea.KeyPressMsg{Code: tea.KeyF2})
		require.NotEqual(t, tea.MouseModeCellMotion, v.View().MouseMode)
		v, _ = v.Update(tea.MouseClickMsg{X: 5, Y: row("Swift"), Button: tea.MouseLeft})
		require.Equal(t, 2, v.(model).info.selected)
		v, _ = v.Update(tea.KeyPressMsg{Code: tea.KeyF2})
		v, _ = v.Update(tea.KeyPressMsg{Code: tea.KeyEnter})
		require.Equal(t, "deep", v.(model).opts.ModelID)
		m = v.(model).openInfo(newConfirm("Confirm", nil, "yes", "no", nil))
		require.False(t, m.canPointList())
		m = m.openInfo(&infoPanel{kind: infoList, items: []string{"First", "Second"}})
		require.False(t, m.canPointList())
	}
}

func TestPickerIDsSurviveResize(t *testing.T) {
	opts := chatOnly(t)
	title := "Engineering review with additional context"
	opts.Models = []chat.ModelOption{{ID: "review-01", Name: title}, {ID: "review-02", Name: title}}
	v, _ := newTestModel(t, opts)
	v, _ = runModel(v.(model), "")
	v, _ = v.Update(tea.WindowSizeMsg{Width: 42, Height: 10})
	require.Contains(t, v.View().Content, "review-01")
	require.Contains(t, v.View().Content, "review-02")
	v, _ = v.Update(tea.KeyPressMsg{Code: tea.KeyEsc})
	v, _ = v.Update(sessionsMsg{sessions: []chat.SessionSummary{{ID: strings.Repeat("x", 36) + "-42", Title: title}}})
	require.Contains(t, v.View().Content, "-42")
}
