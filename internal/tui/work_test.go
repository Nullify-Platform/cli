package tui

import (
	"context"
	"fmt"
	"net/http"
	"strings"
	"testing"

	tea "charm.land/bubbletea/v2"
	"github.com/stretchr/testify/require"

	"github.com/nullify-platform/cli/internal/apierror"
	"github.com/nullify-platform/cli/internal/output"
)

func TestWorkBrowser(t *testing.T) {
	base, _ := newTestModel(t, chatOnly(t))
	first := output.WorkItem{ID: "A", Title: "Check owner", Context: "View only", Status: "Blocked"}
	second := output.WorkItem{ID: "B", Title: "Check version", Open: func(ctx context.Context) (string, error) {
		return strings.Repeat("Example question ", 20) + "final word", ctx.Err()
	}}
	page := &output.WorkPage{Title: "Inbox", Number: 1, More: true, Items: []output.WorkItem{first, second}, Text: "Inbox text"}
	page.Load = func(_ context.Context, n int, _ string) (*output.WorkPage, error) {
		if n == 2 {
			return nil, fmt.Errorf("read page: %w", &apierror.APIError{StatusCode: http.StatusForbidden, Message: "raw response"})
		}
		return &output.WorkPage{Title: "Inbox", Number: 1, Items: []output.WorkItem{second, first}, Text: "Refreshed text"}, nil
	}

	v, _ := base.Update(tea.WindowSizeMsg{Width: 42, Height: 10})
	v, _ = v.Update(externalDoneMsg{result: CommandResult{Work: page}})
	require.Contains(t, v.View().Content, "Blocked · Check owner")
	v, _ = v.Update(tea.KeyPressMsg{Code: tea.KeyDown})
	v, load := v.Update(tea.KeyPressMsg{Code: tea.KeyEnter})
	v, cmd := v.Update(tea.KeyPressMsg{Code: tea.KeyEnter})
	require.Nil(t, cmd)
	v, _ = v.Update(tea.MouseClickMsg{X: 5, Y: 4, Button: tea.MouseLeft})
	require.Equal(t, 1, v.(model).info.selected)
	v, _ = v.Update(tea.KeyPressMsg{Code: tea.KeyEsc})
	require.ErrorIs(t, load().(workDoneMsg).err, context.Canceled)

	v, load = v.Update(tea.KeyPressMsg{Code: tea.KeyEnter})
	late := load()
	v, _ = v.Update(tea.KeyPressMsg{Code: tea.KeyEsc})
	v, load = v.Update(tea.KeyPressMsg{Code: tea.KeyRight})
	v, _ = v.Update(late)
	require.Contains(t, v.View().Content, "Loading")
	v, _ = v.Update(load())
	require.Contains(t, v.View().Content, "Access denied · r refresh")
	require.NotContains(t, v.View().Content, "raw response")

	v, load = v.Update(tea.KeyPressMsg{Code: 'r', Text: "r"})
	v, _ = v.Update(load())
	require.Equal(t, 0, v.(model).info.selected)
	require.Contains(t, v.View().Content, "❯ Check version")

	v, load = v.Update(tea.KeyPressMsg{Code: tea.KeyEnter})
	v, _ = v.Update(load())
	require.NotContains(t, v.View().Content, "final word")
	v, _ = v.Update(tea.MouseWheelMsg{Button: tea.MouseWheelDown})
	require.Equal(t, 1, v.(model).info.top)
	v, _ = v.Update(tea.WindowSizeMsg{Width: 56, Height: 10})
	v, _ = v.Update(tea.KeyPressMsg{Code: tea.KeyEnd})
	require.Contains(t, v.View().Content, "final word")
	v, _ = v.Update(tea.KeyPressMsg{Code: tea.KeyEsc})
	require.Contains(t, v.View().Content, "❯ Check version")
	v, cmd = v.Update(tea.KeyPressMsg{Code: tea.KeyEsc})
	require.Nil(t, v.(model).info)
	v, _ = v.Update(cmd())
	require.Contains(t, v.View().Content, "Refreshed text")
}

func TestWorkResultDoesNotTakeFocus(t *testing.T) {
	v, _ := newTestModel(t, chatOnly(t))
	msg := externalDoneMsg{result: CommandResult{Text: "queue", Work: &output.WorkPage{Items: []output.WorkItem{{ID: "a"}}}}}
	v, _ = v.Update(tea.PasteMsg{Content: "next question"})
	v, _ = v.Update(msg)
	require.Nil(t, v.(model).info)
	require.Equal(t, "next question", v.(model).input.Value())

	m := v.(model)
	m.input.Reset()
	m.resetTranscript()
	v, cmd := m.Update(msg)
	require.Nil(t, cmd)
	require.Nil(t, v.(model).info)

	m = m.openInfo(newConfirm("Existing question", nil, "yes", "no", nil))
	msg.generation = m.generation
	v, _ = m.Update(msg)
	require.Equal(t, infoConfirm, v.(model).info.kind)
}

func TestDirectoryBackAndCancel(t *testing.T) {
	base, _ := newTestModel(t, chatOnly(t))
	child := &output.WorkPage{Title: "Channels", Number: 1, Items: []output.WorkItem{{ID: "C1", Title: "Payments"}}}
	parent := &output.WorkPage{Title: "Integrations", Number: 1, Unpaged: true, Items: []output.WorkItem{
		{ID: "A", Title: "Linear"},
		{ID: "B", Title: "Slack", Browse: func(ctx context.Context) (*output.WorkPage, error) {
			return child, ctx.Err()
		}},
	}}
	m, _ := base.Update(externalDoneMsg{result: CommandResult{Work: parent}})
	target := screenPosition(t, m, "Slack")
	m, _ = m.Update(tea.MouseClickMsg(target))
	require.Contains(t, m.View().Content, "❯ Slack")
	m, load := m.Update(tea.KeyPressMsg{Code: tea.KeyEnter})
	m, _ = m.Update(tea.KeyPressMsg{Code: tea.KeyEsc})
	m, _ = m.Update(load())
	require.Contains(t, m.View().Content, "❯ Slack")
	m, load = m.Update(tea.KeyPressMsg{Code: tea.KeyEnter})
	m, _ = m.Update(load())
	require.Contains(t, m.View().Content, "❯ Payments")
	require.Contains(t, m.View().Content, "Esc back")
	m, _ = m.Update(tea.WindowSizeMsg{Width: 42, Height: 10})
	m, cmd := m.Update(tea.KeyPressMsg{Code: tea.KeyEsc})
	require.Nil(t, cmd)
	require.Contains(t, m.View().Content, "❯ Slack")
	require.Empty(t, m.(model).scrollback.lines)
}
