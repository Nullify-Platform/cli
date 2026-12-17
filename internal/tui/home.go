package tui

import (
	"context"
	"time"

	tea "charm.land/bubbletea/v2"
	"github.com/nullify-platform/cli/internal/chat"
)

type homeRow struct{ name, label, summary string }
type homeState struct {
	open   bool
	id     uint64
	cancel context.CancelFunc
	rows   []homeRow
}
type homeLoadedMsg struct {
	id      uint64
	index   int
	summary string
}

func runHome(m model, _ string) (model, tea.Cmd) {
	if m.state.Turn != nil || m.hookPending || m.reopening || m.startingChat || m.running != nil || m.userRun != nil || len(m.external) > 0 {
		m.setHint("Wait for the current operation to finish")
		return m, nil
	}
	m.home.open = true
	cmd := m.refreshHome()
	return m, cmd
}

func (m *model) refreshHome() tea.Cmd {
	if m.home.cancel != nil {
		m.home.cancel()
	}
	ctx, cancel := context.WithTimeout(m.ctx, 8*time.Second)
	m.home.cancel = cancel
	m.home.id++
	id := m.home.id
	m.home.rows = nil
	var cmds []tea.Cmd
	for _, c := range m.opts.Commands {
		if c.HomeLabel == "" {
			continue
		}
		index := len(m.home.rows)
		m.home.rows = append(m.home.rows, homeRow{c.Name, c.HomeLabel, "Loading…"})
		cmds = append(cmds, m.rt.track(func() tea.Msg {
			result, err := c.Run(ctx, "")
			summary := "Unavailable"
			if page := result.Work; err == nil && page != nil {
				summary = "None"
				if len(page.Items) > 0 {
					item := page.Items[0]
					summary = joinNonEmpty(" · ", item.Status, item.Title)
				}
				if page.Scope != "" {
					summary += " · " + page.Scope
				}
			}
			return homeLoadedMsg{id, index, chat.SafeLine(summary)}
		}))
	}
	return tea.Batch(cmds...)
}
