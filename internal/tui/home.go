package tui

import (
	"context"
	"fmt"
	"sort"
	"time"

	tea "charm.land/bubbletea/v2"

	"github.com/nullify-platform/cli/internal/auth"
	"github.com/nullify-platform/cli/internal/chat"
)

type homeRow struct{ name, label, summary string }
type homeState struct {
	open    bool
	id      uint64
	cancel  context.CancelFunc
	rows    []homeRow
	widgets []HomeSection
}
type homeLoadedMsg struct {
	id      uint64
	index   int
	summary string
}
type homeWidgetsMsg struct {
	id      uint64
	widgets []HomeSection
}

func runHome(m model, _ string) (model, tea.Cmd) {
	if m.state.Turn != nil || m.hookPending || m.reopening || m.startingChat || m.hasRunningCalls() || m.userRun != nil || len(m.external) > 0 {
		m.setHint("Wait for the current operation to finish")
		return m, nil
	}
	m.home.open = true
	cmd := m.refreshHome()
	return m, cmd
}

var devHomeOrder = map[string]int{
	"reviews":  1,
	"tickets":  2,
	"inbox":    3,
	"firewall": 4,
	"agents":   5,
	"findings": 6,
}

var secHomeOrder = map[string]int{
	"inbox":     1,
	"campaigns": 2,
	"posture":   3,
	"overrides": 4,
	"pentest":   5,
	"findings":  6,
	"firewall":  7,
	"network":   8,
	"reviews":   9,
	"tickets":   10,
}

var workforceHomeOrder = map[string]int{
	"inbox":  1,
	"search": 2,
	"rules":  3,
	"status": 4,
}

func homeOrderForPersona(mode auth.PersonaMode) map[string]int {
	switch mode {
	case auth.ModeDev:
		return devHomeOrder
	case auth.ModeSec:
		return secHomeOrder
	case auth.ModeWorkforce:
		return workforceHomeOrder
	default:
		return nil
	}
}

func (m *model) refreshHome() tea.Cmd {
	return m.refreshHomeWithExtras(true)
}

func (m *model) refreshHomeWithExtras(includeBudget bool) tea.Cmd {
	if m.home.cancel != nil {
		m.home.cancel()
	}
	ctx, cancel := context.WithTimeout(m.baseCtx(), 8*time.Second)
	m.home.cancel = cancel
	m.home.id++
	id := m.home.id
	m.home.rows = nil
	m.home.widgets = nil

	type homeCmd struct {
		cmd ExternalCommand
		ord int
	}
	order := homeOrderForPersona(m.personaMode)
	var picked []homeCmd
	for i, c := range m.opts.Commands {
		if c.HomeLabel == "" {
			continue
		}
		ord := 100 + i
		if order != nil {
			p, ok := order[c.Name]
			if !ok {
				continue
			}
			ord = p
		}
		picked = append(picked, homeCmd{cmd: c, ord: ord})
	}
	if order != nil {
		sort.SliceStable(picked, func(i, j int) bool { return picked[i].ord < picked[j].ord })
	}

	var cmds []tea.Cmd
	for _, entry := range picked {
		c := entry.cmd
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
	if m.opts.HomeWidgets != nil && m.personaMode != "" {
		fetch := m.opts.HomeWidgets
		mode := m.personaMode
		cmds = append(cmds, m.rt.track(func() tea.Msg {
			widgets, err := fetch(ctx, mode)
			if err != nil {
				return homeWidgetsMsg{id: id}
			}
			return homeWidgetsMsg{id: id, widgets: widgets}
		}))
	}
	if includeBudget {
		if cmd := m.refreshBudget(); cmd != nil {
			cmds = append(cmds, cmd)
		}
	}
	if cmd := m.refreshFleet(); cmd != nil {
		cmds = append(cmds, cmd)
	}
	return tea.Batch(cmds...)
}

// personaHomeRows returns persona-tailored dashboard rows (including dynamic fleet, posture, and AI budget rows)
// when PersonaMode is active. When PersonaMode is unset, it returns m.home.rows unchanged.
func (m model) personaHomeRows() []homeRow {
	if m.personaMode == "" {
		return m.home.rows
	}
	rows := make([]homeRow, 0, len(m.home.rows)+len(m.home.widgets)+3)
	rows = append(rows, m.home.rows...)
	hasAgentsWidget := false
	for _, w := range m.home.widgets {
		cmd := w.Command
		if cmd == "" {
			cmd = "home"
		}
		if cmd == "agents" {
			hasAgentsWidget = true
		}
		rows = append(rows, homeRow{name: cmd, label: w.Label, summary: chat.SafeLine(w.Summary)})
	}

	approvals, running, total := m.fleetCounts()
	agentSummary := "Idle · /agent or /workflow to launch"
	if total > 0 {
		agentSummary = fmt.Sprintf("%d running · %d total", running, total)
		if approvals > 0 {
			agentSummary = fmt.Sprintf("%d needs approval · %s", approvals, agentSummary)
		}
	}

	switch m.personaMode {
	case auth.ModeDev:
		if m.status.posture != "" {
			rows = append(rows, homeRow{name: "status", label: "Repo security", summary: m.status.posture})
		}
		if !hasAgentsWidget {
			rows = append(rows, homeRow{name: "agents", label: "Coding & sandbox agents", summary: agentSummary})
		}
		if meter := m.budgetMeterText(); meter != "" {
			rows = append(rows, homeRow{name: "usage", label: "AI budget", summary: meter})
		}
	case auth.ModeSec:
		if m.status.posture != "" {
			rows = append(rows, homeRow{name: "posture", label: "Posture summary", summary: m.status.posture})
		}
		if !hasAgentsWidget {
			rows = append(rows, homeRow{name: "agents", label: "Agent fleet", summary: agentSummary})
		}
		if meter := m.budgetMeterText(); meter != "" {
			rows = append(rows, homeRow{name: "usage", label: "AI budget", summary: meter})
		}
	case auth.ModeWorkforce:
		if meter := m.budgetMeterText(); meter != "" {
			rows = append(rows, homeRow{name: "usage", label: "AI budget", summary: meter})
		}
	}
	return rows
}
