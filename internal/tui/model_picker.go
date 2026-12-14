package tui

import (
	tea "charm.land/bubbletea/v2"
	"github.com/nullify-platform/cli/internal/chat"
)

func (m model) modelLabel() string {
	for _, opt := range m.opts.Models {
		if m.opts.ModelID == "" && opt.Default {
			return "Auto (" + chat.SafeLine(opt.Name) + ")"
		}
		if m.opts.ModelID == opt.ID {
			return chat.SafeLine(opt.Name)
		}
	}
	return "Auto"
}

func runModel(m model, args string) (model, tea.Cmd) {
	if args != "" {
		id, err := (chat.General{Models: m.opts.Models}).SelectModel(args)
		if err != nil {
			m.setHint(err.Error())
			return m, nil
		}
		m.opts.ModelID = id
		m.setHint("Next message · " + m.modelLabel())
		return m, nil
	}
	if len(m.opts.Models) == 0 {
		return m, m.println("Auto · This server does not offer a model list.")
	}
	p := &infoPanel{kind: infoList, instant: true, title: "Choose a model for the next messages", items: []string{"Auto · server default"}, help: "↑ ↓ move · Enter select · Esc cancel"}
	for _, opt := range m.opts.Models {
		label := chat.SafeLine(opt.Name + " · " + opt.ID)
		if opt.Default {
			label += " · default"
		}
		if m.opts.ModelID == opt.ID {
			p.selected = len(p.items)
		}
		p.items = append(p.items, label)
	}
	p.items[p.selected] += " · selected"
	p.onPick = func(m model, i int) (model, tea.Cmd) {
		id := "auto"
		if i > 0 {
			id = m.opts.Models[i-1].ID
		}
		return runModel(m.closeInfo(), id)
	}
	return m.showInfo(p), nil
}
