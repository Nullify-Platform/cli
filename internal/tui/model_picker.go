package tui

import (
	"context"

	tea "charm.land/bubbletea/v2"
	"github.com/nullify-platform/cli/internal/chat"
	"github.com/nullify-platform/cli/internal/tui/transcript"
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
		if m.opts.ChatForModel != nil && (m.state.Turn != nil || m.hookPending || m.reopening || m.startingChat) {
			m.setHint("Choose the model when this reply ends and the chat is open.")
			return m, nil
		}
		m.opts.ModelID = id
		if setter, ok := m.session.(interface{ SetModel(string) }); ok {
			setter.SetModel(id)
		}
		m.setHint("Next message · " + m.modelLabel())
		return m.chatForModel(id)
	}
	if len(m.opts.Models) == 0 {
		return m, m.println("Auto · This server does not offer a model list.")
	}
	p := &infoPanel{kind: infoModel, title: "Choose a model for the next messages", items: []string{"Auto · server default"}, help: "Enter select · Esc cancel"}
	p.compact = []string{"Auto"}
	names := make(map[string]int, len(m.opts.Models))
	for _, opt := range m.opts.Models {
		names[chat.SafeLine(opt.Name)]++
	}
	for _, opt := range m.opts.Models {
		short := chat.SafeLine(opt.Name)
		if short == "" || names[short] > 1 {
			short = chat.SafeLine(opt.ID)
		}
		p.compact = append(p.compact, short)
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
	p.compact[p.selected] = "* " + p.compact[p.selected]
	for _, label := range p.items {
		p.fullWidth = max(p.fullWidth, transcript.Cells(label))
	}
	p.onPick = func(m model, i int) (model, tea.Cmd) {
		id := "auto"
		if i > 0 {
			id = m.opts.Models[i-1].ID
		}
		return runModel(m.closeInfo(), id)
	}
	return m.showInfo(p), nil
}

// chatForModel opens a new chat when the chosen model needs one, see Options.ChatForModel. Until the hook answers, no
// message can be sent, as after /clear. runModel calls it only when no reply runs and the chat is open.
func (m model) chatForModel(modelID string) (model, tea.Cmd) {
	if m.opts.ChatForModel == nil {
		return m, nil
	}
	m.startingChat = true
	choose, chatID, parent := m.opts.ChatForModel, m.chatID, m.ctx
	return m, m.rt.track(func() tea.Msg {
		ctx, cancel := context.WithTimeout(parent, actionTimeout)
		defer cancel()
		next, err := choose(ctx, chatID, modelID)
		return newChatMsg{chatID: next, err: err}
	})
}
