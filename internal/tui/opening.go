package tui

import (
	"strings"

	tea "charm.land/bubbletea/v2"
)

type connectedMsg struct {
	opts    Options
	err     error
	release func() bool
}

func (m model) updateOpening(msg tea.Msg) (tea.Model, tea.Cmd) {
	switch msg := msg.(type) {
	case tea.WindowSizeMsg:
		m.width, m.height = msg.Width, msg.Height
		m.resizeInput()
	case tea.PasteMsg:
		if m.trust == nil {
			m.lastKey = m.now()
			m.pushUndo(m.snapshot())
			m.edit.typing = false
			var cmd tea.Cmd
			m.input, cmd = m.input.Update(msg)
			return m, cmd
		}
	case tea.KeyPressMsg:
		switch msg.String() {
		case "ctrl+r":
			if m.openErr != nil {
				m.openErr = nil
				return m, m.Init()
			}
		case "ctrl+c":
			if m.input.Value() != "" {
				return m.clearOrRewind()
			}
			fallthrough
		case "esc", "ctrl+d":
			m.quitting = true
			return m, tea.Quit
		}
		if m.trust != nil {
			return m.handleKey(msg)
		}
		if strings.TrimSpace(m.input.Value()) == "/exit" && msg.String() == "enter" {
			m.quitting = true
			return m, tea.Quit
		}
		m.keyQuiet(msg)
		switch msg.String() {
		case "enter":
			return m.enter()
		case "up":
			if m.input.Value() == "" && len(m.queue) > 0 {
				return m.editQueued(), nil
			}
		case "ctrl+_":
			return m.undoEdit(), nil
		case "ctrl+y":
			return m.yank(), nil
		}
		before := m.snapshot()
		var cmd tea.Cmd
		m.input, cmd = m.input.Update(msg)
		m.edited(before, msg)
		return m, cmd
	case connectedMsg:
		if msg.err != nil {
			m.openErr = msg.err
			if len(m.queue) > 0 || m.input.Value() != "" {
				return m, nil
			}
			m.quitting = true
			return m, tea.Quit
		}
		if m.quitting || (msg.release != nil && !msg.release()) {
			return m, tea.Quit
		}
		ready := newModel(m.ctx, msg.opts, m.rt)
		ready.width, ready.height = m.width, m.height
		m.input.SetStyles(ready.input.Styles())
		m.input.Placeholder = ready.input.Placeholder
		ready.input, ready.edit, ready.queue = m.input, m.edit, m.queue
		ready.resizeInput()
		events := ready.waitEvent()
		if ready.trust != nil {
			if msg.opts.Local.TrustRoot != m.opts.Local.TrustRoot {
				return ready, events
			}
			ready.lastKey, ready.typingHeld = m.lastKey, m.typingHeld
			if m.trust != nil {
				ready.trust = m.trust
				return ready, events
			}
			next, cmd := ready.finishTrust(m.trustChoice)
			return next, tea.Batch(events, cmd)
		}
		next, cmd := ready.start()
		return next, tea.Batch(events, cmd)
	}
	return m, nil
}
