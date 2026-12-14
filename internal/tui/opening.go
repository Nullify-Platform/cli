package tui

import (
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
	case tea.KeyPressMsg:
		switch msg.String() {
		case "esc", "ctrl+c", "ctrl+d":
			m.quitting = true
			return m, tea.Quit
		}
		if m.trust != nil {
			return m.handleKey(msg)
		}
	case connectedMsg:
		if msg.err != nil {
			m.openErr, m.quitting = msg.err, true
			return m, tea.Quit
		}
		if m.quitting || (msg.release != nil && !msg.release()) {
			return m, tea.Quit
		}
		ready := newModel(m.ctx, msg.opts, m.rt)
		ready.width, ready.height = m.width, m.height
		ready.input.SetWidth(max(m.width-4, 10))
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
