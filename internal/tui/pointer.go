package tui

import (
	"strings"

	tea "charm.land/bubbletea/v2"
	"github.com/charmbracelet/x/ansi"
)

type pointerState struct {
	input, dragging bool
	copyFailed      bool
	start, end      tea.Mouse
	rows            []string
	text            string
}

func (m *model) resizeInput() {
	m.pointer = pointerState{}
	m.input.MaxHeight = min(10, max(m.height-5, 1))
	m.input.SetWidth(max(m.mainWidth()-4, 1))
	m.resizeAssistant()
}

func (m model) canPoint() bool {
	return !m.assistantVisible() && m.opts.Connect == nil && m.trust == nil && !m.approvalOpen() && m.info == nil && m.overlay == overlayNone && m.search == nil
}

func (m model) choiceWindow() (int, int) {
	count := min(maxCompletions, max(1, m.height-m.input.Height()-5))
	start := max(0, m.choice-count+1)
	return start, min(start+count, len(m.completions))
}

func (m model) moveChoice(key string) model {
	first, last := m.choiceWindow()
	step := 1
	if key == "pgup" || key == "pgdown" {
		step = max(1, last-first)
	}
	if key == "up" || key == "pgup" {
		step = -step
	}
	m.choice = max(0, min(m.choice+step, len(m.completions)-1))
	return m
}

func (m model) mouse(msg tea.MouseMsg) (model, tea.Cmd) {
	if m.nativeSelection {
		return m, nil
	}
	if m.canPointList() {
		return m.pointList(msg), nil
	}
	if !m.canPoint() {
		return m, nil
	}
	event := msg.Mouse()
	mainW := m.mainWidth()
	if m.fleetRailVisible() && event.X >= mainW {
		if click, ok := msg.(tea.MouseClickMsg); ok && click.Button == tea.MouseLeft && event.X > mainW {
			return m.openFleetOverlay()
		}
		return m, nil
	}
	if wheel, ok := msg.(tea.MouseWheelMsg); ok {
		m.pointer = pointerState{}
		step := 3
		switch wheel.Button {
		case tea.MouseWheelDown:
			step = -3
		case tea.MouseWheelUp:
		default:
			return m, nil
		}
		if len(m.completions) > 0 {
			if step > 0 {
				return m.moveChoice("up"), nil
			}
			return m.moveChoice("down"), nil
		}
		return m.scroll(step), nil
	}
	top, ok := m.cache.cachedTop(m.width, m.height)
	if !ok {
		top = max(0, m.height-1-len(strings.Split(m.controls(), "\n")))
	}
	y := event.Y - top - 1
	switch msg.(type) {
	case tea.MouseClickMsg:
		if event.Button != tea.MouseLeft {
			return m, nil
		}
		m.pointer = pointerState{}
		m.input.ClearSelection()
		m.edit.typing = false
		if y >= 0 && y < m.input.Height() {
			m.input.BeginSelection(event.X-2, y)
			m.pointer.input = true
		} else if event.Y >= 0 && event.Y < top {
			rows, _, hasCached := m.cache.cachedFrame(m.width, m.height)
			if !hasCached || len(rows) < top {
				_ = m.screen()
				rows, _, _ = m.cache.cachedFrame(m.width, m.height)
			}
			m.pointer = pointerState{start: event, dragging: true, rows: rows[:min(top, len(rows))]}
		} else if len(m.completions) > 0 {
			first, last := m.choiceWindow()
			index := first + y - m.input.Height() - 1
			if q := m.queueView(); q != "" {
				index -= 1 + strings.Count(q, "\n")
			}
			if index >= first && index < last {
				m.choice = index
				m.complete()
			}
		}
	case tea.MouseMotionMsg, tea.MouseReleaseMsg:
		_, done := msg.(tea.MouseReleaseMsg)
		switch {
		case m.pointer.input:
			m.input.ExtendSelection(min(event.X, mainW)-2, y)
			if done {
				m.input.EndSelection()
				m.pointer.input = false
			}
		case m.pointer.dragging:
			m.pointer.dragging = !done
			event.Y = max(0, min(event.Y, len(m.pointer.rows)-1))
			event.X = max(0, min(event.X, mainW))
			m.pointer.end = event
			m.pointer.text = m.pointer.selection(nil)
			if done && event.Button == tea.MouseLeft && event.X == m.pointer.start.X && event.Y == m.pointer.start.Y {
				m.fillWelcome(event.X, event.Y, top)
			}
		}
	}
	return m, nil
}

func (p pointerState) selection(view []string) string {
	a, b := p.start, p.end
	if a.Y > b.Y || a.Y == b.Y && a.X > b.X {
		a, b = b, a
	}
	var lines []string
	for i := a.Y; i <= b.Y; i++ {
		row := ansi.Strip(p.rows[i])
		left, right := 0, ansi.StringWidth(row)
		if i == a.Y {
			left = a.X
		}
		if i == b.Y {
			right = min(right, b.X)
		}
		left = min(left, right)
		part := ansi.Cut(row, left, right)
		lines = append(lines, part)
		if i < len(view) {
			view[i] = ansi.Cut(row, 0, left) + "\x1b[7m" + part + "\x1b[27m" + ansi.Cut(row, right, ansi.StringWidth(row))
		}
	}
	return strings.TrimRight(strings.Join(lines, "\n"), "\n")
}

func (m model) hasSelection() bool {
	return m.canPoint() && (m.input.HasSelection() || m.pointer.text != "")
}

func (m model) copySelection() model {
	text := m.pointer.text
	if m.input.HasSelection() {
		text = m.input.SelectedText()
	}
	if err := m.writeClipboard(text); err != nil {
		m.pointer.copyFailed = true
		return m
	}
	m.input.ClearSelection()
	m.pointer = pointerState{}
	m.setHint("Selection copied")
	return m
}
