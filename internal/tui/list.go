package tui

import tea "charm.land/bubbletea/v2"

type listWindow struct {
	first, last int
	top, width  int
}

func (m model) listWindow(header, width, first, selected, total int) listWindow {
	count := max(1, m.height-header-5)
	first = max(0, selected-count+1, min(first, selected, total-count))
	last := min(first+count, total)
	top := max(header+1, m.height-4-(last-first))
	return listWindow{first: first, last: last, top: top, width: width}
}

func (m model) sessionRows() listWindow {
	return m.listWindow(2, max(20, min(m.mainWidth(), 110)), m.picker.first, m.picker.selected, len(m.picker.sessions))
}

func (m model) modelRows() listWindow {
	p := m.info
	header := len(wrapText(p.title, m.infoWidth()-4)) + 1
	return m.listWindow(header, m.infoWidth(), p.first, p.selected, len(p.items))
}

func (m model) canPointList() bool {
	if m.assistantVisible() || m.opts.Connect != nil || m.trust != nil || m.approvalOpen() || m.search != nil {
		return false
	}
	if m.info != nil {
		if m.info.kind == infoFleet {
			return !m.fleetOverlayModalActive()
		}
		return m.info.kind == infoModel || m.info.kind == infoWork
	}
	return m.overlay == overlayPicker && m.picker != nil
}

func (m model) pointList(msg tea.MouseMsg) model {
	if p := m.info; p != nil && p.kind == infoFleet {
		return m.pointFleetList(msg)
	}
	var rows listWindow
	var selected *int
	var count int
	if p := m.info; p != nil && p.kind == infoWork {
		if p.work.cancel != nil {
			return m
		}
		if p.work.detail != "" {
			if wheel, ok := msg.(tea.MouseWheelMsg); ok {
				switch wheel.Button {
				case tea.MouseWheelUp:
					m.scrollWork("up")
				case tea.MouseWheelDown:
					m.scrollWork("down")
				}
			}
			return m
		}
		rows = m.workRows()
		selected, count = &p.selected, len(p.work.page.Items)
		p.first = rows.first
	} else if p != nil {
		selected, count = &p.selected, len(p.items)
		rows = m.modelRows()
		p.first = rows.first
	} else {
		selected, count = &m.picker.selected, len(m.picker.sessions)
		rows = m.sessionRows()
		m.picker.first, m.picker.touched = rows.first, true
	}
	e := msg.Mouse()
	index := rows.first + e.Y - rows.top
	if e.Y >= m.height-1 || index < rows.first || index >= rows.last || e.X < 1 || e.X >= rows.width-1 {
		return m
	}
	switch msg.(type) {
	case tea.MouseClickMsg:
		if e.Button == tea.MouseLeft {
			*selected = index
		}
	case tea.MouseWheelMsg:
		switch e.Button {
		case tea.MouseWheelUp:
			*selected = max(0, *selected-1)
		case tea.MouseWheelDown:
			*selected = min(count-1, *selected+1)
		}
	}
	return m
}
