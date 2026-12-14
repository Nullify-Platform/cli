package tui

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"strings"

	tea "charm.land/bubbletea/v2"

	"github.com/nullify-platform/cli/internal/apierror"
	"github.com/nullify-platform/cli/internal/chat"
	"github.com/nullify-platform/cli/internal/output"
	"github.com/nullify-platform/cli/internal/tui/transcript"
)

type workBrowser struct {
	page           *output.WorkPage
	detail, notice string
	cancel         context.CancelFunc
}

type workDoneMsg struct {
	browser *workBrowser
	page    *output.WorkPage
	detail  string
	err     error
}

func (m model) workRows() listWindow {
	p := m.info
	return m.listWindow(2, m.infoWidth(), p.first, p.selected, len(p.work.page.Items))
}

func (m model) workView() string {
	p := m.info
	w := p.work
	page := w.page
	rows := m.workRows()
	inner := rows.width - 4
	if w.detail != "" {
		lines, top, last := m.workLines()
		title := fmt.Sprintf("%s · %d/%d", page.Title, p.selected+1, len(page.Items))
		body := []string{m.theme.Bold.Render(title)}
		body = append(body, lines[top:last]...)
		help := "Esc back"
		if last-top < len(lines) {
			help = fmt.Sprintf("↑↓ %d–%d/%d · Esc back", top+1, last, len(lines))
		}
		return box(append(body, m.theme.Muted.Render(help)), rows.width, m.theme)
	}

	title := fmt.Sprintf("%s · page %d", page.Title, page.Number)
	if len(page.Items) > 0 {
		title += fmt.Sprintf(" · %d/%d", p.selected+1, len(page.Items))
	}
	body := []string{m.theme.Bold.Render(title), m.theme.Muted.Render(page.Scope)}
	for i := rows.first; i < rows.last; i++ {
		item := page.Items[i]
		label := item.Title
		if label == "" {
			label = item.ID
		}
		if item.Status != "" {
			label = item.Status + " · " + label
		}
		label = transcript.TruncateCells(label, inner-2)
		if i == p.selected {
			body = append(body, m.theme.Accent.Render("❯ "+label))
		} else {
			body = append(body, "  "+label)
		}
	}
	help := "Enter open · Esc close"
	contextLine := ""
	if len(page.Items) == 0 {
		body = append(body, "No items on this page.")
		help = "Esc close"
	} else {
		item := page.Items[p.selected]
		contextLine = item.Context
		if contextLine == "" {
			contextLine = item.ID
		} else if transcript.Cells(contextLine+" · "+item.ID) <= inner {
			contextLine += " · " + item.ID
		}
	}
	if page.Number > 1 || page.More {
		arrows := ""
		if page.Number > 1 {
			arrows += "←"
		}
		if page.More {
			arrows += "→"
		}
		help = arrows + " page · " + help
	}
	if w.cancel != nil {
		help = "Loading… · Esc cancel"
	} else if w.notice != "" {
		help = w.notice
	}
	return box(append(body, m.theme.Muted.Render(contextLine), m.theme.Muted.Render(help)), rows.width, m.theme)
}

func (m model) workLines() ([]string, int, int) {
	lines := wrapText(m.info.work.detail, m.infoWidth()-4)
	size := max(1, m.height-5)
	top := min(m.info.top, max(0, len(lines)-size))
	return lines, top, min(len(lines), top+size)
}

func (m model) scrollWork(key string) {
	lines, top, last := m.workLines()
	step := max(1, last-top-1)
	switch key {
	case "up", "k":
		top--
	case "down", "j":
		top++
	case "pgup":
		top -= step
	case "pgdown", "space":
		top += step
	case "home":
		top = 0
	case "end":
		top = len(lines)
	}
	m.info.top = max(0, min(top, len(lines)-max(1, m.height-5)))
}

func (m model) workKey(key string) (tea.Model, tea.Cmd) {
	p := m.info
	w := p.work
	if w.cancel != nil {
		if key == "esc" {
			w.cancel()
			p.work = &workBrowser{page: w.page}
		}
		return m, nil
	}
	if w.detail != "" {
		switch key {
		case "esc", "q", "left":
			w.detail, p.top = "", 0
		default:
			m.scrollWork(key)
		}
		return m, nil
	}
	page := w.page
	rows := m.workRows()
	p.first = rows.first
	w.notice = ""
	n := page.Number
	switch key {
	case "esc", "q":
		return m.closeInfo(), m.println("\n" + chat.SafeText(page.Text))
	case "up", "k":
		p.selected = max(0, p.selected-1)
	case "down", "j":
		p.selected = max(0, min(len(page.Items)-1, p.selected+1))
	case "home":
		p.selected = 0
	case "end":
		p.selected = max(0, len(page.Items)-1)
	case "left", "pgup":
		if n > 1 {
			return m.loadWork(n-1, page.State)
		}
	case "right", "pgdown":
		if page.More {
			return m.loadWork(n+1, page.State)
		}
	case "tab":
		if page.NextState != "" {
			return m.loadWork(1, page.NextState)
		}
	case "r":
		return m.loadWork(n, page.State)
	case "enter":
		if len(page.Items) > 0 {
			return m.loadWork(0, page.State)
		}
	}
	return m, nil
}

func (m model) loadWork(number int, state string) (tea.Model, tea.Cmd) {
	p := m.info
	w := p.work
	selected := p.selected
	page := w.page
	ctx, cancel := context.WithTimeout(m.ctx, actionTimeout)
	w.cancel = cancel
	return m, m.rt.track(func() tea.Msg {
		defer cancel()
		msg := workDoneMsg{browser: w}
		if number == 0 {
			msg.detail, msg.err = page.Items[selected].Open(ctx)
		} else {
			msg.page, msg.err = page.Load(ctx, number, state)
		}
		return msg
	})
}

func (m model) workDone(msg workDoneMsg) (tea.Model, tea.Cmd) {
	p := m.info
	if p == nil || p.work == nil || p.work != msg.browser || p.work.cancel == nil {
		return m, nil
	}
	w := p.work
	w.cancel = nil
	switch {
	case msg.err != nil:
		w.notice = workError(msg.err)
	case msg.detail != "":
		w.detail = strings.TrimSpace(chat.SafeText(msg.detail))
		p.top = 0
	case msg.page == nil:
		w.notice = "No items on this page · Esc close"
	default:
		selected := 0
		if len(w.page.Items) > 0 && msg.page.Number == w.page.Number && msg.page.State == w.page.State {
			id := w.page.Items[p.selected].ID
			for i, item := range msg.page.Items {
				if item.ID == id {
					selected = i
					break
				}
			}
		}
		p.selected, p.first, w.page = selected, 0, msg.page
	}
	return m, nil
}

func workError(err error) string {
	var apiErr *apierror.APIError
	switch {
	case errors.Is(err, context.DeadlineExceeded):
		return "Request timed out · r refresh"
	case errors.As(err, &apiErr):
		switch apiErr.StatusCode {
		case http.StatusUnauthorized:
			return "Sign in again · Esc close"
		case http.StatusForbidden:
			return "Access denied · r refresh"
		case http.StatusNotFound:
			return "Item unavailable · r refresh"
		default:
			return fmt.Sprintf("Request failed (HTTP %d) · r refresh", apiErr.StatusCode)
		}
	}
	return output.RedactSignedURLs(chat.SafeLine(err.Error()))
}
