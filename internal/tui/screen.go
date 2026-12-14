package tui

import (
	"fmt"
	"strings"

	"github.com/charmbracelet/x/ansi"

	"github.com/nullify-platform/cli/internal/chat"
	"github.com/nullify-platform/cli/internal/tui/transcript"
)

type outputMsg struct {
	chatID     string
	generation int
	text       string
	size       int
	item       transcript.Item
}

type transcriptBuffer struct {
	rawBytes, lineBytes int
	entries             []outputMsg
	lines               []string
	offset              int
}

const maxScrollBytes = 4 << 20

func appendRows(rows []string, size int, text string) ([]string, int) {
	for row := range strings.SplitSeq(text, "\n") {
		size += len(row) + 1
		rows = append(rows, row)
		for len(rows) > 10000 || size > maxScrollBytes {
			size -= len(rows[0]) + 1
			rows[0] = ""
			rows = rows[1:]
		}
	}
	return rows, size
}

func (b *transcriptBuffer) append(msg outputMsg, renderer *transcript.Renderer, width int) {
	if msg.item != nil && msg.text == "" {
		msg.text = renderer.Render(msg.item, width)
	}
	if msg.text == "" {
		return
	}
	msg.size = max(len(msg.text), exportSize(msg.item))
	if msg.size > maxScrollBytes {
		msg.item = nil
		msg.text = "[Output exceeds the scrollback limit. Use /history to read saved messages.]"
		msg.size = len(msg.text)
	}
	wrapped := wrapLines(msg.text, width)
	if b.offset > 0 {
		b.offset += strings.Count(wrapped, "\n") + 1
	}
	b.lines, b.lineBytes = appendRows(b.lines, b.lineBytes, wrapped)
	b.offset = min(b.offset, max(0, len(b.lines)-1))
	if msg.item != nil {
		msg.text = ""
	}
	b.entries = append(b.entries, msg)
	b.rawBytes += msg.size
	for len(b.entries) > 10000 || b.rawBytes > maxScrollBytes {
		b.rawBytes -= b.entries[0].size
		b.entries[0] = outputMsg{}
		b.entries = b.entries[1:]
	}
}

func (b *transcriptBuffer) resize(renderer *transcript.Renderer, width int) {
	entries, offset := b.entries, b.offset
	*b = transcriptBuffer{}
	for _, msg := range entries {
		b.append(msg, renderer, width)
	}
	b.offset = min(offset, max(0, len(b.lines)-1))
}

func (m *model) loadHistory(history []chat.HistoryMessage) {
	for _, h := range history {
		item := transcript.Item(transcript.UserItem{Text: h.Body})
		if h.IsNullify {
			item = transcript.AnswerItem{Markdown: h.Body}
		}
		m.keep(item)
		m.scrollback.append(outputMsg{item: item}, m.render, m.width)
	}
}

func (m model) trustFits() bool {
	lines, width := m.choiceBody(m.trust, true)
	return width <= m.width && len(lines)+3 <= m.height && fitCells(lines, width-4)
}

func (m model) centered(body string, height int) []string {
	lines := strings.Split(body, "\n")
	if len(lines) > height {
		return lines[:height]
	}
	width := 0
	for _, line := range lines {
		width = max(width, ansi.StringWidth(line))
	}
	pad := strings.Repeat(" ", max(0, (m.width-width)/2))
	out := make([]string, height)
	top := (height - len(lines)) / 2
	for i, line := range lines {
		if line != "" {
			out[top+i] = pad + line
		}
	}
	return out
}

func (m model) transcriptRows(room int, live []string) []string {
	height := room - len(live)
	if height <= 0 {
		return live
	}
	lines := m.scrollback.lines
	if m.showWelcome() {
		rows, _ := m.welcome(height)
		return rows
	}
	end := max(min(len(lines), height), len(lines)-m.scrollback.offset)
	rows := make([]string, room)
	used := copy(rows, lines[max(0, end-height):end])
	if len(live) > 0 {
		if used > 0 && used < height && live[0] != "" {
			used++
		}
		copy(rows[used:], live)
	}
	return rows
}

func (m model) screen() string {
	if m.height < 1 || m.width < 1 {
		return ""
	}
	var rows []string
	switch {
	case m.trust != nil:
		lines, width := m.choiceBody(m.trust, true)
		body := box(lines, width, m.theme)
		if !m.trustFits() {
			body = "Enlarge the terminal to review folder trust."
		}
		rows = m.centered(body, m.height-1)
	case m.opts.Connect != nil:
		rows = m.centered(m.theme.Accent.Render("▚ Nullify")+"\n"+chat.SafeLine(homeRelative(m.opts.Cwd)), m.height-1)
	default:
		bottom := strings.Split(m.controls(), "\n")
		if len(bottom) > m.height-1 {
			bottom = bottom[:m.height-1]
		}
		room := m.height - 1 - len(bottom)
		var live []string
		if s := m.liveView(!m.approvalOpen()); s != "" && m.scrollback.offset == 0 {
			live = strings.Split(s, "\n")
			if len(live) > room {
				live = live[len(live)-room:]
			}
		}
		rows = m.transcriptRows(room, live)
		rows = append(rows, bottom...)
	}
	rows = append(rows, m.footerView())
	if m.pointer.text != "" && m.canPoint() {
		m.pointer.selection(rows)
	}
	for i, line := range rows {
		rows[i] = strings.TrimRight(ansi.Truncate(line, m.width, "…"), " ")
	}
	return strings.Join(rows, "\n")
}

func (m model) scroll(n int) model {
	page := max(1, m.height-1-len(strings.Split(m.controls(), "\n")))
	step := max(1, page-1)
	n = min(step, max(-step, n))
	m.scrollback.offset = min(max(0, len(m.scrollback.lines)-page), max(0, m.scrollback.offset+n))
	return m
}

func (m model) scrollHint() string {
	return fmt.Sprintf("↑ %d lines above latest · PgDn to scroll · End to follow", m.scrollback.offset)
}
