package tui

import (
	"fmt"
	"strings"
	"sync"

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
	estLines            []int
	lines               []string
	renderedStart       int
	unrenderedLines     int
	targetWidth         int
	offset              int
}

const (
	maxScrollBytes   = 4 << 20
	maxScrollEntries = 10000
)

// renderCache is a pointer-backed per-model frame and stream cache that survives
// Bubble Tea's value-receiver View() calls without triggering redundant wraps or screen() rebuilds.
type renderCache struct {
	mu sync.Mutex

	frameWidth    int
	frameHeight   int
	frameTop      int
	frameRows     []string
	controlsLines int

	liveKey   liveCacheKey
	liveLines []string

	fleetVer    uint64
	fleetAgents []FleetAgent
}

type liveCacheKey struct {
	width        int
	height       int
	requestID    string
	streamVer    uint64
	streamLen    int
	liveHash     uint64
	withStream   bool
	verbose      bool
	color, light bool
}

func (c *renderCache) storeFrame(width, height, top, controlsLines int, rows []string) {
	if c == nil {
		return
	}
	c.mu.Lock()
	c.frameWidth = width
	c.frameHeight = height
	c.frameTop = top
	c.controlsLines = controlsLines
	if cap(c.frameRows) < len(rows) {
		c.frameRows = make([]string, len(rows))
	} else {
		c.frameRows = c.frameRows[:len(rows)]
	}
	copy(c.frameRows, rows)
	c.mu.Unlock()
}

func (c *renderCache) cachedFrame(width, height int) (rows []string, top int, ok bool) {
	if c == nil {
		return nil, 0, false
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.frameWidth != width || c.frameHeight != height || len(c.frameRows) == 0 {
		return nil, 0, false
	}
	out := make([]string, len(c.frameRows))
	copy(out, c.frameRows)
	return out, c.frameTop, true
}

func (c *renderCache) cachedTop(width, height int) (int, bool) {
	if c == nil {
		return 0, false
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.frameWidth != width || c.frameHeight != height || len(c.frameRows) == 0 {
		return 0, false
	}
	return c.frameTop, true
}

func (c *renderCache) cachedFleet(ver uint64) ([]FleetAgent, bool) {
	if c == nil {
		return nil, false
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.fleetVer != ver || c.fleetAgents == nil {
		return nil, false
	}
	return c.fleetAgents, true
}

func (c *renderCache) storeFleet(ver uint64, agents []FleetAgent) {
	if c == nil {
		return
	}
	c.mu.Lock()
	c.fleetVer = ver
	c.fleetAgents = agents
	c.mu.Unlock()
}

func (c *renderCache) cachedLive(key liveCacheKey) ([]string, bool) {
	if c == nil {
		return nil, false
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.liveKey != key || c.liveLines == nil {
		return nil, false
	}
	return c.liveLines, true
}

func (c *renderCache) storeLive(key liveCacheKey, lines []string) {
	if c == nil {
		return
	}
	c.mu.Lock()
	c.liveKey = key
	c.liveLines = lines
	c.mu.Unlock()
}

func appendRows(rows []string, size int, text string) ([]string, int) {
	for row := range strings.SplitSeq(text, "\n") {
		size += len(row) + 1
		rows = append(rows, row)
		for len(rows) > maxScrollEntries || size > maxScrollBytes {
			size -= len(rows[0]) + 1
			rows[0] = ""
			rows = rows[1:]
		}
	}
	return rows, size
}

func renderEntryRows(msg outputMsg, renderer *transcript.Renderer, width int) []string {
	text := msg.text
	if msg.item != nil && text == "" && renderer != nil {
		text = renderer.Render(msg.item, width)
	}
	if text == "" {
		return nil
	}
	return strings.Split(wrapLines(text, width), "\n")
}

func (b *transcriptBuffer) append(msg outputMsg, renderer *transcript.Renderer, width int) {
	if msg.item != nil && msg.text == "" && renderer != nil {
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
	rowCount := strings.Count(wrapped, "\n") + 1
	if b.offset > 0 {
		b.offset += rowCount
	}
	b.lines, b.lineBytes = appendRows(b.lines, b.lineBytes, wrapped)
	b.targetWidth = width
	if msg.item != nil {
		msg.text = ""
	}
	b.entries = append(b.entries, msg)
	b.estLines = append(b.estLines, rowCount)
	b.rawBytes += msg.size
	for len(b.entries) > maxScrollEntries || b.rawBytes > maxScrollBytes {
		b.rawBytes -= b.entries[0].size
		b.entries[0] = outputMsg{}
		b.entries = b.entries[1:]
		evictedEst := 1
		if len(b.estLines) > 0 {
			evictedEst = b.estLines[0]
			b.estLines = b.estLines[1:]
		}
		if b.renderedStart > 0 {
			b.renderedStart--
			b.unrenderedLines = max(0, b.unrenderedLines-evictedEst)
		}
	}
	b.offset = min(b.offset, max(0, b.totalLines()-1))
}

func (b *transcriptBuffer) totalLines() int {
	return len(b.lines) + b.unrenderedLines
}

// resize lazily re-renders only the visible viewport window for width instead of
// synchronously re-rendering all scrollback entries.
func (b *transcriptBuffer) resize(renderer *transcript.Renderer, width int) {
	b.resizeViewport(renderer, width, 64)
}

func (b *transcriptBuffer) resizeViewport(renderer *transcript.Renderer, width, viewportHeight int) {
	if len(b.entries) == 0 {
		b.targetWidth = width
		return
	}
	for len(b.estLines) < len(b.entries) {
		b.estLines = append(b.estLines, 1)
	}
	unrendered := 0
	for _, n := range b.estLines {
		unrendered += max(n, 1)
	}
	b.targetWidth = width
	b.lines = b.lines[:0]
	b.lineBytes = 0
	b.renderedStart = len(b.entries)
	b.unrenderedLines = unrendered

	needed := max(viewportHeight+b.offset+16, 64)
	b.materializeWindow(renderer, width, needed)
	b.offset = min(b.offset, max(0, b.totalLines()-1))
}

func (b *transcriptBuffer) ensureWindow(renderer *transcript.Renderer, width, viewportHeight, offset int) {
	if b.renderedStart == 0 {
		return
	}
	if width <= 0 {
		width = b.targetWidth
	}
	b.materializeWindow(renderer, width, viewportHeight+offset+16)
}

func (b *transcriptBuffer) ensureAll(renderer *transcript.Renderer, width int) {
	if b.renderedStart == 0 {
		return
	}
	if width <= 0 {
		width = b.targetWidth
	}
	b.materializeWindow(renderer, width, maxScrollEntries)
}

func (b *transcriptBuffer) materializeWindow(renderer *transcript.Renderer, width, neededLines int) {
	if b.renderedStart <= 0 || len(b.lines) >= neededLines {
		return
	}
	var chunks [][]string
	addedRows := 0
	addedBytes := 0
	for b.renderedStart > 0 && len(b.lines)+addedRows < neededLines && len(b.lines)+addedRows < maxScrollEntries && b.lineBytes+addedBytes < maxScrollBytes {
		idx := b.renderedStart - 1
		rows := renderEntryRows(b.entries[idx], renderer, width)
		b.renderedStart = idx
		oldEst := 1
		if idx < len(b.estLines) {
			oldEst = max(b.estLines[idx], 1)
			b.estLines[idx] = max(len(rows), 1)
		}
		b.unrenderedLines = max(0, b.unrenderedLines-oldEst)
		if len(rows) == 0 {
			continue
		}
		chunks = append(chunks, rows)
		addedRows += len(rows)
		for _, r := range rows {
			addedBytes += len(r) + 1
		}
	}
	if len(chunks) == 0 {
		return
	}
	merged := make([]string, 0, addedRows+len(b.lines))
	for i := len(chunks) - 1; i >= 0; i-- {
		merged = append(merged, chunks[i]...)
	}
	merged = append(merged, b.lines...)
	totalBytes := b.lineBytes + addedBytes
	for len(merged) > maxScrollEntries || totalBytes > maxScrollBytes {
		totalBytes -= len(merged[0]) + 1
		merged[0] = ""
		merged = merged[1:]
	}
	b.lines = merged
	b.lineBytes = totalBytes
}

func (m *model) loadHistory(history []chat.HistoryMessage) {
	for _, h := range history {
		item := transcript.Item(transcript.UserItem{Text: h.Body})
		if h.IsNullify {
			item = transcript.AnswerItem{Markdown: h.Body}
		}
		m.keep(item)
		m.scrollback.append(outputMsg{item: item}, m.render, m.mainWidth())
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
	pad := strings.Repeat(" ", max(0, (m.mainWidth()-width)/2))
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
	if m.showWelcome() {
		rows, _ := m.welcome(height)
		return rows
	}
	lines := m.scrollback.lines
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
	mainW := m.mainWidth()
	railW := m.fleetRailWidth()

	var rows []string
	top := 0
	controlsCount := 0
	switch {
	case m.trust != nil:
		lines, width := m.choiceBody(m.trust, true)
		body := box(lines, width, m.theme)
		if !m.trustFits() {
			body = "Enlarge the terminal to review folder trust."
		}
		rows = m.centered(body, m.height-1)
	default:
		bottom := strings.Split(m.controls(), "\n")
		controlsCount = len(bottom)
		if len(bottom) > m.height-1 {
			bottom = bottom[:m.height-1]
		}
		room := m.height - 1 - len(bottom)
		top = max(0, room)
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

	leftRows := make([]string, len(rows))
	for i, line := range rows {
		leftRows[i] = strings.TrimRight(ansi.Truncate(line, mainW, "…"), " ")
	}
	m.cache.storeFrame(m.width, m.height, top, controlsCount, leftRows)

	if railW > 0 {
		rail := m.fleetRailLines(railW, len(rows))
		sep := m.theme.Muted.Render("│")
		for i, line := range rows {
			left := ansi.Truncate(line, mainW, "…")
			pad := strings.Repeat(" ", max(0, mainW-ansi.StringWidth(left)))
			right := ""
			if i < len(rail) {
				right = rail[i]
			}
			rows[i] = strings.TrimRight(ansi.Truncate(left+pad+sep+right, m.width, "…"), " ")
		}
	} else {
		copy(rows, leftRows)
	}

	return strings.Join(rows, "\n")
}

func (m model) scroll(n int) model {
	page := max(1, m.height-1-len(strings.Split(m.controls(), "\n")))
	step := max(1, page-1)
	n = min(step, max(-step, n))
	targetOffset := max(0, m.scrollback.offset+n)
	if n > 0 {
		m.scrollback.ensureWindow(m.render, m.mainWidth(), page, targetOffset)
	}
	m.scrollback.offset = min(max(0, len(m.scrollback.lines)-page), targetOffset)
	return m
}

func (m model) scrollHint() string {
	return fmt.Sprintf("↑ %d lines above latest · PgDn to scroll · End to follow", m.scrollback.offset)
}
