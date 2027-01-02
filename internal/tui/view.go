package tui

import (
	"fmt"
	"hash/maphash"
	"strings"

	tea "charm.land/bubbletea/v2"
	"github.com/charmbracelet/x/ansi"

	"github.com/nullify-platform/cli/internal/chat"
	"github.com/nullify-platform/cli/internal/localtools"
	"github.com/nullify-platform/cli/internal/permissions"
	"github.com/nullify-platform/cli/internal/tui/transcript"
)

var liveHashSeed = maphash.MakeSeed()

var spinnerFrames = []string{"·", "✢", "✳", "✶", "✻", "✽", "✻", "✶", "✳", "✢"}

// minScrollRows is the fewest rows inside the border of an approval panel that scrolls, the scroll note included.
const minScrollRows = 4

// View draws the live part of the screen: the running turn, a panel or the input, and the footer. An approval panel
// that is taller than the window scrolls, and its options work only after the user has scrolled to its end. A panel
// that the window cannot show even so is drawn short, without its options, so the user never answers a request that
// the terminal shows only in part.
func (m model) View() tea.View {
	if m.quitting {
		return tea.NewView("")
	}

	v := tea.NewView(m.screen())
	v.AltScreen = true
	v.KeyboardEnhancements.ReportEventTypes = m.opts.Assistant != nil
	if (m.canPoint() || m.canPointList()) && !m.nativeSelection {
		v.MouseMode = tea.MouseModeCellMotion
	}
	v.WindowTitle = "Nullify"
	if m.state.Title != "" {
		v.WindowTitle = "Nullify · " + m.state.Title
	}
	return v
}

func (m model) controls() string {
	var sections []string
	switch {
	case m.approvalOpen():
		sections = append(sections, m.approvalView())
	case m.assistantVisible():
		sections = append(sections, m.assistantView())
	case m.info != nil:
		sections = append(sections, m.infoView())
	case m.overlay == overlayHelp:
		sections = append(sections, m.helpView())
	case m.overlay == overlayPicker:
		sections = append(sections, m.pickerView())
	case m.search != nil:
		sections = append(sections, m.searchView())
	default:
		sections = append(sections, m.inputView())
		for _, extra := range []string{m.queueView(), m.belowInputView(), m.checklistView(), m.statusView()} {
			if extra != "" {
				sections = append(sections, extra)
			}
		}
	}
	return strings.Join(sections, "\n")
}

// approvalOpen reports whether a local or a server approval panel is open.
func (m model) approvalOpen() bool {
	return m.localPanel != nil || m.serverPanel != nil
}

// approvalBody returns the lines inside the border of the open approval panel in two parts, and the width of the
// panel. The head does not change while the panel is open at this width, so it is built once; the tail holds the
// options and the notes.
func (m model) approvalBody(full bool) (head panelHead, tail []string, width int) {
	if m.localPanel != nil {
		return m.localPanelBody(full)
	}
	lines, width := m.choiceBody(m.serverPanel, full)
	return panelHead{fits: true}, lines, width
}

// panelHead is the part of a panel body that is built once: the title and the preview of a local approval panel.
type panelHead struct {
	width int // the inner width that the lines were built for
	lines []string
	fits  bool // no line is wider than width cells
}

// panelLayout is how the open approval panel fits in the window.
type panelLayout struct {
	head   []string // the lines inside the border before tail
	tail   []string
	width  int
	window int  // the lines that show at a time when the panel scrolls; 0 when every line shows
	maxTop int  // the first line that shows when the panel is scrolled to its end
	short  bool // the window cannot show the panel, so only its title and a note show
}

// rows returns the lines inside the border from line from up to line to, not included.
func (l panelLayout) rows(from, to int) []string {
	out := make([]string, 0, to-from)
	if from < len(l.head) {
		out = append(out, l.head[from:min(to, len(l.head))]...)
	}
	if to > len(l.head) {
		out = append(out, l.tail[max(from-len(l.head), 0):to-len(l.head)]...)
	}
	return out
}

// approvalLayout returns how the open approval panel fits in the rows and columns of the window, with the footer
// below it. Widths are measured as either method of the renderer can measure them.
func (m model) approvalLayout() panelLayout {
	mainW := m.mainWidth()
	head, tail, width := m.approvalBody(true)
	footer := strings.Split(m.footerView(), "\n")
	l := panelLayout{head: head.lines, tail: tail, width: width}
	if width > mainW || !head.fits || !fitCells(tail, width-4) || !fitCells(footer, mainW) {
		l.short = true
		return l
	}
	rows := m.height - 2 - len(footer)
	count := len(l.head) + len(l.tail)
	switch {
	case count <= rows:
	case rows < minScrollRows:
		l.short = true
	default:
		l.window = rows - 1
		l.maxTop = count - l.window
	}
	return l
}

// fitCells reports whether no line is wider than width cells.
func fitCells(lines []string, width int) bool {
	for _, line := range lines {
		if transcript.Cells(line) > width {
			return false
		}
	}
	return true
}

// panelTop returns the first line that shows of the open approval panel when it scrolls.
func (m model) panelTop() *int {
	if m.localPanel != nil {
		return &m.localPanel.top
	}
	return &m.serverPanel.top
}

// approvalFits reports whether the user can answer the open approval panel: the window shows all of it, or the user
// has scrolled from its start to its end.
func (m model) approvalFits() bool {
	l := m.approvalLayout()
	return !l.short && min(*m.panelTop(), l.maxTop) == l.maxTop
}

// scrollPanel scrolls the open approval panel for a scroll key and reports whether key was one. A page keeps one
// line of the page before it, so no line is skipped. Up and down scroll until the end of the panel shows, and then
// move between the options. End goes to the end of the panel, where the options are, and home goes to its start.
// typing is set while the user types text into the panel.
func (m model) scrollPanel(key string, typing bool) bool {
	l := m.approvalLayout()
	if l.short || l.window == 0 {
		return false
	}
	top := m.panelTop()
	*top = min(*top, l.maxTop)
	page := max(l.window-1, 1)
	if typing && (key == "space" || key == "up" || key == "down") {
		return false
	}
	switch key {
	case "pgdown", "space":
		*top = min(*top+page, l.maxTop)
	case "pgup":
		*top = max(*top-page, 0)
	case "end":
		*top = l.maxTop
	case "home":
		*top = 0
	case "down":
		if *top == l.maxTop {
			return false
		}
		*top++
	case "up":
		if *top == l.maxTop {
			return false
		}
		*top = max(*top-1, 0)
	default:
		return false
	}
	return true
}

// approvalView draws the open approval panel. A panel that scrolls shows a window of its lines and a note that says
// how to scroll.
func (m model) approvalView() string {
	l := m.approvalLayout()
	switch {
	case l.short:
		head, tail, _ := m.approvalBody(false)
		return box(append(head.lines[:len(head.lines):len(head.lines)], tail...), l.width, m.theme)
	case l.window == 0:
		return box(l.rows(0, len(l.head)+len(l.tail)), l.width, m.theme)
	}
	top := min(*m.panelTop(), l.maxTop)
	note := "↑ PgUp to scroll back · Home for the start"
	if top < l.maxTop {
		note = fmt.Sprintf("↓ %d more %s · PgDn or space to read on · End for the options",
			l.maxTop-top, plural(l.maxTop-top, "line"))
	}
	shown := append(l.rows(top, top+l.window), m.theme.Muted.Render(note))
	return box(shown, l.width, m.theme)
}

// liveView returns the running turn: subtasks, tools, local work, the reply text when withStream is set, and the
// spinner. The static body and wrapped stream are memoized on m.cache so 100ms spinner ticks do not re-wrap text.
func (m model) liveView(withStream bool) string {
	t := m.state.Turn
	running := m.activeRunningCalls()
	if t == nil && len(running) == 0 && m.userRun == nil && len(m.external) == 0 && m.assistant == nil {
		return ""
	}

	width := m.mainWidth()
	key := m.liveBodyCacheKey(t, running, withStream, width)
	body, ok := m.cache.cachedLive(key)
	if !ok {
		body = m.buildLiveBody(t, running, withStream, width)
		m.cache.storeLive(key, body)
	}

	if t == nil {
		return strings.Join(body, "\n")
	}
	lines := make([]string, len(body)+2)
	copy(lines, body)
	lines[len(body)] = ""
	lines[len(body)+1] = m.spinnerLine(t)
	return strings.Join(lines, "\n")
}

func (m model) activeRunningCalls() []*runningCall {
	if len(m.runningCalls) > 0 {
		return m.runningCalls
	}
	if m.running != nil {
		return []*runningCall{m.running}
	}
	return nil
}

func (m model) liveBodyCacheKey(t *transcript.Turn, running []*runningCall, withStream bool, width int) liveCacheKey {
	var h maphash.Hash
	h.SetSeed(liveHashSeed)
	var requestID string
	var streamVer uint64
	streamLen := 0
	if t != nil {
		requestID = t.RequestID
		for _, sub := range t.Subtasks {
			_, _ = h.WriteString(sub.Description)
			_ = h.WriteByte(0)
			if m.render.Verbose {
				_, _ = h.WriteString(sub.Thought)
			}
			_ = h.WriteByte(1)
		}
		for _, tool := range t.Tools {
			_, _ = h.WriteString(tool.DisplayName)
			_ = h.WriteByte(2)
		}
		if withStream && t.Stream != "" {
			streamLen = len(t.Stream)
			streamVer = t.StreamVersion
			if streamVer == 0 {
				tail := t.Stream
				if len(tail) > 64 {
					tail = tail[len(tail)-64:]
				}
				_, _ = h.WriteString(tail)
				_ = h.WriteByte(3)
			}
		}
	}
	for _, rc := range running {
		_, _ = h.WriteString(rc.call.CallID)
		_, _ = h.WriteString(rc.call.ToolName)
		_, _ = h.Write(rc.call.Input)
		_, _ = h.WriteString(rc.progress)
		_ = h.WriteByte(4)
	}
	if m.progress != "" {
		_, _ = h.WriteString(m.progress)
		_ = h.WriteByte(5)
	}
	if m.userRun != nil {
		_, _ = h.WriteString(m.userRun.command)
		_ = h.WriteByte(6)
	}
	for _, run := range m.external {
		_, _ = h.WriteString(run.name)
		_ = h.WriteByte(7)
		_, _ = h.WriteString(run.text)
		_ = h.WriteByte(8)
	}
	if m.assistant != nil {
		_, _ = h.WriteString(m.assistant.status)
		_ = h.WriteByte(9)
	}
	return liveCacheKey{
		width:      width,
		height:     m.height,
		requestID:  requestID,
		streamVer:  streamVer,
		streamLen:  streamLen,
		liveHash:   h.Sum64(),
		withStream: withStream,
		verbose:    m.render != nil && m.render.Verbose,
		color:      m.theme.Color,
		light:      m.theme.Light,
	}
}

func (m model) buildLiveBody(t *transcript.Turn, running []*runningCall, withStream bool, width int) []string {
	var lines []string
	if t != nil {
		for _, sub := range t.Subtasks {
			lines = append(lines, m.theme.Accent.Render("● ")+ansi.Truncate(sub.Description, width-2, "…"))
			if m.render.Verbose && sub.Thought != "" {
				lines = append(lines, m.theme.Muted.Render("  ⎿ "+ansi.Truncate(sub.Thought, width-4, "…")))
			}
		}
		for _, tool := range t.Tools {
			lines = append(lines, m.theme.Accent.Render("● ")+ansi.Truncate(tool.DisplayName+"…", width-2, "…"))
		}
	}
	for i, rc := range running {
		lines = append(lines, m.theme.Accent.Render("● ")+ansi.Truncate(callLabel(rc.call), width-2, "…"))
		prog := rc.progress
		if prog == "" && i == 0 {
			prog = m.progress
		}
		if prog != "" {
			lines = append(lines, m.theme.Muted.Render("  ⎿ "+ansi.Truncate(prog, width-4, "…")))
		}
	}
	if m.userRun != nil {
		lines = append(lines, m.theme.Accent.Render("● ")+ansi.Truncate("Bash("+chat.SafeLine(m.userRun.command)+")… ", width-40, "…")+
			m.theme.Muted.Render("(esc to stop · ctrl+b to background)"))
	}
	for _, run := range m.external {
		if run.text != "" {
			lines = append(lines, m.streamTail(run.text)...)
		}
		lines = append(lines, m.theme.Accent.Render("● ")+m.theme.Muted.Render("Running /"+run.name+"…"))
	}
	if m.assistant != nil {
		status := m.assistant.status
		if status == "" {
			status = "thinking…"
		}
		lines = append(lines, m.theme.Accent.Render("● ")+m.theme.Muted.Render("assistant: "+ansi.Truncate(status, max(width-16, 12), "…")))
	}
	if t != nil && t.Stream != "" && withStream {
		lines = append(lines, m.streamTail(t.Stream)...)
	}
	return lines
}

// streamTail returns the last lines of the reply text that fit on the screen.
// For large streams it wraps only the trailing window instead of re-wrapping from byte 0.
func (m model) streamTail(text string) []string {
	wrapWidth := min(96, max(m.mainWidth()-2, 10))
	room := max(m.height-12, 3)
	trimmed := false
	windowBytes := max(room*wrapWidth*3, 4096)
	if len(text) > windowBytes {
		start := len(text) - windowBytes
		for start < len(text) && (text[start]&0xc0) == 0x80 {
			start++
		}
		if nl := strings.IndexByte(text[start:min(len(text), start+512)], '\n'); nl >= 0 {
			start += nl + 1
		}
		text = text[start:]
		trimmed = true
	}
	wrapped := strings.Split(ansi.Wrap(chat.SafeText(text), wrapWidth, " "), "\n")
	if len(wrapped) > room {
		wrapped = wrapped[len(wrapped)-room:]
		trimmed = true
	}
	if !trimmed {
		return prefixLines(wrapped, "  ")
	}
	return append([]string{m.theme.Muted.Render("  …")}, prefixLines(wrapped, "  ")...)
}

func prefixLines(lines []string, prefix string) []string {
	out := make([]string, len(lines))
	for i, line := range lines {
		out[i] = prefix + line
	}
	return out
}

// spinnerLine shows what the turn does: the latest status from Nullify, or a neutral word until one comes.
func (m model) spinnerLine(t *transcript.Turn) string {
	frame := spinnerFrames[m.spinner%len(spinnerFrames)]
	suffix := fmt.Sprintf("(%s · esc to stop)", transcript.FormatElapsed(m.elapsed()))
	if m.localPanel != nil || m.serverPanel != nil {
		suffix = fmt.Sprintf("(%s · waiting for you)", transcript.FormatElapsed(m.elapsed()))
	}
	line := m.theme.Accent.Render(frame+" "+t.Activity()) + " " + m.theme.Muted.Render(suffix)
	return ansi.Truncate(line, m.mainWidth(), "…")
}

func (m model) inputView() string {
	width := m.mainWidth()
	rule := strings.Repeat("─", max(width-2, 0))
	muted := m.theme.Muted.Render
	lines := strings.Split(m.input.View(), "\n")
	for i, line := range lines {
		prefix := muted("│ ")
		if i == 0 {
			prefix = m.theme.Accent.Render("❯ ")
		}
		space := strings.Repeat(" ", max(0, width-3-ansi.StringWidth(line)))
		lines[i] = prefix + line + space + muted("│")
	}
	return muted("╭"+rule+"╮") + "\n" + strings.Join(lines, "\n") + "\n" + muted("╰"+rule+"╯")
}

func (m model) belowInputView() string {
	if m.overlay == overlayShortcuts {
		return m.shortcutsView()
	}
	if len(m.completions) == 0 {
		return ""
	}

	width := m.mainWidth()
	var lines []string
	start, end := m.choiceWindow()
	column := 0
	for _, name := range m.completions[start:end] {
		if strings.HasPrefix(name, "/") {
			column = max(column, min(24, ansi.StringWidth(name)))
		}
	}
	for i := start; i < end; i++ {
		c := m.completions[i]
		label, detail := c, ""
		if strings.HasPrefix(c, "/") {
			padding := strings.Repeat(" ", max(2, column-ansi.StringWidth(c)+2))
			if room := width - 2 - ansi.StringWidth(c) - len(padding); room >= 10 {
				detail = padding + ansi.Truncate(m.commandDescription(c), room, "…")
			}
		} else if path, ok := strings.CutPrefix(c, "@"); ok {
			label = "@" + pathTail(path, width-3)
		}
		line := "  " + label + m.theme.Muted.Render(detail)
		if i == m.choice {
			focus := m.theme.Accent.Reverse(m.theme.Color).Bold(m.theme.Color)
			if detail != "" {
				label += " "
				detail = strings.TrimPrefix(detail, " ")
			}
			line = focus.Render("❯ "+label) + detail
		}
		lines = append(lines, ansi.Truncate(line, width, "…"))
	}
	return strings.Join(lines, "\n")
}

func pathTail(path string, width int) string {
	tail := transcript.TailCells(path, width)
	if tail != path && strings.Count(tail, "/") >= 2 {
		return "…" + tail[strings.IndexByte(tail, '/'):]
	}
	return tail
}

func (m model) commandDescription(name string) string {
	if c, ok := m.findCommand(strings.TrimPrefix(name, "/")); ok {
		return m.describe(c)
	}
	return ""
}

func (m model) shortcutsView() string {
	width := m.mainWidth()
	var lines []string
	rows := m.shortcuts()
	half := (len(rows) + 1) / 2
	for i := 0; i < half; i++ {
		left := fmt.Sprintf("  %-14s %-34s", rows[i][0], rows[i][1])
		right := ""
		if i+half < len(rows) {
			right = fmt.Sprintf("%-14s %s", rows[i+half][0], rows[i+half][1])
		}
		lines = append(lines, ansi.Truncate(m.theme.Muted.Render(left+right), width, "…"))
	}
	return strings.Join(lines, "\n")
}

func (m model) footerView() string {
	width := m.mainWidth()
	if m.assistantVisible() {
		return m.assistantFooter(width)
	}
	shortcut := ""
	helpWidth := width
	if m.assistantAllowed() {
		shortcut = assistantKeys() + " Assistant · "
		helpWidth -= ansi.StringWidth(shortcut)
	}
	left := "? shortcuts · /help commands · /exit quit"
	if m.canPoint() && !m.isExternalCLI() && m.state.Turn == nil {
		if (m.personaMode != "" || m.isGateway()) && helpWidth >= 66 {
			left = "? shortcuts · /help · F3 Home · F4 Sessions · F5 Fleet"
		} else {
			left = "? shortcuts · /help · F3 Home · F4 Sessions"
		}
	}
	if helpWidth < 56 {
		left = "? shortcuts · /help"
	}
	fleetApprovals, fleetRunning, _ := m.fleetCounts()
	switch {
	case m.trust != nil:
		left = "↑ ↓ select · Enter confirm · esc exit"
	case fleetApprovals > 0:
		left = fmt.Sprintf("/agents · ! %d agent %s · F5", fleetApprovals, plural(fleetApprovals, "approval"))
	case fleetRunning > 0 && !m.localOn:
		left = fmt.Sprintf("/agents · %d running", fleetRunning)
	case m.opts.Connect == nil && !m.localOn && !isAgent(m.session):
		left = "Chat only · local tools off" + m.theme.Muted.Render(" · /help commands")
		if helpWidth < 59 {
			left = "Chat only · local tools off"
		}
		if width < 42 {
			left = "Chat only"
		}
	case m.mode() == permissions.ModeAcceptEdits:
		left = m.theme.Accent.Render("⏵⏵ accept edits on") + m.theme.Muted.Render(" (shift+tab to cycle) · commands ask again after auto-approved edits")
	case m.mode() == permissions.ModePlan:
		left = m.theme.Accent.Render("⏸ plan mode on") + m.theme.Muted.Render(" (shift+tab to cycle)")
	}
	if m.scrollback.offset > 0 {
		left = m.theme.Accent.Render(m.scrollHint())
	}
	if m.nativeSelection && (m.canPoint() || m.canPointList()) {
		left = "Terminal selection · F2 to restore mouse controls"
	} else if m.pointer.copyFailed && m.hasSelection() {
		left = m.theme.Accent.Render("Clipboard unavailable · F2 for native selection")
	} else if m.hasSelection() {
		if width < 56 {
			left = m.theme.Accent.Render("Ctrl+C to copy · Esc to clear")
		} else {
			left = m.theme.Accent.Render("Ctrl+C to copy selection · Esc to clear")
		}
	} else if m.hint != "" && m.now().Before(m.hintUntil) {
		left = m.theme.Accent.Render(m.hint)
	} else if m.canPointList() {
		left = "Click or ↑↓ to highlight"
		if m.info != nil && m.info.kind == infoWork {
			left = "↑↓ select · r refresh"
			if next := m.info.work.page.NextState; next != "" {
				left = "Tab " + next + " · r refresh"
				if width >= 64 {
					left = "↑↓ select · " + left
				}
			}
			if m.info.work.detail != "" {
				left = "Read only · F2 to select"
			}
		} else if m.overlay == overlayPicker && m.picker.query != "" {
			left = "Ctrl+U clear filter"
		}
	} else if len(m.completions) > 0 && m.canPoint() {
		file := strings.HasPrefix(m.completions[m.choice], "@")
		action := "fill"
		if file {
			action = "insert path"
		}
		if m.enterRuns() {
			action += " · Enter run"
		}
		left = fmt.Sprintf("%d/%d · ↑ ↓ select · Tab %s · Esc close", m.choice+1, len(m.completions), action)
		if width < 64 {
			if file {
				action = "path"
			}
			left = fmt.Sprintf("%d/%d ↑↓ · Tab %s · Esc", m.choice+1, len(m.completions), action)
		}
	}
	if n := len(m.serverQueue); n > 0 {
		left += m.theme.Muted.Render(fmt.Sprintf(" · %d more %s waiting for approval", n, plural(n, "action")))
	}
	if n := len(m.deferred); n > 0 {
		left += m.theme.Muted.Render(fmt.Sprintf(" · /approvals (%d waiting)", n))
	}
	if badge := m.fleetFooterBadge(); badge != "" && m.localOn && fleetApprovals == 0 {
		left += m.theme.Muted.Render(" · ") + badge
	}

	if m.opts.Connect != nil {
		if m.openErr != nil {
			left = m.theme.Error.Render("Connection failed · Ctrl+R retry · Esc quit · " + chat.SafeLine(m.openErr.Error()))
		}
		return ansi.Truncate("  "+left, width, "…")
	}
	right := m.theme.Success.Render("● ") + m.theme.Muted.Render("connected")
	switch m.conn {
	case connReconnecting:
		right = m.theme.Muted.Render(fmt.Sprintf("◌ reconnecting (%d/%d)", m.connAttempt, m.connMax))
	case connDisconnected:
		right = m.theme.Error.Render("✗ disconnected") + m.theme.Muted.Render(" · /reconnect")
	}

	if status := m.voiceStatus(); status != "" {
		return ansi.Truncate("  "+m.theme.Accent.Render(status), width, "…")
	}
	if shortcut != "" {
		if m.assistant != nil && m.assistant.confirm != nil {
			return ansi.Truncate("  "+m.theme.Accent.Render("Assistant · review with "+assistantKeys()), width, "…")
		}
		if ansi.StringWidth(left)+ansi.StringWidth(right)+3 <= helpWidth {
			right = m.theme.Muted.Render(shortcut) + right
		}
	}
	gap := width - ansi.StringWidth(left) - ansi.StringWidth(right) - 2
	if gap < 1 {
		if room := width - ansi.StringWidth(right) - 3; room > 8 {
			return "  " + ansi.Truncate(left, room, "…") + " " + right
		}
		return ansi.Truncate("  "+left, width, "…")
	}
	return "  " + left + strings.Repeat(" ", gap) + right
}

func plural(n int, word string) string {
	if n == 1 {
		return word
	}
	return word + "s"
}

// choiceBody returns the lines inside the border of a choice panel, and the width of the panel. A panel that is not
// full shows only its title and a note, without options.
func (m model) choiceBody(p *choicePanel, full bool) ([]string, int) {
	width := max(min(m.mainWidth(), 100), 4)
	inner := width - 4
	body := styleLines(m.theme.Bold.Render, wrapText(p.title, inner))
	if !full {
		body = append(body, "")
		body = append(body, wrapText("This window is too small to show all of this request. Make the window larger to "+
			"see it and answer, or press esc to decide later.", inner)...)
		return body, width
	}
	for _, line := range p.body {
		body = append(body, wrapText(line, inner)...)
	}
	body = append(body, "")
	for i, option := range p.options {
		body = append(body, m.optionLines(i, option, i == p.selected, inner)...)
	}
	escape := "decide later"
	if p == m.trust {
		escape = "exit"
	}
	body = append(body, "")
	body = append(body, styleLines(m.theme.Muted.Render, wrapText("Enter to choose · esc to "+escape, inner))...)
	return append(body, m.typingHeldLines(inner)...), width
}

// styleLines applies a style to each line.
func styleLines(style func(...string) string, lines []string) []string {
	out := make([]string, len(lines))
	for i, line := range lines {
		out[i] = style(line)
	}
	return out
}

// optionLines returns a numbered option, wrapped to width.
func (m model) optionLines(i int, label string, selected bool, width int) []string {
	lines := wrapText(fmt.Sprintf("%d. %s", i+1, label), width-2)
	for j := range lines {
		prefix := "  "
		if j == 0 && selected {
			prefix = "❯ "
		}
		lines[j] = prefix + lines[j]
		if selected {
			lines[j] = m.theme.Accent.Render(lines[j])
		}
	}
	return lines
}

// localPanelBody returns the lines inside the border of the local approval panel in two parts, and the width of the
// panel. A panel that is not full shows only its title and a note, without options.
func (m model) localPanelBody(full bool) (panelHead, []string, int) {
	p := m.localPanel
	width := max(min(m.mainWidth(), 120), 4)
	inner := width - 4

	if !full {
		body := styleLines(m.theme.Bold.Render, wrapText(chat.SafeLine(p.prompt.Preview.Title), inner))
		body = append(body, "")
		body = append(body, wrapText("This window is too small to show all of this request. Make the window larger to "+
			"see it and answer, or press esc to refuse.", inner)...)
		return panelHead{fits: true}, body, width
	}
	if p.head.lines == nil || p.head.width != inner {
		lines := m.previewLines(p.prompt, inner)
		p.head = panelHead{width: inner, lines: lines, fits: fitCells(lines, inner)}
	}

	body := []string{""}
	body = append(body, wrapText(questionFor(p.prompt.Preview), inner)...)
	for i, option := range p.options {
		body = append(body, m.optionLines(i, option.label, i == p.selected, inner)...)
	}
	body = append(body, "")
	if more := len(p.options) - 2; more > 0 {
		body = append(body, styleLines(m.theme.Muted.Render, wrapText(numberKeysHint(more), inner))...)
	}
	if p.amending {
		label := "Tell Nullify what to do instead: "
		typed := transcript.TailCells(chat.SafeLine(p.amend), inner-transcript.Cells(label)-1)
		body = append(body, m.theme.Accent.Render(label)+typed+"▏")
		body = append(body, styleLines(m.theme.Muted.Render, wrapText("Enter to send · esc to go back", inner))...)
	} else {
		body = append(body, styleLines(m.theme.Muted.Render, wrapText("Esc to refuse · Tab to say what to do instead", inner))...)
		body = append(body, m.typingHeldLines(inner)...)
	}
	return p.head, body, width
}

// previewLines returns the title and the preview of a local approval panel, inner cells wide.
func (m model) previewLines(prompt localtools.Prompt, inner int) []string {
	preview := prompt.Preview
	body := styleLines(m.theme.Bold.Render, wrapText(chat.SafeLine(preview.Title), inner))
	switch {
	case preview.Subject == "":
	case preview.Kind == localtools.PreviewShell:
		body = append(body, commandRows(preview.Subject, inner)...)
	default:
		body = append(body, wrapText(chat.SafeText(preview.Subject), inner)...)
	}
	if preview.Description != "" {
		body = append(body, styleLines(m.theme.Muted.Render, wrapText("Nullify says: "+chat.SafeLine(preview.Description), inner))...)
	}
	if preview.Diff != nil {
		body = append(body, "")
		r := transcript.Renderer{Theme: m.theme}
		for _, line := range diffLines(preview.Diff) {
			body = append(body, r.DetailLine(line, inner))
		}
	} else if preview.Body != "" {
		body = append(body, "")
		for _, line := range strings.Split(chat.SafeText(preview.Body), "\n") {
			body = append(body, m.theme.Muted.Render(transcript.TruncateCells(line, inner)))
		}
	}
	if reason := chat.SafeLine(prompt.Decision.Reason); reason != "" {
		if len(body) == 0 {
			body = append(body, "No matching commands. Try /help.")
		}
		body = append(body, "")
		body = append(body, styleLines(m.theme.Muted.Render, wrapText(reason, inner))...)
	}
	return body
}

func numberKeysHint(more int) string {
	switch more {
	case 1:
		return "Up and down choose Yes or No · press 3 for the option below them"
	case 2:
		return "Up and down choose Yes or No · press 3 or 4 for an option below them"
	}
	return fmt.Sprintf("Up and down choose Yes or No · press 3 to %d for an option below them", more+2)
}

// typingHeldLines returns the note shown in a panel after it ignored a typed key, or nothing.
func (m model) typingHeldLines(width int) []string {
	if !m.typingHeld {
		return nil
	}
	return styleLines(m.theme.Accent.Render, wrapText(typingHeldHint, width))
}

func questionFor(p localtools.Preview) string {
	switch p.Kind {
	case localtools.PreviewEdit, localtools.PreviewWrite:
		return "Do you want to make this change?"
	case localtools.PreviewShell:
		return "Do you want to run this command?"
	default:
		return "Do you want to allow this?"
	}
}

func (m model) helpView() string {
	var tabs []string
	for i, name := range helpTabs {
		if i == m.helpTab {
			tabs = append(tabs, m.theme.Accent.Render("["+name+"]"))
			continue
		}
		tabs = append(tabs, m.theme.Muted.Render(" "+name+" "))
	}
	width := m.helpWidth()

	lines := m.helpLines()
	rows := m.helpRows()
	top := min(m.helpTop, max(0, len(lines)-rows))
	body := []string{strings.Join(tabs, " ")}
	if m.height >= 13 {
		body = append(body, "")
	}
	body = append(body, lines[top:min(top+rows, len(lines))]...)
	help := "Tab to switch · esc to close"
	if len(lines) > rows {
		help = fmt.Sprintf("↑ ↓ to scroll (%d-%d of %d) · tab to switch · esc to close", top+1, min(top+rows, len(lines)), len(lines))
	}
	if ansi.StringWidth(help) > width-4 {
		help = "↑↓ scroll · Tab switch · Esc close"
	}
	if m.height >= 13 {
		body = append(body, "")
	}
	body = append(body, m.theme.Muted.Render(help))
	return box(body, width, m.theme)
}

func (m model) helpWidth() int {
	return min(max(m.mainWidth(), 40), 110)
}

// helpRows returns how many lines of the open help tab show at a time.
func (m model) helpRows() int {
	if m.height < 13 {
		return max(m.height-5, 1)
	}
	return m.height - 8
}

func (m model) helpMaxTop() int {
	return max(len(m.helpLines())-m.helpRows(), 0)
}

func (m model) matchesHelp(c slashCommand, query string) bool {
	return strings.Contains(strings.ToLower("/"+c.name+" "+strings.Join(c.aliases, " ")+" "+c.usage+" "+m.describe(c)), query)
}

// helpLines returns the lines of the open help tab.
func (m model) helpLines() []string {
	inner := m.helpWidth() - 4
	var body []string
	switch m.helpTab {
	case 0:
		lines := helpGeneral
		if isAgent(m.session) && !m.isGateway() {
			lines = helpAgent
		}
		if m.isGateway() {
			lines = []string{
				"Backend: gateway (direct Nullify AI Gateway SSE + in-process local & platform tools).",
				"Ask Nullify to inspect code, edit files, run commands, and query organization security context.",
				"Local edits and commands follow your permission rules and mode (shift+tab to cycle).",
				"Use /model to switch gateway models, /clear to reset context, and /agents or F5 for the fleet.",
				"Use /backend to switch backends or save one for the next interactive chat.",
			}
		} else if m.isExternalCLI() {
			lines = []string{"External backend: " + m.opts.Backend,
				"Ask about existing findings, status, security posture and reports.",
				"Prompts and retrieved defensive data go to your selected provider.",
				"Only the dedicated defensive Nullify tools are available. Local tools are off.",
				"Replies appear when the provider finishes. Esc stops a reply.",
				"Use /context to check conversation size and /clear to start over with this provider.",
				"Use /backend to list choices or save one for the next interactive chat.",
				"Print mode (-p) uses websocket or gateway."}
		}
		for _, line := range lines {
			body = append(body, wrapText(line, inner)...)
		}
	case 1:
		for _, c := range m.cmds {
			if !m.matchesHelp(c, m.helpQuery) {
				continue
			}
			name := "/" + c.name
			if c.usage != "" {
				name = c.usage
			}
			if len(c.aliases) > 0 {
				name += " (/" + strings.Join(c.aliases, ", /") + ")"
			}
			if inner < 64 || max(28, ansi.StringWidth(name))+1+ansi.StringWidth(m.describe(c)) > inner {
				body = append(body, wrapText(name, inner)...)
				body = append(body, styleLines(m.theme.Muted.Render, wrapText("  "+m.describe(c), inner))...)
			} else {
				body = append(body, fmt.Sprintf("%-28s %s", name, m.theme.Muted.Render(m.describe(c))))
			}
		}
		body = append(body, "")
		body = append(body, styleLines(m.theme.Muted.Render, wrapText("Add your own commands as Markdown files in .nullify/commands in this project, or in ~/.nullify/commands.", inner))...)
	default:
		for _, row := range m.shortcuts() {
			body = append(body, fmt.Sprintf("%-16s %s", row[0], m.theme.Muted.Render(row[1])))
		}
	}
	return body
}

func (m model) pickerView() string {
	p := m.picker
	rows := m.sessionRows()
	width := rows.width
	title := fmt.Sprintf("Saved chats · page %d", max(1, len(p.tokens)))
	if p.catalog {
		title = "Saved chats"
	}
	if len(p.sessions) > 0 {
		title += fmt.Sprintf(" · %d/%d", p.selected+1, len(p.sessions))
	}
	filter := m.theme.Muted.Render("Type to filter this page by title or ID")
	if width < 44 {
		filter = m.theme.Muted.Render("Type to filter this page")
	}
	if p.catalog {
		filter = m.theme.Muted.Render("Type to filter all saved chats")
	}
	if p.query != "" {
		filter = m.theme.Accent.Render("Filter  ") + transcript.TailCells(p.query, width-13) + m.theme.Accent.Render("▏")
	}
	body := []string{m.theme.Bold.Render(title), filter}
	switch {
	case len(p.sessions) > 0:
	case p.failure != "":
		body = append(body, wrapText(p.failure, width-4)...)
	case len(p.page) == 0 && p.loading:
		body = append(body, "Loading saved chats…")
	case len(p.page) == 0:
		body = append(body, "No earlier chats.")
	case p.catalog:
		body = append(body, "No matching chats.")
	default:
		body = append(body, "No matching chats on this page.")
	}
	for i := rows.first; i < rows.last; i++ {
		s := p.sessions[i]
		title := chat.SafeLine(s.Title)
		if title == "" {
			title = "(untitled)"
		}
		when := relativeTime(m.now(), s.UpdatedAt)
		if p.here[s.ID] {
			if when != "" {
				when += " · "
			}
			when += "this folder"
		}
		room := width - 6
		metadata := ""
		if remaining := room - 2 - transcript.Cells(when); when != "" && remaining >= min(18, transcript.Cells(title)) {
			room = remaining
			metadata = "  " + m.theme.Muted.Render(when)
		}
		line := transcript.FitCells(title, room) + metadata
		if i == p.selected {
			line = m.theme.Accent.Render("❯ " + line)
		} else {
			line = "  " + line
		}
		body = append(body, line)
	}
	detail := p.sources
	if len(p.sessions) > 0 {
		if detail != "" {
			detail += " · "
		}
		detail += "ID  " + transcript.TailCells(chat.SafeLine(p.sessions[p.selected].ID), width-8)
	}
	help := "Enter open · F3 Home · Esc close"
	if width < 65 {
		help = "Enter open · Esc"
	}
	if len(p.sessions) == 0 {
		help = "Esc close"
	}
	if p.nextToken != "" {
		help = "→ older · " + help
	}
	if len(p.tokens) > 1 {
		help = "← newer · " + help
	}
	if p.notice != "" {
		help = p.notice
	}
	if p.loading && !p.catalog && len(p.page) > 0 {
		help = "Loading chats…"
	}
	body = append(body, m.theme.Muted.Render(detail), m.theme.Muted.Render(help))
	return box(body, width, m.theme)
}

// box draws lines inside a rounded border of the given width.
func box(lines []string, width int, theme transcript.Theme) string {
	inner := width - 4
	border := theme.Muted
	out := []string{border.Render("╭" + strings.Repeat("─", width-2) + "╮")}
	for _, line := range lines {
		line = transcript.FitCells(line, inner)
		pad := inner - transcript.Cells(line)
		out = append(out, border.Render("│")+" "+line+strings.Repeat(" ", max(pad, 0))+" "+border.Render("│"))
	}
	out = append(out, border.Render("╰"+strings.Repeat("─", width-2)+"╯"))
	return strings.Join(out, "\n")
}

// wrapText wraps plain text to width cells, measured as either method of the renderer can measure them. Each line
// of the text keeps its own indent on the rows it wraps to.
func wrapText(text string, width int) []string {
	var rows []string
	for _, line := range strings.Split(text, "\n") {
		body := strings.TrimLeft(line, " ")
		indent := line[:len(line)-len(body)]
		room := max(width-len(indent), 1)
		for _, row := range strings.Split(ansi.WrapWc(body, room, " "), "\n") {
			rows = append(rows, prefixLines(transcript.HardWrapCells(row, room), indent)...)
		}
	}
	return rows
}

// commandRows returns the rows of a shell command in a panel width cells wide. The first row of each line of the
// command starts with two spaces, and each row that continues a line too long for one row starts with "↪ ". Spaces at
// the end of a line show as "·". The command holds only printable ASCII, so these marks cannot come from it, and two
// commands that are not the same never show the same rows.
func commandRows(command string, width int) []string {
	var rows []string
	for _, line := range strings.Split(command, "\n") {
		text := strings.TrimRight(line, " ")
		text += strings.Repeat("·", len(line)-len(text))
		for i, part := range transcript.HardWrapCells(text, max(width-2, 1)) {
			mark := "  "
			if i > 0 {
				mark = "↪ "
			}
			rows = append(rows, mark+part)
		}
	}
	return rows
}
