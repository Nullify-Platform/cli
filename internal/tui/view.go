package tui

import (
	"fmt"
	"strings"

	tea "charm.land/bubbletea/v2"
	"github.com/charmbracelet/x/ansi"

	"github.com/nullify-platform/cli/internal/chat"
	"github.com/nullify-platform/cli/internal/localtools"
	"github.com/nullify-platform/cli/internal/permissions"
	"github.com/nullify-platform/cli/internal/tui/transcript"
)

var spinnerFrames = []string{"·", "✢", "✳", "✶", "✻", "✽", "✻", "✶", "✳", "✢"}

// View draws the live part of the screen: the running turn, a panel or the input, and the footer. An approval panel
// that the window cannot show in full is drawn short, without its options, so the user never answers a request that
// the terminal shows only in part.
func (m model) View() tea.View {
	if m.quitting {
		return tea.NewView("")
	}

	content := m.screen(m.trust != nil || !m.approvalOpen() || m.approvalFits())
	v := tea.NewView(content)
	v.WindowTitle = "Nullify"
	if m.state.Title != "" {
		v.WindowTitle = "Nullify · " + m.state.Title
	}
	return v
}

// screen returns the text of the live part of the screen. fullPanel draws an approval panel in full. While an
// approval panel is open, the reply text is left out, so that it does not push the panel off the screen.
func (m model) screen(fullPanel bool) string {
	var sections []string
	switch {
	case m.trust != nil:
		lines, width := m.choiceBody(m.trust, true)
		sections = append(sections, box(lines, width, m.theme))
	default:
		if live := m.liveView(!m.approvalOpen()); live != "" {
			sections = append(sections, live)
		}
		switch {
		case m.approvalOpen():
			lines, width := m.approvalBody(fullPanel)
			sections = append(sections, box(lines, width, m.theme))
		case m.overlay == overlayHelp:
			sections = append(sections, m.helpView())
		case m.overlay == overlayPicker:
			sections = append(sections, m.pickerView())
		default:
			sections = append(sections, m.inputView())
			if extra := m.belowInputView(); extra != "" {
				sections = append(sections, extra)
			}
		}
	}
	sections = append(sections, m.footerView())
	return strings.Join(sections, "\n")
}

// approvalOpen reports whether a local or a server approval panel is open.
func (m model) approvalOpen() bool {
	return m.localPanel != nil || m.serverPanel != nil
}

// approvalBody returns the lines inside the border of the open approval panel, and the width of the panel.
func (m model) approvalBody(full bool) ([]string, int) {
	if m.localPanel != nil {
		return m.localPanelBody(full)
	}
	return m.choiceBody(m.serverPanel, full)
}

// approvalFits reports whether the terminal shows the open approval panel in full: the panel and the footer fit in
// the rows of the window, and no line is wider than the window or than the inside of the panel. Only then can the
// user answer the panel. Widths are measured as the renderer measures them.
func (m model) approvalFits() bool {
	lines, width := m.approvalBody(true)
	footer := strings.Split(m.footerView(), "\n")
	if width > m.width || len(lines)+2+len(footer) > m.height {
		return false
	}
	for _, line := range lines {
		if ansi.StringWidthWc(line) > width-4 {
			return false
		}
	}
	for _, line := range footer {
		if ansi.StringWidthWc(line) > m.width {
			return false
		}
	}
	return true
}

// liveView returns the running turn: subtasks, tools, local work, the reply text when withStream is set, and the
// spinner.
func (m model) liveView(withStream bool) string {
	t := m.state.Turn
	if t == nil && m.running == nil && m.userRun == nil {
		return ""
	}

	var lines []string
	if t != nil {
		for _, sub := range t.Subtasks {
			lines = append(lines, m.theme.Accent.Render("● ")+ansi.Truncate(sub.Description, m.width-2, "…"))
			if sub.Thought != "" {
				lines = append(lines, m.theme.Muted.Render("  ⎿ "+ansi.Truncate(sub.Thought, m.width-4, "…")))
			}
		}
		for _, tool := range t.Tools {
			lines = append(lines, m.theme.Accent.Render("● ")+ansi.Truncate(tool.DisplayName+"…", m.width-2, "…"))
		}
	}
	if m.running != nil {
		lines = append(lines, m.theme.Accent.Render("● ")+ansi.Truncate(callLabel(m.running.call), m.width-2, "…"))
		if m.progress != "" {
			lines = append(lines, m.theme.Muted.Render("  ⎿ "+ansi.Truncate(m.progress, m.width-4, "…")))
		}
	}
	if m.userRun != nil {
		lines = append(lines, m.theme.Accent.Render("● ")+ansi.Truncate("Bash("+chat.SafeLine(m.userRun.command)+")… ", m.width-17, "…")+
			m.theme.Muted.Render("(esc to stop)"))
	}
	if t != nil && t.Stream != "" && withStream {
		lines = append(lines, m.streamTail(t.Stream)...)
	}
	if t != nil {
		lines = append(lines, "", m.spinnerLine(t))
	}
	return strings.Join(lines, "\n")
}

// streamTail returns the last lines of the reply text that fit on the screen.
func (m model) streamTail(text string) []string {
	wrapped := strings.Split(ansi.Wrap(chat.SafeText(text), max(m.width-2, 10), " "), "\n")
	room := max(m.height-12, 3)
	if len(wrapped) <= room {
		return prefixLines(wrapped, "  ")
	}
	tail := wrapped[len(wrapped)-room:]
	return append([]string{m.theme.Muted.Render("  …")}, prefixLines(tail, "  ")...)
}

func prefixLines(lines []string, prefix string) []string {
	out := make([]string, len(lines))
	for i, line := range lines {
		out[i] = prefix + line
	}
	return out
}

func (m model) spinnerLine(t *transcript.Turn) string {
	verb := transcript.SpinnerVerbs[transcript.VerbIndex(t.RequestID)]
	frame := spinnerFrames[m.spinner%len(spinnerFrames)]
	suffix := fmt.Sprintf("(%s · esc to stop)", transcript.FormatElapsed(m.elapsed()))
	if m.localPanel != nil || m.serverPanel != nil {
		suffix = fmt.Sprintf("(%s · waiting for you)", transcript.FormatElapsed(m.elapsed()))
	}
	line := m.theme.Accent.Render(frame+" "+verb+"…") + " " + m.theme.Muted.Render(suffix)
	if t.Status != "" {
		line += m.theme.Muted.Render(" · " + t.Status)
	}
	return ansi.Truncate(line, m.width, "…")
}

func (m model) inputView() string {
	rule := m.theme.Muted.Render(strings.Repeat("─", max(m.width, 10)))
	lines := strings.Split(m.input.View(), "\n")
	for i := range lines {
		prefix := "  "
		if i == 0 {
			prefix = m.theme.Accent.Render("❯ ")
		}
		lines[i] = prefix + lines[i]
	}
	return rule + "\n" + strings.Join(lines, "\n") + "\n" + rule
}

func (m model) belowInputView() string {
	if m.overlay == overlayShortcuts {
		return m.shortcutsView()
	}
	if len(m.completions) == 0 {
		return ""
	}

	var lines []string
	for i, c := range m.completions {
		if i == maxCompletions {
			break
		}
		line := "  " + c
		if strings.HasPrefix(c, "/") {
			line = fmt.Sprintf("  %-14s %s", c, m.theme.Muted.Render(commandDescription(c)))
		}
		if i == 0 {
			line = m.theme.Accent.Render(line)
		}
		lines = append(lines, ansi.Truncate(line, m.width, "…"))
	}
	return strings.Join(lines, "\n")
}

func commandDescription(name string) string {
	for _, c := range commandTable {
		if "/"+c.name == name {
			return c.description
		}
	}
	return ""
}

func (m model) shortcutsView() string {
	var lines []string
	half := (len(shortcutRows) + 1) / 2
	for i := 0; i < half; i++ {
		left := fmt.Sprintf("  %-14s %-34s", shortcutRows[i][0], shortcutRows[i][1])
		right := ""
		if i+half < len(shortcutRows) {
			right = fmt.Sprintf("%-14s %s", shortcutRows[i+half][0], shortcutRows[i+half][1])
		}
		lines = append(lines, ansi.Truncate(m.theme.Muted.Render(left+right), m.width, "…"))
	}
	return strings.Join(lines, "\n")
}

func (m model) footerView() string {
	left := m.theme.Muted.Render("? for shortcuts")
	switch {
	case m.trust != nil:
		left = m.theme.Muted.Render("esc to exit")
	case !m.localOn:
		left = m.theme.Muted.Render("chat only · local tools off")
	case m.mode() == permissions.ModeAcceptEdits:
		left = m.theme.Accent.Render("⏵⏵ accept edits on") + m.theme.Muted.Render(" (shift+tab to cycle) · commands ask again after auto-approved edits")
	case m.mode() == permissions.ModePlan:
		left = m.theme.Accent.Render("⏸ plan mode on") + m.theme.Muted.Render(" (shift+tab to cycle)")
	}
	if m.hint != "" && m.now().Before(m.hintUntil) {
		left = m.theme.Accent.Render(m.hint)
	}
	if n := len(m.serverQueue); n > 0 {
		left += m.theme.Muted.Render(fmt.Sprintf(" · %d more %s waiting for approval", n, plural(n, "action")))
	}

	right := m.theme.Success.Render("● ") + m.theme.Muted.Render("connected")
	switch m.conn {
	case connReconnecting:
		right = m.theme.Muted.Render(fmt.Sprintf("◌ reconnecting (%d/%d)", m.connAttempt, m.connMax))
	case connDisconnected:
		right = m.theme.Error.Render("✗ disconnected") + m.theme.Muted.Render(" · ctrl+r to reconnect")
	}
	right += m.theme.Muted.Render(" · " + m.opts.Org)

	gap := m.width - ansi.StringWidth(left) - ansi.StringWidth(right) - 2
	if gap < 1 {
		return ansi.Truncate("  "+left, m.width, "…")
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
	width := max(min(m.width, 100), 4)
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
	return body, width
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

// localPanelBody returns the lines inside the border of the local approval panel, and the width of the panel. A
// panel that is not full shows only its title and a note, without options.
func (m model) localPanelBody(full bool) ([]string, int) {
	p := m.localPanel
	width := max(min(m.width, 120), 4)
	inner := width - 4
	preview := p.prompt.Preview

	body := styleLines(m.theme.Bold.Render, wrapText(chat.SafeLine(preview.Title), inner))
	if !full {
		body = append(body, "")
		body = append(body, wrapText("This window is too small to show all of this request. Make the window larger to "+
			"see it and answer, or press esc to refuse.", inner)...)
		return body, width
	}
	if preview.Subject != "" {
		body = append(body, wrapText(chat.SafeText(preview.Subject), inner)...)
	}
	if preview.Description != "" {
		body = append(body, styleLines(m.theme.Muted.Render, wrapText("Nullify says: "+chat.SafeLine(preview.Description), inner))...)
	}
	if preview.Diff != nil {
		body = append(body, "")
		r := transcript.Renderer{Theme: m.theme}
		for _, line := range limitLines(diffLines(preview.Diff), max(m.height-16, 6)) {
			body = append(body, r.DetailLine(line, inner))
		}
	} else if preview.Body != "" {
		body = append(body, "")
		for _, line := range limitStrings(strings.Split(chat.SafeText(preview.Body), "\n"), max(m.height-16, 6)) {
			body = append(body, m.theme.Muted.Render(transcript.TruncateCells(line, inner)))
		}
	}
	if reason := chat.SafeLine(p.prompt.Decision.Reason); reason != "" {
		body = append(body, "")
		body = append(body, styleLines(m.theme.Muted.Render, wrapText(reason, inner))...)
	}

	body = append(body, "")
	body = append(body, wrapText(questionFor(preview), inner)...)
	for i, option := range p.options {
		body = append(body, m.optionLines(i, option.label, i == p.selected, inner)...)
	}
	body = append(body, "")
	if p.amending {
		body = append(body, wrapText(m.theme.Accent.Render("Tell Nullify what to do instead: ")+p.amend+"▏", inner)...)
		body = append(body, styleLines(m.theme.Muted.Render, wrapText("Enter to send · esc to go back", inner))...)
	} else {
		body = append(body, styleLines(m.theme.Muted.Render, wrapText("Esc to refuse · Tab to say what to do instead", inner))...)
	}
	return body, width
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

func limitLines(lines []transcript.DetailLine, n int) []transcript.DetailLine {
	if len(lines) <= n {
		return lines
	}
	return append(lines[:n:n], transcript.DetailLine{Text: fmt.Sprintf("… %d more lines", len(lines)-n)})
}

func limitStrings(lines []string, n int) []string {
	if len(lines) <= n {
		return lines
	}
	return append(lines[:n:n], fmt.Sprintf("… %d more lines", len(lines)-n))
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
	width := min(max(m.width, 40), 110)
	inner := width - 4

	body := []string{strings.Join(tabs, " "), ""}
	switch m.helpTab {
	case 0:
		for _, line := range helpGeneral {
			body = append(body, wrapText(line, inner)...)
		}
	case 1:
		for _, c := range commandTable {
			name := "/" + c.name
			if len(c.aliases) > 0 {
				name += " (/" + strings.Join(c.aliases, ", /") + ")"
			}
			body = append(body, fmt.Sprintf("%-22s %s", name, m.theme.Muted.Render(c.description)))
		}
	default:
		for _, row := range shortcutRows {
			body = append(body, fmt.Sprintf("%-16s %s", row[0], m.theme.Muted.Render(row[1])))
		}
	}
	body = append(body, "", m.theme.Muted.Render("Tab to switch · esc to close"))
	return box(body, width, m.theme)
}

func (m model) pickerView() string {
	width := min(max(m.width, 40), 110)
	body := []string{m.theme.Bold.Render("Continue an earlier chat"), ""}
	for i, s := range m.picker.sessions {
		title := chat.SafeLine(s.Title)
		if title == "" {
			title = "(untitled)"
		}
		line := fmt.Sprintf("%s  %s", ansi.Truncate(title, width-30, "…"), m.theme.Muted.Render(chat.SafeLine(s.UpdatedAt)))
		if i == m.picker.selected {
			line = m.theme.Accent.Render("❯ ") + line
		} else {
			line = "  " + line
		}
		body = append(body, line)
	}
	body = append(body, "", m.theme.Muted.Render("Enter to open · esc to close"))
	return box(body, width, m.theme)
}

// box draws lines inside a rounded border of the given width.
func box(lines []string, width int, theme transcript.Theme) string {
	inner := width - 4
	border := theme.Muted
	out := []string{border.Render("╭" + strings.Repeat("─", width-2) + "╮")}
	for _, line := range lines {
		line = ansi.TruncateWc(line, inner, "…")
		pad := inner - ansi.StringWidthWc(line)
		out = append(out, border.Render("│")+" "+line+strings.Repeat(" ", max(pad, 0))+" "+border.Render("│"))
	}
	out = append(out, border.Render("╰"+strings.Repeat("─", width-2)+"╯"))
	return strings.Join(out, "\n")
}

// wrapText wraps text to width cells, measured as the renderer measures them. It keeps the indent of the text on
// every line.
func wrapText(text string, width int) []string {
	if text == "" {
		return []string{""}
	}
	body := strings.TrimLeft(text, " ")
	indent := text[:len(text)-len(body)]
	lines := strings.Split(ansi.WrapWc(body, max(width-len(indent), 1), " "), "\n")
	return prefixLines(lines, indent)
}
