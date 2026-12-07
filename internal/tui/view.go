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
// that is taller than the window is drawn short, without its options, so the user never answers a request that the
// terminal shows only in part.
func (m model) View() tea.View {
	if m.quitting {
		return tea.NewView("")
	}

	content := m.screen(true)
	if m.localPanel != nil && !m.fits(content) {
		content = m.screen(false)
	}
	v := tea.NewView(content)
	v.WindowTitle = "Nullify"
	if m.state.Title != "" {
		v.WindowTitle = "Nullify · " + m.state.Title
	}
	return v
}

// screen returns the text of the live part of the screen. fullPanel draws the local approval panel in full.
func (m model) screen(fullPanel bool) string {
	var sections []string
	switch {
	case m.trust != nil:
		sections = append(sections, m.choiceView(m.trust))
	default:
		if live := m.liveView(); live != "" {
			sections = append(sections, live)
		}
		switch {
		case m.localPanel != nil:
			sections = append(sections, m.localPanelView(fullPanel))
		case m.serverPanel != nil:
			sections = append(sections, m.choiceView(m.serverPanel))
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

// fits reports whether the terminal shows every line of screen. The terminal drops the top lines of a taller screen.
func (m model) fits(screen string) bool {
	return strings.Count(screen, "\n")+1 <= m.height
}

// localPanelFits reports whether the full local approval panel is on the screen. Only then can the user approve.
func (m model) localPanelFits() bool {
	return m.fits(m.screen(true))
}

func (m model) liveView() string {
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
	if t != nil && t.Stream != "" {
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

func (m model) choiceView(p *choicePanel) string {
	inner := min(max(m.width, 40), 100) - 4
	body := []string{m.theme.Bold.Render(p.title)}
	for _, line := range p.body {
		body = append(body, wrapText(line, inner)...)
	}
	body = append(body, "")
	for i, option := range p.options {
		body = append(body, m.optionLine(i, option, i == p.selected))
	}
	escape := "decide later"
	if p == m.trust {
		escape = "exit"
	}
	body = append(body, "", m.theme.Muted.Render("Enter to choose · esc to "+escape))
	return box(body, min(max(m.width, 40), 100), m.theme)
}

func (m model) optionLine(i int, label string, selected bool) string {
	line := fmt.Sprintf("%d. %s", i+1, label)
	if selected {
		return m.theme.Accent.Render("❯ " + line)
	}
	return "  " + line
}

func (m model) localPanelView(full bool) string {
	p := m.localPanel
	width := min(max(m.width, 40), 120)
	inner := width - 4
	preview := p.prompt.Preview

	body := []string{m.theme.Bold.Render(chat.SafeLine(preview.Title))}
	if !full {
		body = append(body, "")
		body = append(body, wrapText("This window is too short to show all of this request. Make the window taller to "+
			"see it and answer, or press esc to refuse.", inner)...)
		return box(body, width, m.theme)
	}
	if preview.Subject != "" {
		body = append(body, wrapText(chat.SafeText(preview.Subject), inner)...)
	}
	if preview.Description != "" {
		body = append(body, m.theme.Muted.Render("Nullify says: ")+ansi.Truncate(chat.SafeLine(preview.Description), inner-14, "…"))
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
			body = append(body, m.theme.Muted.Render(ansi.Truncate(line, inner, "…")))
		}
	}
	if reason := chat.SafeLine(p.prompt.Decision.Reason); reason != "" {
		body = append(body, "", m.theme.Muted.Render(reason))
	}

	body = append(body, "", questionFor(preview))
	for i, option := range p.options {
		body = append(body, m.optionLine(i, option.label, i == p.selected))
	}
	if p.amending {
		body = append(body, "", m.theme.Accent.Render("Tell Nullify what to do instead: ")+p.amend+"▏")
		body = append(body, m.theme.Muted.Render("Enter to send · esc to go back"))
	} else {
		body = append(body, "", m.theme.Muted.Render("Esc to refuse · Tab to say what to do instead"))
	}
	return box(body, width, m.theme)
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
		line = ansi.Truncate(line, inner, "…")
		pad := inner - ansi.StringWidth(line)
		out = append(out, border.Render("│")+" "+line+strings.Repeat(" ", max(pad, 0))+" "+border.Render("│"))
	}
	out = append(out, border.Render("╰"+strings.Repeat("─", width-2)+"╯"))
	return strings.Join(out, "\n")
}

func wrapText(text string, width int) []string {
	if text == "" {
		return []string{""}
	}
	body := strings.TrimLeft(text, " ")
	indent := text[:len(text)-len(body)]
	lines := strings.Split(ansi.Wrap(body, max(width-len(indent), 10), " "), "\n")
	return prefixLines(lines, indent)
}
