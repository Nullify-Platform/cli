package tui

import (
	"slices"
	"strings"

	"github.com/charmbracelet/x/ansi"

	"github.com/nullify-platform/cli/internal/chat"
)

type welcomeLink struct {
	command   string
	x, end, y int
}

func (m model) showWelcome() bool {
	return (m.canPoint() || m.opts.Connect != nil) && (m.home.open || len(m.scrollback.lines) == 0) && m.state.Turn == nil &&
		m.running == nil && m.userRun == nil && len(m.external) == 0
}

func (m *model) fillWelcome(x, y, height int) {
	if !m.showWelcome() || m.input.Value() != "" {
		return
	}
	_, links := m.welcome(height)
	for _, link := range links {
		if y == link.y && x >= link.x && x < link.end {
			m.pointer = pointerState{}
			m.pushUndo(m.snapshot())
			m.setDraft(link.command+" ", "")
			m.setHint("Enter to run · Ctrl+U to clear")
			return
		}
	}
}

type shortcut struct {
	name, description string
}

func (m model) welcome(height int) ([]string, []welcomeLink) {
	width := max(1, min(m.width-4, 72))
	version := chat.SafeLine(m.opts.Version)
	if len(version) >= 40 && strings.Trim(version[:40], "0123456789abcdef") == "" {
		version = version[:8] + version[40:]
	}
	muted := m.theme.Muted.Render
	title := m.theme.Accent.Render("▚ ") + m.theme.Bold.Render("Nullify") + muted("  "+version)
	if len(m.home.rows) > 0 && m.opts.Backend == "" {
		navigation := "F3 Home · F4 Sessions"
		if gap := width - ansi.StringWidth(title) - ansi.StringWidth(navigation); gap >= 2 {
			title += strings.Repeat(" ", gap) + muted(navigation)
		}
	}
	lines := []string{ansi.Truncate(title, width, "…")}
	if height >= 5 {
		context := chat.SafeLine(joinNonEmpty(" · ", m.opts.Org, m.opts.Host))
		folder := pathTail(chat.SafeLine(homeRelative(m.opts.Cwd)), width)
		lines = append(lines, muted(strings.Repeat("─", width)), ansi.Truncate(context, width, "…"), muted(folder))
	}
	note := ""
	switch {
	case m.opts.Welcome != "":
		note = m.opts.Welcome
	case !m.localOn && m.opts.Connect == nil:
		note = "Local tools are off: " + m.offText() + "."
	}
	if note != "" && height > len(lines)+1 {
		reason := wrapText(chat.SafeLine(note), width)
		if m.opts.ChatForModel != nil && m.input.Value() == "" && width >= 30 && height < len(lines)+len(reason)+4 {
			intro, _, _ := strings.Cut(note, "\n")
			reason = wrapText(chat.SafeLine(intro), width)
		}
		for _, row := range reason[:min(len(reason), height-len(lines))] {
			lines = append(lines, muted(row))
		}
	}

	var links []welcomeLink
	if m.opts.Connect == nil && m.input.Value() == "" && width >= 30 && height >= len(lines)+4 {
		security := []shortcut{{"inbox", "Action items"}, {"reviews", "PR reviews"}, {"search", "Search Nullify"}, {"findings", "Open findings"}, {"campaigns", "Remediation campaigns"}, {"posture", "Risk summary"}, {"network", "Cloud network"}}
		if len(m.home.rows) > 0 && height >= len(lines)+len(m.home.rows)+2 {
			for _, row := range m.home.rows {
				label := "/" + row.name
				links = append(links, welcomeLink{label, 0, width, len(lines)})
				lines = append(lines, ansi.Truncate(m.theme.Accent.Render(label+strings.Repeat(" ", max(1, 11-len(label))))+m.theme.Bold.Render(row.label)+" · "+row.summary, width, "…"))
			}
			security = slices.DeleteFunc(security, func(s shortcut) bool {
				return slices.ContainsFunc(m.home.rows, func(row homeRow) bool { return row.name == s.name })
			})
		}
		workspace := []shortcut{{"resume", "Continue a chat"}}
		if m.opts.Backend != "" {
			workspace = nil
		}
		if _, ok := m.findCommand("backend"); ok {
			workspace = append(workspace, shortcut{"backend", "Choose backend"})
		}
		if len(m.opts.Models) > 0 {
			label := "Choose a model"
			if m.opts.ChatForModel != nil {
				label = "Model and host"
			}
			workspace = append(workspace, shortcut{"model", label})
		}
		primary := len(workspace)
		if c, ok := m.findCommand("repo"); ok && c.source == "" {
			workspace = append(workspace, shortcut{"repo", "Repo context"})
		}
		if c, ok := m.findCommand("integrations"); ok && c.source == "" {
			workspace = append(workspace, shortcut{"integrations", "Connections"})
		}
		workspace = append(workspace, shortcut{"help", "All commands"})
		if m.localOn {
			workspace = append([]shortcut{{"diff", "Review changes"}}, workspace...)
			primary++
		}
		var available []shortcut
		for _, action := range security {
			if c, ok := m.findCommand(action.name); ok && c.name == action.name && c.source == "" {
				available = append(available, action)
			}
		}

		columns := width >= 68 && len(available) > 0
		if !columns && len(available) > 0 && height < len(lines)+2+len(available)+len(workspace) {
			available = slices.Insert(available, 1, workspace[:primary]...)
			workspace = workspace[primary:]
		} else {
			lines = append(lines, "")
		}
		second := width - 30
		first := width
		if columns {
			first = second - 2
			lines = append(lines, m.theme.Bold.Render("Security"+strings.Repeat(" ", second-8)+"Workspace"))
		} else {
			lines = append(lines, m.theme.Bold.Render("Quick start"))
			available = append(available, workspace...)
			workspace = nil
		}
		cell := func(s shortcut, x, size, column int) string {
			command := "/" + s.name
			label := command + strings.Repeat(" ", column-len(command))
			description := ansi.Truncate(s.description, size-column, "…")
			links = append(links, welcomeLink{command, x, x + len(label) + ansi.StringWidth(description), len(lines)})
			return m.theme.Accent.Render(label) + description
		}
		labelWidth := func(actions []shortcut) int {
			width := 12
			for _, action := range actions {
				width = max(width, len(action.name)+3)
			}
			return width
		}
		left, right := labelWidth(available), labelWidth(workspace)
		for i := 0; i < max(len(available), len(workspace)) && len(lines) < height; i++ {
			line := ""
			if i < len(available) {
				line = cell(available[i], 0, first, left)
			}
			if i < len(workspace) {
				line += strings.Repeat(" ", second-ansi.StringWidth(line)) + cell(workspace[i], second, 30, right)
			}
			lines = append(lines, line)
		}
		if height >= len(lines)+2 && !m.nativeSelection {
			lines = append(lines, "", muted("Click to fill · Enter to run"))
		}
	}
	for i := range links {
		links[i].x += (m.width - width) / 2
		links[i].end += (m.width - width) / 2
		links[i].y += (height - len(lines)) / 2
	}
	return m.centered(strings.Join(lines, "\n"), height), links
}
