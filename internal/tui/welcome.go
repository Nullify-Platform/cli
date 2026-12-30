package tui

import (
	"slices"
	"strings"

	"github.com/charmbracelet/x/ansi"

	"github.com/nullify-platform/cli/internal/auth"
	"github.com/nullify-platform/cli/internal/chat"
)

type welcomeLink struct {
	command   string
	x, end, y int
}

func (m model) showWelcome() bool {
	return (m.canPoint() || m.opts.Connect != nil) && (m.home.open || len(m.scrollback.lines) == 0) && m.state.Turn == nil &&
		!m.hasRunningCalls() && m.userRun == nil && len(m.external) == 0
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

func (m model) activeUserType() string {
	ut, ok := auth.ParseUserType(m.opts.UserType)
	if !ok {
		return ""
	}
	if m.personaMode != "" && auth.ModeForUserType(ut) != m.personaMode {
		return ""
	}
	return ut
}

func (m model) personaSubtitle() string {
	switch m.activeUserType() {
	case auth.UserTypeSecurityLeader:
		return "Security leader · Executive posture, campaigns & governance"
	case auth.UserTypeEngineeringLeader:
		return "Engineering leader · Team delivery, PR velocity & ways of working"
	case auth.UserTypeSecurityEngineer:
		return "Security engineer · Product security & SecOps command center"
	case auth.UserTypeSoftwareEngineer:
		return "Software engineer · Autonomous software factory with built-in security"
	case auth.UserTypeEmployee:
		return "Employee · Enterprise AI assistant & security guidance"
	}
	switch m.personaMode {
	case auth.ModeDev:
		return "Developer Mode · Autonomous software factory with built-in security"
	case auth.ModeSec:
		return "Security Engineer Mode · Product security & SecOps command center"
	case auth.ModeWorkforce:
		return "Workforce Mode · Enterprise AI assistant & security guidance"
	default:
		return ""
	}
}

func (m model) welcome(height int) ([]string, []welcomeLink) {
	mainW := m.mainWidth()
	homeRows := m.personaHomeRows()
	maxW := 72
	if len(homeRows) > 0 || m.personaMode != "" || mainW >= 100 {
		maxW = 106
	}
	width := max(1, min(mainW-4, maxW))
	version := chat.SafeLine(m.opts.Version)
	if len(version) >= 40 && strings.Trim(version[:40], "0123456789abcdef") == "" {
		version = version[:8] + version[40:]
	}
	muted := m.theme.Muted.Render
	title := m.theme.Accent.Render("▚ ") + m.theme.Bold.Render("Nullify") + muted("  "+version)
	if badge := m.personaMode.ShortLabel(); badge != "" {
		title += "  " + m.theme.Accent.Render("["+badge+"]")
	}
	if (len(homeRows) > 0 || m.isGateway()) && !m.isExternalCLI() {
		navigation := "F3 Home · F4 Sessions"
		if m.personaMode != "" || m.isGateway() {
			navigation = "F3 Home · F4 Sessions · F5 Fleet"
		}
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
	if sub := m.personaSubtitle(); sub != "" && m.opts.Welcome == "" && height > len(lines)+5 {
		lines = append(lines, ansi.Truncate(m.theme.Bold.Render(sub), width, "…"))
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
		leftTitle := "Security"
		rightTitle := "Workspace"
		switch m.activeUserType() {
		case auth.UserTypeSecurityLeader:
			leftTitle = "Security leadership"
			security = []shortcut{{"posture", "Posture summary"}, {"campaigns", "Active campaigns"}, {"inbox", "AppSec inbox"}, {"overrides", "Policy overrides"}, {"rules", "Ways of working"}, {"search", "Search Nullify"}}
		case auth.UserTypeEngineeringLeader:
			leftTitle = "Engineering leadership"
			security = []shortcut{{"reviews", "PR reviews"}, {"tickets", "Team tickets"}, {"inbox", "Action items"}, {"rules", "Ways of working"}, {"posture", "Repo security"}, {"search", "Search Nullify"}}
		case auth.UserTypeSecurityEngineer:
			leftTitle = "SecOps"
			security = []shortcut{{"inbox", "AppSec inbox"}, {"campaigns", "Active campaigns"}, {"posture", "Posture summary"}, {"findings", "Open findings"}, {"network", "Cloud network"}, {"approvals", "Pending approvals"}, {"search", "Search Nullify"}}
		case auth.UserTypeSoftwareEngineer:
			leftTitle = "Developer"
			security = []shortcut{{"inbox", "Action items"}, {"reviews", "PR reviews"}, {"tickets", "Assigned tickets"}, {"review", "Security review"}, {"findings", "Repo findings"}, {"posture", "Repo security"}, {"search", "Search Nullify"}}
		case auth.UserTypeEmployee:
			leftTitle = "Workforce"
			security = []shortcut{{"inbox", "Action items"}, {"search", "Search Nullify"}, {"rules", "Ways of working"}, {"status", "Session status"}}
		default:
			switch m.personaMode {
			case auth.ModeDev:
				leftTitle = "Developer"
				security = []shortcut{{"inbox", "Action items"}, {"reviews", "PR reviews"}, {"tickets", "Assigned tickets"}, {"review", "Security review"}, {"findings", "Repo findings"}, {"posture", "Repo security"}, {"search", "Search Nullify"}}
			case auth.ModeSec:
				leftTitle = "SecOps"
				security = []shortcut{{"inbox", "AppSec inbox"}, {"campaigns", "Active campaigns"}, {"posture", "Posture summary"}, {"findings", "Open findings"}, {"network", "Cloud network"}, {"approvals", "Pending approvals"}, {"search", "Search Nullify"}}
			case auth.ModeWorkforce:
				leftTitle = "Workforce"
				security = []shortcut{{"inbox", "Action items"}, {"search", "Search Nullify"}, {"rules", "Ways of working"}, {"status", "Session status"}}
			}
		}

		if len(homeRows) > 0 && height >= len(lines)+3 {
			maxHome := len(homeRows)
			// Reserve at least 3 lines for quick-start commands on compact terminals.
			if avail := height - len(lines) - 3; avail < maxHome {
				maxHome = max(1, avail)
			}
			shownRows := homeRows[:maxHome]
			for _, row := range shownRows {
				label := "/" + row.name
				links = append(links, welcomeLink{label, 0, width, len(lines)})
				lines = append(lines, ansi.Truncate(m.theme.Accent.Render(label+strings.Repeat(" ", max(1, 11-len(label))))+m.theme.Bold.Render(row.label)+" · "+row.summary, width, "…"))
			}
			security = slices.DeleteFunc(security, func(s shortcut) bool {
				return slices.ContainsFunc(shownRows, func(row homeRow) bool { return row.name == s.name })
			})
		}
		workspace := []shortcut{{"resume", "Continue a chat"}}
		if m.isExternalCLI() || (m.isGateway() && m.opts.API == nil) {
			workspace = nil
		}
		if c, ok := m.findCommand("repo"); ok && c.source == "" {
			workspace = append(workspace, shortcut{"repo", "Repo context"})
		}
		if m.personaMode != "" {
			workspace = append(workspace, shortcut{"mode", "Switch persona"})
			if !slices.ContainsFunc(homeRows, func(row homeRow) bool { return row.name == "agents" }) {
				workspace = append(workspace, shortcut{"agents", "Agent fleet"})
			}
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
			lines = append(lines, m.theme.Bold.Render(leftTitle+strings.Repeat(" ", max(1, second-len(leftTitle)))+rightTitle))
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
		rowLimit := height
		if columns && !m.nativeSelection && height >= len(lines)+5 {
			rowLimit = height - 2
		}
		for i := 0; i < max(len(available), len(workspace)) && len(lines) < rowLimit; i++ {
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
	} else if m.opts.Connect == nil && m.input.Value() == "" && width >= 30 && height > len(lines) {
		compact := "/inbox · /findings · /agents · /help"
		switch m.activeUserType() {
		case auth.UserTypeSecurityLeader:
			compact = "/posture · /campaigns · /inbox · /rules · /help"
		case auth.UserTypeEngineeringLeader:
			compact = "/reviews · /tickets · /rules · /agents · /help"
		case auth.UserTypeEmployee:
			compact = "/inbox · /search · /rules · /status · /help"
		default:
			switch m.personaMode {
			case auth.ModeDev:
				compact = "/reviews · /tickets · /review · /agents · /help"
			case auth.ModeSec:
				compact = "/inbox · /campaigns · /posture · /overrides · /agents · /help"
			case auth.ModeWorkforce:
				compact = "/inbox · /search · /rules · /status · /help"
			}
		}
		lines = append(lines, ansi.Truncate(m.theme.Muted.Render("Commands: "+compact), width, "…"))
	}
	for i := range links {
		links[i].x += (mainW - width) / 2
		links[i].end += (mainW - width) / 2
		links[i].y += (height - len(lines)) / 2
	}
	return m.centered(strings.Join(lines, "\n"), height), links
}
