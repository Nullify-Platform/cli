package tui

import (
	"context"
	"fmt"
	"runtime"
	"strings"
	"time"

	tea "charm.land/bubbletea/v2"

	"github.com/nullify-platform/cli/internal/chat"
	"github.com/nullify-platform/cli/internal/permissions"
	"github.com/nullify-platform/cli/internal/tui/transcript"
)

// FeedbackURL is where users report problems with the CLI.
const FeedbackURL = "https://github.com/Nullify-Platform/cli/issues/new"

// DocsURL is the documentation of the CLI.
const DocsURL = "https://docs.nullify.ai"

type slashCommand struct {
	name        string
	aliases     []string
	description string
	run         func(m model, args string) (model, tea.Cmd)
}

var commandTable []slashCommand

func init() {
	commandTable = []slashCommand{
		{name: "help", description: "Show what Nullify can do, the commands and the shortcuts", run: runHelp},
		{name: "clear", aliases: []string{"new"}, description: "Start a new chat", run: runClear},
		{name: "resume", description: "Continue an earlier chat", run: runResume},
		{name: "status", description: "Show the connection, organisation, folder and settings", run: runStatus},
		{name: "permissions", description: "List the rules that allow, ask about or deny local actions", run: runPermissions},
		{name: "approvals", description: "Review actions that wait for your approval", run: runApprovals},
		{name: "version", description: "Show the version of the Nullify CLI", run: runVersion},
		{name: "feedback", aliases: []string{"bug"}, description: "Report a problem or suggest a change", run: runFeedback},
		{name: "exit", aliases: []string{"quit"}, description: "Exit", run: runExit},
	}
}

type generalMsg struct {
	general chat.General
	err     error
}

func (m model) runSlash(text string) (model, tea.Cmd) {
	name, args, _ := strings.Cut(strings.TrimPrefix(text, "/"), " ")
	for _, c := range commandTable {
		if c.name == name || contains(c.aliases, name) {
			return c.run(m, strings.TrimSpace(args))
		}
	}
	m.setHint("Unknown command /" + name + ". Type /help for the list.")
	return m, nil
}

func contains(list []string, s string) bool {
	for _, item := range list {
		if item == s {
			return true
		}
	}
	return false
}

func runHelp(m model, _ string) (model, tea.Cmd) {
	m.overlay, m.helpTab = overlayHelp, 0
	return m, nil
}

func runExit(m model, _ string) (model, tea.Cmd) {
	m.quitting = true
	return m, tea.Quit
}

func runVersion(m model, _ string) (model, tea.Cmd) {
	return m, m.println(fmt.Sprintf("Nullify CLI %s (%s/%s)", m.opts.Version, runtime.GOOS, runtime.GOARCH))
}

func runFeedback(m model, _ string) (model, tea.Cmd) {
	return m, m.println("Report a problem or suggest a change: " + FeedbackURL)
}

func runClear(m model, _ string) (model, tea.Cmd) {
	if m.state.Turn != nil {
		m.setHint("Wait for this reply to finish, or press esc to stop it.")
		return m, nil
	}
	if m.reopening {
		m.setHint(reopeningHint)
		return m, nil
	}
	api := m.opts.API
	return m, func() tea.Msg {
		ctx, cancel := context.WithTimeout(context.Background(), actionTimeout)
		defer cancel()
		general, err := api.EnsureGeneral(ctx)
		return generalMsg{general: general, err: err}
	}
}

func (m model) generalLoaded(msg generalMsg) (tea.Model, tea.Cmd) {
	if msg.err != nil {
		return m, m.println(m.render.Render(transcript.NoticeItem{Kind: transcript.NoticeError, Text: chat.Sentence(msg.err.Error())}, m.width))
	}
	if msg.general.ChatID == m.chatID {
		m.state = transcript.State{ActionNames: map[string]string{}}
		m.userCommand = ""
		return m, tea.Sequence(tea.ClearScreen, m.println(m.welcome()))
	}
	return m.reopen(msg.general.ChatID, false, true)
}

func runResume(m model, _ string) (model, tea.Cmd) {
	if m.state.Turn != nil {
		m.setHint("Wait for this reply to finish, or press esc to stop it.")
		return m, nil
	}
	if m.reopening {
		m.setHint(reopeningHint)
		return m, nil
	}
	api := m.opts.API
	return m, func() tea.Msg {
		ctx, cancel := context.WithTimeout(context.Background(), actionTimeout)
		defer cancel()
		sessions, _, err := api.ListSessions(ctx, 20, "")
		return sessionsMsg{sessions: sessions, err: err}
	}
}

// sessionPicker lists earlier chats for /resume.
type sessionPicker struct {
	sessions []chat.SessionSummary
	selected int
}

func (m model) sessionsLoaded(msg sessionsMsg) (tea.Model, tea.Cmd) {
	if msg.err != nil {
		return m, m.println(m.render.Render(transcript.NoticeItem{Kind: transcript.NoticeError, Text: chat.Sentence(msg.err.Error())}, m.width))
	}
	if len(msg.sessions) == 0 {
		m.setHint("You have no earlier chats.")
		return m, nil
	}
	m.picker = &sessionPicker{sessions: msg.sessions}
	m.overlay = overlayPicker
	return m, nil
}

func (m model) pickerKey(key string) (tea.Model, tea.Cmd) {
	p := m.picker
	switch key {
	case "esc":
		m.overlay, m.picker = overlayNone, nil
	case "up", "k":
		p.selected = max(p.selected-1, 0)
	case "down", "j":
		p.selected = min(p.selected+1, len(p.sessions)-1)
	case "enter":
		chatID := p.sessions[p.selected].ID
		m.overlay, m.picker = overlayNone, nil
		return m.reopen(chatID, true, false)
	}
	return m, nil
}

func (m model) reopened(msg reopenedMsg) (tea.Model, tea.Cmd) {
	m.reopening = false
	if msg.session == nil {
		m.conn = connDisconnected
		return m, m.println(m.render.Render(transcript.NoticeItem{Kind: transcript.NoticeError, Text: chat.Sentence(msg.err.Error())}, m.width))
	}

	if msg.clear || msg.session.ChatID() != m.chatID {
		m.userCommand = ""
	}
	m.session = msg.session
	m.chatID = msg.session.ChatID()
	m.conn = connConnected
	m.state = transcript.State{ActionNames: map[string]string{}}
	m.serverQueue, m.serverPanel = nil, nil

	var cmds []tea.Cmd
	if msg.clear {
		cmds = append(cmds, tea.ClearScreen, m.println(m.welcome()))
	}
	for _, h := range msg.history {
		item := transcript.Item(transcript.UserItem{Text: h.Body})
		if h.IsNullify {
			item = transcript.AnswerItem{Markdown: h.Body}
		}
		cmds = append(cmds, m.println(m.render.Render(item, m.width)))
	}
	if msg.err != nil {
		cmds = append(cmds, m.println(m.render.Render(transcript.NoticeItem{Kind: transcript.NoticeError, Text: chat.Sentence(msg.err.Error())}, m.width)))
	}
	cmds = append(cmds, m.waitEvent())
	return m, tea.Sequence(cmds...)
}

func runApprovals(m model, _ string) (model, tea.Cmd) {
	api, chatID := m.opts.API, m.chatID
	return m, func() tea.Msg {
		ctx, cancel := context.WithTimeout(context.Background(), actionTimeout)
		defer cancel()
		actions, err := api.PendingActions(ctx, chatID)
		return approvalsMsg{actions: actions, err: err}
	}
}

func (m model) approvalsLoaded(msg approvalsMsg) (tea.Model, tea.Cmd) {
	if msg.err != nil {
		return m, m.println(m.render.Render(transcript.NoticeItem{Kind: transcript.NoticeError, Text: chat.Sentence(msg.err.Error())}, m.width))
	}
	if len(msg.actions) == 0 {
		m.setHint("No actions wait for your approval.")
		return m, nil
	}
	for _, a := range msg.actions {
		m.state.ActionNames[a.ActionID] = chat.SafeLine(a.DisplayName)
		m.serverQueue = append(m.serverQueue, chat.PendingActionFrame{
			ActionID:    a.ActionID,
			ToolName:    a.ToolName,
			DisplayName: a.DisplayName,
			Description: a.Description,
			Severity:    a.Severity,
		})
	}
	m.openNextServerPanel()
	return m, nil
}

func runStatus(m model, _ string) (model, tea.Cmd) {
	local := "on"
	if !m.localOn {
		local = "off (" + m.offText() + ")"
	}
	connection := map[connState]string{
		connConnected:    "connected",
		connReconnecting: fmt.Sprintf("reconnecting (%d/%d)", m.connAttempt, m.connMax),
		connDisconnected: "disconnected",
	}[m.conn]
	title := m.state.Title
	if title == "" {
		title = "(untitled)"
	}

	lines := []string{
		"Nullify CLI     " + m.opts.Version,
		"Instance        " + m.opts.Host,
		"Organisation    " + m.opts.Org + " (" + m.opts.TenantID + ")",
		"Chat            " + title + " · " + m.chatID,
		"Connection      " + connection,
		"Local tools     " + local,
		"Mode            " + modeName(m.mode()),
		"Folder          " + homeRelative(m.opts.Cwd),
		"Log file        " + homeRelative(m.opts.LogPath),
	}
	return m, m.println(strings.Join(lines, "\n"))
}

func runPermissions(m model, _ string) (model, tea.Cmd) {
	if m.opts.Local.Engine == nil || !m.localOn {
		return m, m.println("Local tools are off: " + m.offText() + ".")
	}

	groups := map[permissions.Behavior][]string{}
	for _, entry := range m.opts.Local.Engine.Rules() {
		line := "  " + chat.SafeLine(ruleText(entry.Rule)) + "  " + m.theme.Muted.Render("("+sourceName(entry.Source)+")")
		if entry.Ignored {
			line += m.theme.Muted.Render(" ignored: " + chat.SafeLine(entry.Note))
		}
		groups[entry.Behavior] = append(groups[entry.Behavior], line)
	}

	lines := []string{"Mode: " + modeName(m.mode())}
	for _, group := range []struct {
		behavior permissions.Behavior
		title    string
	}{{permissions.Deny, "Deny"}, {permissions.Ask, "Ask"}, {permissions.Allow, "Allow"}} {
		lines = append(lines, "", group.title)
		if len(groups[group.behavior]) == 0 {
			lines = append(lines, m.theme.Muted.Render("  (none)"))
		}
		lines = append(lines, groups[group.behavior]...)
	}
	lines = append(lines, "", m.theme.Muted.Render("Edit ~/.nullify/settings.json to change your rules."))
	return m, m.println(strings.Join(lines, "\n"))
}

func ruleText(r permissions.Rule) string {
	tool := map[permissions.ToolKind]string{permissions.ToolRead: "Read", permissions.ToolEdit: "Edit", permissions.ToolBash: "Bash"}[r.Tool]
	if r.Specifier == "" {
		return tool
	}
	return tool + "(" + r.Specifier + ")"
}

func sourceName(s permissions.Source) string {
	return map[permissions.Source]string{
		permissions.SourceNullify: "built in",
		permissions.SourceUser:    "~/.nullify/settings.json",
		permissions.SourceProject: "project .nullify/settings.json",
		permissions.SourceLocal:   "your settings for this folder",
		permissions.SourceSession: "this session",
	}[s]
}

func modeName(mode permissions.Mode) string {
	switch mode {
	case permissions.ModeAcceptEdits:
		return "accept edits"
	case permissions.ModePlan:
		return "plan (read only)"
	default:
		return "ask before edits and commands"
	}
}

func (m model) helpKey(key string) (tea.Model, tea.Cmd) {
	switch key {
	case "esc", "q", "enter":
		m.overlay = overlayNone
	case "tab", "right", "l":
		m.helpTab = (m.helpTab + 1) % len(helpTabs)
	case "shift+tab", "left", "h":
		m.helpTab = (m.helpTab + len(helpTabs) - 1) % len(helpTabs)
	}
	return m, nil
}

var helpTabs = []string{"General", "Commands", "Shortcuts"}

// helpGeneral explains what Nullify can do. It names no internal parts of Nullify.
var helpGeneral = []string{
	"Nullify is your security engineer in the terminal.",
	"",
	"Work on this repository",
	"  Ask Nullify to read and search the code here, edit files and run commands such as tests.",
	"  It asks before it changes a file or runs a command, unless a rule or the mode allows it.",
	"  Press shift+tab to switch mode: ask before edits and commands, accept edits, or plan (read only).",
	"  Type @ to point at a file, and ! to run a command yourself and share its output.",
	"",
	"Ask about everything Nullify knows about your organisation",
	"  Findings and their triage, pentests, campaigns, fixes and pull requests, and your security posture.",
	"  Some actions, such as opening a ticket, wait for your approval first.",
	"",
	"Examples",
	"  what are my critical findings in this repo?",
	"  fix the SQL injection in api/users.go and run the tests",
	"  how did the last pentest go?",
	"  which campaigns are behind schedule?",
	"",
	"What leaves your computer",
	"  Your messages, and the files and command output that Nullify reads here, go to Nullify.",
	"  Files that often hold secrets ask first. Nothing runs here unless you trust this folder.",
	"",
	"Docs: " + DocsURL,
}

var shortcutRows = [][2]string{
	{"/", "commands"},
	{"@", "point at a file"},
	{"!", "run a command yourself"},
	{"shift+tab", "switch mode"},
	{"esc", "stop the reply"},
	{"esc esc", "clear the input"},
	{`\ enter`, "new line"},
	{"↑ ↓", "earlier messages"},
	{"ctrl+o", "show full details"},
	{"ctrl+l", "redraw the screen"},
	{"ctrl+r", "reconnect"},
	{"ctrl+c ctrl+c", "exit"},
}

// welcome returns the header printed at the start of a chat.
func (m model) welcome() string {
	width := min(max(m.width, 40), 100)
	inner := width - 4

	title := m.theme.Accent.Render("▚ Nullify") + m.theme.Muted.Render(" "+m.opts.Version)
	var body []string
	body = append(body, title)
	body = append(body, m.theme.Muted.Render(m.opts.Org+" · "+m.opts.Host))
	body = append(body, m.theme.Muted.Render(homeRelative(m.opts.Cwd)))
	body = append(body, "")

	if m.localOn {
		body = append(body, wrapText("Work on this repository: read, search and edit files and run commands on your computer. Nullify asks before it changes anything.", inner)...)
	} else {
		body = append(body, wrapText("Local tools are off: "+m.offText()+". Chat works as usual.", inner)...)
	}
	body = append(body, wrapText("Ask about everything Nullify knows: findings, triage, pentests, campaigns, fixes and your security posture.", inner)...)
	body = append(body, "")
	body = append(body, m.theme.Muted.Render("/help for help · ? for shortcuts · @ to point at a file"))

	return box(body, width, m.theme)
}

func (m model) elapsed() time.Duration {
	if m.state.Turn == nil {
		return 0
	}
	return m.now().Sub(m.state.Turn.Started)
}
