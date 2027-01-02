package tui

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/charmbracelet/x/ansi"

	tea "charm.land/bubbletea/v2"

	"github.com/nullify-platform/cli/internal/auth"
	"github.com/nullify-platform/cli/internal/chat"
	"github.com/nullify-platform/cli/internal/logger"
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
	usage       string
	description string
	// source is "project" or "user" for a custom command, and empty for the others.
	source string
	// acts is set for a command that changes something, such as the chat or a file. Enter on a part of its name only
	// fills the name.
	acts bool
	run  func(m model, args string) (model, tea.Cmd)
}

// builtinCommands returns the commands of the CLI itself. A command that needs an option that is not set is left out
// only when the brief says to hide it; the others say that they are not available.
func builtinCommands(opts Options) []slashCommand {
	commands := []slashCommand{
		{name: "home", description: "Refresh action items, tickets and PR reviews", run: runHome},
		{name: "help", usage: "/help [search]", description: "Show what Nullify can do, the commands and the shortcuts", run: runHelp},
		{name: "clear", aliases: []string{"new"}, description: newChatDescription, acts: true, run: runClear},
		{name: "history", usage: "/history [page]", description: "Read saved messages, newest page first", run: runHistory},
		{name: "resume", aliases: []string{"sessions"}, usage: "/resume [title or ID]", description: "Continue an earlier chat", run: runResume},
		{name: "find", usage: "/find <text>", description: "Find text in the current transcript", run: runFind},
		{name: "review", usage: "/review [--staged | --base ref] [-- paths...]", description: "Review the security of your changes since the base branch", acts: true, run: runReview},
		{name: "security-review", description: "Review the security of your changes, the same as /review", acts: true, run: runReview},
		{name: "init", usage: "/init [force]", description: "Create NULLIFY.md, the project instructions for Nullify", acts: true, run: confirmInit},
		{name: "memory", description: "Show the project instructions and edit NULLIFY.md", acts: true, run: runMemory},
		{name: "model", usage: "/model [auto|id]", description: "Choose the model for subsequent messages in this session", run: runModel},
		{name: "status", description: "Show the connection, organisation, folder and settings", run: runStatus},
		{name: "statusline", usage: "/statusline [cmd|off]", description: "Show or set the status line under the input", run: runStatusLine},
		{name: "permissions", description: "List the rules that allow, ask about or deny local actions", run: runPermissions},
		{name: "approvals", description: "Review actions that wait for your approval", run: runApprovals},
		{name: "add-dir", usage: "/add-dir <path>", description: "Let Nullify work in one more folder", run: runAddDir},
		{name: "diff", description: "Show the uncommitted changes and the files Nullify changed", run: runDiff},
		{name: "rewind", aliases: []string{"checkpoint"}, description: "Restore files to a checkpoint before Nullify changed them", acts: true, run: runRewind},
		{name: "tasks", aliases: []string{"bashes"}, description: "List local background shell commands", run: runTasks},
		{name: "agent", usage: "/agent [role task]", description: "Choose a role or start a background agent", run: runAgent},
		{name: "workflow", usage: "/workflow [name task]", description: "Choose a workflow or run its agents in sequence", run: runWorkflow},
		{name: "agents", description: "Inspect, stop or use results from background agents", run: runAgents},
		{name: "btw", usage: "/btw <question>", description: "Ask a side question that does not join this chat", run: runBtw},
		{name: "compact", description: "Explain automatic context compaction", run: runCompact},
		{name: "context", description: "Show what this chat sent to Nullify", run: runContext},
	}
	if opts.Assistant != nil {
		commands = append(commands,
			slashCommand{name: "assistant", aliases: []string{"talk"}, usage: "/assistant [question] | voice | clear | stop", description: "Open Assistant (" + assistantKeys() + "), ask a question or dictate with /assistant voice", run: runAssistant},
			slashCommand{name: "meeting", description: "Join a Meet or Zoom call from a separate terminal", run: runMeeting},
			slashCommand{name: "voice", usage: "/voice [start | stop]", description: "Talk to Assistant live (Alt+V)", acts: true, run: runVoice})
	}
	if opts.Usage != nil {
		commands = append(commands,
			slashCommand{name: "usage", description: "Show organisation usage since this session started", run: runUsage},
			slashCommand{name: "cost", description: "Show organisation usage since this session started, the same as /usage", run: runUsage})
	}
	return append(commands, []slashCommand{
		{name: "export", usage: "/export [file]", description: "Save the loaded messages as a Markdown file", acts: true, run: runExport},
		{name: "copy", description: "Copy the last reply to the clipboard", run: runCopy},
		{name: "doctor", description: "Check the CLI setup", run: runDoctor},
		{name: "ide", usage: "/ide [port|list|off]", description: "Connect to your editor, list the editors, or disconnect", acts: true, run: runIDE},
		{name: "theme", usage: "/theme dark|light|none", description: "Change the colours", run: runTheme},
		{name: "mode", usage: "/mode [dev|sec|workforce]", description: "Switch between Developer, Security Engineer, and Workforce persona modes", run: runMode},
		{name: "terminal-setup", description: "Make shift+enter insert a new line in your terminal", run: runTerminalSetup},
		{name: "reconnect", description: "Connect to Nullify again after the connection was lost", acts: true, run: runReconnect},
		{name: "version", description: "Show the version of the Nullify CLI", run: runVersion},
		{name: "feedback", aliases: []string{"bug"}, description: "Report a problem or suggest a change", run: runFeedback},
		{name: "exit", aliases: []string{"quit"}, description: "Exit", acts: true, run: runExit},
	}...)
}

// Descriptions of /clear: a server that can start a new chat, and one that cannot.
const (
	newChatDescription   = "Start a new chat"
	clearOnlyDescription = "Clear the screen (Nullify keeps this chat's context)"
)

// keptContextNotice is shown after /clear when the server cannot start a new chat.
const keptContextNotice = "The screen is clear. Nullify keeps this chat's context, because this Nullify server cannot start a new chat."

// describe returns the description of c in this chat. A custom command says where it comes from.
func (m model) describe(c slashCommand) string {
	switch {
	case c.name == "context" && m.isExternalCLI():
		return "Show conversation size and the request limit"
	case c.name == "clear" && m.isExternalCLI():
		return "Clear this conversation and keep the current provider"
	case c.name == "clear" && m.isGateway():
		return "Clear this conversation and keep the AI Gateway session"
	case c.name == "clear" && !m.opts.NewChats:
		return clearOnlyDescription
	case c.source != "":
		return c.description + " (" + c.source + ")"
	}
	return c.description
}

type generalMsg struct {
	general chat.General
	err     error
}

// findCommand returns the command that name or one of its aliases names.
func (m model) findCommand(name string) (slashCommand, bool) {
	for _, c := range m.cmds {
		if c.name == name || contains(c.aliases, name) {
			return c, true
		}
	}
	return slashCommand{}, false
}

// isCommand reports whether the first word of text, without its "/", names a command.
func (m model) isCommand(text string) bool {
	fields := strings.Fields(strings.TrimPrefix(text, "/"))
	if len(fields) == 0 {
		return false
	}
	_, ok := m.findCommand(fields[0])
	return ok
}

func (m model) runSlash(text string) (model, tea.Cmd) {
	name, args, _ := strings.Cut(strings.TrimPrefix(text, "/"), " ")
	if c, ok := m.findCommand(name); ok {
		if strings.TrimSpace(args) == "--help" {
			return runHelp(m, "/"+c.name)
		}
		return c.run(m, strings.TrimSpace(args))
	}
	m.setHint(m.unknownCommand("/" + name))
	return m, nil
}

// unknownCommand says that name is no command of the chat. In a chat with a coding agent, it points to the agent's own
// commands.
func (m model) unknownCommand(name string) string {
	if _, ok := m.findCommand("skills"); ok && isAgent(m.session) {
		return "Unknown command " + name + ". Type /help for the list, or /skills for the agent's own commands."
	}
	return "Unknown command " + name + ". Type /help for the list."
}

func contains(list []string, s string) bool {
	for _, item := range list {
		if item == s {
			return true
		}
	}
	return false
}

func runHelp(m model, query string) (model, tea.Cmd) {
	m.overlay, m.helpTab, m.helpTop = overlayHelp, 0, 0
	m.helpQuery = strings.ToLower(query)
	if query != "" {
		m.helpTab = 1
	}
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

func (m *model) resetTranscript() {
	if m.info != nil && m.info.kind == infoWork {
		*m = m.closeInfo()
	}
	m.home.open = false
	m.generation++
	m.scrollback = transcriptBuffer{}
	m.historyRequest++
	m.resetExport()
	m.userCommands = nil
	m.pointer = pointerState{}
	m.edit = editState{}
	m.checklist = nil
	m.stats = sessionStats{started: m.now()}
	m.serverQueue, m.serverPanel, m.deferred = nil, nil, nil
	m.external = nil
	m.state = newState(m.session)
}

func runClear(m model, args string) (model, tea.Cmd) {
	if args != "" {
		m.setHint("/clear takes no arguments.")
		return m, nil
	}
	if m.state.Turn != nil || m.hookPending {
		m.setHint("Wait for this reply to finish, or press esc to stop it.")
		return m, nil
	}
	if m.reopening {
		m.setHint(reopeningHint)
		return m, nil
	}
	if m.opts.Backend != "" {
		session, ok := m.session.(externalConversation)
		if !ok {
			m.setHint("Exit and restart to clear this conversation.")
			return m, nil
		}
		if err := session.ClearContext(); err != nil {
			return m, m.notice(transcript.NoticeError, chat.Sentence(err.Error()))
		}
		m.resetTranscript()
		m = m.restoreQueue()
		return m, tea.Sequence(tea.ClearScreen, m.println("Conversation cleared. Still using "+m.opts.Backend+"."))
	}

	api, parent := m.opts.API, m.baseCtx()
	if api == nil {
		m.setHint("Starting a new chat is unavailable on this backend.")
		return m, nil
	}
	m.startingChat = true
	if m.opts.NewChats {
		return m, func() tea.Msg {
			ctx, cancel := context.WithTimeout(parent, actionTimeout)
			defer cancel()
			chatID, err := api.NewChat(ctx)
			return newChatMsg{chatID: chatID, err: err}
		}
	}
	return m, func() tea.Msg {
		ctx, cancel := context.WithTimeout(parent, actionTimeout)
		defer cancel()
		general, err := api.EnsureGeneral(ctx)
		return generalMsg{general: general, err: err}
	}
}

// generalLoaded handles /clear on a server that cannot start a new chat. When the server gives the same chat, only
// the screen clears and the notice says that Nullify keeps the context.
func (m model) generalLoaded(msg generalMsg) (tea.Model, tea.Cmd) {
	m.startingChat = false
	if msg.err != nil {
		return m, m.println(m.render.Render(transcript.NoticeItem{Kind: transcript.NoticeError, Text: chat.Sentence(msg.err.Error())}, m.mainWidth()))
	}
	if msg.general.ChatID == m.chatID {
		m.resetTranscript()
		m = m.restoreQueue()
		return m, tea.Sequence(tea.ClearScreen,
			m.println(m.render.Render(transcript.NoticeItem{Kind: transcript.NoticeDim, Text: keptContextNotice}, m.mainWidth())))
	}
	return m.reopen(msg.general.ChatID, false, true)
}

func (m *model) refreshChatLocation() {
	if session, ok := m.session.(interface {
		ChatLocation() (modelID, modelName, host string)
	}); ok {
		id, name, host := session.ChatLocation()
		m.opts.ModelID, m.opts.Host = id, host
		found := false
		for _, opt := range m.opts.Models {
			if opt.ID == id {
				found = true
				break
			}
		}
		if !found {
			m.opts.Models = append(m.opts.Models, chat.ModelOption{ID: id, Name: name})
		}
	}
}

// newChatStarted opens the new chat of /clear or of a model, see Options.ChatForModel. An empty chat id keeps the chat.
func (m model) newChatStarted(msg newChatMsg) (tea.Model, tea.Cmd) {
	m.startingChat = false
	if msg.chatID == "" || msg.err != nil {
		m.refreshChatLocation()
	}
	if msg.err != nil {
		return m, m.println(m.render.Render(transcript.NoticeItem{Kind: transcript.NoticeError, Text: chat.Sentence(msg.err.Error())}, m.mainWidth()))
	}
	if msg.chatID == "" {
		return m, nil
	}
	return m.reopen(msg.chatID, false, true)
}

// resumeBlocked returns why another chat cannot open now, or an empty text.
func (m model) resumeBlocked() string {
	switch {
	case m.state.Turn != nil || m.hookPending:
		return "Wait for this reply to finish, or press esc to stop it."
	case m.reopening || m.startingChat:
		return reopeningHint
	}
	return ""
}

func runResume(m model, query string) (model, tea.Cmd) {
	if hint := m.resumeBlocked(); hint != "" {
		m.setHint(hint)
		return m, nil
	}
	_, catalog := m.opts.API.(SessionCatalog)
	m = m.closePicker()
	m.picker = &sessionPicker{catalog: catalog, query: chat.SafeLine(query)}
	m.overlay = overlayPicker
	return m, m.loadSessions([]string{""})
}

// closePicker closes the list of saved chats and stops its lookup.
func (m model) closePicker() model {
	if m.picker != nil && m.picker.cancel != nil {
		m.picker.cancel()
	}
	m.overlay, m.picker = overlayNone, nil
	return m
}

// loadSessions reads the page of the last token into the open picker.
func (m model) loadSessions(tokens []string) tea.Cmd {
	p := m.picker
	if p.loading {
		return nil
	}
	ctx, cancel := context.WithTimeout(m.ctx, actionTimeout)
	p.loading, p.cancel = true, cancel

	api, recent, folder, log := m.opts.API, m.opts.Recent, m.opts.Folder, m.log
	msg := sessionsMsg{picker: p, tokens: tokens, here: p.here}
	if api == nil {
		p.loading = false
		cancel()
		return func() tea.Msg {
			msg.Err = errors.New("saved sessions are unavailable on this backend")
			msg.done = true
			return msg
		}
	}
	return m.rt.track(func() tea.Msg {
		if msg.here == nil && recent != nil {
			ids, err := recent.In(folder)
			if err != nil {
				log.Warn("recent chats not read", logger.Err(err))
			}
			msg.here = map[string]bool{}
			for _, id := range ids {
				msg.here[id] = true
			}
		}

		if catalog, ok := api.(SessionCatalog); ok {
			msg.updates = catalog.SessionCatalog(ctx)
			return msg.next()
		}
		msg.Sessions, msg.nextToken, msg.Err = api.ListSessions(ctx, 20, tokens[len(tokens)-1])
		msg.done = true
		return msg
	})
}

// next waits for the next update of a catalog lookup. The last message has done set.
func (msg sessionsMsg) next() tea.Msg {
	update, open := <-msg.updates
	if open {
		msg.SessionUpdate = update
	}
	msg.done = !open
	return msg
}

type sessionPicker struct {
	catalog   bool
	loading   bool
	cancel    context.CancelFunc
	sources   string
	failure   string
	page      []chat.SessionSummary
	first     int
	query     string
	touched   bool
	sessions  []chat.SessionSummary
	here      map[string]bool
	selected  int
	tokens    []string
	nextToken string
	notice    string
}

func (m model) sessionsLoaded(msg sessionsMsg) (tea.Model, tea.Cmd) {
	p := msg.picker
	if p == nil || p != m.picker {
		return m, nil
	}
	p.show(msg)
	if !msg.done {
		return m, m.rt.track(msg.next)
	}
	p.loading = false
	p.cancel()
	return m, nil
}

// show puts the chats of msg in the list. The filter stays. After the user touches the list, the highlighted chat stays
// too, because the chats of a slower source can move it. Before that, the first row is highlighted.
func (p *sessionPicker) show(msg sessionsMsg) {
	p.sources = chat.SafeLine(msg.Notice)
	if msg.Err != nil {
		text := chat.Sentence(chat.SafeLine(msg.Err.Error()))
		if len(p.page) == 0 {
			p.failure = text
		} else {
			p.notice = text
		}
		return
	}

	highlighted, first := "", 0
	if p.touched && len(p.sessions) > 0 && slices.Equal(p.tokens, msg.tokens) {
		highlighted, first = p.sessions[p.selected].ID, p.first
	}
	p.page = slices.Clone(msg.Sessions)
	sort.SliceStable(p.page, func(i, j int) bool { return msg.here[p.page[i].ID] && !msg.here[p.page[j].ID] })
	p.here, p.tokens, p.nextToken, p.failure = msg.here, msg.tokens, msg.nextToken, ""
	p.filter(p.query)
	if i := slices.IndexFunc(p.sessions, func(s chat.SessionSummary) bool { return s.ID == highlighted }); i >= 0 {
		p.selected, p.first = i, first
	}
}

// relativeTime returns how long before now the RFC 3339 time stamp at is, in words. A time stamp that cannot be
// read is returned as it is, made safe.
func relativeTime(now time.Time, at string) string {
	t, err := time.Parse(time.RFC3339, at)
	if err != nil {
		return chat.SafeLine(at)
	}
	ago := now.Sub(t)
	switch {
	case ago < time.Minute:
		return "just now"
	case ago < time.Hour:
		return countAgo(int(ago/time.Minute), "minute")
	case ago < 24*time.Hour:
		return countAgo(int(ago/time.Hour), "hour")
	case ago < 30*24*time.Hour:
		return countAgo(int(ago/(24*time.Hour)), "day")
	default:
		return t.Local().Format("2 Jan 2006")
	}
}

func countAgo(n int, unit string) string {
	return fmt.Sprintf("%d %s ago", n, plural(n, unit))
}

func (p *sessionPicker) filter(query string) {
	p.query, p.first, p.selected, p.notice = query, 0, 0, ""
	p.sessions = p.sessions[:0]
	needle := strings.ToLower(query)
	for _, s := range p.page {
		if needle == "" || strings.Contains(strings.ToLower(chat.SafeLine(s.Title)+" "+s.ID), needle) {
			p.sessions = append(p.sessions, s)
		}
	}
}

func (m model) pickerKey(key string) (tea.Model, tea.Cmd) {
	p := m.picker
	p.first, p.touched, p.notice = m.sessionRows().first, true, ""
	switch key {
	case "f3":
		m = m.closePicker()
		return runHome(m, "")
	case "esc", "f4":
		m = m.closePicker()
	case "right", "pgdown":
		if p.nextToken != "" {
			return m, m.loadSessions(append(p.tokens, p.nextToken))
		}
	case "left", "pgup":
		if len(p.tokens) > 1 {
			return m, m.loadSessions(p.tokens[:len(p.tokens)-1])
		}
	case "ctrl+u":
		p.filter("")
	case "backspace":
		if p.query != "" {
			runes := []rune(p.query)
			p.filter(string(runes[:len(runes)-1]))
		}
	case "home":
		p.selected = 0
	case "end":
		p.selected = max(0, len(p.sessions)-1)
	case "up":
		p.selected = max(p.selected-1, 0)
	case "down":
		p.selected = max(0, min(p.selected+1, len(p.sessions)-1))
	case "enter":
		if len(p.sessions) == 0 || p.loading && !p.catalog {
			return m, nil
		}
		if m.resumeBlocked() != "" {
			p.notice = "Wait until the current chat is ready."
			return m, nil
		}
		chatID := p.sessions[p.selected].ID
		m = m.closePicker()
		return m.reopen(chatID, true, false)
	}
	return m, nil
}

func (m model) reopened(msg reopenedMsg) (tea.Model, tea.Cmd) {
	m.reopening = false
	if msg.release != nil && !msg.release() {
		return m, tea.Quit
	}
	if msg.session == nil {
		if m.conn == connReconnecting {
			m.conn = connDisconnected
		}
		return m, m.println(m.render.Render(transcript.NoticeItem{Kind: transcript.NoticeError, Text: chat.Sentence(msg.err.Error())}, m.mainWidth()))
	}

	if msg.clear || msg.resumed || msg.session.ChatID() != m.chatID || msg.history != nil {
		m.resetTranscript()
		m.opts.Resumed = !msg.clear
		m.memorySent = !msg.clear
		m.userCommands = nil
		m = m.restoreQueue()
	}

	m.session = msg.session
	m.refreshChatLocation()
	m.chatID = msg.session.ChatID()
	m.conn = connConnected
	m.state = newState(m.session)
	m.serverQueue, m.serverPanel, m.deferred = nil, nil, nil

	var cmds []tea.Cmd
	m.loadHistory(msg.history)
	if msg.err != nil {
		cmds = append(cmds, m.println(m.render.Render(transcript.NoticeItem{Kind: transcript.NoticeError, Text: chat.Sentence(msg.err.Error())}, m.mainWidth())))
	}
	if msg.resumed && m.opts.API != nil {
		cmds = append(cmds, m.loadApprovals(true))
	}
	cmds = append(cmds, m.waitEvent())
	return m, tea.Batch(cmds...)
}

// recordChat records that this folder used chatID, for --continue and /resume. A chat is recorded when a message is
// sent to it, so that --continue never opens a chat that holds no message.
func (m model) recordChat(chatID string) tea.Cmd {
	recent, folder, log := m.opts.Recent, m.opts.Folder, m.log
	if recent == nil || folder == "" {
		return nil
	}
	return m.rt.track(func() tea.Msg {
		if err := recent.Record(folder, chatID); err != nil {
			log.Warn("recent chat not saved", logger.Err(err))
		}
		return nil
	})
}

func confirmInit(m model, args string) (model, tea.Cmd) {
	if !m.localOn || args != "" && args != "force" {
		return runInit(m, args)
	}
	path := chat.SafeLine(homeRelative(filepath.Join(m.memoryRoot(), "NULLIFY.md")))
	action := "Create "
	if args == "force" {
		action = "Replace "
	}
	panel := newConfirm(action+path+"?", []string{"Write the project instructions template in this folder."}, "Yes, write the file", "No", func() tea.Msg { return initConfirmedMsg{args: args} })
	return m.openInfo(panel), nil
}

type initConfirmedMsg struct{ args string }

// runInit writes a starter NULLIFY.md at the repository root. "/init force" replaces a NULLIFY.md that exists.
func runInit(m model, args string) (model, tea.Cmd) {
	if !m.localOn {
		m.setHint("Writing NULLIFY.md requires a trusted folder with local tools enabled.")
		return m, nil
	}
	if args != "" && args != "force" {
		m.setHint("Type /init, or /init force to replace NULLIFY.md.")
		return m, nil
	}
	path, err := chat.WriteNullifyTemplate(m.memoryRoot(), args == "force")
	switch {
	case errors.Is(err, chat.ErrMemoryFileExists):
		return m, m.println(homeRelative(path) + " already exists. Type /memory to edit it, or /init force to replace it with the template.")
	case err != nil:
		return m, m.println(m.render.Render(transcript.NoticeItem{Kind: transcript.NoticeError, Text: chat.Sentence(chat.SafeLine(err.Error()))}, m.mainWidth()))
	}
	lines := []string{
		"Created " + homeRelative(path) + ". Fill in the build and test commands and the security conventions.",
		"Nullify reads it at the start of each new chat in this repository. Type /memory to edit it,",
		"or ask Nullify: read this repository and fill in NULLIFY.md.",
	}
	return m, m.println(strings.Join(lines, "\n"))
}

// editorDoneMsg reports that the editor that /memory opened closed.
type editorDoneMsg struct{ err error }

// runMemory lists the project instruction files that Nullify reads, and opens NULLIFY.md in $VISUAL or $EDITOR.
func runMemory(m model, _ string) (model, tea.Cmd) {
	memory, err := chat.LoadProjectMemory(m.memoryRoot(), m.opts.Cwd)

	lines := []string{"Project instructions that Nullify reads at the start of a new chat:"}
	for _, f := range memory.Files {
		note := fmt.Sprintf("%d bytes", len(f.Text))
		if f.Cut {
			note += ", cut to fit"
		}
		lines = append(lines, "  "+chat.SafeLine(homeRelative(f.Path))+m.theme.Muted.Render(" ("+note+")"))
	}
	if len(memory.Files) == 0 {
		lines = append(lines, m.theme.Muted.Render("  (none) Type /init to create NULLIFY.md."))
	}
	if err != nil {
		lines = append(lines, m.theme.Muted.Render("  Not read: "+chat.SafeLine(err.Error())))
	}
	if !m.localOn {
		lines = append(lines, m.theme.Muted.Render("Nullify reads them only in a folder that you trust."))
	}

	path := filepath.Join(m.memoryRoot(), chat.MemoryFileNames[0])
	editor := strings.Fields(os.Getenv("VISUAL"))
	if len(editor) == 0 {
		editor = strings.Fields(os.Getenv("EDITOR"))
	}
	if _, statErr := os.Stat(path); !m.localOn || len(editor) == 0 || statErr != nil {
		lines = append(lines, m.theme.Muted.Render("Edit "+chat.SafeLine(homeRelative(path))+" to change them."))
		return m, m.println(strings.Join(lines, "\n"))
	}
	edit := exec.Command(editor[0], append(editor[1:], path)...)
	return m, tea.Sequence(m.println(strings.Join(lines, "\n")), tea.ExecProcess(edit, func(err error) tea.Msg { return editorDoneMsg{err: err} }))
}

func runApprovals(m model, _ string) (model, tea.Cmd) {
	if len(m.deferred) > 0 {
		m.serverQueue, m.deferred = append(m.serverQueue, m.deferred...), nil
		m.openNextServerPanel()
		return m, nil
	}
	if m.opts.API == nil {
		m.setHint("No actions wait for your approval.")
		return m, nil
	}
	return m, m.loadApprovals(false)
}

// loadApprovals reads the actions of the chat that wait for the user's approval. resumed is set when a resumed chat
// opens them by itself, so it says nothing when none wait.
func (m model) loadApprovals(resumed bool) tea.Cmd {
	api, chatID, parent := m.opts.API, m.chatID, m.baseCtx()
	if api == nil {
		return nil
	}
	return func() tea.Msg {
		ctx, cancel := context.WithTimeout(parent, actionTimeout)
		defer cancel()
		actions, err := api.PendingActions(ctx, chatID)
		return approvalsMsg{chatID: chatID, actions: actions, err: err, resumed: resumed}
	}
}

func (m model) approvalsLoaded(msg approvalsMsg) (tea.Model, tea.Cmd) {
	if msg.chatID != m.chatID {
		return m, nil
	}
	if msg.err != nil {
		return m, m.println(m.render.Render(transcript.NoticeItem{Kind: transcript.NoticeError, Text: chat.Sentence(msg.err.Error())}, m.mainWidth()))
	}
	if len(msg.actions) == 0 && msg.resumed {
		return m, nil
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

func runFind(m model, query string) (model, tea.Cmd) {
	if query == "" {
		m.setHint("Type /find followed by text in this chat.")
		return m, nil
	}
	m.scrollback.ensureAll(m.render, m.mainWidth())
	var matches []string
	for _, line := range m.scrollback.lines {
		text := ansi.Strip(line)
		if strings.Contains(strings.ToLower(text), strings.ToLower(query)) {
			matches = append(matches, wrapText(text, m.infoWidth()-4)...)
		}
	}
	if len(matches) == 0 {
		m.setHint("No matching lines in this chat.")
		return m, nil
	}
	return m.openInfo(newPager("Matching lines · "+chat.SafeLine(query), matches)), nil
}

type modeSavedMsg struct{ err error }

func runMode(m model, args string) (model, tea.Cmd) {
	if args == "" {
		current := "default"
		if m.personaMode != "" {
			current = fmt.Sprintf("%s (%s)", m.personaMode.Label(), m.personaMode)
		}
		return m, m.println("Persona mode: " + current + ". Type /mode dev, /mode sec, or /mode workforce to switch.")
	}
	mode, err := auth.ParsePersonaMode(args)
	if err != nil {
		m.setHint("Type /mode dev, /mode sec, or /mode workforce.")
		return m, nil
	}
	m.personaMode = mode
	m.setHint(fmt.Sprintf("Switched to %s mode (%s).", mode.Label(), mode.ShortLabel()))
	var cmds []tea.Cmd
	if m.opts.OnModeChange != nil {
		onChange := m.opts.OnModeChange
		cmds = append(cmds, m.rt.track(func() tea.Msg {
			return modeSavedMsg{err: onChange(mode)}
		}))
	} else if m.opts.StateDir != "" {
		stateDir := m.opts.StateDir
		cmds = append(cmds, m.rt.track(func() tea.Msg {
			return modeSavedMsg{err: auth.SelectModeIn(stateDir, mode)}
		}))
	}
	if m.home.open || len(m.scrollback.lines) == 0 {
		cmds = append(cmds, m.refreshHome())
	}
	return m, tea.Batch(cmds...)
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
	}
	if m.opts.Org != "" || m.opts.TenantID != "" {
		lines = append(lines, "Organisation    "+m.opts.Org+" ("+m.opts.TenantID+")")
	}
	if m.personaMode != "" {
		lines = append(lines, fmt.Sprintf("Persona         %s (%s)", m.personaMode.Label(), m.personaMode))
	}
	if m.opts.UserType != "" {
		label := auth.UserTypeDisplayName(m.opts.UserType)
		if label == "" {
			label = m.opts.UserType
		}
		lines = append(lines, fmt.Sprintf("Role            %s (%s)", label, m.opts.UserType))
	}
	lines = append(lines,
		"Chat            "+title+" · "+m.chatID,
		"Connection      "+connection,
	)
	switch {
	case m.isGateway():
		lines = append(lines, "Backend         gateway (direct Nullify AI Gateway)", "Chat model      "+m.modelLabel())
	case m.isExternalCLI():
		lines = append(lines, "Backend         "+chat.SafeLine(m.opts.Backend)+" (provider default model)")
	default:
		lines = append(lines, "Chat model      "+m.modelLabel())
	}
	switch {
	case m.isExternalCLI():
		lines = append(lines, "Tools           Read-only Nullify tools", "Local tools     off")
	case isAgent(m.session) && !m.isGateway():
		lines = append(lines, "Tools           Managed by the coding agent", "Client folder   "+homeRelative(m.opts.Cwd))
	default:
		lines = append(lines, "Local tools     "+local, "Mode            "+modeName(m.mode()), "Folder          "+homeRelative(m.opts.Cwd))
	}
	lines = append(lines, "Log file        "+homeRelative(m.opts.LogPath))
	return m, m.println(strings.Join(lines, "\n"))
}

func runPermissions(m model, _ string) (model, tea.Cmd) {
	if isAgent(m.session) && !m.isGateway() {
		return m, m.println("The coding agent manages its tools and permissions. Review approval requests in this chat.")
	}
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
		permissions.SourceManaged: "your organisation's managed settings",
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
		m.helpTab, m.helpTop = (m.helpTab+1)%len(helpTabs), 0
	case "shift+tab", "left", "h":
		m.helpTab, m.helpTop = (m.helpTab+len(helpTabs)-1)%len(helpTabs), 0
	case "up", "k":
		m.helpTop = max(m.helpTop-1, 0)
	case "down", "j":
		m.helpTop = min(m.helpTop+1, m.helpMaxTop())
	case "pgup":
		m.helpTop = max(m.helpTop-m.helpRows(), 0)
	case "pgdown", "space":
		m.helpTop = min(m.helpTop+m.helpRows(), m.helpMaxTop())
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
	"  Type /review to check your changes for security risks, and /init to write NULLIFY.md for this repository.",
	"  Type /diff to see the changes, and /rewind to put files back as they were before Nullify changed them.",
	"  While Nullify works, press enter to queue your next message. Press ctrl+r to search your earlier prompts.",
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

// helpAgent explains a chat with a coding agent, which runs its own tools.
var helpAgent = []string{
	"Ask the coding agent to read and change the code, run commands and answer questions.",
	"",
	"Work with the agent",
	"  Approvals open here when the agent asks for them.",
	"  While the agent works, press enter to queue your next message, or esc to stop the reply.",
	"  The agent keeps working when you leave this chat. Type /resume to continue it.",
	"  Type @ to point at a file, and ! to run a command yourself and share its output.",
	"",
	"Change the chat",
	"  Type /model to choose the model and where it runs, and /clear to start a new chat.",
	"  Type /agent or /workflow to start agents in the background.",
	"",
	"What leaves your computer",
	"  Your messages go to the agent and its provider. The agent manages its own tools and permissions.",
}

// agentUnavailable are the commands that need the local tools, checkpoints or context of a Nullify chat. A coding
// agent has its own.
var agentUnavailable = []string{"review", "security-review", "init", "memory", "permissions", "add-dir", "diff", "rewind",
	"btw", "compact", "context", "doctor", "ide"}

func assistantKeys() string {
	if runtime.GOOS == "darwin" {
		return "Cmd+Shift+Space"
	}
	return "Ctrl+Shift+Space"
}

func (m model) shortcuts() [][2]string {
	if m.opts.Assistant == nil {
		return shortcutRows
	}
	return slices.Insert(slices.Clone(shortcutRows), 1,
		[2]string{assistantKeys(), "Assistant · hold for voice"},
		[2]string{"Ctrl+Space", "Open Assistant"},
		[2]string{"Alt+F / Alt+V", "Agents / voice"},
	)
}

var shortcutRows = [][2]string{
	{"F3 / F4", "Home / saved sessions"},
	{"/", "commands"},
	{"@", "point at a file"},
	{"!", "run a command yourself"},
	{"shift+tab", "switch mode"},
	{"esc", "stop the reply"},
	{"esc esc", "clear the input, or rewind files"},
	{`\ enter`, "new line (or shift+enter, ctrl+j)"},
	{"↑ ↓", "earlier prompts in this project"},
	{"PgUp PgDn", "scroll chat · End for latest"},
	{"ctrl+r", "search earlier prompts"},
	{"ctrl+g", "open in your editor"},
	{"ctrl+b", "background a ! command"},
	{"f2", "toggle terminal selection · drag and ctrl+c to copy in chat"},
	{"ctrl+t", "show the subtasks"},
	{"ctrl+o", "show full details"},
	{"ctrl+_", "undo typing"},
	{"ctrl+l", "redraw the screen"},
	{"ctrl+c ctrl+c", "exit"},
}

func (m model) elapsed() time.Duration {
	if m.state.Turn == nil {
		return 0
	}
	return m.now().Sub(m.state.Turn.Started)
}

func joinNonEmpty(sep string, parts ...string) string {
	var kept []string
	for _, p := range parts {
		if p != "" {
			kept = append(kept, p)
		}
	}
	return strings.Join(kept, sep)
}
