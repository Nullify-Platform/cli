package tui

import (
	"context"
	"path/filepath"
	"slices"
	"strings"
	"time"

	tea "charm.land/bubbletea/v2"

	"github.com/nullify-platform/cli/internal/auth"
	"github.com/nullify-platform/cli/internal/chat"
	"github.com/nullify-platform/cli/internal/customcmd"
	"github.com/nullify-platform/cli/internal/history"
	"github.com/nullify-platform/cli/internal/tui/transcript"
)

const (
	// hookTimeout is the longest time that the chat waits for a hook.
	hookTimeout = 2 * time.Minute
	// maxExported is how many transcript items /export keeps.
	maxExported    = 5000
	maxExportBytes = 16 << 20
)

func (m model) isGateway() bool {
	return m.opts.Backend == auth.BackendGateway
}

func (m model) isExternalCLI() bool {
	return m.opts.Backend != "" && m.opts.Backend != auth.BackendGateway
}

type externalConversation interface {
	ClearContext() error
	ContextUsage() (turns, historyBytes, limit int)
}

// queuedPrompt is a prompt that waits until the running reply ends.
type queuedPrompt struct {
	display string
	text    string
}

// sessionStats is what the CLI knows about the chat, for /context.
type sessionStats struct {
	started     time.Time
	messages    int
	bytes       int
	localCalls  int
	memoryFiles int
	memoryBytes int
}

// checkItem is one subtask of the current reply, for the checklist.
type checkItem struct {
	taskID      string
	description string
	done        bool
}

type (
	promptHookMsg struct {
		display string
		text    string
		result  HookResult
		err     error
	}
	stopHookMsg struct {
		result HookResult
		err    error
	}
	historySavedMsg struct{ err error }
)

// loadState reads the prompt history, the preferences and the custom commands, and builds the command table. Problems
// are kept in prefs.notices, which start prints.
func (m model) loadState() model {
	var custom []customcmd.Command
	var errs []error
	dirs := []customcmd.Dir{{Path: filepath.Join(m.memoryRoot(), ".nullify", "commands"), Scope: customcmd.ScopeProject}}
	if m.opts.StateDir == "" {
		m.prefs.notices = append(m.prefs.notices, "Your home folder is unknown, so the prompt history is kept for this "+
			"session only, and your preferences and personal commands are not read.")
	}
	if m.opts.StateDir != "" {
		m.historyStore = history.New(filepath.Join(m.opts.StateDir, "history"))
		prompts, err := m.historyStore.Load(m.memoryRoot())
		if err != nil {
			errs = append(errs, err)
		}
		m.history, m.historyPos = prompts, len(prompts)

		prefs, err := loadPreferences(filepath.Join(m.opts.StateDir, preferencesFile))
		if err != nil {
			errs = append(errs, err)
		}
		m.prefs = prefs
		dirs = append(dirs, customcmd.Dir{Path: filepath.Join(m.opts.StateDir, "commands"), Scope: customcmd.ScopeUser})
	}
	if m.memoryRoot() != "" {
		loaded, loadErrs := customcmd.Load(dirs)
		custom, errs = loaded, append(errs, loadErrs...)
	}

	m.cmds = builtinCommands(m.opts)
	if m.isExternalCLI() {
		allowed := map[string]bool{"assistant": true, "voice": true, "meeting": true, "home": true, "help": true, "find": true, "status": true, "clear": true,
			"agent": true, "workflow": true, "agents": true, "context": true, "export": true, "copy": true, "theme": true,
			"mode": true, "version": true, "feedback": true, "exit": true, "reconnect": true}
		var commands []slashCommand
		for _, c := range m.cmds {
			if allowed[c.name] {
				commands = append(commands, c)
			}
		}
		m.cmds = commands
	}
	if isAgent(m.session) && m.opts.Local.Engine == nil {
		m.cmds = slices.DeleteFunc(m.cmds, func(c slashCommand) bool { return contains(agentUnavailable, c.name) })
	}
	for _, c := range m.opts.Commands {
		m.cmds, errs = m.addCommand(externalCommand(c), errs)
	}
	for _, c := range custom {
		m.cmds, errs = m.addCommand(customCommand(c), errs)
	}
	for _, err := range errs {
		m.prefs.notices = append(m.prefs.notices, chat.Sentence(chat.SafeLine(err.Error())))
	}
	for _, notice := range m.opts.Notices {
		m.prefs.notices = append(m.prefs.notices, chat.Sentence(chat.SafeLine(notice)))
	}
	return m.applyTheme(m.prefs.Theme)
}

// addCommand adds c to the command table, unless its name or an alias is already taken. A taken name is an error.
func (m model) addCommand(c slashCommand, errs []error) ([]slashCommand, []error) {
	for _, name := range append([]string{c.name}, c.aliases...) {
		if _, ok := m.findCommand(name); ok {
			return m.cmds, append(errs, commandClash(c, name))
		}
	}
	return append(m.cmds, c), errs
}

// sendPrompt sends text after the UserPromptSubmit hook. display is what the transcript shows. While a reply runs,
// the prompt waits in the queue.
func (m model) sendPrompt(display, text string) (model, tea.Cmd) {
	if m.state.Turn != nil || m.hookPending {
		m.queue = append(m.queue, queuedPrompt{display: display, text: text})
		m.setHint("Queued. Sends after a successful reply. Press ↑ to edit it.")
		return m, nil
	}
	if m.conn == connDisconnected {
		m.input.SetValue(text)
		m.setHint("Not connected. Type /reconnect to connect again.")
		return m, nil
	}
	if m.opts.Hooks == nil {
		return m.deliver(display, text, "")
	}

	m.hookPending = true
	hooks, parent := m.opts.Hooks, m.baseCtx()
	return m, m.rt.track(func() tea.Msg {
		ctx, cancel := context.WithTimeout(parent, hookTimeout)
		defer cancel()
		result, err := hooks.UserPromptSubmit(ctx, text)
		return promptHookMsg{display: display, text: text, result: result, err: err}
	})
}

// promptHookDone sends the prompt that the UserPromptSubmit hook allowed. A hook that failed does not stop the
// prompt, but the failure shows.
func (m model) promptHookDone(msg promptHookMsg) (tea.Model, tea.Cmd) {
	m.hookPending = false
	notices := m.hookNotices(msg.result.Notices)
	switch {
	case msg.err != nil:
		notice := m.notice(transcript.NoticeError, "The UserPromptSubmit hook failed, so Nullify got the prompt without it: "+chat.SafeLine(msg.err.Error()))
		next, cmd := m.deliver(msg.display, msg.text, "")
		return next, tea.Sequence(append(notices, notice, cmd)...)
	case msg.result.Block:
		if m.input.Value() == "" {
			m.input.SetValue(msg.text)
		}
		notice := m.notice(transcript.NoticeError, "A UserPromptSubmit hook blocked this prompt: "+reasonText(msg.result.Reason))
		next, cmd := m.sendNextQueued()
		return next, tea.Sequence(append(notices, notice, cmd)...)
	}
	next, cmd := m.deliver(msg.display, msg.text, msg.result.Context)
	return next, tea.Sequence(append(notices, cmd)...)
}

// hookNotices prints the notices of hooks and local tools, such as a hook that failed.
func (m model) hookNotices(notices []string) []tea.Cmd {
	var cmds []tea.Cmd
	for _, n := range notices {
		cmds = append(cmds, m.notice(transcript.NoticeError, chat.Sentence(chat.SafeLine(n))))
	}
	return cmds
}

func reasonText(reason string) string {
	if reason = chat.SafeLine(reason); reason != "" {
		return reason
	}
	return "it gave no reason."
}

// turnEnded sends the next queued prompt only after a successful reply that needs no answer.
func (m model) turnEnded(turn *transcript.Turn) (model, tea.Cmd) {
	cmds := []tea.Cmd{m.refreshStatus()}
	if hooks := m.opts.Hooks; hooks != nil {
		chatID, parent := m.chatID, m.baseCtx()
		cmds = append(cmds, m.rt.track(func() tea.Msg {
			ctx, cancel := context.WithTimeout(parent, hookTimeout)
			defer cancel()
			result, err := hooks.Stop(ctx, chatID)
			return stopHookMsg{result: result, err: err}
		}))
	}
	if turn.Cancelling || !m.state.ReplyComplete || len(turn.Cards) > 0 {
		if len(m.queue) > 0 {
			m.setHint("Your queued messages wait. Press enter to send the next one, or ↑ to edit it.")
		}
		return m, tea.Batch(cmds...)
	}
	next, cmd := m.sendNextQueued()
	return next, tea.Batch(append(cmds, cmd)...)
}

func (m model) stopHookDone(msg stopHookMsg) (tea.Model, tea.Cmd) {
	cmds := m.hookNotices(msg.result.Notices)
	switch {
	case msg.err != nil:
		cmds = append(cmds, m.notice(transcript.NoticeError, "The Stop hook failed: "+chat.SafeLine(msg.err.Error())))
	case msg.result.Block:
		cmds = append(cmds, m.notice(transcript.NoticeError, "A Stop hook says: "+reasonText(msg.result.Reason)))
	}
	return m, tea.Sequence(cmds...)
}

// sendNextQueued sends the oldest queued prompt. While the chat is not connected, the queue waits and the input
// keeps what the user types.
func (m model) sendNextQueued() (model, tea.Cmd) {
	if len(m.queue) == 0 {
		return m, nil
	}
	if m.conn == connDisconnected {
		m.setHint("Not connected, so your queued messages wait. Type /reconnect to connect again.")
		return m, nil
	}
	next := m.queue[0]
	m.queue = m.queue[1:]
	return m.sendPrompt(next.display, next.text)
}

// restoreQueue moves the queued prompts back into the input, oldest first and before what the user is typing, so that
// none is sent after the user stopped the reply or left the chat. Claude Code does the same.
func (m model) restoreQueue() model {
	if len(m.queue) == 0 {
		return m
	}
	m.pushUndo(m.snapshot())
	var parts []string
	for _, q := range m.queue {
		parts = append(parts, q.text)
	}
	if draft := m.input.Value(); draft != "" {
		parts = append(parts, draft)
	}
	m.queue = nil
	m.input.SetValue(strings.Join(parts, "\n"))
	m.input.CursorEnd()
	m.setHint("Your queued messages are back in the input. Press enter to send them.")
	return m
}

// editQueued takes the newest queued prompt back into the empty input, so the user can change or remove it.
func (m model) editQueued() model {
	last := m.queue[len(m.queue)-1]
	m.queue = m.queue[:len(m.queue)-1]
	m.input.SetValue(last.text)
	m.input.CursorEnd()
	return m
}

func exportSize(item transcript.Item) int {
	switch it := item.(type) {
	case transcript.UserItem:
		return len(it.Text)
	case transcript.AnswerItem:
		return len(it.Markdown)
	case transcript.ToolItem:
		n := len(it.Name) + len(it.Summary)
		for _, line := range it.Detail {
			n += len(line.Text) + 1
		}
		return n
	default:
		return -1
	}
}

func (m *model) resetExport() {
	m.exported = nil
	m.exportBytes = 0
	m.exportTrimmed = false
}

func (m *model) keep(item transcript.Item) {
	size := exportSize(item)
	if size < 0 {
		return
	}
	if size > maxExportBytes {
		m.exportTrimmed = true
		return
	}

	m.exported = append(m.exported, item)
	m.exportBytes += size
	for len(m.exported) > maxExported || m.exportBytes > maxExportBytes {
		m.exportTrimmed = true
		m.exportBytes -= exportSize(m.exported[0])
		m.exported[0] = nil
		m.exported = m.exported[1:]
	}
}

// trackSubtasks updates the checklist from a subtask frame of the running reply.
func (m *model) trackSubtasks(frame chat.Frame) {
	if m.state.Turn == nil {
		return
	}
	requestID := m.state.Turn.RequestID
	switch f := frame.(type) {
	case chat.SubtaskStartFrame:
		if f.RequestID == requestID {
			m.checklist = append(m.checklist, checkItem{taskID: f.TaskID, description: f.Label()})
		}
	case chat.SubtaskEndFrame:
		for i := range m.checklist {
			if f.RequestID == requestID && m.checklist[i].taskID == f.TaskID {
				m.checklist[i].done = true
			}
		}
	}
}

// notice returns the command that prints text as a notice.
func (m model) notice(kind transcript.NoticeKind, text string) tea.Cmd {
	return m.println(m.render.Render(transcript.NoticeItem{Kind: kind, Text: text}, m.mainWidth()))
}

func (m model) historySaved(msg historySavedMsg) (tea.Model, tea.Cmd) {
	if msg.err == nil || m.prefs.historyWarned {
		return m, nil
	}
	m.prefs.historyWarned = true
	return m, m.notice(transcript.NoticeError, "Your prompt history could not be saved: "+chat.SafeLine(msg.err.Error()))
}
