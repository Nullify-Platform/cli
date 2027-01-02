package tui

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"time"

	tea "charm.land/bubbletea/v2"
	"github.com/oklog/ulid/v2"

	"github.com/nullify-platform/cli/internal/chat"
	"github.com/nullify-platform/cli/internal/customcmd"
	"github.com/nullify-platform/cli/internal/gitsafe"
	"github.com/nullify-platform/cli/internal/tui/transcript"
)

const (
	// externalTimeout is the longest time that a security command or the apply of a proposal runs.
	externalTimeout = 5 * time.Minute
	// btwTimeout is the longest time that a side question waits for its answer.
	btwTimeout = 3 * time.Minute
	// maxDiffBytes is the most output of git diff that /diff shows.
	maxDiffBytes = 1 << 20
)

func commandClash(c slashCommand, name string) error {
	from := "security command"
	if c.source != "" {
		from = c.source + " command"
	}
	return fmt.Errorf("the %s /%s was not added, because /%s is already a command", from, c.name, name)
}

type (
	externalUpdateMsg struct {
		id   int
		text string
	}
	externalDoneMsg struct {
		id                     int
		generation, submission int
		name                   string
		result                 CommandResult
		err                    error
	}
	textDoneMsg struct {
		label string
		text  string
		err   error
	}
	diffMsg struct {
		diff string
		err  error
	}
	rewoundMsg struct {
		checkpoint Checkpoint
		paths      []string
		err        error
	}
	// restoreMsg is the Yes answer to a restore question.
	restoreMsg struct {
		checkpoint Checkpoint
		force      bool
	}
	btwMsg struct {
		question string
		answer   string
		err      error
	}
	doctorMsg struct{ checks []DoctorCheck }
)

// externalRun is an ExternalCommand that runs. text is the result so far.
type externalRun struct {
	id   int
	name string
	text string
}

// externalCommand returns the slash command of c. It runs in the background; its text prints and its proposal opens
// an approval panel.
func externalCommand(c ExternalCommand) slashCommand {
	return slashCommand{name: c.Name, aliases: c.Aliases, usage: c.Usage, description: c.Description, acts: c.Acts, run: func(m model, args string) (model, tea.Cmd) {
		m.externalID++
		id, name, rt := m.externalID, c.Name, m.rt
		m.external = append(slices.Clone(m.external), externalRun{id: id, name: name})
		run := c.Live
		if run == nil {
			run = func(ctx context.Context, args string, _ func(string)) (CommandResult, error) { return c.Run(ctx, args) }
		}
		generation, submission, parent := m.generation, m.submission, m.baseCtx()
		return m, m.rt.track(func() tea.Msg {
			ctx, cancel := context.WithTimeout(parent, externalTimeout)
			defer cancel()
			result, err := run(ctx, args, func(text string) { rt.post(externalUpdateMsg{id: id, text: text}) })
			return externalDoneMsg{id: id, name: name, result: result, err: err, generation: generation, submission: submission}
		})
	}}
}

// externalUpdated shows the result so far. An update that comes after the result is dropped.
func (m model) externalUpdated(msg externalUpdateMsg) model {
	m.external = slices.Clone(m.external)
	for i := range m.external {
		if m.external[i].id == msg.id {
			m.external[i].text = msg.text
		}
	}
	return m
}

func (m model) externalDone(msg externalDoneMsg) (tea.Model, tea.Cmd) {
	m.external = slices.DeleteFunc(slices.Clone(m.external), func(r externalRun) bool { return r.id == msg.id })
	if page := msg.result.Work; page != nil && msg.err == nil && msg.result.Proposal == nil {
		if msg.generation != m.generation {
			return m, nil
		}
		idle := m.canPoint() && m.input.Value() == "" && !m.hasSelection() && !m.pointer.dragging && !m.pointer.input
		if idle && m.submission == msg.submission && !m.reopening && !m.startingChat {
			return m.openInfo(&infoPanel{kind: infoWork, work: &workBrowser{page: page}}), nil
		}
	}
	if msg.err != nil {
		return m, m.notice(transcript.NoticeError, "/"+msg.name+": "+chat.Sentence(chat.SafeLine(msg.err.Error())))
	}
	var cmds []tea.Cmd
	if msg.result.Posture != "" {
		m.status.generation++
		m.status.posture = chat.SafeLine(msg.result.Posture)
		m.status.postureDone = true
	}
	var switchCmd tea.Cmd
	if opts := msg.result.SwitchOptions; opts != nil && opts.Session != nil && (m.reopening || m.startingChat) {
		return m, tea.Batch(m.rt.track(func() tea.Msg {
			opts.Session.Close()
			return nil
		}), m.notice(transcript.NoticeError, "The new backend is saved for your next start, but this chat did not change, because another chat was opening. Run the same /"+msg.name+" command again to switch now."))
	}
	if msg.result.SwitchOptions != nil {
		m, switchCmd = m.switchSession(*msg.result.SwitchOptions)
	}
	if text := strings.TrimRight(chat.SafeText(msg.result.Text), "\n"); text != "" {
		cmds = append(cmds, m.println("\n"+text))
	}
	cmds = append(cmds, switchCmd)
	if p := msg.result.Proposal; p != nil {
		m = m.showInfo(m.proposalPanel(p))
	}
	return m, tea.Sequence(cmds...)
}

// switchSession ends the current chat and opens the chat of opts through the constructor of the opening screen, so no
// state of the old backend stays. It keeps what belongs to the user and not to the backend: the screen, the text that
// was not sent, and the work that runs in the background.
func (m model) switchSession(opts Options) (model, tea.Cmd) {
	if opts.Session == nil {
		return m, nil
	}

	if opts.Now == nil {
		opts.Now = m.opts.Now
	}
	if opts.StateDir == "" {
		opts.StateDir = m.opts.StateDir
	}
	if opts.PersonaMode == "" {
		opts.PersonaMode = m.personaMode
	}
	if opts.UserType == "" {
		opts.UserType = m.opts.UserType
	}
	if len(opts.LeadTeamIDs) == 0 && len(m.opts.LeadTeamIDs) > 0 {
		opts.LeadTeamIDs = slices.Clone(m.opts.LeadTeamIDs)
	}
	end := m.endChat()
	m = m.restoreQueue()

	next := newModel(m.ctx, opts, m.rt)
	next.assistantID = m.assistantID
	next.width, next.height = m.width, m.height
	m.input.SetStyles(next.input.Styles())
	m.input.Placeholder = next.input.Placeholder
	next.input, next.edit = m.input, m.edit
	next.hint, next.hintUntil = m.hint, m.hintUntil
	next.history, next.historyPos = m.history, len(m.history)
	next.scrollback, next.nativeSelection, next.showChecklist = m.scrollback, m.nativeSelection, m.showChecklist
	next.exported, next.exportBytes, next.exportTrimmed = m.exported, m.exportBytes, m.exportTrimmed
	next.generation, next.submission, next.historyRequest = m.generation+1, m.submission, m.historyRequest+1
	next.ideWatch = m.ideWatch + 1
	next.external, next.externalID = m.external, m.externalID
	next.userCommands, next.userRun, next.hookPending = m.userCommands, m.userRun, m.hookPending
	next.tasks, next.nextTaskID = m.tasks, m.nextTaskID
	next.agentJobs, next.fleet, next.status = m.agentJobs, m.fleet, m.status
	next.fleet.version++
	next.ticking, next.spinner = m.ticking, m.spinner
	next.resizeInput()

	cmds := []tea.Cmd{end, next.waitEvent(), next.refreshFleet()}
	if next.trust != nil {
		return next, tea.Batch(cmds...)
	}
	started, startCmd := next.start()
	return started.(model), tea.Batch(append(cmds, startCmd)...)
}

// endChat stops the local tool calls and the editor connection of the current chat, and returns the command that stops
// its reply and closes its session.
func (m *model) endChat() tea.Cmd {
	m.stopVoice()
	if m.assistant != nil {
		m.assistant.cancel()
	}
	for _, rc := range m.runningCalls {
		rc.cancel()
	}
	if m.localPanel != nil && m.localPanel.cancelReview != nil {
		m.localPanel.cancelReview()
	}
	if m.overlay == overlayPicker {
		*m = m.closePicker()
	}
	if m.info != nil {
		*m = m.closeInfo()
	}
	m.closeIDE()
	session, turn := m.session, m.state.Turn
	return m.rt.track(func() tea.Msg {
		closeSession(session, turn)
		return nil
	})
}

// proposalPanel returns the approval panel of p. Apply runs only when the user answers Yes.
func (m model) proposalPanel(p *Proposal) *infoPanel {
	inner := m.infoWidth() - 4
	lines := wrapText(chat.SafeText(p.Summary), inner)
	if strings.TrimSpace(p.Diff) != "" {
		lines = append(lines, "")
		lines = append(lines, m.diffText(p.Diff, inner)...)
	}
	apply, parent := p.Apply, m.baseCtx()
	onYes := m.rt.track(func() tea.Msg {
		ctx, cancel := context.WithTimeout(parent, externalTimeout)
		defer cancel()
		text, err := apply(ctx)
		return textDoneMsg{label: "The change was not applied", text: text, err: err}
	})
	return newConfirm(chat.SafeLine(p.Title), lines, "Yes, apply it", "No", onYes)
}

// textDone prints the text of background work, or its error after label.
func (m model) textDone(msg textDoneMsg) (tea.Model, tea.Cmd) {
	if msg.err != nil {
		return m, m.notice(transcript.NoticeError, msg.label+": "+chat.SafeLine(msg.err.Error()))
	}
	return m, m.println(strings.TrimRight(chat.SafeText(msg.text), "\n"))
}

// customCommand returns the slash command of c. Its prompt goes to Nullify like a typed prompt. No shell command and
// no file in it runs or is read.
func customCommand(c customcmd.Command) slashCommand {
	usage := ""
	if c.ArgumentHint != "" {
		usage = "/" + c.Name + " " + chat.SafeLine(c.ArgumentHint)
	}
	return slashCommand{name: c.Name, usage: usage, description: chat.SafeLine(c.Description), source: c.Label(), acts: true, run: func(m model, args string) (model, tea.Cmd) {
		display := strings.TrimSpace("/" + c.Name + " " + args)
		return m.sendPrompt(display, c.Expand(args))
	}}
}

func runCompact(m model, _ string) (model, tea.Cmd) {
	next := "Type /clear to start a new chat with an empty context."
	if !m.opts.NewChats {
		next = "This Nullify server keeps one chat, so /clear only clears the screen."
	}
	return m, m.println("Nullify compacts long chats on the server by itself, so there is nothing to compact here. " + next)
}

func runContext(m model, _ string) (model, tea.Cmd) {
	if m.opts.Backend != "" {
		session, ok := m.session.(externalConversation)
		if !ok {
			return m, m.println("Conversation size is unavailable for this provider.")
		}
		turns, size, limit := session.ContextUsage()
		return m, m.println(fmt.Sprintf("Backend                %s\nSaved turns            %d\nConversation history   %d bytes\n"+
			"History, instructions and your next prompt share a %d MiB limit. Use /clear to start over.",
			m.opts.Backend, turns, size, limit/(1<<20)))
	}

	memory := "not sent yet; Nullify gets them with the next message"
	switch {
	case !m.localOn:
		memory = "not sent, because local tools are off"
	case m.opts.Resumed && m.stats.memoryFiles == 0 && m.memorySent:
		memory = "sent earlier in this chat"
	case m.memorySent && m.stats.memoryFiles == 0:
		memory = "none found"
	case m.memorySent:
		memory = fmt.Sprintf("sent once in this chat (%d %s, %s)", m.stats.memoryFiles, plural(m.stats.memoryFiles, "file"), byteSize(m.stats.memoryBytes))
	}
	lines := []string{
		"What this session sent to Nullify:",
		fmt.Sprintf("  Messages               %d (%s)", m.stats.messages, byteSize(m.stats.bytes)),
		"  Project instructions   " + memory,
		fmt.Sprintf("  Local tool calls       %d", m.stats.localCalls),
		fmt.Sprintf("  Session started        %s ago", transcript.FormatElapsed(m.now().Sub(m.stats.started))),
		m.theme.Muted.Render("The Nullify server does not report its context window, so the CLI cannot show how full it is. Nullify compacts long chats by itself."),
	}
	return m, m.println(strings.Join(lines, "\n"))
}

func byteSize(n int) string {
	switch {
	case n < 1024:
		return fmt.Sprintf("%d bytes", n)
	case n < 1024*1024:
		return fmt.Sprintf("%.1f KB", float64(n)/1024)
	default:
		return fmt.Sprintf("%.1f MB", float64(n)/(1024*1024))
	}
}

func runUsage(m model, _ string) (model, tea.Cmd) {
	usage, chatID, since, parent := m.opts.Usage, m.chatID, m.stats.started, m.baseCtx()
	return m, m.rt.track(func() tea.Msg {
		ctx, cancel := context.WithTimeout(parent, actionTimeout)
		defer cancel()
		text, err := usage(ctx, chatID, since)
		return textDoneMsg{label: "Usage is not available", text: text, err: err}
	})
}

// runExport writes the chat as Markdown to the file in args, or to a new file in the working folder. It asks before
// it replaces a file.
func runExport(m model, args string) (model, tea.Cmd) {
	if len(m.exported) == 0 {
		m.setHint("Nothing to export yet.")
		return m, nil
	}
	path := args
	if path == "" {
		path = "nullify-chat-" + m.now().Format("20060102-150405") + ".md"
	}
	path = m.absPath(path)
	data := []byte(m.markdown())

	write := func(replace bool) tea.Cmd {
		return m.rt.track(func() tea.Msg {
			err := writeExport(path, data, replace)
			return textDoneMsg{label: "The chat was not saved", text: "Saved the chat to " + homeRelative(path) + ".", err: err}
		})
	}
	if _, err := os.Lstat(path); err == nil {
		return m.openInfo(newConfirm("Replace "+chat.SafeLine(homeRelative(path))+"?", []string{"This file exists. Saving the chat replaces it."},
			"Yes, replace it", "No", write(true))), nil
	}
	return m, write(false)
}

// writeExport writes data to path with mode 0600. Without replace, it fails when path exists.
func writeExport(path string, data []byte, replace bool) error {
	if replace {
		return writeFileAtomic(path, data, 0o600)
	}
	file, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return err
	}
	if _, err := file.Write(data); err != nil {
		_ = file.Close()
		return err
	}
	return file.Close()
}

// absPath returns path as an absolute path: "~/" is the home folder, and a relative path starts at the working folder.
func (m model) absPath(path string) string {
	if rest, ok := strings.CutPrefix(path, "~/"); ok {
		if home, err := os.UserHomeDir(); err == nil {
			path = filepath.Join(home, rest)
		}
	}
	if !filepath.IsAbs(path) {
		path = filepath.Join(m.opts.Cwd, path)
	}
	return filepath.Clean(path)
}

// markdown returns the chat as Markdown. Every server string is made safe first.
func (m model) markdown() string {
	var b strings.Builder
	b.WriteString("# Nullify chat\n\n")
	fmt.Fprintf(&b, "Organisation: %s · Chat: %s · Saved: %s\n", chat.SafeLine(m.opts.Org), m.chatID, m.now().Format(time.RFC3339))
	if m.exportTrimmed {
		b.WriteString("\n> Some messages exceeded the local export limits. Use /history for saved messages.\n")
	}
	for _, item := range m.exported {
		switch it := item.(type) {
		case transcript.UserItem:
			b.WriteString("\n## You\n\n" + chat.SafeText(it.Text) + "\n")
		case transcript.AnswerItem:
			b.WriteString("\n## Nullify\n\n" + chat.SafeText(it.Markdown) + "\n")
		case transcript.ToolItem:
			line := "\n- **" + chat.SafeLine(it.Name) + "**"
			if summary := chat.SafeLine(it.Summary); summary != "" {
				line += " " + summary
			}
			if it.Failed {
				line += " (failed)"
			}
			b.WriteString(line + "\n")
			if len(it.Detail) > 0 {
				var detail []string
				for _, d := range it.Detail {
					detail = append(detail, chat.SafeText(d.Text))
				}
				text := strings.Join(detail, "\n")
				fence := codeFence(text)
				b.WriteString("\n" + fence + "text\n" + text + "\n" + fence + "\n")
			}
		}
	}
	return b.String()
}

// codeFence returns a fence of backticks longer than any run of backticks in text.
func codeFence(text string) string {
	longest, run := 0, 0
	for _, r := range text {
		if r == '`' {
			run++
			longest = max(longest, run)
			continue
		}
		run = 0
	}
	return strings.Repeat("`", max(3, longest+1))
}

func runCopy(m model, _ string) (model, tea.Cmd) {
	for i := len(m.exported) - 1; i >= 0; i-- {
		answer, ok := m.exported[i].(transcript.AnswerItem)
		if !ok {
			continue
		}
		text := chat.SafeText(answer.Markdown)
		if err := m.writeClipboard(text); err != nil {
			return m, m.notice(transcript.NoticeError, "Could not copy to the clipboard: "+chat.SafeLine(err.Error())+". Type /export to save the chat to a file instead.")
		}
		m.setHint(fmt.Sprintf("Copied the last reply (%d characters).", len([]rune(text))))
		return m, nil
	}
	m.setHint("No reply to copy yet.")
	return m, nil
}

// runDiff shows the uncommitted changes of the repository and the files that Nullify changed in this session.
func runDiff(m model, _ string) (model, tea.Cmd) {
	if !m.localOn {
		return m, m.println("/diff needs local tools, which are off: " + m.offText() + ".")
	}
	cwd, parent := m.opts.Cwd, m.baseCtx()
	return m, m.rt.track(func() tea.Msg {
		diff, err := gitDiff(parent, cwd)
		return diffMsg{diff: diff, err: err}
	})
}

// gitDiff returns the changes of the working tree against HEAD. External diff, textconv, fsmonitor and the filter
// programs of the repository's configuration do not run.
func gitDiff(parent context.Context, dir string) (string, error) {
	ctx, cancel := context.WithTimeout(parent, 20*time.Second)
	defer cancel()
	opts, err := gitsafe.Options(ctx, dir)
	if err != nil {
		return "", fmt.Errorf("git diff: %w", err)
	}
	cmd := exec.CommandContext(ctx, "git", append(opts, "-C", dir, "diff", "HEAD", "--no-color", "--no-ext-diff", "--no-textconv")...)
	cmd.Env = append(os.Environ(), gitsafe.Env...)
	var out, errOut bytes.Buffer
	cmd.Stdout = &limitedWriter{w: &out, left: maxDiffBytes}
	cmd.Stderr = &limitedWriter{w: &errOut, left: 4096}
	if err := cmd.Run(); err != nil {
		if detail := strings.TrimSpace(errOut.String()); detail != "" {
			return "", fmt.Errorf("git diff: %s", detail)
		}
		return "", fmt.Errorf("git diff: %w", err)
	}
	return out.String(), nil
}

func (m model) diffLoaded(msg diffMsg) (tea.Model, tea.Cmd) {
	inner := m.infoWidth() - 4
	var lines []string
	switch {
	case m.opts.Checkpoints == nil:
		lines = append(lines, m.theme.Muted.Render("This session keeps no checkpoints, so the files that Nullify changed are not known."))
	case len(m.opts.Checkpoints.Changed()) == 0:
		lines = append(lines, "Nullify changed no files in this session.")
	default:
		lines = append(lines, m.theme.Bold.Render("Files that Nullify changed in this session:"))
		for _, path := range m.opts.Checkpoints.Changed() {
			lines = append(lines, "  "+chat.SafeLine(homeRelative(path)))
		}
	}
	lines = append(lines, "")
	switch {
	case msg.err != nil:
		lines = append(lines, styleLines(m.theme.Error.Render, wrapText("The uncommitted changes could not be read: "+chat.SafeLine(msg.err.Error()), inner))...)
	case strings.TrimSpace(msg.diff) == "":
		lines = append(lines, "No uncommitted changes.")
	default:
		lines = append(lines, m.theme.Bold.Render("Uncommitted changes (git diff HEAD):"))
		lines = append(lines, m.diffText(msg.diff, inner)...)
	}
	return m.showInfo(newPager("Changes", lines)), nil
}

// runRewind lists the checkpoints. The user picks one and confirms, and the files go back to their state before it.
func runRewind(m model, _ string) (model, tea.Cmd) {
	if m.busy() {
		m.setHint("Wait for this reply to finish, or press esc to stop it.")
		return m, nil
	}
	if m.opts.Checkpoints == nil {
		return m, m.println("Rewind is not available: this session keeps no checkpoints.")
	}
	checkpoints := m.opts.Checkpoints.List()
	if len(checkpoints) == 0 {
		m.setHint("No checkpoints yet. Nullify makes one before it changes a file.")
		return m, nil
	}
	p := &infoPanel{kind: infoList, title: "Restore files to their state before a change", onPick: func(m model, i int) (model, tea.Cmd) {
		return m.confirmRewind(checkpoints[i])
	}}
	for _, c := range checkpoints {
		label := chat.SafeLine(c.Label)
		if label == "" {
			label = "change"
		}
		p.items = append(p.items, fmt.Sprintf("%s  %s  (%d %s)", c.Time.Local().Format("15:04:05"), label, len(c.Paths), plural(len(c.Paths), "file")))
	}
	return m.openInfo(p), nil
}

func (m model) confirmRewind(c Checkpoint) (model, tea.Cmd) {
	lines := []string{"These files go back to their state before this change. Later changes to them are lost:"}
	for _, path := range c.Paths {
		lines = append(lines, "  "+chat.SafeLine(homeRelative(path)))
	}
	return m.openInfo(newConfirm("Restore "+chat.SafeLine(c.Label)+"?", lines, "Yes, restore the files", "No",
		confirmRestore(c, false))), nil
}

// busy reports whether a reply, a prompt hook or a local tool call runs, which can still change files.
func (m model) busy() bool {
	return m.state.Turn != nil || m.hookPending || m.hasRunningCalls()
}

// confirmRestore returns the command of the Yes answer to a restore question. The restore starts in restoreConfirmed, which
// checks then that no reply runs.
func confirmRestore(c Checkpoint, force bool) tea.Cmd {
	return func() tea.Msg { return restoreMsg{checkpoint: c, force: force} }
}

// restoreConfirmed restores the files of c, unless a reply, a prompt hook or a local tool call runs, which could change the
// files again while they are restored.
func (m model) restoreConfirmed(msg restoreMsg) (tea.Model, tea.Cmd) {
	if m.busy() {
		return m, m.notice(transcript.NoticeError, "The files were not restored, because a reply is running. Wait for it to finish, or press esc to stop it, then use /rewind again.")
	}
	return m, m.restoreCheckpoint(msg.checkpoint, msg.force)
}

// restoreCheckpoint restores the files of c. Without force, files that changed after Nullify wrote them stop the
// restore, and the user is asked whether to replace them.
func (m model) restoreCheckpoint(c Checkpoint, force bool) tea.Cmd {
	store, parent := m.opts.Checkpoints, m.baseCtx()
	return m.rt.track(func() tea.Msg {
		ctx, cancel := context.WithTimeout(parent, 30*time.Second)
		defer cancel()
		paths, err := store.Restore(ctx, c.ID, force)
		return rewoundMsg{checkpoint: c, paths: paths, err: err}
	})
}

func (m model) rewound(msg rewoundMsg) (tea.Model, tea.Cmd) {
	var conflict *RestoreConflictError
	if errors.As(msg.err, &conflict) {
		lines := []string{"These files changed after Nullify wrote them. Restoring replaces your changes to them:"}
		for _, path := range conflict.Paths {
			lines = append(lines, "  "+chat.SafeLine(homeRelative(path)))
		}
		return m.showInfo(newConfirm("Replace your changes?", lines, "Yes, replace them and restore the files", "No",
			confirmRestore(msg.checkpoint, true))), nil
	}
	if msg.err != nil {
		return m, m.notice(transcript.NoticeError, "The files were not restored: "+chat.SafeLine(msg.err.Error()))
	}
	lines := []string{"Restored:"}
	for _, path := range msg.paths {
		lines = append(lines, "  "+chat.SafeLine(homeRelative(path)))
	}
	if len(msg.paths) == 0 {
		lines = []string{"No files needed a change."}
	}
	return m, m.println(strings.Join(lines, "\n"))
}

// runBtw asks a side question in a new chat, so it does not join this chat, and shows the answer in a panel.
func runBtw(m model, question string) (model, tea.Cmd) {
	if question == "" {
		m.setHint("Type /btw and your question.")
		return m, nil
	}
	if !m.opts.NewChats || m.opts.Reopen == nil || m.opts.API == nil {
		return m, m.println("Side questions are not supported by this Nullify server, because it cannot start a new chat.")
	}
	if isAgent(m.session) {
		return m, m.println("Side questions are not supported in an agent chat. Ask the agent in this chat, or type /model to choose a Nullify model.")
	}
	api, reopen, parent := m.opts.API, m.opts.Reopen, m.baseCtx()
	m.setHint("Asking your side question…")
	return m, m.rt.track(func() tea.Msg {
		ctx, cancel := context.WithTimeout(parent, btwTimeout)
		defer cancel()
		answer, err := askAside(ctx, api, reopen, question, m.opts.ModelID)
		return btwMsg{question: question, answer: answer, err: err}
	})
}

// errNoAnswer is the error of a side question that ended without an answer.
var errNoAnswer = errors.New("nullify did not answer")

// askAside sends question in a new chat and returns the answer.
func askAside(ctx context.Context, api ChatAPI, reopen func(context.Context, string) (ChatSession, error), question, modelID string) (string, error) {
	chatID, err := api.NewChat(ctx)
	if err != nil {
		return "", err
	}
	session, err := reopen(ctx, chatID)
	if err != nil {
		return "", err
	}
	defer session.Close()

	requestID := ulid.Make().String()
	if err := session.SendMessage(ctx, chat.Message{RequestID: requestID, Text: question, ModelID: modelID}); err != nil {
		return "", err
	}
	for {
		select {
		case <-ctx.Done():
			stop, cancel := context.WithTimeout(context.Background(), 2*time.Second)
			defer cancel()
			if err := session.CancelTurn(stop, requestID); err != nil {
				return "", fmt.Errorf("could not stop chat %s: %w", chatID, err)
			}
			return "", ctx.Err()
		case ev, ok := <-session.Events():
			if !ok {
				return "", errNoAnswer
			}
			switch ev := ev.(type) {
			case chat.Fatal:
				return "", ev.Err
			case chat.FrameEvent:
				if id := chat.RequestIDOf(ev.Frame); id == "" || id == requestID {
					switch f := ev.Frame.(type) {
					case chat.PendingActionFrame, chat.LocalToolCallFrame:
						return "", fmt.Errorf("action needs attention. Use /resume %s", chatID)
					case chat.AnswerCardsFrame:
						for _, card := range f.Cards {
							if card.Kind == "question" {
								return "", fmt.Errorf("question needs attention. Use /resume %s", chatID)
							}
						}
					}
				}
				end := chat.EndOfTurn(requestID, ev.Frame)
				switch {
				case !end.Ended:
				case end.Status == chat.StatusFinished && end.Message != "":
					return end.Message, nil
				case end.Message != "":
					return "", fmt.Errorf("%w: %s", errNoAnswer, end.Message)
				default:
					return "", errNoAnswer
				}
			}
		}
	}
}

func (m model) btwAnswered(msg btwMsg) (tea.Model, tea.Cmd) {
	if msg.err != nil {
		return m, m.notice(transcript.NoticeError, "Your side question got no answer: "+chat.SafeLine(msg.err.Error()))
	}
	answer := m.render.Render(transcript.AnswerItem{Markdown: msg.answer}, m.infoWidth()-4)
	lines := append(strings.Split(answer, "\n"), "", m.theme.Muted.Render("This side question is a separate chat. It does not join this chat."))
	return m.showInfo(newPager("By the way: "+chat.SafeLine(msg.question), lines)), nil
}

// runAddDir lets the local tools use one more folder, and adds it to @ completion.
func runAddDir(m model, args string) (model, tea.Cmd) {
	if m.opts.AddDir == nil || !m.localOn {
		return m, m.println("/add-dir needs local tools, which are off in this session: " + m.offText() + ".")
	}
	if args == "" {
		m.setHint("Type /add-dir and the path of a folder.")
		return m, nil
	}
	path := m.absPath(args)
	info, err := os.Stat(path)
	switch {
	case errors.Is(err, fs.ErrNotExist):
		return m, m.notice(transcript.NoticeError, "No folder "+chat.SafeLine(homeRelative(path))+".")
	case err != nil:
		return m, m.notice(transcript.NoticeError, "The folder was not added: "+chat.SafeLine(err.Error()))
	case !info.IsDir():
		return m, m.notice(transcript.NoticeError, chat.SafeLine(homeRelative(path))+" is not a folder.")
	}
	if err := m.opts.AddDir(path); err != nil {
		return m, m.notice(transcript.NoticeError, "The folder was not added: "+chat.SafeLine(err.Error()))
	}
	if !contains(m.roots, path) {
		m.roots = append(m.roots, path)
		m.files = nil
	}
	return m, m.println("Nullify can now work in " + chat.SafeLine(homeRelative(path)) + " in this session.")
}

func runDoctor(m model, _ string) (model, tea.Cmd) {
	if m.opts.Doctor == nil {
		return m, m.println("The checks of /doctor are not available in this session.")
	}
	doctor, parent := m.opts.Doctor, m.baseCtx()
	m.setHint("Checking…")
	return m, m.rt.track(func() tea.Msg {
		ctx, cancel := context.WithTimeout(parent, time.Minute)
		defer cancel()
		return doctorMsg{checks: doctor(ctx)}
	})
}

func (m model) doctorDone(msg doctorMsg) (tea.Model, tea.Cmd) {
	if len(msg.checks) == 0 {
		return m, m.notice(transcript.NoticeError, "No checks ran.")
	}
	width := 0
	for _, c := range msg.checks {
		width = max(width, len([]rune(chat.SafeLine(c.Name))))
	}
	lines := []string{"Checks:"}
	failed := 0
	for _, c := range msg.checks {
		mark := m.theme.Success.Render("✔ OK  ")
		if !c.OK {
			mark = m.theme.Error.Render("✘ FAIL")
			failed++
		}
		name := chat.SafeLine(c.Name)
		lines = append(lines, fmt.Sprintf("  %s  %s%s  %s", mark, name, strings.Repeat(" ", width-len([]rune(name))), chat.SafeLine(c.Detail)))
	}
	lines = append(lines, fmt.Sprintf("%d of %d checks passed.", len(msg.checks)-failed, len(msg.checks)))
	return m, m.println(strings.Join(lines, "\n"))
}

func runReconnect(m model, _ string) (model, tea.Cmd) {
	if m.conn != connDisconnected {
		m.setHint("The chat is not disconnected.")
		return m, nil
	}
	if m.opts.Reopen == nil {
		m.setHint("This session cannot connect again. Exit and start nullify again.")
		return m, nil
	}
	next, cmd := m.reconnect()
	return next.(model), cmd
}
