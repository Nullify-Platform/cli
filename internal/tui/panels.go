package tui

import (
	"context"
	"encoding/json"
	"fmt"
	"sort"
	"strconv"
	"strings"
	"time"

	tea "charm.land/bubbletea/v2"
	"github.com/charmbracelet/x/ansi"

	"github.com/nullify-platform/cli/internal/chat"
	"github.com/nullify-platform/cli/internal/localtools"
	"github.com/nullify-platform/cli/internal/tui/transcript"
)

// typingHeldHint is shown in a panel after it ignored a typed key.
const typingHeldHint = "Your typing was paused for this question. Stop for a moment, then press a number to answer."

// decideLaterHint is the hint shown when the user leaves a server action for later.
const decideLaterHint = "The action waits for you. Type /approvals to decide later."

// approvalTimedOut is the refusal that Nullify receives when nobody answers an approval in time.
const approvalTimedOut = "The approval timed out."

// asker shows approval panels for local tool calls. It runs on the goroutine of the call.
type asker struct {
	rt     *backgroundWork
	now    func() time.Time
	callID string
}

// Ask opens an approval panel and waits for the answer. It refuses the call five seconds before the server stops
// waiting, and it closes the panel when ctx ends.
func (a *asker) Ask(ctx context.Context, p localtools.Prompt) (localtools.Answer, error) {
	reply := make(chan localtools.Answer, 1)
	a.rt.post(askMsg{callID: a.callID, prompt: p, reply: reply})

	var timeout <-chan time.Time
	if deadline, ok := ctx.Deadline(); ok {
		timer := time.NewTimer(max(deadline.Sub(a.now())-5*time.Second, 0))
		defer timer.Stop()
		timeout = timer.C
	}

	select {
	case answer := <-reply:
		return answer, nil
	case <-timeout:
		a.rt.post(closeAskMsg{reply: reply})
		return localtools.Answer{Allow: false, Feedback: approvalTimedOut}, nil
	case <-ctx.Done():
		a.rt.post(closeAskMsg{reply: reply})
		return localtools.Answer{}, ctx.Err()
	}
}

// choicePanel is a boxed question with numbered options: folder trust and server approvals.
type choicePanel struct {
	title    string
	body     []string
	options  []string
	selected int
	top      int // the first line that shows when the panel scrolls
	safe     int // the option that answers without allowing anything, selected when the panel opens
	action   *chat.PendingActionFrame
}

// newTrustPanel returns the folder trust question. In a git repository, "Yes" is selected, so enter trusts the
// folder; elsewhere "No" is selected. Typing while the panel is open still selects "No", see panelKey.
func newTrustPanel(root string, repository bool) *choicePanel {
	selected := 1
	if repository {
		selected = 0
	}
	return &choicePanel{
		title: "Do you trust the files in this folder?",
		body: []string{
			chat.SafeLine(root),
			"",
			"Nullify can read files here. By default, it asks before editing files or running commands.",
			"Git commands use this repository’s settings. Only trust projects you know.",
		},
		options:  []string{"Yes, I trust this folder", "No, chat without local tools"},
		selected: selected,
		safe:     1,
	}
}

// The options of a server approval panel.
const (
	serverApprove = "Approve"
	serverDeny    = "Deny"
	serverLater   = "Decide later"
)

// newServerPanel returns the approval panel of a server action. "Decide later" is selected, so enter does not approve.
// An action that is too long to show in full has no "Approve".
func newServerPanel(action chat.PendingActionFrame) *choicePanel {
	body := []string{}
	if description := chat.SafeText(action.Description); description != "" {
		body = append(body, strings.Split(description, "\n")...)
	}
	keys := make([]string, 0, len(action.Params))
	for key := range action.Params {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	for _, key := range keys {
		value, _ := json.Marshal(action.Params[key])
		body = append(body, chat.SafeLine(key)+": "+chat.SafeLine(string(value)))
	}

	title := chat.SafeLine(action.DisplayName)
	if action.Severity != "" {
		title += " [" + chat.SafeLine(action.Severity) + " impact]"
	}
	options := []string{serverApprove, serverDeny, serverLater}
	if partial, _ := action.Params["partial"].(bool); partial {
		options = []string{serverDeny, serverLater}
	}
	later := len(options) - 1
	return &choicePanel{
		title:    title,
		body:     body,
		options:  options,
		selected: later,
		safe:     later,
		action:   &action,
	}
}

// choose returns the option picked by key, or -1. quiet is false while the user types, see model.keyQuiet; a key that
// answers is then ignored, so typing that was meant for the input cannot answer the panel. Only the arrow keys move
// the selection, and they stop at the first and the last option.
func (p *choicePanel) choose(key string, quiet bool) int {
	switch key {
	case "up":
		p.selected = max(p.selected-1, 0)
		return -1
	case "down":
		p.selected = min(p.selected+1, len(p.options)-1)
		return -1
	}
	if !quiet {
		return -1
	}
	if key == "enter" {
		return p.selected
	}
	if n, err := strconv.Atoi(key); err == nil && n >= 1 && n <= len(p.options) {
		return n - 1
	}
	return -1
}

// localApproval is the approval panel of one local tool call.
type localApproval struct {
	prompt   localtools.Prompt
	reply    chan localtools.Answer
	options  []approvalOption
	selected int
	top      int // the first line that shows when the panel scrolls
	amending bool
	amend    string
	head     panelHead
	// reviewing is set while the editor shows the change; cancelReview closes the editor diff.
	reviewing    bool
	cancelReview context.CancelFunc
}

type approvalOption struct {
	label  string
	answer localtools.Answer
	// review shows the change in the editor instead of answering.
	review bool
}

// The first two options of every local approval panel.
const (
	localYes = 0
	localNo  = 1
)

// newLocalApproval returns the approval panel of a local tool call. "Yes" and "No" come first, so their number keys
// are always 1 and 2, then the options that allow more than this call. "No" is selected, so enter does not approve,
// and the arrow keys move only between "Yes" and "No", so an arrow never selects an option that saves a rule or
// changes the mode.
func newLocalApproval(prompt localtools.Prompt, reply chan localtools.Answer, ide IDEBridge) *localApproval {
	options := []approvalOption{
		{label: "Yes", answer: localtools.Answer{Allow: true}},
		{label: "No", answer: localtools.Answer{Allow: false}},
	}
	for i := range prompt.Decision.Suggestions {
		suggestion := prompt.Decision.Suggestions[i]
		label := chat.SafeLine(suggestion.Label)
		if suggestion.RunsCode {
			label += " (runs code from this folder)"
		}
		options = append(options, approvalOption{label: label, answer: localtools.Answer{Allow: true, Suggestion: &suggestion}})
	}
	if c := prompt.Change; c != nil && ide != nil && ide.Connected() && ide.CanOpenDiff(max(len(c.Proposed), len(derefOr(c.Original)))) {
		options = append(options, approvalOption{label: "Review in editor", review: true})
	}
	return &localApproval{prompt: prompt, reply: reply, options: options, selected: localNo}
}

// derefOr returns *s, or "" for nil.
func derefOr(s *string) string {
	if s == nil {
		return ""
	}
	return *s
}

func (p *localApproval) answer(a localtools.Answer) {
	if p.cancelReview != nil {
		p.cancelReview()
	}
	select {
	case p.reply <- a:
	default:
	}
}

// localPanelKey handles a key on the approval panel of a local tool call. quiet is false while the user types, see
// model.keyQuiet; esc, enter and the option numbers then do nothing, so typing meant for the input cannot answer the
// panel. Scrolling and typing feedback always work. An arrow while the user types puts the selection back on "No",
// see model.panelKey.
func (m model) localPanelKey(k tea.KeyPressMsg, quiet bool) (tea.Model, tea.Cmd) {
	p := m.localPanel
	key := k.String()
	if m.scrollPanel(key, p.amending) {
		return m, nil
	}

	if p.amending {
		switch key {
		case "esc":
			p.amending, p.amend = false, ""
		case "enter":
			p.answer(localtools.Answer{Allow: false, Feedback: strings.TrimSpace(p.amend)})
			m.localPanel = nil
			m.openNextAskPanel()
		case "backspace":
			if p.amend != "" {
				runes := []rune(p.amend)
				p.amend = string(runes[:len(runes)-1])
			}
		default:
			p.amend += k.Text
		}
		return m, nil
	}

	switch key {
	case "esc":
		if quiet {
			p.answer(localtools.Answer{Allow: false})
			m.localPanel = nil
			m.openNextAskPanel()
		}
		return m, nil
	case "tab":
		p.amending = !m.approvalLayout().short
		return m, nil
	}

	if !m.approvalFits() {
		return m, nil
	}
	switch key {
	case "up":
		p.selected = localYes
		return m, nil
	case "down":
		p.selected = localNo
		return m, nil
	}
	if !quiet {
		return m, nil
	}
	choice := -1
	switch key {
	case "enter":
		choice = p.selected
	default:
		if n, err := strconv.Atoi(key); err == nil && n >= 1 && n <= len(p.options) {
			choice = n - 1
		}
	}
	switch {
	case choice < 0:
		return m, nil
	case p.options[choice].review && !p.reviewing:
		return m.reviewInEditor()
	case p.options[choice].review:
		return m, nil
	}
	p.answer(p.options[choice].answer)
	m.localPanel = nil
	m.openNextAskPanel()
	return m, nil
}

func (m model) trustKey(key string, quiet bool) (tea.Model, tea.Cmd) {
	if key == "esc" {
		m.quitting = true
		return m, tea.Quit
	}
	if !m.trustFits() {
		return m, nil
	}
	choice := m.trust.choose(key, quiet)
	if choice < 0 {
		return m, nil
	}
	m.trust = nil
	if m.opts.Connect != nil {
		m.trustChoice = choice
		return m, nil
	}
	return m.finishTrust(choice)
}

func (m model) finishTrust(choice int) (tea.Model, tea.Cmd) {
	m.trust = nil
	if choice == 0 {
		if err := m.opts.Local.Trust(); err != nil {
			m.offReason = "could not save your trust in this folder: " + err.Error()
		} else {
			m.localOn = true
		}
	} else {
		m.offReason = "you chose not to trust this folder"
	}
	return m.start()
}

func (m model) serverPanelKey(key string, quiet bool) (tea.Model, tea.Cmd) {
	p := m.serverPanel
	if m.scrollPanel(key, false) {
		return m, nil
	}
	if !m.approvalFits() && key != "esc" {
		return m, nil
	}
	if key == "esc" {
		key = strconv.Itoa(p.safe + 1)
	}
	choice := p.choose(key, quiet)
	if choice < 0 {
		return m, nil
	}
	m.serverPanel = nil
	m.openNextServerPanel()

	session, actionID, parent := m.session, p.action.ActionID, m.baseCtx()
	switch p.options[choice] {
	case serverApprove:
		return m, func() tea.Msg {
			ctx, cancel := context.WithTimeout(parent, actionTimeout)
			defer cancel()
			return actionDoneMsg{label: "Could not approve", err: session.Approve(ctx, actionID)}
		}
	case serverDeny:
		return m, func() tea.Msg {
			ctx, cancel := context.WithTimeout(parent, actionTimeout)
			defer cancel()
			return actionDoneMsg{label: "Could not deny", err: session.Deny(ctx, actionID)}
		}
	default:
		if m.state.Agent {
			m.deferred = append(m.deferred, *p.action)
		}
		m.setHint(decideLaterHint)
		return m, nil
	}
}

func (m *model) openNextServerPanel() {
	if m.serverPanel != nil || len(m.serverQueue) == 0 {
		return
	}
	m.serverPanel = newServerPanel(m.serverQueue[0])
	m.lastKey, m.typingHeld = m.now(), false
	m.serverQueue = m.serverQueue[1:]
}

// callLabel names a local tool call that ran without an approval panel, for example Read(main.go).
func callLabel(call chat.LocalToolCallFrame) string {
	var input map[string]any
	_ = json.Unmarshal(call.Input, &input)
	arg := func(keys ...string) string {
		for _, key := range keys {
			if value, ok := input[key].(string); ok && value != "" {
				return chat.SafeLine(value)
			}
		}
		return ""
	}

	switch call.ToolName {
	case "read":
		return "Read(" + arg("path", "file_path") + ")"
	case "write":
		return "Write(" + arg("path", "file_path") + ")"
	case "edit":
		return "Update(" + arg("path", "file_path") + ")"
	case "glob":
		return "Search(" + arg("pattern") + ")"
	case "grep":
		return "Search(" + arg("pattern") + ")"
	case "shell":
		return "Bash(" + ansi.Truncate(arg("command"), 60, "…") + ")"
	default:
		return chat.SafeLine(call.ToolName)
	}
}

// callDetail returns the lines shown under a finished local tool call: the diff of an approved edit, or the last
// lines of command output.
func callDetail(call chat.LocalToolCallFrame, preview localtools.Preview, result localtools.Result) []transcript.DetailLine {
	if preview.Diff != nil && result.Outcome == localtools.OutcomeOK {
		return diffLines(preview.Diff)
	}
	if call.ToolName != "shell" || result.Outcome != localtools.OutcomeOK {
		return nil
	}

	lines := strings.Split(strings.TrimRight(chat.SafeText(result.Output), "\n"), "\n")
	if len(lines) > 5 {
		lines = lines[len(lines)-5:]
	}
	detail := make([]transcript.DetailLine, 0, len(lines))
	for _, line := range lines {
		detail = append(detail, transcript.DetailLine{Text: line})
	}
	return detail
}

// diffLines returns the lines of a diff. When the diff was cut, the last line says how many lines are not shown.
func diffLines(d *localtools.Diff) []transcript.DetailLine {
	var lines []transcript.DetailLine
	for _, hunk := range d.Hunks {
		from, to := hunk.FromLine, hunk.ToLine
		for _, line := range hunk.Lines {
			switch line.Kind {
			case localtools.DiffAdd:
				lines = append(lines, transcript.DetailLine{Kind: transcript.DetailAdd, Line: to, Text: line.Text})
				to++
			case localtools.DiffDel:
				lines = append(lines, transcript.DetailLine{Kind: transcript.DetailDel, Line: from, Text: line.Text})
				from++
			default:
				lines = append(lines, transcript.DetailLine{Kind: transcript.DetailContext, Line: to, Text: line.Text})
				from++
				to++
			}
		}
	}
	if d.Omitted > 0 {
		lines = append(lines, transcript.DetailLine{Text: fmt.Sprintf("[Not shown: %d more %s of this change]", d.Omitted, plural(d.Omitted, "line"))})
	}
	return lines
}
