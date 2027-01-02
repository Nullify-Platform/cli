package tui

import (
	"bufio"
	"context"
	"errors"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	tea "charm.land/bubbletea/v2"

	"github.com/nullify-platform/cli/internal/auth"
	"github.com/nullify-platform/cli/internal/chat"
	"github.com/nullify-platform/cli/internal/tui/transcript"
)

const (
	maxCompletions = 8
	maxWalkFiles   = 10000
)

type filesMsg struct{ files []string }

func assistantShortcut(k tea.KeyPressMsg) bool {
	if k.Code != tea.KeySpace {
		return false
	}
	switch k.Mod &^ (tea.ModCapsLock | tea.ModNumLock | tea.ModScrollLock) {
	case tea.ModCtrl, tea.ModCtrl | tea.ModShift, tea.ModSuper | tea.ModShift, tea.ModMeta | tea.ModShift:
		return true
	}
	return false
}

func (m model) handleKey(k tea.KeyPressMsg) (tea.Model, tea.Cmd) {
	key := k.String()
	quiet := m.keyQuiet(k)
	if k.IsRepeat {
		switch key {
		case "f5", "f6", "f7", "f8", "alt+v":
			return m, nil
		case "alt+f":
			if !m.assistantVisible() || m.drawer.input.Length() == 0 {
				return m, nil
			}
		}
	}
	if key == "f8" && m.voiceConsentPending() {
		return m.startVoice()
	}
	if (key == "alt+v" || key == "f7") && (m.voice.cancel != nil || m.assistantAllowed()) {
		return m.toggleVoice()
	}
	if assistantShortcut(k) && m.assistantAllowed() {
		if m.assistant != nil && m.assistant.confirm != nil {
			return m, nil
		}
		if k.IsRepeat {
			if !m.voice.holdEligible || m.voice.cancel != nil || m.assistant != nil || !m.voice.armedUntil.IsZero() {
				return m, nil
			}
			m.voice.holdEligible = false
			return m.toggleVoice()
		}
		m.cancelVoiceConsent()
		var cmd tea.Cmd
		if !m.assistantVisible() {
			m, cmd = m.openAssistant()
		} else if k.Mod&tea.ModShift != 0 {
			m.closeAssistant()
		}
		m.voice.holdEligible = m.voice.cancel == nil && m.assistant == nil
		return m, cmd
	}
	m.cancelVoiceConsent()
	if m.assistantVisible() {
		return m.assistantKey(k, quiet)
	}
	if key == "f6" && m.assistantAllowed() {
		return m.openAssistant()
	}
	if k.Text == "" {
		m.edit.typing = false
	}
	if key == "esc" && m.hasSelection() {
		m.pointer = pointerState{}
		m.input.ClearSelection()
		return m, nil
	}
	if key == "f2" && (m.canPoint() || m.canPointList()) {
		m.nativeSelection = !m.nativeSelection
		m.input.ClearSelection()
		m.pointer = pointerState{}
		return m, nil
	}
	if key == "ctrl+c" && m.hasSelection() {
		return m.copySelection(), nil
	}
	m.pointer = pointerState{}
	if key == "ctrl+c" {
		return m.ctrlC()
	}

	switch {
	case m.trust != nil || m.localPanel != nil || m.serverPanel != nil:
		return m.panelKey(k, quiet)
	case m.info != nil:
		return m.infoKey(k, quiet)
	case m.search != nil:
		return m.searchKey(k)
	case m.overlay == overlayPicker:
		if k.Text != "" {
			m.picker.touched = true
			m.picker.filter(m.picker.query + k.Text)
			return m, nil
		}
		return m.pickerKey(key)
	case m.overlay == overlayHelp:
		return m.helpKey(key)
	}

	if len(m.completions) > 0 {
		switch key {
		case "up", "down", "pgup", "pgdown":
			return m.moveChoice(key), nil
		}
	}
	switch key {
	case "f3":
		if m.home.open {
			m.home.open = false
			return m, nil
		}
		return runHome(m, "")
	case "f4":
		if _, ok := m.findCommand("resume"); !ok {
			m.setHint("Saved sessions unavailable on this backend")
			return m, nil
		}
		if m.input.Value() != "" {
			m.setHint("Clear the draft before switching sessions")
			return m, nil
		}
		return runResume(m, "")
	case "f5", "alt+f":
		return m.toggleFleet()
	case "esc":
		if m.assistant != nil && m.assistant.dictating {
			m.assistant.cancel()
			m.assistant = nil
			m.setHint("Dictation cancelled.")
			return m, nil
		}
		if m.home.open && m.input.Value() == "" {
			m.home.open = false
			return m, nil
		}
		return m.esc()
	case "alt+esc":
		return m.doubleEsc()
	case "enter":
		return m.enter()
	case "tab":
		m.complete()
		return m, nil
	case "shift+tab":
		return m.cycleMode()
	case "ctrl+d":
		if m.input.Value() == "" {
			m.quitting = true
			return m, tea.Quit
		}
	case "ctrl+o":
		m.render.Verbose = !m.render.Verbose
		m.scrollback.resizeViewport(m.render, m.mainWidth(), m.height)
		m.setHint("Showing short details.")
		if m.render.Verbose {
			m.setHint("Showing full details.")
		}
		return m, nil
	case "pgup":
		return m.scroll(max(m.height-7, 1)), nil
	case "pgdown":
		return m.scroll(-max(m.height-7, 1)), nil
	case "end":
		if m.scrollback.offset > 0 {
			m.scrollback.offset = 0
			return m, nil
		}
	case "ctrl+l":
		return m, tea.ClearScreen
	case "ctrl+r":
		return m.startSearch(), nil
	case "ctrl+g":
		return m.editPrompt()
	case "ctrl+t":
		return m.toggleChecklist(), nil
	case "ctrl+b":
		if next, ok := m.background(); ok {
			return next, nil
		}
	case "ctrl+y":
		next := m.yank()
		return next, next.refreshCompletions()
	case "ctrl+_":
		next := m.undoEdit()
		return next, next.refreshCompletions()
	case "?":
		if m.input.Value() == "" && m.overlay == overlayShortcuts {
			m.overlay = overlayNone
			return m, nil
		}
		if m.input.Value() == "" {
			m.overlay = overlayShortcuts
			return m, nil
		}
	case "up", "down":
		if key == "up" && m.input.Value() == "" && len(m.queue) > 0 {
			return m.editQueued(), nil
		}
		if len(m.history) > 0 && (m.input.Value() == "" || m.historyPos < len(m.history)) {
			return m.browseHistory(key), nil
		}
	}

	if m.overlay == overlayShortcuts {
		m.overlay = overlayNone
	}
	before := m.snapshot()
	var cmd tea.Cmd
	m.input, cmd = m.input.Update(k)
	m.edited(before, k)
	if m.input.Value() != before.value {
		m.historyPos = len(m.history)
		m.hint = ""
	}
	return m, tea.Batch(cmd, m.refreshCompletions())
}

// keyQuiet reports whether keyGuard passed since the last typed key (text, enter, backspace or an up or down arrow)
// and since the open panel appeared, and records k when it is a typed key. A panel answers only a quiet key, so a
// user who still types into the input cannot answer it. The arrows count as typing because they also browse the
// input history. After the open panel ignored a typed key, the wait is heldKeyGuard.
func (m *model) keyQuiet(k tea.KeyPressMsg) bool {
	now := m.now()
	guard := keyGuard
	if m.typingHeld {
		guard = heldKeyGuard
	}
	quiet := now.Sub(m.lastKey) >= guard
	if k.Text != "" || k.Code == tea.KeyEnter || k.Code == tea.KeyBackspace || isArrow(k) {
		m.lastKey = now
	}
	return quiet
}

// isArrow reports whether k is the up or the down arrow.
func isArrow(k tea.KeyPressMsg) bool {
	key := k.String()
	return key == "up" || key == "down"
}

// panelKey sends k to the open panel. When the panel stays open and k is typed text that did not go into the feedback
// box, or an arrow that came while the user typed and did not scroll, the panel ignored it: typingHeld is set and the
// selection goes back to the option that allows nothing. So an arrow meant for the input history cannot move the
// selection to an option that allows the call.
func (m model) panelKey(k tea.KeyPressMsg, quiet bool) (tea.Model, tea.Cmd) {
	key := k.String()
	trust, local, server := m.trust, m.localPanel, m.serverPanel
	amending := local != nil && local.amending
	top := m.scrollTop()

	var next tea.Model
	var cmd tea.Cmd
	switch {
	case trust != nil:
		next, cmd = m.trustKey(key, quiet)
	case local != nil:
		next, cmd = m.localPanelKey(k, quiet)
	default:
		next, cmd = m.serverPanelKey(key, quiet)
	}

	nm, ok := next.(model)
	stillOpen := ok && nm.trust == trust && nm.localPanel == local && nm.serverPanel == server
	typedArrow := isArrow(k) && !quiet && nm.scrollTop() == top
	if stillOpen && !amending && (k.Text != "" || typedArrow) {
		nm.typingHeld = true
		nm.selectSafe()
		return nm, cmd
	}
	return next, cmd
}

// scrollTop returns the first line that shows of the open approval panel, or -1 when no approval panel is open.
func (m model) scrollTop() int {
	if !m.approvalOpen() {
		return -1
	}
	return *m.panelTop()
}

// selectSafe selects the option of the open panel that allows nothing.
func (m *model) selectSafe() {
	switch {
	case m.trust != nil:
		m.trust.selected = m.trust.safe
	case m.localPanel != nil:
		m.localPanel.selected = localNo
	case m.serverPanel != nil:
		m.serverPanel.selected = m.serverPanel.safe
	}
}

func (m model) ctrlC() (tea.Model, tea.Cmd) {
	if m.input.Value() != "" && m.trust == nil && m.localPanel == nil && m.serverPanel == nil && m.info == nil && m.search == nil {
		return m.clearOrRewind()
	}
	if !m.lastCtrlC.IsZero() && m.now().Sub(m.lastCtrlC) < exitArmWindow {
		m.quitting = true
		return m, tea.Quit
	}
	m.lastCtrlC = m.now()

	next, cmd := m.escape()
	nm := next.(model)
	nm.setHint("Press ctrl+c again to exit.")
	return nm, cmd
}

// escape does what esc does in the current state, without the double-esc clear.
func (m model) escape() (tea.Model, tea.Cmd) {
	switch {
	case m.trust != nil:
		return m, nil
	case m.localPanel != nil:
		m.localPanel.answer(m.localPanel.options[localNo].answer)
		m.localPanel = nil
		m.openNextAskPanel()
		return m, nil
	case m.serverPanel != nil:
		return m.serverPanelKey(strconv.Itoa(m.serverPanel.safe+1), true)
	case m.info != nil:
		return m.closeInfo(), nil
	case m.search != nil:
		m.search = nil
		return m, nil
	case m.overlay != overlayNone || len(m.completions) > 0:
		m = m.closePicker()
		m.completions = nil
		return m, nil
	case m.state.Turn != nil:
		next, cmd := m.reduce(transcript.Interrupt{At: m.now()})
		return next.(model).restoreQueue(), cmd
	case m.userRun != nil:
		m.userRun.cancel()
		return m, nil
	}
	return m, nil
}

// esc stops what runs or closes what is open. A second esc soon after clears the input, also while a reply runs. On an
// empty input with nothing running, a second esc opens /rewind.
func (m model) esc() (tea.Model, tea.Cmd) {
	double := !m.lastEsc.IsZero() && m.now().Sub(m.lastEsc) < doubleEscWindow
	if double && (m.input.Value() != "" || m.idle()) {
		m.lastEsc = time.Time{}
		return m.clearOrRewind()
	}
	m.lastEsc = m.now()
	if m.overlay != overlayNone || len(m.completions) > 0 || m.state.Turn != nil || m.userRun != nil {
		return m.escape()
	}
	if m.input.Value() != "" {
		m.setHint("Press esc again to clear the input.")
	}
	return m, nil
}

// doubleEsc handles two presses of esc that the terminal sent together, which arrive as alt+esc: the first stops what
// runs or closes what is open, and the second clears the input or opens /rewind.
func (m model) doubleEsc() (tea.Model, tea.Cmd) {
	m.lastEsc = time.Time{}
	if m.input.Value() == "" && !m.idle() {
		return m.escape()
	}
	var cmd tea.Cmd
	if !m.idle() {
		next, stop := m.escape()
		m, cmd = next.(model), stop
	}
	next, clear := m.clearOrRewind()
	return next, tea.Batch(cmd, clear)
}

// idle reports whether nothing runs and nothing is open over the input.
func (m model) idle() bool {
	return m.overlay == overlayNone && len(m.completions) == 0 && m.state.Turn == nil && m.userRun == nil
}

// clearOrRewind clears the input, or opens /rewind when the input is empty.
func (m model) clearOrRewind() (tea.Model, tea.Cmd) {
	if m.input.Value() == "" {
		if _, ok := m.findCommand("rewind"); !ok {
			return m, nil
		}
		return runRewind(m, "")
	}
	m.pushUndo(m.snapshot())
	m.input.Reset()
	m.completions = nil
	m.hint = ""
	return m, nil
}

func (m model) enter() (tea.Model, tea.Cmd) {
	value := m.input.Value()
	if len(m.completions) > 0 {
		choice := m.completions[m.choice]
		if m.unnamedChoice() {
			hint := "Unknown command " + strings.TrimSpace(value) + ". Did you mean " + strings.Join(m.completions[:min(3, len(m.completions))], " or ") + "?"
			m.completions = nil
			m.setHint(hint)
			return m, nil
		}
		exact := strings.HasPrefix(choice, "/") && choice == value && m.input.Column() == utf8.RuneCountInString(value)
		if m.choice != 0 || !exact {
			run := m.enterRuns()
			m.complete()
			if !run {
				return m, nil
			}
			value = choice
		}
	}
	if strings.HasSuffix(value, `\`) {
		m.input.SetValue(strings.TrimSuffix(value, `\`) + "\n")
		return m, nil
	}
	if m.opts.Connect == nil && strings.HasPrefix(value, "/") && !strings.Contains(value, "\n") && !m.isCommand(value) {
		m.setHint(m.unknownCommand(strings.Fields(value)[0]))
		return m, nil
	}
	if len(value) > chat.MaxMessageBytes {
		m.setHint("Message exceeds 64 KiB. Shorten it before sending.")
		return m, nil
	}
	m.hint = ""
	m.historyPos = len(m.history)
	m.edit.undo = nil
	m.input.Reset()
	m.completions = nil
	m.overlay = overlayNone
	if m.opts.Connect != nil {
		if strings.TrimSpace(value) != "" {
			m.queue = append(m.queue, queuedPrompt{display: value, text: value})
		}
		return m, nil
	}
	next, cmd := m.submit(value)
	return next, cmd
}

func (m model) cycleMode() (tea.Model, tea.Cmd) {
	if !m.localOn || m.opts.Local.Engine == nil {
		m.setHint("Modes need local tools, which are off: " + m.offText())
		return m, nil
	}
	m.opts.Local.Engine.SetMode(m.opts.Local.Engine.NextMode())
	return m, nil
}

func (m model) browseHistory(key string) model {
	switch key {
	case "up":
		m.historyPos = max(m.historyPos-1, 0)
	default:
		m.historyPos = min(m.historyPos+1, len(m.history))
	}
	if m.historyPos == len(m.history) {
		m.input.Reset()
		return m
	}
	m.completions = nil
	m.input.SetValue(m.history[m.historyPos])
	m.input.CursorEnd()
	return m
}

func (m model) reconnect() (tea.Model, tea.Cmd) {
	if m.conn != connDisconnected || m.opts.Reopen == nil {
		return m, nil
	}
	next, cmd := m.reopen(m.chatID, false, false)
	if next.reopening {
		next.conn = connReconnecting
	}
	return next, cmd
}

func (s inputSnapshot) completionWord() (prefix, word, suffix string) {
	left, right := s.splitAtCursor()
	inWord := func(r rune) bool { return !unicode.IsSpace(r) }
	prefix = strings.TrimRightFunc(left, inWord)
	if prefix == left {
		return left, "", right
	}
	suffix = strings.TrimLeftFunc(right, inWord)
	return prefix, s.value[len(prefix) : len(s.value)-len(suffix)], suffix
}

func (m *model) refreshCompletions() tea.Cmd {
	m.choice = 0
	m.completions = nil
	if m.input.HasSelection() || m.pointer.input {
		return nil
	}

	draft := m.snapshot()
	if !strings.HasPrefix(draft.value, "/") && !strings.Contains(draft.value, "@") {
		return nil
	}
	prefix, word, _ := draft.completionWord()
	if prefix == "" && strings.HasPrefix(word, "/") && !strings.Contains(draft.value, "\n") {
		word = strings.ToLower(word)
		if _, ok := m.findCommand(strings.TrimPrefix(word, "/")); ok {
			m.completions = append(m.completions, word)
		}
		for _, c := range m.cmds {
			name := "/" + c.name
			if name != word && strings.HasPrefix(name, word) {
				m.completions = append(m.completions, name)
			}
			if len(word) > 1 {
				for _, alias := range c.aliases {
					if "/"+alias != word && strings.HasPrefix("/"+alias, word) {
						m.completions = append(m.completions, "/"+alias)
					}
				}
			}
		}
		if len(m.completions) == 0 && len(word) >= 4 {
			for _, c := range m.cmds {
				if m.matchesHelp(c, word[1:]) {
					m.completions = append(m.completions, "/"+c.name)
				}
			}
		}
		m.orderCompletionsByMode(word)
		return nil
	}

	query, ok := strings.CutPrefix(word, "@")
	if !ok {
		return nil
	}
	if m.files == nil {
		m.files = []string{}
		if !m.filesLoading {
			m.filesLoading = true
			return m.loadFilesAsync()
		}
		return nil
	}
	query = strings.ToLower(query)
	for _, f := range m.files {
		if strings.Contains(strings.ToLower(f), query) {
			m.completions = append(m.completions, "@"+f)
		}
	}
	return nil
}

var (
	devCompletionPriority = map[string]int{
		"home": 1, "help": 2, "clear": 3,
		"review": 4, "diff": 5, "rewind": 6, "reviews": 7, "tickets": 8,
		"agent": 9, "workflow": 10, "agents": 11, "tasks": 12, "init": 13,
		"firewall": 14, "sandbox": 15, "daemon": 16, "mode": 17, "model": 18,
		"add-dir": 19, "ide": 20, "memory": 21, "status": 22,
	}
	secCompletionPriority = map[string]int{
		"home": 1, "help": 2, "clear": 3,
		"inbox": 4, "findings": 5, "campaigns": 6, "posture": 7, "pentest": 8,
		"approvals": 9, "network": 10, "security-review": 11, "firewall": 12, "overrides": 13,
		"agents": 14, "agent": 15, "workflow": 16, "mode": 17, "search": 18,
		"status": 19, "review": 20,
	}
	workforceCompletionPriority = map[string]int{
		"home": 1, "help": 2, "clear": 3,
		"inbox": 4, "search": 5, "rules": 6, "status": 7,
		"resume": 8, "mode": 9, "model": 10, "usage": 11,
	}
)

func (m *model) orderCompletionsByMode(typed string) {
	if len(m.completions) <= 1 || m.personaMode == "" {
		return
	}
	var priority map[string]int
	switch m.personaMode {
	case auth.ModeDev:
		priority = devCompletionPriority
	case auth.ModeSec:
		priority = secCompletionPriority
	case auth.ModeWorkforce:
		priority = workforceCompletionPriority
	default:
		return
	}
	start := 0
	if m.completions[0] == typed {
		start = 1
	}
	rest := m.completions[start:]
	sort.SliceStable(rest, func(i, j int) bool {
		pi, oki := priority[strings.TrimPrefix(rest[i], "/")]
		pj, okj := priority[strings.TrimPrefix(rest[j], "/")]
		if oki && okj {
			return pi < pj
		}
		return oki && !okj
	})
}

// unnamedChoice reports that the user typed no name of a command, and that the highlighted one only matches by its
// description. Enter must not run or fill a command that the user did not choose.
func (m model) unnamedChoice() bool {
	choice := m.completions[m.choice]
	_, word, _ := m.snapshot().completionWord()
	return m.choice == 0 && strings.HasPrefix(choice, "/") && !strings.HasPrefix(choice, strings.ToLower(word))
}

// enterRuns reports that Enter runs the highlighted command: the typed text starts its name and no other name, the
// command needs no argument, and it only shows something. Otherwise Enter fills the name, so that a short prefix or an
// arrow key never runs a command that acts, such as /exit, by mistake.
func (m model) enterRuns() bool {
	choice := m.completions[m.choice]
	_, word, _ := m.snapshot().completionWord()
	c, ok := m.findCommand(strings.TrimPrefix(choice, "/"))
	return ok && len(m.completions) == 1 && strings.TrimSpace(m.input.Value()) == word && !m.unnamedChoice() &&
		!strings.HasPrefix(c.usage, "/"+c.name+" <") && !c.acts
}

func (m *model) complete() {
	if len(m.completions) == 0 {
		return
	}
	draft := m.snapshot()
	prefix, _, suffix := draft.completionWord()
	before := prefix + m.completions[m.choice]
	if suffix == "" || strings.HasPrefix(suffix, " ") {
		before += " "
		suffix = strings.TrimPrefix(suffix, " ")
	}

	m.pushUndo(draft)
	m.setDraft(before, suffix)
	m.completions = nil
}

var skippedIndexDirs = map[string]bool{
	".git":         true,
	"node_modules": true,
	"vendor":       true,
	"target":       true,
	"dist":         true,
	".venv":        true,
	".next":        true,
	"build":        true,
	"__pycache__":  true,
}

type gitignoreRule struct {
	base     string // slash-separated dir relative to root, "" for root
	pattern  string
	negate   bool
	dirOnly  bool
	hasSlash bool
}

func loadGitignoreRules(root, dir string) []gitignoreRule {
	f, err := os.Open(filepath.Join(dir, ".gitignore"))
	if err != nil {
		return nil
	}
	defer func() { _ = f.Close() }()

	relBase, err := filepath.Rel(root, dir)
	if err != nil || relBase == "." {
		relBase = ""
	} else {
		relBase = filepath.ToSlash(relBase)
	}

	var rules []gitignoreRule
	scanner := bufio.NewScanner(f)
	for scanner.Scan() {
		line := strings.TrimRight(scanner.Text(), "\r")
		trimmed := strings.TrimSpace(line)
		if trimmed == "" || strings.HasPrefix(trimmed, "#") {
			continue
		}
		negate := false
		if strings.HasPrefix(line, "!") {
			negate = true
			line = line[1:]
		}
		dirOnly := strings.HasSuffix(line, "/")
		if dirOnly {
			line = strings.TrimSuffix(line, "/")
		}
		anchored := strings.HasPrefix(line, "/")
		if anchored {
			line = strings.TrimPrefix(line, "/")
		}
		if line == "" {
			continue
		}
		rules = append(rules, gitignoreRule{
			base:     relBase,
			pattern:  line,
			negate:   negate,
			dirOnly:  dirOnly,
			hasSlash: anchored || strings.Contains(line, "/"),
		})
	}
	return rules
}

func matchGitignore(rules []gitignoreRule, relSlash string, isDir bool) bool {
	ignored := false
	for _, r := range rules {
		if r.dirOnly && !isDir {
			continue
		}
		rel := relSlash
		if r.base != "" {
			prefix := r.base + "/"
			if !strings.HasPrefix(relSlash, prefix) {
				continue
			}
			rel = strings.TrimPrefix(relSlash, prefix)
		}
		if gitignorePatternMatch(r.pattern, rel, r.hasSlash) {
			ignored = !r.negate
		}
	}
	return ignored
}

func gitignorePatternMatch(pattern, rel string, hasSlash bool) bool {
	if !hasSlash {
		base := path.Base(rel)
		if ok, _ := path.Match(pattern, base); ok {
			return true
		}
		return false
	}
	if strings.Contains(pattern, "**") {
		return matchDoubleStar(pattern, rel)
	}
	ok, _ := path.Match(pattern, rel)
	return ok
}

func matchDoubleStar(pattern, rel string) bool {
	parts := strings.Split(pattern, "**")
	if len(parts) == 2 {
		prefix := strings.TrimSuffix(parts[0], "/")
		suffix := strings.TrimPrefix(parts[1], "/")
		if prefix != "" && !strings.HasPrefix(rel, prefix+"/") && rel != prefix {
			return false
		}
		rest := rel
		if prefix != "" {
			rest = strings.TrimPrefix(strings.TrimPrefix(rel, prefix), "/")
		}
		if suffix == "" {
			return true
		}
		if ok, _ := path.Match(suffix, rest); ok {
			return true
		}
		if ok, _ := path.Match(suffix, path.Base(rest)); ok {
			return true
		}
		for i := 0; i < len(rest); i++ {
			if rest[i] == '/' {
				if ok, _ := path.Match(suffix, rest[i+1:]); ok {
					return true
				}
			}
		}
		return false
	}
	ok, _ := path.Match(strings.ReplaceAll(pattern, "**", "*"), rel)
	return ok
}

func (m model) loadFilesAsync() tea.Cmd {
	roots := append([]string(nil), m.roots...)
	cwd := m.opts.Cwd
	parent := m.baseCtx()
	return m.rt.track(func() tea.Msg {
		return walkFiles(parent, roots, cwd)
	})
}

// loadFiles lists the files under roots for @ completion with a plain walk, so no git command runs before the user
// trusts the folder. Paths are relative to cwd. It skips common build/vendor directories, respects .gitignore rules,
// and stops after 10,000 files.
func loadFiles(roots []string, cwd string) tea.Cmd {
	return func() tea.Msg {
		return walkFiles(context.Background(), roots, cwd)
	}
}

func walkFiles(ctx context.Context, roots []string, cwd string) tea.Msg {
	files := []string{}
	for _, root := range roots {
		if ctx.Err() != nil {
			break
		}
		rulesByDepth := map[string][]gitignoreRule{}
		rootRules := loadGitignoreRules(root, root)
		rulesByDepth[root] = rootRules

		_ = filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
			if ctx.Err() != nil {
				return fs.SkipAll
			}
			if err != nil {
				return nil
			}
			if p == root {
				return nil
			}
			if d.IsDir() && skippedIndexDirs[d.Name()] {
				return filepath.SkipDir
			}
			relRoot, relErr := filepath.Rel(root, p)
			if relErr == nil {
				relSlash := filepath.ToSlash(relRoot)
				parentRules := rulesForDir(root, filepath.Dir(p), rulesByDepth)
				if matchGitignore(parentRules, relSlash, d.IsDir()) {
					if d.IsDir() {
						return filepath.SkipDir
					}
					return nil
				}
			}
			if d.IsDir() {
				if nested := loadGitignoreRules(root, p); len(nested) > 0 {
					parentRules := rulesForDir(root, filepath.Dir(p), rulesByDepth)
					combined := make([]gitignoreRule, 0, len(parentRules)+len(nested))
					combined = append(combined, parentRules...)
					combined = append(combined, nested...)
					rulesByDepth[p] = combined
				}
				return nil
			}
			rel, err := filepath.Rel(cwd, p)
			if err != nil {
				return nil
			}
			if !utf8.ValidString(rel) || strings.ContainsAny(rel, "\n\t") || strings.IndexFunc(rel, chat.IsUnsafeRune) >= 0 {
				return nil
			}
			files = append(files, filepath.ToSlash(rel))
			if len(files) >= maxWalkFiles {
				return fs.SkipAll
			}
			return nil
		})
	}
	sort.Strings(files)
	return filesMsg{files: files}
}

func rulesForDir(root, dir string, cache map[string][]gitignoreRule) []gitignoreRule {
	cur := dir
	for {
		if rules, ok := cache[cur]; ok {
			return rules
		}
		if cur == root || cur == filepath.Dir(cur) {
			return cache[root]
		}
		cur = filepath.Dir(cur)
	}
}

func homeRelative(path string) string {
	home, err := os.UserHomeDir()
	if err != nil || home == "" {
		return path
	}
	if rel, ok := strings.CutPrefix(path, home); ok && (rel == "" || strings.HasPrefix(rel, string(filepath.Separator))) {
		return "~" + filepath.ToSlash(rel)
	}
	return path
}

// reopen opens chatID in place of the current session. Only one reopen runs at a time, so a second /clear or /resume
// cannot open a session that nothing closes.
func (m model) reopen(chatID string, withHistory, clear bool) (model, tea.Cmd) {
	if m.reopening {
		m.setHint(reopeningHint)
		return m, nil
	}
	m.reopening = true
	reopen, api, old, parent := m.opts.Reopen, m.opts.API, m.session, m.baseCtx()
	return m, func() tea.Msg {
		if reopen == nil {
			return reopenedMsg{err: errors.New("reopening chats is unavailable on this backend")}
		}
		ctx, cancel := context.WithTimeout(parent, 30*time.Second)
		defer cancel()

		session, err := reopen(ctx, chatID)
		if err != nil {
			return reopenedMsg{err: err}
		}
		if old != nil {
			old.Close()
		}
		var history []chat.HistoryMessage
		if withHistory && api != nil {
			history, err = api.History(ctx, chatID, 20)
		}
		return reopenedMsg{session: session, history: history, err: err, clear: clear, resumed: withHistory, release: context.AfterFunc(parent, session.Close)}
	}
}
