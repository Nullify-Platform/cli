package tui

import (
	"context"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	tea "charm.land/bubbletea/v2"

	"github.com/nullify-platform/cli/internal/chat"
	"github.com/nullify-platform/cli/internal/tui/transcript"
)

const (
	maxCompletions = 8
	maxWalkFiles   = 10000
)

type filesMsg struct{ files []string }

func (m model) handleKey(k tea.KeyPressMsg) (tea.Model, tea.Cmd) {
	key := k.String()
	quiet := m.keyQuiet(k)
	if key == "esc" && m.pointer.text != "" && m.canPoint() {
		m.pointer = pointerState{}
		m.hint = ""
		return m, nil
	}
	if key == "f2" && m.canPoint() {
		m.nativeSelection = !m.nativeSelection
		m.input.ClearSelection()
		m.pointer = pointerState{}
		return m, nil
	}
	if key == "ctrl+c" && m.canPoint() && (m.input.HasSelection() || m.pointer.text != "") {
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
	case "esc":
		if m.input.HasSelection() {
			m.input.ClearSelection()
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
		m.scrollback.resize(m.render, m.width)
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
		m.input.Reset()
		m.completions = nil
		return m, nil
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
		return m, nil
	case m.serverPanel != nil:
		return m.serverPanelKey("3", true)
	case m.info != nil:
		return m.closeInfo(), nil
	case m.search != nil:
		m.input.SetValue(m.search.original)
		m.search = nil
		return m, nil
	case m.overlay != overlayNone || len(m.completions) > 0:
		m.picker = nil
		m.overlay, m.completions = overlayNone, nil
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
	if strings.HasSuffix(value, `\`) {
		m.input.SetValue(strings.TrimSuffix(value, `\`) + "\n")
		return m, nil
	}
	if len(m.completions) > 0 && (m.choice > 0 || !strings.HasPrefix(value, "/") || !m.isCommand(value)) {
		m.complete()
		return m, nil
	}
	if strings.HasPrefix(value, "/") && !strings.Contains(value, "\n") && !m.isCommand(value) {
		m.setHint("Unknown command " + strings.Fields(value)[0] + ". Type /help for the list.")
		return m, nil
	}
	if len(value) > chat.MaxMessageBytes {
		m.setHint("Message exceeds 64 KiB. Shorten it before sending.")
		return m, nil
	}
	m.hint = ""
	m.historyPos = len(m.history)
	m.input.Reset()
	m.completions = nil
	m.overlay = overlayNone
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

// refreshCompletions updates the / command list and the @ file list for the current input.
func (m *model) refreshCompletions() tea.Cmd {
	m.choice = 0
	value := m.input.Value()
	m.completions = nil

	if strings.HasPrefix(value, "/") && !strings.Contains(value, " ") && !strings.Contains(value, "\n") {
		for _, c := range m.cmds {
			if strings.HasPrefix("/"+c.name, value) {
				m.completions = append(m.completions, "/"+c.name)
			}
		}
		return nil
	}

	word := lastWord(value)
	if !strings.HasPrefix(word, "@") {
		return nil
	}
	if m.files == nil {
		m.files = []string{}
		return loadFiles(m.roots, m.opts.Cwd)
	}
	query := strings.ToLower(strings.TrimPrefix(word, "@"))
	for _, f := range m.files {
		if strings.Contains(strings.ToLower(f), query) {
			m.completions = append(m.completions, "@"+f)
			if len(m.completions) == maxCompletions {
				break
			}
		}
	}
	return nil
}

func (m *model) complete() {
	if len(m.completions) == 0 {
		return
	}
	value := m.input.Value()
	choice := m.completions[m.choice]
	m.pushUndo(m.snapshot())
	m.historyPos = len(m.history)
	if strings.HasPrefix(choice, "/") {
		m.input.SetValue(choice + " ")
	} else {
		m.input.SetValue(strings.TrimSuffix(value, lastWord(value)) + choice + " ")
	}
	m.input.CursorEnd()
	m.completions = nil
}

func lastWord(s string) string {
	fields := strings.Fields(s)
	if len(fields) == 0 || strings.HasSuffix(s, " ") || strings.HasSuffix(s, "\n") {
		return ""
	}
	return fields[len(fields)-1]
}

// loadFiles lists the files under roots for @ completion with a plain walk, so no git command runs before the user
// trusts the folder. Paths are relative to cwd. It skips .git and node_modules and stops after 10,000 files.
func loadFiles(roots []string, cwd string) tea.Cmd {
	return func() tea.Msg {
		var files []string
		for _, root := range roots {
			_ = filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
				if err != nil {
					return nil
				}
				if d.IsDir() && (d.Name() == ".git" || d.Name() == "node_modules") {
					return filepath.SkipDir
				}
				if d.IsDir() {
					return nil
				}
				rel, err := filepath.Rel(cwd, path)
				if err != nil {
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
	reopen, api, old, parent := m.opts.Reopen, m.opts.API, m.session, m.ctx
	return m, func() tea.Msg {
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
		if withHistory {
			history, err = api.History(ctx, chatID, 20)
		}
		return reopenedMsg{session: session, history: history, err: err, clear: clear, resumed: withHistory, release: context.AfterFunc(parent, session.Close)}
	}
}
