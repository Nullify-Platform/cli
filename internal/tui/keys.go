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
	if key == "ctrl+c" {
		return m.ctrlC()
	}

	switch {
	case m.trust != nil || m.localPanel != nil || m.serverPanel != nil:
		return m.panelKey(k, quiet)
	case m.overlay == overlayPicker:
		return m.pickerKey(key)
	case m.overlay == overlayHelp:
		return m.helpKey(key)
	}

	switch key {
	case "esc":
		return m.esc()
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
		m.setHint("Showing short details for new items.")
		if m.render.Verbose {
			m.setHint("Showing full details for new items.")
		}
		return m, nil
	case "ctrl+l":
		return m, tea.ClearScreen
	case "ctrl+r":
		return m.reconnect()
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
		if m.input.LineCount() <= 1 && len(m.history) > 0 {
			return m.browseHistory(key), nil
		}
	}

	if m.overlay == overlayShortcuts {
		m.overlay = overlayNone
	}
	var cmd tea.Cmd
	m.input, cmd = m.input.Update(k)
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
	if m.input.Value() != "" && m.trust == nil && m.localPanel == nil && m.serverPanel == nil {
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
	case m.overlay != overlayNone || len(m.completions) > 0:
		m.overlay, m.completions = overlayNone, nil
		return m, nil
	case m.state.Turn != nil:
		return m.reduce(transcript.Interrupt{At: m.now()})
	case m.userRun != nil:
		m.userRun.cancel()
		return m, nil
	}
	return m, nil
}

// esc stops what runs or closes what is open. A second esc soon after clears the input, also while a reply runs.
func (m model) esc() (tea.Model, tea.Cmd) {
	if m.input.Value() != "" && !m.lastEsc.IsZero() && m.now().Sub(m.lastEsc) < doubleEscWindow {
		m.input.Reset()
		m.completions = nil
		m.hint = ""
		m.lastEsc = time.Time{}
		return m, nil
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

func (m model) enter() (tea.Model, tea.Cmd) {
	value := m.input.Value()
	if strings.HasSuffix(value, `\`) {
		m.input.SetValue(strings.TrimSuffix(value, `\`) + "\n")
		return m, nil
	}
	if len(m.completions) > 0 && strings.HasPrefix(value, "/") && !strings.Contains(value, " ") {
		value = m.completions[0]
	}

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
	m.opts.Local.Engine.SetMode(m.opts.Local.Engine.Mode().Next())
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
	value := m.input.Value()
	m.completions = nil

	if strings.HasPrefix(value, "/") && !strings.Contains(value, " ") {
		for _, c := range commandTable {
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
		return loadFiles(m.opts.Cwd)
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
	choice := m.completions[0]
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

// loadFiles lists the files under dir for @ completion with a plain walk, so no git command runs before the user
// trusts the folder. It skips .git and node_modules and stops after 10,000 files.
func loadFiles(dir string) tea.Cmd {
	return func() tea.Msg {
		var files []string
		_ = filepath.WalkDir(dir, func(path string, d fs.DirEntry, err error) error {
			if err != nil {
				return nil
			}
			if d.IsDir() && (d.Name() == ".git" || d.Name() == "node_modules") {
				return filepath.SkipDir
			}
			if d.IsDir() {
				return nil
			}
			rel, err := filepath.Rel(dir, path)
			if err != nil {
				return nil
			}
			files = append(files, filepath.ToSlash(rel))
			if len(files) >= maxWalkFiles {
				return fs.SkipAll
			}
			return nil
		})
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
	reopen, api, old := m.opts.Reopen, m.opts.API, m.session
	return m, func() tea.Msg {
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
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
		return reopenedMsg{session: session, history: history, err: err, clear: clear}
	}
}
