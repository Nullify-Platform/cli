package tui

import (
	"fmt"
	"os"
	"os/exec"
	"runtime"
	"strings"
	"unicode/utf8"

	tea "charm.land/bubbletea/v2"
	"github.com/charmbracelet/x/ansi"

	"github.com/nullify-platform/cli/internal/chat"
	"github.com/nullify-platform/cli/internal/tui/transcript"
)

const (
	// maxKills is how many killed texts ctrl+y can bring back.
	maxKills = 20
	// maxUndo is how many changes ctrl+_ can undo.
	maxUndo = 100
)

// killKeys delete text that ctrl+y can bring back, as in readline.
var killKeys = []string{"ctrl+k", "ctrl+u", "ctrl+w", "alt+d", "alt+backspace", "ctrl+backspace", "alt+delete", "ctrl+delete"}

// editState is the readline state of the input: the kill ring and the undo list.
type editState struct {
	kills  []string
	undo   []inputSnapshot
	typing bool
}

// inputSnapshot is the text of the input and the place of the cursor.
type inputSnapshot struct {
	value     string
	line, col int
}

func (m model) snapshot() inputSnapshot {
	return inputSnapshot{value: m.input.Value(), line: m.input.Line(), col: m.input.Column()}
}

func (s inputSnapshot) splitAtCursor() (before, after string) {
	after = s.value
	for range s.line {
		_, after, _ = strings.Cut(after, "\n")
	}
	for range s.col {
		_, size := utf8.DecodeRuneInString(after)
		after = after[size:]
	}

	return strings.TrimSuffix(s.value, after), after
}

func (m *model) setDraft(before, after string) {
	m.input.SetValue(after)
	m.input.MoveToBegin()
	m.input.InsertString(before)
	m.historyPos = len(m.history)
}

// edited records a change of the input from before by key k: the text that a kill key removed goes to the kill ring,
// and before goes to the undo list. A run of typed characters is one change.
func (m *model) edited(before inputSnapshot, k tea.KeyPressMsg) {
	after := m.input.Value()
	if after == before.value {
		return
	}
	if contains(killKeys, k.String()) {
		if killed := removedText(before.value, after); killed != "" {
			m.edit.kills = append(m.edit.kills, killed)
			if len(m.edit.kills) > maxKills {
				m.edit.kills = m.edit.kills[1:]
			}
		}
	}
	typing := k.Text != "" && k.Text != " "
	if !typing || !m.edit.typing {
		m.pushUndo(before)
	}
	m.edit.typing = typing
}

func (m *model) pushUndo(s inputSnapshot) {
	m.edit.undo = append(m.edit.undo, s)
	if len(m.edit.undo) > maxUndo {
		m.edit.undo = m.edit.undo[1:]
	}
}

// removedText returns the text that was cut out of before to give after.
func removedText(before, after string) string {
	prefix := 0
	for prefix < len(after) && prefix < len(before) && before[prefix] == after[prefix] {
		prefix++
	}
	suffix := 0
	for suffix < len(after)-prefix && suffix < len(before)-prefix && before[len(before)-1-suffix] == after[len(after)-1-suffix] {
		suffix++
	}
	return before[prefix : len(before)-suffix]
}

// yank inserts the text that was killed last.
func (m model) yank() model {
	if len(m.edit.kills) == 0 {
		return m
	}
	m.pushUndo(m.snapshot())
	m.edit.typing = false
	m.input.InsertString(m.edit.kills[len(m.edit.kills)-1])
	return m
}

// undoEdit takes back the last change of the input.
func (m model) undoEdit() model {
	if len(m.edit.undo) == 0 {
		m.setHint("Nothing to undo.")
		return m
	}
	last := m.edit.undo[len(m.edit.undo)-1]
	m.edit.undo = m.edit.undo[:len(m.edit.undo)-1]
	m.edit.typing = false
	m.setDraft(last.splitAtCursor())
	return m
}

// historySearch is the state of ctrl+r, the reverse search of the prompt history.
type historySearch struct {
	query string
	// match is the index in the history of the prompt that shows, or -1.
	match int
}

// startSearch opens the reverse history search.
func (m model) startSearch() model {
	m.search = &historySearch{match: -1}
	m.completions, m.overlay = nil, overlayNone
	return m
}

// findMatch returns the newest prompt at or before index from that contains query, or -1.
func (m model) findMatch(query string, from int) int {
	query = strings.ToLower(query)
	for i := min(from, len(m.history)-1); i >= 0; i-- {
		if strings.Contains(strings.ToLower(m.history[i]), query) {
			return i
		}
	}
	return -1
}

// searchKey handles a key during the reverse history search. Ctrl+r finds an older match, enter and tab put the
// match in the input, and esc puts the input back as it was.
func (m model) searchKey(k tea.KeyPressMsg) (tea.Model, tea.Cmd) {
	s := m.search
	switch key := k.String(); key {
	case "ctrl+r":
		if s.query == "" {
			return m, nil
		}
		if older := m.findMatch(s.query, s.match-1); older >= 0 {
			s.match = older
		} else {
			m.setHint("No older prompt matches.")
		}
	case "backspace":
		if s.query != "" {
			runes := []rune(s.query)
			s.query = string(runes[:len(runes)-1])
			s.match = m.findMatch(s.query, len(m.history)-1)
		}
	case "esc", "ctrl+g":
		m.search = nil
	case "enter", "tab", "right", "left", "ctrl+a", "ctrl+e":
		if s.match >= 0 {
			m.pushUndo(m.snapshot())
			m.input.SetValue(m.history[s.match])
			m.historyPos = s.match
		}
		m.search = nil
	default:
		if k.Text != "" {
			s.query += k.Text
			s.match = m.findMatch(s.query, len(m.history)-1)
		}
	}
	return m, nil
}

// searchView draws the reverse history search in place of the input.
func (m model) searchView() string {
	s := m.search
	width := m.mainWidth()
	rule := m.theme.Muted.Render(strings.Repeat("─", max(width, 10)))
	found := m.theme.Muted.Render("no match")
	switch {
	case s.match >= 0:
		first, _, more := strings.Cut(chat.SafeText(m.history[s.match]), "\n")
		if more {
			first += " …"
		}
		found = chat.SafeLine(first)
	case s.query == "":
		found = m.theme.Muted.Render("type to search your earlier prompts")
	}
	line := m.theme.Accent.Render("search: ") + chat.SafeLine(s.query) + m.theme.Muted.Render(" ⏵ ") + found
	help := m.theme.Muted.Render("  ctrl+r older · enter to use · esc to cancel")
	return rule + "\n" + ansi.Truncate("  "+line, width, "…") + "\n" + rule + "\n" + ansi.Truncate(help, width, "…")
}

// promptEditedMsg carries the prompt after the user edited it in the editor.
type promptEditedMsg struct {
	text string
	err  error
}

// editorCommand returns the editor of the user: $VISUAL, then $EDITOR, then notepad on Windows and vi elsewhere.
func editorCommand() []string {
	for _, name := range []string{"VISUAL", "EDITOR"} {
		if fields := strings.Fields(os.Getenv(name)); len(fields) > 0 {
			return fields
		}
	}
	if runtime.GOOS == "windows" {
		return []string{"notepad"}
	}
	return []string{"vi"}
}

// editPrompt opens the prompt in the user's editor, in a temporary file with mode 0600, and puts the edited text
// back in the input.
func (m model) editPrompt() (model, tea.Cmd) {
	file, err := os.CreateTemp("", "nullify-prompt-*.md")
	if err != nil {
		return m, m.notice(transcript.NoticeError, "The editor did not open: "+chat.SafeLine(err.Error()))
	}
	path := file.Name()
	_, writeErr := file.WriteString(m.input.Value())
	closeErr := file.Close()
	if writeErr != nil || closeErr != nil {
		_ = os.Remove(path)
		return m, m.notice(transcript.NoticeError, fmt.Sprintf("The editor did not open: %v %v", writeErr, closeErr))
	}

	editor := editorCommand()
	cmd := exec.Command(editor[0], append(editor[1:], path)...)
	return m, tea.ExecProcess(cmd, func(err error) tea.Msg {
		defer func() { _ = os.Remove(path) }()
		if err != nil {
			return promptEditedMsg{err: err}
		}
		data, err := os.ReadFile(path)
		return promptEditedMsg{text: string(data), err: err}
	})
}

func (m model) promptEdited(msg promptEditedMsg) (tea.Model, tea.Cmd) {
	if msg.err != nil {
		return m, m.notice(transcript.NoticeError, "The editor did not run, so the prompt did not change: "+chat.SafeLine(msg.err.Error()))
	}
	m.pushUndo(m.snapshot())
	m.input.SetValue(strings.TrimRight(msg.text, "\n"))
	m.input.CursorEnd()
	return m, m.refreshCompletions()
}

// queueView lists the prompts that wait for the running reply to end.
func (m model) queueView() string {
	if len(m.queue) == 0 {
		return ""
	}
	width := m.mainWidth()
	var lines []string
	for _, q := range m.queue {
		first, _, more := strings.Cut(chat.SafeText(q.display), "\n")
		if more {
			first += " …"
		}
		lines = append(lines, ansi.Truncate(m.theme.Muted.Render("  ⏵ queued: ")+chat.SafeLine(first), width, "…"))
	}
	lines = append(lines, ansi.Truncate(m.theme.Muted.Render("  ↑ on an empty input to edit the last one"), width, "…"))
	return strings.Join(lines, "\n")
}
