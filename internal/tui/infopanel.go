package tui

import (
	"fmt"
	"strings"

	tea "charm.land/bubbletea/v2"
	"github.com/charmbracelet/x/ansi"

	"github.com/nullify-platform/cli/internal/chat"
	"github.com/nullify-platform/cli/internal/tui/transcript"
)

// infoKind is the kind of an info panel.
type infoKind int

const (
	// infoPager shows text to read.
	infoPager infoKind = iota
	// infoList shows items to pick from.
	infoList
	infoModel
	infoWork
	// infoFleet shows the interactive multi-agent fleet dashboard.
	infoFleet
	// infoConfirm shows text and asks Yes or No. No is selected first.
	infoConfirm
)

// infoPanel is a boxed panel in place of the input: text that scrolls, a list to pick from, or a question.
type infoPanel struct {
	work  *workBrowser
	kind  infoKind
	title string
	lines []string
	top   int

	first     int
	items     []string
	compact   []string
	fullWidth int
	selected  int
	// onPick runs when the user picks item i of a list.
	onPick func(m model, i int) (model, tea.Cmd)
	// onKey runs for the other keys of a list, with the selected item.
	onKey func(m model, key string, i int) (model, tea.Cmd)
	help  string

	yes    string
	no     string
	choice int
	// onYes runs when the user answers Yes.
	onYes tea.Cmd
	// returnToFleet re-opens the Fleet Overlay when this panel closes.
	returnToFleet bool
}

const (
	confirmYes = 0
	confirmNo  = 1
)

// newPager returns a panel that shows lines.
func newPager(title string, lines []string) *infoPanel {
	return &infoPanel{kind: infoPager, title: title, lines: lines}
}

// newConfirm returns a panel that shows lines and runs onYes when the user answers yes.
func newConfirm(title string, lines []string, yes, no string, onYes tea.Cmd) *infoPanel {
	return &infoPanel{kind: infoConfirm, title: title, lines: lines, yes: yes, no: no, choice: confirmNo, onYes: onYes}
}

// openInfo opens p in place of the input. A typed key does not answer it until keyGuard passes.
func (m model) openInfo(p *infoPanel) model {
	m = m.closePicker()
	wasFleet := m.info != nil && m.info.kind == infoFleet
	m.info, m.completions = p, nil
	m.lastKey = m.now()
	if wasFleet && (p == nil || p.kind != infoFleet) {
		m.fleet.clearPrompt()
		if !m.fleetAutoRefreshActive() {
			m.stopFleetTick()
		}
	}
	return m
}

// showInfo opens p, a panel that a command opens when its result arrives. While a question or a list is open, p waits
// until the open panel closes, so that a result never replaces a question that the user has not answered.
func (m model) showInfo(p *infoPanel) model {
	if m.info != nil && m.info.kind != infoPager {
		m.waitingInfo = append(m.waitingInfo, p)
		m.setHint("A result opens after you answer this question.")
		return m
	}
	return m.openInfo(p)
}

// closeInfo closes the open panel and opens the next panel that waits, if any.
func (m model) closeInfo() model {
	returnToFleet := false
	if m.info != nil {
		if m.info.work != nil && m.info.work.cancel != nil {
			m.info.work.cancel()
		}
		if m.info.kind == infoFleet {
			m.fleet.clearPrompt()
			m.fleet.clearConfirm()
		}
		returnToFleet = m.info.returnToFleet
	}
	m.info = nil
	if len(m.waitingInfo) == 0 {
		if returnToFleet {
			return m.openFleetOverlayPanel()
		}
		if !m.fleetAutoRefreshActive() {
			m.stopFleetTick()
		}
		return m
	}
	next := m.waitingInfo[0]
	m.waitingInfo = m.waitingInfo[1:]
	m = m.openInfo(next)
	if !m.fleetAutoRefreshActive() {
		m.stopFleetTick()
	}
	return m
}

// infoWidth is the width of an info panel.
func (m model) infoWidth() int {
	return max(min(m.mainWidth(), 120), 20)
}

// infoWindow returns how many lines of text show at a time, and the largest first line.
func (m model) infoWindow() (window, maxTop int) {
	p := m.info
	fixed := 2 + 2 + 2
	switch p.kind {
	case infoConfirm:
		fixed += 3
	case infoList, infoModel:
		fixed += len(p.items) + 1
	}
	window = max(m.height-1-fixed, 3)
	return window, max(len(p.lines)-window, 0)
}

// infoView draws the open info panel.
func (m model) infoView() string {
	switch m.info.kind {
	case infoWork:
		return m.workView()
	case infoFleet:
		return m.fleetOverlayView()
	}
	p := m.info
	width := m.infoWidth()
	inner := width - 4
	window, maxTop := m.infoWindow()
	top := min(p.top, maxTop)

	body := styleLines(m.theme.Bold.Render, wrapText(p.title, inner))
	if len(p.lines) > 0 {
		body = append(body, "")
		body = append(body, p.lines[top:min(top+window, len(p.lines))]...)
	}
	if maxTop > 0 {
		note := fmt.Sprintf("↓ %d more %s · PgDn or space to read on", maxTop-top, plural(maxTop-top, "line"))
		if top == maxTop {
			note = "↑ PgUp to scroll back · Home for the start"
		}
		body = append(body, m.theme.Muted.Render(note))
	}

	switch p.kind {
	case infoList, infoModel:
		body = append(body, "")
		rows := m.listWindow(len(body), width, p.first, p.selected, len(p.items))
		for i := rows.first; i < rows.last; i++ {
			item := p.items[i]
			if p.fullWidth > inner-2 {
				item = transcript.TailCells(p.compact[i], inner-2)
			}
			line := "  " + item
			if i == p.selected {
				line = m.theme.Accent.Render("❯ " + item)
			}
			body = append(body, ansi.Truncate(line, inner, "…"))
		}
	case infoConfirm:
		body = append(body, "")
		body = append(body, m.optionLines(confirmYes, p.yes, p.choice == confirmYes, inner)...)
		body = append(body, m.optionLines(confirmNo, p.no, p.choice == confirmNo, inner)...)
	}
	help := p.help
	if help == "" {
		help = map[infoKind]string{infoPager: "Esc to close", infoList: "Enter to choose · esc to close", infoConfirm: "Enter to choose · esc to cancel"}[p.kind]
	}
	body = append(body, "", m.theme.Muted.Render(help))
	return box(body, width, m.theme)
}

// infoKey handles a key on the open info panel. quiet is false while the user types, see model.keyQuiet; the answer
// Yes then does nothing, and so does Yes before the user has scrolled to the end of the text.
func (m model) infoKey(k tea.KeyPressMsg, quiet bool) (tea.Model, tea.Cmd) {
	p := m.info
	key := k.String()
	switch p.kind {
	case infoWork:
		return m.workKey(key)
	case infoFleet:
		return m.fleetOverlayKeyMsg(k, quiet)
	}
	window, maxTop := m.infoWindow()
	p.top = min(p.top, maxTop)
	if p.kind == infoModel {
		rows := m.modelRows()
		p.first = rows.first
		switch key {
		case "home":
			p.selected = 0
		case "end":
			p.selected = len(p.items) - 1
		case "pgup":
			p.selected = max(0, p.selected-(rows.last-rows.first))
		case "pgdown":
			p.selected = min(len(p.items)-1, p.selected+(rows.last-rows.first))
		}
	}

	switch key {
	case "esc":
		return m.closeInfo(), nil
	case "pgdown", "space":
		p.top = min(p.top+max(window-1, 1), maxTop)
		return m, nil
	case "pgup":
		p.top = max(p.top-max(window-1, 1), 0)
		return m, nil
	case "home":
		p.top = 0
		return m, nil
	case "end":
		p.top = maxTop
		return m, nil
	}

	switch p.kind {
	case infoPager:
		switch key {
		case "up", "k":
			p.top = max(p.top-1, 0)
		case "down", "j":
			p.top = min(p.top+1, maxTop)
		case "q", "enter":
			m = m.closeInfo()
		}
		return m, nil
	case infoList, infoModel:
		switch key {
		case "up", "k":
			p.selected = max(p.selected-1, 0)
		case "down", "j":
			p.selected = min(p.selected+1, len(p.items)-1)
		case "q":
			m = m.closeInfo()
		case "enter":
			if (p.kind == infoModel || quiet) && p.onPick != nil {
				return p.onPick(m, p.selected)
			}
		default:
			if p.onKey != nil {
				return p.onKey(m, key, p.selected)
			}
		}
		return m, nil
	}

	choice := -1
	switch key {
	case "up":
		p.choice = confirmYes
	case "down":
		p.choice = confirmNo
	case "enter":
		choice = p.choice
	case "1", "y":
		choice = confirmYes
	case "2", "n":
		choice = confirmNo
	}
	switch {
	case choice == confirmNo:
		m = m.closeInfo()
		m.setHint("Nothing was changed.")
		return m, nil
	case choice == confirmYes && quiet && p.top >= maxTop:
		m = m.closeInfo()
		return m, p.onYes
	case choice == confirmYes && p.top < maxTop:
		m.setHint("Scroll to the end first: press End.")
	}
	return m, nil
}

type diffFileStat struct {
	path      string
	additions int
	deletions int
}

func summarizeUnifiedDiff(rawLines []string) []diffFileStat {
	var stats []diffFileStat
	var pendingMinus string
	inGitSection := false

	for _, line := range rawLines {
		switch {
		case strings.HasPrefix(line, "diff --git "):
			path := parseGitDiffPath(line)
			stats = append(stats, diffFileStat{path: path})
			inGitSection = true
			pendingMinus = ""
		case strings.HasPrefix(line, "--- "):
			path := parseUnifiedDiffHeaderPath(strings.TrimPrefix(line, "--- "), "a/")
			if inGitSection && len(stats) > 0 {
				if stats[len(stats)-1].path == "" && path != "" && path != "/dev/null" {
					stats[len(stats)-1].path = path
				}
			} else {
				pendingMinus = path
			}
		case strings.HasPrefix(line, "+++ "):
			path := parseUnifiedDiffHeaderPath(strings.TrimPrefix(line, "+++ "), "b/")
			if path == "" || path == "/dev/null" {
				path = pendingMinus
			}
			if inGitSection && len(stats) > 0 {
				if path != "" && path != "/dev/null" {
					stats[len(stats)-1].path = path
				}
				inGitSection = false
			} else if path != "" && path != "/dev/null" {
				stats = append(stats, diffFileStat{path: path})
			}
			pendingMinus = ""
		case strings.HasPrefix(line, "+") && !strings.HasPrefix(line, "+++"):
			if len(stats) > 0 {
				stats[len(stats)-1].additions++
			}
		case strings.HasPrefix(line, "-") && !strings.HasPrefix(line, "---"):
			if len(stats) > 0 {
				stats[len(stats)-1].deletions++
			}
		}
	}
	return stats
}

func parseGitDiffPath(line string) string {
	rest := strings.TrimSpace(strings.TrimPrefix(line, "diff --git "))
	if _, bPart, ok := strings.Cut(rest, " b/"); ok {
		return strings.Trim(strings.TrimSpace(bPart), `"`)
	}
	fields := strings.Fields(rest)
	if len(fields) == 0 {
		return ""
	}
	return strings.TrimPrefix(strings.Trim(fields[len(fields)-1], `"`), "b/")
}

func parseUnifiedDiffHeaderPath(raw, prefix string) string {
	path, _, _ := strings.Cut(strings.TrimSpace(raw), "\t")
	path = strings.Trim(strings.TrimSpace(path), `"`)
	if path == "/dev/null" {
		return path
	}
	return strings.TrimPrefix(path, prefix)
}

// diffText returns the lines of a unified diff, made safe and coloured, inner cells wide.
func (m model) diffText(diff string, inner int) []string {
	rawLines := strings.Split(strings.TrimRight(chat.SafeText(diff), "\n"), "\n")
	stats := summarizeUnifiedDiff(rawLines)

	var lines []string
	if len(stats) > 0 {
		var totalAdd, totalDel int
		for _, st := range stats {
			totalAdd += st.additions
			totalDel += st.deletions
		}
		summary := fmt.Sprintf("Files changed (%d · +%d/-%d):", len(stats), totalAdd, totalDel)
		lines = append(lines, m.theme.Bold.Render(transcript.TruncateCells(summary, inner)))
		for _, st := range stats {
			statLine := fmt.Sprintf("  %s (+%d/-%d)", st.path, st.additions, st.deletions)
			lines = append(lines, m.theme.Muted.Render(transcript.TruncateCells(statLine, inner)))
		}
		lines = append(lines, "")
	}

	for _, line := range rawLines {
		switch {
		case strings.HasPrefix(line, "+++"), strings.HasPrefix(line, "---"), strings.HasPrefix(line, "diff "):
			lines = append(lines, m.theme.Bold.Render(transcript.TruncateCells(line, inner)))
		case strings.HasPrefix(line, "@@"):
			lines = append(lines, m.theme.Muted.Render(transcript.TruncateCells(line, inner)))
		case strings.HasPrefix(line, "+"):
			lines = append(lines, m.theme.Add.Render(transcript.TruncateCells(line, inner)))
		case strings.HasPrefix(line, "-"):
			lines = append(lines, m.theme.Del.Render(transcript.TruncateCells(line, inner)))
		default:
			lines = append(lines, transcript.TruncateCells(line, inner))
		}
	}
	return lines
}
