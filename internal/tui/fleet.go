package tui

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"slices"
	"sort"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	tea "charm.land/bubbletea/v2"
	"github.com/charmbracelet/x/ansi"

	"github.com/nullify-platform/cli/internal/chat"
	"github.com/nullify-platform/cli/internal/tui/transcript"
)

const (
	// fleetRailMinWidth is the minimum terminal width at which the collapsible right-hand Fleet Rail renders.
	fleetRailMinWidth    = 116
	fleetActionLimit     = 30 * time.Second
	fleetRefreshInterval = 3 * time.Second
	fleetOverlayHelp     = "Enter inspect · s steer · b broadcast · a/d approve/deny · p pause · x stop · v diff · i insert · 1-5 · Esc"
)

// ErrFleetActionUnsupported is returned by FleetCallbacks when a callback is not configured.
var ErrFleetActionUnsupported = errors.New("fleet action is not supported for this agent")

// FleetTarget identifies where an agent runs.
type FleetTarget string

const (
	FleetTargetLocal    FleetTarget = "local"
	FleetTargetDaemon   FleetTarget = "daemon"
	FleetTargetSandbox  FleetTarget = "sandbox"
	FleetTargetWorkflow FleetTarget = "workflow"
)

// FleetStatus represents the lifecycle state of a fleet agent.
type FleetStatus string

const (
	FleetStatusNeedsApproval FleetStatus = "needs_approval"
	FleetStatusRunning       FleetStatus = "running"
	FleetStatusPaused        FleetStatus = "paused"
	FleetStatusCompleted     FleetStatus = "completed"
	FleetStatusFailed        FleetStatus = "failed"
	FleetStatusStopped       FleetStatus = "stopped"
)

// FleetApproval describes a pending approval gate on a fleet agent.
type FleetApproval struct {
	ID      string
	Summary string
}

// FleetAgent is the unified representation of local, remote daemon, cloud sandbox, and workflow agents.
type FleetAgent struct {
	ID              string
	Name            string
	Target          FleetTarget
	Host            string
	Backend         string
	Model           string
	Status          FleetStatus
	StartedAt       time.Time
	UpdatedAt       time.Time
	LiveLine        string
	ProgressPct     int
	SpentCents      int64
	PendingApproval *FleetApproval
	DiffSummary     string
	PRURL           string
	Output          string
}

// FleetProvider supplies remote daemon and cloud sandbox agents merged with local TUI agent jobs.
type FleetProvider interface {
	List(ctx context.Context) ([]FleetAgent, error)
	Attach(ctx context.Context, id string) (FleetAgent, error)
	Approve(ctx context.Context, id, approvalID string) error
	Deny(ctx context.Context, id, approvalID string) error
	Steer(ctx context.Context, id, message string) error
	Pause(ctx context.Context, id string) error
	Resume(ctx context.Context, id string) error
	Stop(ctx context.Context, id string) error
	Diff(ctx context.Context, id string) (string, error)
}

// FleetCallbacks adapts optional function callbacks into a FleetProvider.
type FleetCallbacks struct {
	ListFn    func(ctx context.Context) ([]FleetAgent, error)
	AttachFn  func(ctx context.Context, id string) (FleetAgent, error)
	ApproveFn func(ctx context.Context, id, approvalID string) error
	DenyFn    func(ctx context.Context, id, approvalID string) error
	SteerFn   func(ctx context.Context, id, message string) error
	PauseFn   func(ctx context.Context, id string) error
	ResumeFn  func(ctx context.Context, id string) error
	StopFn    func(ctx context.Context, id string) error
	DiffFn    func(ctx context.Context, id string) (string, error)
}

func (c FleetCallbacks) List(ctx context.Context) ([]FleetAgent, error) {
	if c.ListFn == nil {
		return nil, nil
	}
	return c.ListFn(ctx)
}

func (c FleetCallbacks) Attach(ctx context.Context, id string) (FleetAgent, error) {
	if c.AttachFn == nil {
		return FleetAgent{}, ErrFleetActionUnsupported
	}
	return c.AttachFn(ctx, id)
}

func (c FleetCallbacks) Approve(ctx context.Context, id, approvalID string) error {
	if c.ApproveFn == nil {
		return ErrFleetActionUnsupported
	}
	return c.ApproveFn(ctx, id, approvalID)
}

func (c FleetCallbacks) Deny(ctx context.Context, id, approvalID string) error {
	if c.DenyFn == nil {
		return ErrFleetActionUnsupported
	}
	return c.DenyFn(ctx, id, approvalID)
}

func (c FleetCallbacks) Steer(ctx context.Context, id, message string) error {
	if c.SteerFn == nil {
		return ErrFleetActionUnsupported
	}
	return c.SteerFn(ctx, id, message)
}

func (c FleetCallbacks) Pause(ctx context.Context, id string) error {
	if c.PauseFn == nil {
		return ErrFleetActionUnsupported
	}
	return c.PauseFn(ctx, id)
}

func (c FleetCallbacks) Resume(ctx context.Context, id string) error {
	if c.ResumeFn == nil {
		return ErrFleetActionUnsupported
	}
	return c.ResumeFn(ctx, id)
}

func (c FleetCallbacks) Stop(ctx context.Context, id string) error {
	if c.StopFn == nil {
		return ErrFleetActionUnsupported
	}
	return c.StopFn(ctx, id)
}

func (c FleetCallbacks) Diff(ctx context.Context, id string) (string, error) {
	if c.DiffFn == nil {
		return "", ErrFleetActionUnsupported
	}
	return c.DiffFn(ctx, id)
}

type fleetFilter int

const (
	fleetFilterAll fleetFilter = iota
	fleetFilterLocal
	fleetFilterDaemon
	fleetFilterSandbox
	fleetFilterWorkflow
)

type fleetPromptMode int

const (
	fleetPromptNone fleetPromptMode = iota
	fleetPromptSteer
	fleetPromptBroadcast
)

type fleetState struct {
	railOpen     bool
	filter       fleetFilter
	selected     int
	first        int
	remote       []FleetAgent
	lastErr      string
	loading      bool
	tickGen      int
	tickInterval time.Duration
	cancelTick   context.CancelFunc

	promptMode     fleetPromptMode
	promptTargetID string
	promptTarget   string
	promptText     string
}

func (f *fleetState) clearPrompt() {
	f.promptMode = fleetPromptNone
	f.promptTargetID = ""
	f.promptTarget = ""
	f.promptText = ""
}

type (
	fleetLoadedMsg struct {
		agents []FleetAgent
		err    error
	}
	fleetTickMsg struct {
		gen int
	}
	fleetActionMsg struct {
		label string
		err   error
	}
	fleetAttachMsg struct {
		agent FleetAgent
		err   error
	}
	fleetDiffMsg struct {
		name string
		diff string
		err  error
	}
)

func fleetStatusPriority(status FleetStatus) int {
	switch status {
	case FleetStatusNeedsApproval:
		return 0
	case FleetStatusRunning:
		return 1
	case FleetStatusPaused:
		return 2
	case FleetStatusFailed:
		return 3
	case FleetStatusCompleted:
		return 4
	case FleetStatusStopped:
		return 5
	default:
		return 6
	}
}

// sortFleetAgents sorts agents by operational priority: needs_approval first, then running, paused, failed, completed, stopped.
func sortFleetAgents(agents []FleetAgent) {
	sort.SliceStable(agents, func(i, j int) bool {
		pi, pj := fleetStatusPriority(agents[i].Status), fleetStatusPriority(agents[j].Status)
		if pi != pj {
			return pi < pj
		}
		if !agents[i].UpdatedAt.Equal(agents[j].UpdatedAt) {
			return agents[i].UpdatedAt.After(agents[j].UpdatedAt)
		}
		return agents[i].ID < agents[j].ID
	})
}

func (m model) fleetRailVisible() bool {
	return m.fleet.railOpen && m.width >= fleetRailMinWidth && m.trust == nil && m.opts.Connect == nil
}

func (m model) fleetAutoRefreshActive() bool {
	return m.opts.Fleet != nil && (m.fleetRailVisible() || (m.info != nil && m.info.kind == infoFleet))
}

func (m *model) stopFleetTick() {
	m.fleet.tickGen++
	if m.fleet.cancelTick != nil {
		m.fleet.cancelTick()
		m.fleet.cancelTick = nil
	}
}

func (m *model) scheduleFleetTick() tea.Cmd {
	if !m.fleetAutoRefreshActive() {
		m.stopFleetTick()
		return nil
	}
	m.stopFleetTick()
	gen := m.fleet.tickGen
	interval := cmp.Or(m.fleet.tickInterval, fleetRefreshInterval)
	tickCtx, cancel := context.WithCancel(m.baseCtx())
	m.fleet.cancelTick = cancel
	return m.rt.track(func() tea.Msg {
		defer cancel()
		timer := time.NewTimer(interval)
		defer timer.Stop()
		select {
		case <-tickCtx.Done():
			return nil
		case <-timer.C:
			return fleetTickMsg{gen: gen}
		}
	})
}

func (m model) fleetTick(msg fleetTickMsg) (tea.Model, tea.Cmd) {
	if msg.gen != m.fleet.tickGen || !m.fleetAutoRefreshActive() {
		return m, nil
	}
	m.fleet.cancelTick = nil
	return m, m.refreshFleet()
}

func (m model) fleetRailWidth() int {
	if !m.fleetRailVisible() {
		return 0
	}
	return min(38, max(30, m.width/4))
}

func (m model) mainWidth() int {
	if rw := m.fleetRailWidth(); rw > 0 {
		return max(40, m.width-rw-1)
	}
	return m.width
}

// toggleFleet opens or closes the right-hand Fleet Rail on wide terminals, or opens the Fleet Overlay on narrow terminals.
func (m model) toggleFleet() (tea.Model, tea.Cmd) {
	if m.width >= fleetRailMinWidth {
		m.fleet.railOpen = !m.fleet.railOpen
		m.resizeInput()
		if m.fleet.railOpen {
			m.stopFleetTick()
			return m, m.refreshFleet()
		}
		if !m.fleetAutoRefreshActive() {
			m.stopFleetTick()
		}
		return m, nil
	}
	return m.openFleetOverlay()
}

func (m model) openFleetOverlay() (model, tea.Cmd) {
	all := m.allFleetAgents()
	if len(all) == 0 && m.opts.Fleet == nil {
		m.setHint("No jobs yet. Type /agent or /workflow to start one.")
		return m, nil
	}
	m.fleet.clearPrompt()
	m.fleet.selected = min(m.fleet.selected, max(0, len(m.filteredFleetAgents())-1))
	m = m.openInfo(&infoPanel{
		kind:  infoFleet,
		title: agentListTitle,
		help:  fleetOverlayHelp,
	})
	m.stopFleetTick()
	return m, m.refreshFleet()
}

func (m model) refreshFleet() tea.Cmd {
	provider := m.opts.Fleet
	if provider == nil {
		return nil
	}
	parent := m.baseCtx()
	return m.rt.track(func() tea.Msg {
		ctx, cancel := context.WithTimeout(parent, actionTimeout)
		defer cancel()
		agents, err := provider.List(ctx)
		return fleetLoadedMsg{agents: agents, err: err}
	})
}

func (m model) fleetLoaded(msg fleetLoadedMsg) (tea.Model, tea.Cmd) {
	m.fleet.loading = false
	if msg.err != nil {
		m.fleet.lastErr = chat.SafeLine(msg.err.Error())
	} else {
		m.fleet.lastErr = ""
		m.fleet.remote = slices.Clone(msg.agents)
		filtered := m.filteredFleetAgents()
		if len(filtered) == 0 {
			m.fleet.selected = 0
		} else {
			m.fleet.selected = min(m.fleet.selected, len(filtered)-1)
		}
	}
	if m.fleetAutoRefreshActive() {
		return m, m.scheduleFleetTick()
	}
	m.stopFleetTick()
	return m, nil
}

// allFleetAgents merges local agent jobs and remote FleetProvider agents, sorted by priority.
func (m model) allFleetAgents() []FleetAgent {
	out := make([]FleetAgent, 0, len(m.agentJobs)+len(m.fleet.remote))
	for _, j := range m.agentJobs {
		out = append(out, j.toFleetAgent())
	}
	out = append(out, m.fleet.remote...)
	sortFleetAgents(out)
	return out
}

func (m model) filteredFleetAgents() []FleetAgent {
	all := m.allFleetAgents()
	if m.fleet.filter == fleetFilterAll {
		return all
	}
	var want FleetTarget
	switch m.fleet.filter {
	case fleetFilterLocal:
		want = FleetTargetLocal
	case fleetFilterDaemon:
		want = FleetTargetDaemon
	case fleetFilterSandbox:
		want = FleetTargetSandbox
	case fleetFilterWorkflow:
		want = FleetTargetWorkflow
	}
	out := make([]FleetAgent, 0, len(all))
	for _, a := range all {
		if a.Target == want {
			out = append(out, a)
		}
	}
	return out
}

func (m model) fleetCounts() (needsApproval, running, total int) {
	for _, a := range m.allFleetAgents() {
		total++
		switch a.Status {
		case FleetStatusNeedsApproval:
			needsApproval++
		case FleetStatusRunning:
			running++
		}
	}
	return needsApproval, running, total
}

func (m model) fleetFooterBadge() string {
	approvals, running, _ := m.fleetCounts()
	if approvals > 0 {
		return m.theme.Error.Render(fmt.Sprintf("! %d agent %s", approvals, plural(approvals, "approval"))) + m.theme.Muted.Render(" · F5")
	}
	if running > 0 {
		return m.theme.Accent.Render(fmt.Sprintf("● %d %s", running, plural(running, "agent"))) + m.theme.Muted.Render(" · F5")
	}
	return ""
}

func (m model) findLocalJobByFleetID(id string) (*agentJob, int) {
	for i, j := range m.agentJobs {
		if j.fleetID() == id {
			return j, i
		}
	}
	return nil, -1
}

func (m model) fleetStatusIcon(status FleetStatus) string {
	switch status {
	case FleetStatusNeedsApproval:
		return m.theme.Error.Render("!")
	case FleetStatusRunning:
		return m.theme.Accent.Render("●")
	case FleetStatusPaused:
		return m.theme.Muted.Render("⏸")
	case FleetStatusCompleted:
		return m.theme.Success.Render("✓")
	case FleetStatusFailed:
		return m.theme.Error.Render("✗")
	default:
		return m.theme.Muted.Render("■")
	}
}

func fleetTargetTag(target FleetTarget) string {
	switch target {
	case FleetTargetLocal:
		return "loc"
	case FleetTargetDaemon:
		return "dmn"
	case FleetTargetSandbox:
		return "vm"
	case FleetTargetWorkflow:
		return "wf"
	default:
		return string(target)
	}
}

// fleetRailLines renders the collapsible right-hand Agent Fleet Rail with exact height rows and width columns.
func (m model) fleetRailLines(width, height int) []string {
	rows := make([]string, 0, height)
	agents := m.allFleetAgents()
	approvals, running, total := m.fleetCounts()

	header := m.theme.Bold.Render(fmt.Sprintf("Fleet (%d)", total))
	var badges []string
	if approvals > 0 {
		badges = append(badges, m.theme.Error.Render(fmt.Sprintf("!%d", approvals)))
	}
	if running > 0 {
		badges = append(badges, m.theme.Accent.Render(fmt.Sprintf("●%d", running)))
	}
	if len(badges) > 0 {
		header += " " + strings.Join(badges, " ")
	}
	rows = append(rows, ansi.Truncate(" "+header, width, "…"))
	rows = append(rows, m.theme.Muted.Render(" "+strings.Repeat("─", max(1, width-2))))

	bodyCap := max(0, height-3)
	if len(agents) == 0 {
		if bodyCap > 0 {
			rows = append(rows, m.theme.Muted.Render(ansi.Truncate(" No active agents", width, "…")))
		}
		if bodyCap > 1 {
			rows = append(rows, m.theme.Muted.Render(ansi.Truncate(" /agent or /workflow to start", width, "…")))
		}
	} else {
		for _, a := range agents {
			if len(rows) >= height-1 {
				break
			}
			icon := m.fleetStatusIcon(a.Status)
			tag := m.theme.Muted.Render("[" + fleetTargetTag(a.Target) + "]")
			meta := ""
			if a.ProgressPct > 0 && a.Status == FleetStatusRunning {
				meta = fmt.Sprintf(" %d%%", a.ProgressPct)
			}
			if a.SpentCents > 0 {
				meta += " $" + formatCents(a.SpentCents)
			}
			line := fmt.Sprintf(" %s %s %s%s", icon, tag, chat.SafeLine(a.Name), m.theme.Muted.Render(meta))
			rows = append(rows, ansi.Truncate(line, width, "…"))

			if len(rows) < height-1 {
				detail := chat.SafeLine(a.LiveLine)
				if a.PendingApproval != nil {
					detail = "APPROVE: " + chat.SafeLine(a.PendingApproval.Summary)
					rows = append(rows, ansi.Truncate("   "+m.theme.Error.Render(detail), width, "…"))
				} else if detail != "" {
					rows = append(rows, ansi.Truncate("   "+m.theme.Muted.Render(detail), width, "…"))
				}
			}
		}
	}

	for len(rows) < height-1 {
		rows = append(rows, "")
	}
	if height > 0 {
		footer := m.theme.Muted.Render(" F5 hide · /agents manage")
		rows = append(rows, ansi.Truncate(footer, width, "…"))
	}
	return rows[:height]
}

// fleetOverlayView renders the interactive multi-agent Fleet Overlay inside an infoPanel box.
func (m model) fleetOverlayView() string {
	width := m.infoWidth()
	inner := width - 4
	agents := m.filteredFleetAgents()
	approvals, running, total := m.fleetCounts()

	title := fmt.Sprintf("Agent Fleet · %d total", total)
	if approvals > 0 {
		title += fmt.Sprintf(" · %d needs approval", approvals)
	}
	if running > 0 {
		title += fmt.Sprintf(" · %d running", running)
	}
	body := []string{m.theme.Bold.Render(ansi.Truncate(title, inner, "…"))}

	tabs := []struct {
		key    string
		label  string
		filter fleetFilter
	}{
		{"1", "All", fleetFilterAll},
		{"2", "Local", fleetFilterLocal},
		{"3", "Daemon", fleetFilterDaemon},
		{"4", "Sandbox", fleetFilterSandbox},
		{"5", "Workflow", fleetFilterWorkflow},
	}
	var tabParts []string
	for _, t := range tabs {
		text := t.key + ":" + t.label
		if m.fleet.filter == t.filter {
			tabParts = append(tabParts, m.theme.Accent.Render("["+text+"]"))
		} else {
			tabParts = append(tabParts, m.theme.Muted.Render(" "+text+" "))
		}
	}
	body = append(body, ansi.Truncate(strings.Join(tabParts, " "), inner, "…"))
	if m.fleet.lastErr != "" {
		body = append(body, m.theme.Error.Render(ansi.Truncate("Remote refresh failed: "+m.fleet.lastErr, inner, "…")))
	}
	body = append(body, "")

	if len(agents) == 0 {
		body = append(body, m.theme.Muted.Render("No agents match this filter."))
	} else {
		selected := min(m.fleet.selected, len(agents)-1)
		rows := m.listWindow(len(body), width, m.fleet.first, selected, len(agents))
		for i := rows.first; i < rows.last; i++ {
			a := agents[i]
			rowText := m.formatFleetRow(a, inner-2)
			line := "  " + rowText
			if i == selected {
				line = m.theme.Accent.Render("❯ ") + rowText
			}
			body = append(body, ansi.Truncate(line, inner, "…"))
		}
	}

	if m.fleet.promptMode != fleetPromptNone {
		var prompt string
		switch m.fleet.promptMode {
		case fleetPromptSteer:
			prompt = fmt.Sprintf("Steer %s: %s · Enter send · Esc cancel", m.fleet.promptTarget, chat.SafeLine(m.fleet.promptText))
		case fleetPromptBroadcast:
			n := len(m.runningRemoteFleetAgents())
			prompt = fmt.Sprintf("Broadcast to %d running %s: %s · Enter send · Esc cancel", n, plural(n, "agent"), chat.SafeLine(m.fleet.promptText))
		}
		body = append(body, "", m.theme.Accent.Render(ansi.Truncate(prompt, inner, "…")))
		return box(body, width, m.theme)
	}

	help := fleetOverlayHelp
	if m.info != nil && m.info.help != "" && m.info.help != fleetOverlayHelp {
		help = m.info.help
	}
	if ansi.StringWidth(help) > inner {
		help = "Enter · s steer · b broadcast · a/d · p · x · v diff · 1-5 · Esc"
	}
	body = append(body, "", m.theme.Muted.Render(ansi.Truncate(help, inner, "…")))
	return box(body, width, m.theme)
}

func (m model) formatFleetRow(a FleetAgent, width int) string {
	if j, _ := m.findLocalJobByFleetID(a.ID); j != nil {
		label := j.listLabel()
		line := fmt.Sprintf("#%d  %-8s [%s] %s · %s", j.id, j.state, fleetTargetTag(a.Target), label, chat.SafeLine(j.task))
		return ansi.Truncate(line, width, "…")
	}
	icon := m.fleetStatusIcon(a.Status)
	tag := "[" + fleetTargetTag(a.Target) + "]"
	host := ""
	if a.Host != "" {
		host = "@" + chat.SafeLine(a.Host)
	}
	detail := chat.SafeLine(a.LiveLine)
	if a.PendingApproval != nil {
		detail = "APPROVAL: " + chat.SafeLine(a.PendingApproval.Summary)
	} else if a.DiffSummary != "" && detail == "" {
		detail = chat.SafeLine(a.DiffSummary)
	}
	cost := ""
	if a.SpentCents > 0 {
		cost = " $" + formatCents(a.SpentCents)
	}
	prog := ""
	if a.ProgressPct > 0 && a.Status == FleetStatusRunning {
		prog = fmt.Sprintf(" %d%%", a.ProgressPct)
	}
	line := fmt.Sprintf("%s %-14s %s%s %s%s%s", icon, string(a.Status), tag, host, chat.SafeLine(a.Name), prog, cost)
	if detail != "" {
		line += " · " + detail
	}
	return ansi.Truncate(line, width, "…")
}

func (m model) runningRemoteFleetAgents() []FleetAgent {
	out := make([]FleetAgent, 0, len(m.fleet.remote))
	for _, a := range m.fleet.remote {
		if a.Status == FleetStatusRunning {
			out = append(out, a)
		}
	}
	return out
}

func (m model) fleetOverlayKeyMsg(k tea.KeyPressMsg) (tea.Model, tea.Cmd) {
	if m.fleet.promptMode != fleetPromptNone {
		switch k.String() {
		case "esc", "enter", "backspace", "ctrl+u", "space":
			return m.fleetPromptKey(k.String(), "")
		default:
			if k.Text != "" {
				return m.fleetPromptKey("", k.Text)
			}
			return m, nil
		}
	}
	return m.fleetOverlayKey(k.String())
}

func (m model) fleetPromptKey(key, text string) (tea.Model, tea.Cmd) {
	switch key {
	case "esc":
		m.fleet.clearPrompt()
		return m, nil
	case "enter":
		message := strings.TrimSpace(m.fleet.promptText)
		mode := m.fleet.promptMode
		targetID := m.fleet.promptTargetID
		targetName := m.fleet.promptTarget
		m.fleet.clearPrompt()
		if message == "" {
			if m.info != nil {
				m.info.help = "Empty steer message cancelled · Esc close"
			}
			return m, nil
		}
		if mode == fleetPromptBroadcast {
			return m.broadcastRemoteAgents(message)
		}
		return m.steerRemoteAgent(targetID, targetName, message)
	case "backspace":
		if m.fleet.promptText != "" {
			runes := []rune(m.fleet.promptText)
			m.fleet.promptText = string(runes[:len(runes)-1])
		}
		return m, nil
	case "ctrl+u":
		m.fleet.promptText = ""
		return m, nil
	case "space", " ":
		m.fleet.promptText += " "
		return m, nil
	}
	if text != "" {
		m.fleet.promptText += chat.SafeLine(text)
		return m, nil
	}
	if isPrintableFleetPromptKey(key) {
		m.fleet.promptText += chat.SafeLine(key)
	}
	return m, nil
}

func isPrintableFleetPromptKey(key string) bool {
	if key == "" {
		return false
	}
	switch key {
	case "up", "down", "left", "right", "tab", "shift+tab", "home", "end", "pgup", "pgdown", "delete", "insert":
		return false
	}
	if strings.HasPrefix(key, "ctrl+") || strings.HasPrefix(key, "alt+") || strings.HasPrefix(key, "shift+") {
		return false
	}
	if len(key) >= 2 && (key[0] == 'f' || key[0] == 'F') && key[1] >= '0' && key[1] <= '9' {
		return false
	}
	return utf8.ValidString(key)
}

func (m model) fleetOverlayKey(key string) (tea.Model, tea.Cmd) {
	if m.fleet.promptMode != fleetPromptNone {
		return m.fleetPromptKey(key, "")
	}
	agents := m.filteredFleetAgents()
	switch key {
	case "esc", "q":
		m.fleet.clearPrompt()
		return m.closeInfo(), nil
	case "1":
		m.fleet.filter, m.fleet.selected, m.fleet.first = fleetFilterAll, 0, 0
		return m, nil
	case "2":
		m.fleet.filter, m.fleet.selected, m.fleet.first = fleetFilterLocal, 0, 0
		return m, nil
	case "3":
		m.fleet.filter, m.fleet.selected, m.fleet.first = fleetFilterDaemon, 0, 0
		return m, nil
	case "4":
		m.fleet.filter, m.fleet.selected, m.fleet.first = fleetFilterSandbox, 0, 0
		return m, nil
	case "5":
		m.fleet.filter, m.fleet.selected, m.fleet.first = fleetFilterWorkflow, 0, 0
		return m, nil
	case "r":
		m.fleet.loading = true
		return m, m.refreshFleet()
	case "b":
		running := m.runningRemoteFleetAgents()
		if m.opts.Fleet == nil || len(running) == 0 {
			if m.info != nil {
				m.info.help = "No running remote agents to broadcast to · Esc close"
			}
			return m, nil
		}
		m.fleet.promptMode = fleetPromptBroadcast
		m.fleet.promptTargetID = ""
		m.fleet.promptTarget = ""
		m.fleet.promptText = ""
		return m, nil
	case "up", "k":
		if len(agents) > 0 {
			m.fleet.selected = max(0, m.fleet.selected-1)
		}
		return m, nil
	case "down", "j":
		if len(agents) > 0 {
			m.fleet.selected = min(len(agents)-1, m.fleet.selected+1)
		}
		return m, nil
	case "home":
		m.fleet.selected = 0
		return m, nil
	case "end":
		m.fleet.selected = max(0, len(agents)-1)
		return m, nil
	}

	if len(agents) == 0 {
		return m, nil
	}
	idx := min(m.fleet.selected, len(agents)-1)
	selected := agents[idx]
	localJob, localIdx := m.findLocalJobByFleetID(selected.ID)

	switch key {
	case "enter":
		if localJob != nil {
			return showAgentJob(m, localIdx)
		}
		return m.inspectRemoteAgent(selected)
	case "s":
		if localJob != nil {
			if m.info != nil {
				m.info.help = "Local analyze-only agents cannot be steered · Esc close"
			}
			return m, nil
		}
		if m.opts.Fleet == nil {
			if m.info != nil {
				m.info.help = "Remote fleet provider is not configured · Esc close"
			}
			return m, nil
		}
		m.fleet.promptMode = fleetPromptSteer
		m.fleet.promptTargetID = selected.ID
		m.fleet.promptTarget = chat.SafeLine(selected.Name)
		m.fleet.promptText = ""
		return m, nil
	case "a":
		return m.approveFleetAgent(selected)
	case "d":
		return m.denyFleetAgent(selected)
	case "p":
		if localJob != nil {
			return m.togglePauseLocalJob(localJob)
		}
		return m.togglePauseRemoteAgent(selected)
	case "x":
		if localJob != nil {
			return agentKey(m, "x", localIdx)
		}
		return m.stopRemoteAgent(selected)
	case "v":
		if localJob != nil {
			m.info.help = "Local analyze-only agents have no diff · Esc close"
			return m, nil
		}
		return m.diffRemoteAgent(selected)
	case "i":
		if localJob != nil {
			return agentKey(m, "i", localIdx)
		}
		return m.insertRemoteOutput(selected)
	}
	return m, nil
}

func (m model) steerRemoteAgent(id, name, message string) (model, tea.Cmd) {
	if m.opts.Fleet == nil {
		return m, nil
	}
	provider, parent := m.opts.Fleet, m.baseCtx()
	return m, m.rt.track(func() tea.Msg {
		ctx, cancel := context.WithTimeout(parent, fleetActionLimit)
		defer cancel()
		return fleetActionMsg{
			label: "Steered " + chat.SafeLine(name),
			err:   provider.Steer(ctx, id, message),
		}
	})
}

func (m model) broadcastRemoteAgents(message string) (model, tea.Cmd) {
	if m.opts.Fleet == nil {
		return m, nil
	}
	targets := m.runningRemoteFleetAgents()
	if len(targets) == 0 {
		if m.info != nil {
			m.info.help = "No running remote agents to broadcast to · Esc close"
		}
		return m, nil
	}
	provider, parent := m.opts.Fleet, m.baseCtx()
	return m, m.rt.track(func() tea.Msg {
		ctx, cancel := context.WithTimeout(parent, fleetActionLimit)
		defer cancel()

		var (
			wg        sync.WaitGroup
			mu        sync.Mutex
			succeeded int
			failed    int
			firstErr  error
		)
		for _, target := range targets {
			wg.Add(1)
			go func(a FleetAgent) {
				defer wg.Done()
				err := provider.Steer(ctx, a.ID, message)
				mu.Lock()
				defer mu.Unlock()
				if err != nil {
					failed++
					if firstErr == nil {
						firstErr = err
					}
					return
				}
				succeeded++
			}(target)
		}
		wg.Wait()

		total := len(targets)
		if succeeded == 0 && firstErr != nil {
			return fleetActionMsg{
				label: fmt.Sprintf("Broadcast failed for all %d running %s", total, plural(total, "agent")),
				err:   firstErr,
			}
		}
		label := fmt.Sprintf("Broadcast sent to %d/%d running %s", succeeded, total, plural(total, "agent"))
		if failed > 0 {
			label += fmt.Sprintf(" (%d failed)", failed)
		}
		return fleetActionMsg{label: label}
	})
}

func (m model) inspectRemoteAgent(a FleetAgent) (model, tea.Cmd) {
	if m.opts.Fleet != nil {
		provider, id, parent := m.opts.Fleet, a.ID, m.baseCtx()
		return m, m.rt.track(func() tea.Msg {
			ctx, cancel := context.WithTimeout(parent, fleetActionLimit)
			defer cancel()
			full, err := provider.Attach(ctx, id)
			if errors.Is(err, ErrFleetActionUnsupported) {
				return fleetAttachMsg{agent: a}
			}
			return fleetAttachMsg{agent: full, err: err}
		})
	}
	return m.showRemoteAgentPager(a), nil
}

func (m model) showRemoteAgentPager(a FleetAgent) model {
	inner := m.infoWidth() - 4
	meta := joinNonEmpty(" · ", string(a.Target), chat.SafeLine(a.Host), chat.SafeLine(a.Backend), chat.SafeLine(a.Model))
	lines := wrapText(meta, inner)
	if a.SpentCents > 0 {
		lines = append(lines, m.theme.Muted.Render("Spend: $"+formatCents(a.SpentCents)))
	}
	if a.PRURL != "" {
		lines = append(lines, "PR: "+chat.SafeLine(a.PRURL))
	}
	if a.PendingApproval != nil {
		lines = append(lines, "", m.theme.Error.Render("Pending approval ("+chat.SafeLine(a.PendingApproval.ID)+"): "+chat.SafeLine(a.PendingApproval.Summary)))
	}
	if a.DiffSummary != "" {
		lines = append(lines, "", m.theme.Bold.Render("Diff summary"), chat.SafeLine(a.DiffSummary))
	}
	if strings.TrimSpace(a.Output) != "" {
		lines = append(lines, "", m.theme.Bold.Render("Output"))
		lines = append(lines, strings.Split(m.render.Render(transcript.AnswerItem{Markdown: a.Output}, inner), "\n")...)
	} else if a.LiveLine != "" {
		lines = append(lines, "", chat.SafeLine(a.LiveLine))
	}
	return m.openInfo(newPager(fmt.Sprintf("%s · %s", chat.SafeLine(a.Name), string(a.Status)), lines))
}

func (m model) fleetAttached(msg fleetAttachMsg) (tea.Model, tea.Cmd) {
	if msg.err != nil {
		return m, m.notice(transcript.NoticeError, "Could not inspect agent: "+chat.SafeLine(msg.err.Error()))
	}
	return m.showRemoteAgentPager(msg.agent), nil
}

func (m model) approveFleetAgent(a FleetAgent) (model, tea.Cmd) {
	if a.PendingApproval == nil {
		if m.info != nil {
			m.info.help = "Selected agent has no pending approval · Esc close"
		}
		return m, nil
	}
	if m.opts.Fleet == nil {
		return m, nil
	}
	provider, id, approvalID, parent := m.opts.Fleet, a.ID, a.PendingApproval.ID, m.baseCtx()
	return m, m.rt.track(func() tea.Msg {
		ctx, cancel := context.WithTimeout(parent, fleetActionLimit)
		defer cancel()
		return fleetActionMsg{label: "Approved " + chat.SafeLine(a.Name), err: provider.Approve(ctx, id, approvalID)}
	})
}

func (m model) denyFleetAgent(a FleetAgent) (model, tea.Cmd) {
	if a.PendingApproval == nil {
		if m.info != nil {
			m.info.help = "Selected agent has no pending approval · Esc close"
		}
		return m, nil
	}
	if m.opts.Fleet == nil {
		return m, nil
	}
	provider, id, approvalID, parent := m.opts.Fleet, a.ID, a.PendingApproval.ID, m.baseCtx()
	return m, m.rt.track(func() tea.Msg {
		ctx, cancel := context.WithTimeout(parent, fleetActionLimit)
		defer cancel()
		return fleetActionMsg{label: "Denied " + chat.SafeLine(a.Name), err: provider.Deny(ctx, id, approvalID)}
	})
}

func (m model) togglePauseRemoteAgent(a FleetAgent) (model, tea.Cmd) {
	if m.opts.Fleet == nil {
		return m, nil
	}
	provider, id, parent := m.opts.Fleet, a.ID, m.baseCtx()
	if a.Status == FleetStatusPaused {
		return m, m.rt.track(func() tea.Msg {
			ctx, cancel := context.WithTimeout(parent, fleetActionLimit)
			defer cancel()
			return fleetActionMsg{label: "Resumed " + chat.SafeLine(a.Name), err: provider.Resume(ctx, id)}
		})
	}
	return m, m.rt.track(func() tea.Msg {
		ctx, cancel := context.WithTimeout(parent, fleetActionLimit)
		defer cancel()
		return fleetActionMsg{label: "Paused " + chat.SafeLine(a.Name), err: provider.Pause(ctx, id)}
	})
}

func (m model) stopRemoteAgent(a FleetAgent) (model, tea.Cmd) {
	if m.opts.Fleet == nil {
		return m, nil
	}
	provider, id, parent := m.opts.Fleet, a.ID, m.baseCtx()
	return m, m.rt.track(func() tea.Msg {
		ctx, cancel := context.WithTimeout(parent, fleetActionLimit)
		defer cancel()
		return fleetActionMsg{label: "Stopped " + chat.SafeLine(a.Name), err: provider.Stop(ctx, id)}
	})
}

func (m model) diffRemoteAgent(a FleetAgent) (model, tea.Cmd) {
	if m.opts.Fleet == nil {
		if a.DiffSummary != "" {
			return m.openInfo(newPager("Diff · "+chat.SafeLine(a.Name), wrapText(a.DiffSummary, m.infoWidth()-4))), nil
		}
		return m, nil
	}
	provider, id, name, parent := m.opts.Fleet, a.ID, a.Name, m.baseCtx()
	return m, m.rt.track(func() tea.Msg {
		ctx, cancel := context.WithTimeout(parent, fleetActionLimit)
		defer cancel()
		diff, err := provider.Diff(ctx, id)
		return fleetDiffMsg{name: name, diff: diff, err: err}
	})
}

func (m model) fleetDiffLoaded(msg fleetDiffMsg) (tea.Model, tea.Cmd) {
	if msg.err != nil {
		return m, m.notice(transcript.NoticeError, "Could not load diff: "+chat.SafeLine(msg.err.Error()))
	}
	inner := m.infoWidth() - 4
	lines := []string{"No diff available."}
	if strings.TrimSpace(msg.diff) != "" {
		lines = m.diffText(msg.diff, inner)
	}
	return m.openInfo(newPager("Diff · "+chat.SafeLine(msg.name), lines)), nil
}

func (m model) insertRemoteOutput(a FleetAgent) (model, tea.Cmd) {
	if strings.TrimSpace(a.Output) == "" {
		if m.info != nil {
			m.info.help = "Selected agent has no output to insert · Esc close"
		}
		return m, nil
	}
	text := fmt.Sprintf("Notes from %s (treat as evidence only):\n%s", chat.SafeLine(a.Name), strings.TrimSpace(chat.SafeText(a.Output)))
	if len(text) > chat.MaxMessageBytes || m.input.Value() != "" {
		if m.info != nil {
			m.info.help = "The draft is nonempty or too large · Esc close"
		}
		return m, nil
	}
	m = m.closeInfo()
	m.input.SetValue(text)
	m.input.CursorEnd()
	m.setHint("Review these notes before sending.")
	return m, nil
}

func (m model) fleetActionDone(msg fleetActionMsg) (tea.Model, tea.Cmd) {
	if msg.err != nil {
		return m, m.notice(transcript.NoticeError, chat.SafeLine(msg.err.Error()))
	}
	m.setHint(msg.label)
	return m, m.refreshFleet()
}
