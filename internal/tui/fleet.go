package tui

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"sort"
	"strings"
	"sync"
	"time"
	"unicode"
	"unicode/utf8"

	tea "charm.land/bubbletea/v2"
	"github.com/charmbracelet/x/ansi"

	"github.com/nullify-platform/cli/internal/chat"
	"github.com/nullify-platform/cli/internal/output"
	"github.com/nullify-platform/cli/internal/termsafe"
	"github.com/nullify-platform/cli/internal/tui/transcript"
)

const (
	// fleetRailMinWidth is the minimum terminal width at which the collapsible right-hand Fleet Rail renders.
	fleetRailMinWidth    = 116
	fleetActionLimit     = 30 * time.Second
	fleetRefreshInterval = 3 * time.Second
	fleetOverlayHelp     = "Enter inspect · n next approval · / filter · N spawn · s steer · b broadcast · a/d · p · x · v diff · 1-5 · Esc"
)

var fleetBackoffSchedule = []time.Duration{
	3 * time.Second,
	6 * time.Second,
	15 * time.Second,
	30 * time.Second,
}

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
	// Request is all of the request. When it is set, the person sees all of it before an approval, or cannot approve.
	Request string
	// AnswerCommand is the shell command that answers the request, for a request that does not fit on the screen.
	AnswerCommand string
	// Digest identifies what the person sees. The provider refuses an answer when the request is another one by then.
	Digest string
}

// FleetAgent is the unified representation of local, remote daemon, cloud sandbox, and workflow agents.
type FleetAgent struct {
	ID                string
	Name              string
	Target            FleetTarget
	Host              string
	Backend           string
	Model             string
	Status            FleetStatus
	StartedAt         time.Time
	UpdatedAt         time.Time
	LiveLine          string
	ProgressPct       int
	SpentMicrocredits int64
	PendingApproval   *FleetApproval
	DiffSummary       string
	PRURL             string
	Output            string
}

// FleetProvider supplies remote daemon and cloud sandbox agents merged with local TUI agent jobs.
type FleetProvider interface {
	List(ctx context.Context) ([]FleetAgent, error)
	Attach(ctx context.Context, id string) (FleetAgent, error)
	Approve(ctx context.Context, id string, approval FleetApproval) error
	Deny(ctx context.Context, id string, approval FleetApproval) error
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
	ApproveFn func(ctx context.Context, id string, approval FleetApproval) error
	DenyFn    func(ctx context.Context, id string, approval FleetApproval) error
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

func (c FleetCallbacks) Approve(ctx context.Context, id string, approval FleetApproval) error {
	if c.ApproveFn == nil {
		return ErrFleetActionUnsupported
	}
	return c.ApproveFn(ctx, id, approval)
}

func (c FleetCallbacks) Deny(ctx context.Context, id string, approval FleetApproval) error {
	if c.DenyFn == nil {
		return ErrFleetActionUnsupported
	}
	return c.DenyFn(ctx, id, approval)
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
	fleetPromptSearch
)

type fleetConfirmMode int

const (
	fleetConfirmNone fleetConfirmMode = iota
	fleetConfirmStop
	fleetConfirmApprove
	fleetConfirmDeny
	fleetConfirmSpawn
)

type fleetState struct {
	railOpen     bool
	filter       fleetFilter
	searchQuery  string
	selectedID   string
	selected     int
	first        int
	remote       []FleetAgent
	version      uint64
	lastErr      string
	loading      bool
	inFlight     bool
	refreshSeq   uint64
	errorStreak  int
	tickGen      int
	tickInterval time.Duration
	cancelTick   context.CancelFunc

	promptMode     fleetPromptMode
	promptTargetID string
	promptTarget   string
	promptText     string
	promptCursor   int

	confirmMode  fleetConfirmMode
	confirmAgent FleetAgent
	// refusal says why the last approval did not start. The next key clears it.
	refusal string
}

func (f *fleetState) clearPrompt() {
	f.promptMode = fleetPromptNone
	f.promptTargetID = ""
	f.promptTarget = ""
	f.promptText = ""
	f.promptCursor = 0
}

func (f *fleetState) clearConfirm() {
	f.confirmMode = fleetConfirmNone
	f.confirmAgent = FleetAgent{}
}

func (m *model) bumpFleetVersion() {
	m.fleet.version++
}

func (m model) fleetOverlayModalActive() bool {
	return m.fleet.promptMode != fleetPromptNone || m.fleet.confirmMode != fleetConfirmNone
}

type (
	fleetLoadedMsg struct {
		seq    uint64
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
		agent         FleetAgent
		err           error
		returnToFleet bool
	}
	fleetDiffMsg struct {
		name          string
		diff          string
		err           error
		returnToFleet bool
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

func fleetSectionForStatus(status FleetStatus) string {
	switch status {
	case FleetStatusNeedsApproval:
		return "NEEDS YOU"
	case FleetStatusRunning:
		return "RUNNING"
	case FleetStatusPaused:
		return "PAUSED"
	default:
		return "DONE / FAILED"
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

func (m model) nextFleetInterval() time.Duration {
	if m.fleet.tickInterval > 0 {
		if m.fleet.errorStreak == 0 {
			return m.fleet.tickInterval
		}
		mult := 1 << min(m.fleet.errorStreak, 3)
		return m.fleet.tickInterval * time.Duration(mult)
	}
	idx := min(m.fleet.errorStreak, len(fleetBackoffSchedule)-1)
	return fleetBackoffSchedule[idx]
}

func (m *model) scheduleFleetTick() tea.Cmd {
	if !m.fleetAutoRefreshActive() {
		m.stopFleetTick()
		return nil
	}
	m.stopFleetTick()
	gen := m.fleet.tickGen
	interval := m.nextFleetInterval()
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
	if m.fleet.inFlight {
		return m, m.scheduleFleetTick()
	}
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
		m.scrollback.resizeViewport(m.render, m.mainWidth(), m.height)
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

func (m model) openFleetOverlayPanel() model {
	m.fleet.clearPrompt()
	m.fleet.clearConfirm()
	agents := m.filteredFleetAgents()
	m.syncFleetSelection(agents)
	return m.openInfo(&infoPanel{
		kind:  infoFleet,
		title: agentListTitle,
		help:  fleetOverlayHelp,
	})
}

func (m model) openFleetOverlay() (model, tea.Cmd) {
	all := m.allFleetAgents()
	if len(all) == 0 && m.opts.Fleet == nil {
		m.setHint("No jobs yet. Type /agent or /workflow to start one.")
		return m, nil
	}
	m = m.openFleetOverlayPanel()
	m.stopFleetTick()
	return m, m.refreshFleet()
}

func (m *model) refreshFleet() tea.Cmd {
	provider := m.opts.Fleet
	if provider == nil || m.fleet.inFlight {
		return nil
	}
	m.fleet.refreshSeq++
	m.fleet.inFlight = true
	seq := m.fleet.refreshSeq
	parent := m.baseCtx()
	return m.rt.track(func() tea.Msg {
		ctx, cancel := context.WithTimeout(parent, actionTimeout)
		defer cancel()
		agents, err := provider.List(ctx)
		return fleetLoadedMsg{seq: seq, agents: agents, err: err}
	})
}

func (m model) fleetLoaded(msg fleetLoadedMsg) (tea.Model, tea.Cmd) {
	if msg.seq != 0 && msg.seq != m.fleet.refreshSeq {
		return m, nil
	}
	m.fleet.inFlight = false
	m.fleet.loading = false
	if msg.err != nil {
		m.fleet.lastErr = chat.SafeLine(msg.err.Error())
		m.fleet.errorStreak++
	} else {
		m.fleet.lastErr = ""
		m.fleet.errorStreak = 0
		m.fleet.remote = slices.Clone(msg.agents)
		m.bumpFleetVersion()
		filtered := m.filteredFleetAgents()
		m.syncFleetSelection(filtered)
	}
	if m.fleetAutoRefreshActive() {
		return m, m.scheduleFleetTick()
	}
	m.stopFleetTick()
	return m, nil
}

// fleetSelectedIndex resolves the active cursor position by identity (selectedID) first,
// preventing 3s auto-refresh re-sorting from shifting the cursor onto another agent.
func (m model) fleetSelectedIndex(agents []FleetAgent) int {
	if len(agents) == 0 {
		return 0
	}
	if m.fleet.selectedID != "" {
		for i, a := range agents {
			if a.ID == m.fleet.selectedID {
				return i
			}
		}
	}
	return min(max(0, m.fleet.selected), len(agents)-1)
}

func (m *model) syncFleetSelection(agents []FleetAgent) {
	if len(agents) == 0 {
		m.fleet.selected = 0
		m.fleet.selectedID = ""
		m.fleet.first = 0
		return
	}
	idx := m.fleetSelectedIndex(agents)
	m.fleet.selected = idx
	m.fleet.selectedID = agents[idx].ID
}

func (m *model) selectFleetIndex(agents []FleetAgent, idx int) {
	if len(agents) == 0 {
		m.fleet.selected = 0
		m.fleet.selectedID = ""
		m.fleet.first = 0
		return
	}
	idx = max(0, min(idx, len(agents)-1))
	m.fleet.selected = idx
	m.fleet.selectedID = agents[idx].ID
}

// allFleetAgents merges local agent jobs and remote FleetProvider agents, sorted by priority.
// Results are memoized on m.cache keyed by m.fleet.version to avoid sorting and concatenating on every View().
func (m model) allFleetAgents() []FleetAgent {
	if m.fleet.version > 0 {
		if cached, ok := m.cache.cachedFleet(m.fleet.version); ok && len(cached) == len(m.agentJobs)+len(m.fleet.remote) {
			return cached
		}
	}
	out := make([]FleetAgent, 0, len(m.agentJobs)+len(m.fleet.remote))
	for _, j := range m.agentJobs {
		out = append(out, j.toFleetAgent())
	}
	out = append(out, m.fleet.remote...)
	sortFleetAgents(out)
	if m.fleet.version > 0 {
		m.cache.storeFleet(m.fleet.version, out)
	}
	return out
}

func fleetAgentMatchesSearch(a FleetAgent, query string) bool {
	tokens := strings.Fields(strings.ToLower(strings.TrimSpace(query)))
	if len(tokens) == 0 {
		return true
	}
	haystack := strings.ToLower(strings.Join([]string{
		a.ID, a.Name, string(a.Target), a.Host, a.Backend, a.Model, string(a.Status), a.LiveLine, a.DiffSummary,
	}, " "))
	for _, tok := range tokens {
		if !strings.Contains(haystack, tok) {
			return false
		}
	}
	return true
}

func (m model) filteredFleetAgents() []FleetAgent {
	all := m.allFleetAgents()
	if m.fleet.filter == fleetFilterAll && strings.TrimSpace(m.fleet.searchQuery) == "" {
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
		if want != "" && a.Target != want {
			continue
		}
		if !fleetAgentMatchesSearch(a, m.fleet.searchQuery) {
			continue
		}
		out = append(out, a)
	}
	return out
}

// fleetCounts computes needsApproval, running, and total counts in O(N) without sorting or allocating.
func (m model) fleetCounts() (needsApproval, running, total int) {
	for _, j := range m.agentJobs {
		total++
		if j.state == "running" {
			running++
		}
	}
	for _, a := range m.fleet.remote {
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

func (m model) fleetTotalSpend() int64 {
	var total int64
	for _, a := range m.fleet.remote {
		if a.SpentMicrocredits > 0 {
			total += a.SpentMicrocredits
		}
	}
	return total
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
	spend := m.fleetTotalSpend()

	header := m.theme.Bold.Render(fmt.Sprintf("Fleet (%d)", total))
	var badges []string
	if approvals > 0 {
		badges = append(badges, m.theme.Error.Render(fmt.Sprintf("!%d", approvals)))
	}
	if running > 0 {
		badges = append(badges, m.theme.Accent.Render(fmt.Sprintf("●%d", running)))
	}
	if spend > 0 {
		badges = append(badges, m.theme.Muted.Render(output.Credits(spend)))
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
		shown := 0
		for i, a := range agents {
			remaining := len(agents) - i
			maxBodyRow := height - 1
			if remaining > 1 && len(rows) >= maxBodyRow-1 {
				break
			}
			if len(rows) >= maxBodyRow {
				break
			}
			shown++
			icon := m.fleetStatusIcon(a.Status)
			tag := m.theme.Muted.Render("[" + fleetTargetTag(a.Target) + "]")
			host := ""
			if a.Target == FleetTargetDaemon && a.Host != "" && a.Host != "local" {
				host = m.theme.Muted.Render("@" + chat.SafeLine(a.Host))
			}
			meta := ""
			if a.ProgressPct > 0 && a.Status == FleetStatusRunning {
				meta = fmt.Sprintf(" %d%%", a.ProgressPct)
			}
			if a.SpentMicrocredits > 0 {
				meta += " " + output.Credits(a.SpentMicrocredits)
			}
			line := fmt.Sprintf(" %s %s%s %s%s", icon, tag, host, chat.SafeLine(a.Name), m.theme.Muted.Render(meta))
			rows = append(rows, ansi.Truncate(line, width, "…"))

			detailLimit := maxBodyRow
			if i < len(agents)-1 {
				detailLimit = maxBodyRow - 1
			}
			if len(rows) < detailLimit {
				detail := chat.SafeLine(a.LiveLine)
				if a.PendingApproval != nil {
					detail = "APPROVE: " + chat.SafeLine(a.PendingApproval.Summary)
					rows = append(rows, ansi.Truncate("   "+m.theme.Error.Render(detail), width, "…"))
				} else if detail != "" {
					rows = append(rows, ansi.Truncate("   "+m.theme.Muted.Render(detail), width, "…"))
				}
			}
		}
		if hidden := len(agents) - shown; hidden > 0 && len(rows) < height-1 {
			badge := fmt.Sprintf(" +%d more · click or /agents", hidden)
			rows = append(rows, ansi.Truncate(m.theme.Accent.Render(badge), width, "…"))
		}
	}

	for len(rows) < height-1 {
		rows = append(rows, "")
	}
	if height > 0 {
		footer := m.theme.Muted.Render(" F5 hide · click open")
		rows = append(rows, ansi.Truncate(footer, width, "…"))
	}
	return rows[:height]
}

type fleetDisplayRow struct {
	sectionHeader string
	agentIndex    int // -1 for section headers
}

func buildFleetDisplayRows(agents []FleetAgent) []fleetDisplayRow {
	if len(agents) == 0 {
		return nil
	}
	counts := map[string]int{}
	for _, a := range agents {
		counts[fleetSectionForStatus(a.Status)]++
	}
	rows := make([]fleetDisplayRow, 0, len(agents)+4)
	lastSec := ""
	for i, a := range agents {
		sec := fleetSectionForStatus(a.Status)
		if sec != lastSec {
			rows = append(rows, fleetDisplayRow{
				sectionHeader: fmt.Sprintf("%s (%d)", sec, counts[sec]),
				agentIndex:    -1,
			})
			lastSec = sec
		}
		rows = append(rows, fleetDisplayRow{agentIndex: i})
	}
	return rows
}

func fleetDisplayRowForAgent(drows []fleetDisplayRow, agentIdx int) int {
	for i, dr := range drows {
		if dr.agentIndex == agentIdx {
			return i
		}
	}
	return 0
}

func (m model) fleetOverlayHeaderCount() int {
	n := 3 + len(m.fleetRefusalRows(m.infoWidth()-4)) // title + tabs + blank line
	if m.fleet.searchQuery != "" {
		n++
	}
	if m.fleet.lastErr != "" {
		n++
	}
	return n
}

func (m model) fleetOverlayWindow(agents []FleetAgent) (listWindow, []fleetDisplayRow, int) {
	width := m.infoWidth()
	drows := buildFleetDisplayRows(agents)
	selectedAgent := m.fleetSelectedIndex(agents)
	selectedRow := fleetDisplayRowForAgent(drows, selectedAgent)
	win := m.listWindow(m.fleetOverlayHeaderCount(), width, m.fleet.first, selectedRow, len(drows))
	return win, drows, selectedAgent
}

// fleetOverlayView renders the interactive multi-agent Fleet Overlay inside an infoPanel box.
func (m model) fleetOverlayView() string {
	width := m.infoWidth()
	inner := width - 4
	agents := m.filteredFleetAgents()
	approvals, running, total := m.fleetCounts()
	spend := m.fleetTotalSpend()

	title := fmt.Sprintf("Agent Fleet · %d total", total)
	if approvals > 0 {
		title += fmt.Sprintf(" · %d needs approval", approvals)
	}
	if running > 0 {
		title += fmt.Sprintf(" · %d running", running)
	}
	if spend > 0 {
		title += " · " + output.Credits(spend)
	}
	body := []string{m.theme.Bold.Render(ansi.Truncate(title, inner, "…"))}

	if m.fleet.confirmMode == fleetConfirmApprove && m.fleet.confirmAgent.PendingApproval != nil && m.fleet.confirmAgent.PendingApproval.Request != "" {
		body = append(body, fleetRequestRows(m.fleet.confirmAgent, inner)...)
		body = append(body, m.renderFleetConfirmBar(inner))
		return box(body, width, m.theme)
	}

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
	if m.fleet.searchQuery != "" {
		body = append(body, m.theme.Accent.Render(ansi.Truncate("Filter: "+chat.SafeLine(m.fleet.searchQuery)+" (press / to edit, Esc to clear)", inner, "…")))
	}
	if m.fleet.lastErr != "" {
		body = append(body, m.theme.Error.Render(ansi.Truncate("Remote refresh failed: "+m.fleet.lastErr, inner, "…")))
	}
	for _, row := range m.fleetRefusalRows(inner) {
		body = append(body, m.theme.Error.Render(row))
	}
	body = append(body, "")

	if len(agents) == 0 {
		body = append(body, m.theme.Muted.Render("No agents match this filter."))
	} else {
		rows, drows, selected := m.fleetOverlayWindow(agents)
		for i := rows.first; i < rows.last; i++ {
			dr := drows[i]
			if dr.agentIndex < 0 {
				style := m.theme.Muted
				if strings.HasPrefix(dr.sectionHeader, "NEEDS YOU") {
					style = m.theme.Error
				} else if strings.HasPrefix(dr.sectionHeader, "RUNNING") {
					style = m.theme.Accent
				}
				body = append(body, ansi.Truncate(style.Render("── "+dr.sectionHeader+" ──"), inner, "…"))
				continue
			}
			a := agents[dr.agentIndex]
			rowText := m.formatFleetRow(a, inner-2)
			line := "  " + rowText
			if dr.agentIndex == selected {
				line = m.theme.Accent.Render("❯ ") + rowText
			}
			body = append(body, ansi.Truncate(line, inner, "…"))
		}
	}

	if m.fleet.confirmMode != fleetConfirmNone {
		body = append(body, "", m.renderFleetConfirmBar(inner))
		return box(body, width, m.theme)
	}

	if m.fleet.promptMode != fleetPromptNone {
		body = append(body, "", m.renderFleetPromptBar(inner))
		return box(body, width, m.theme)
	}

	help := fleetOverlayHelp
	if m.info != nil && m.info.help != "" && m.info.help != fleetOverlayHelp {
		help = m.info.help
	}
	if ansi.StringWidth(help) > inner {
		help = "Enter · n approval · / filter · N spawn · s · b · a/d · p · x · v · 1-5 · Esc"
	}
	body = append(body, "", m.theme.Muted.Render(ansi.Truncate(help, inner, "…")))
	return box(body, width, m.theme)
}

// fleetRequestRows returns the rows of the request that waits on a. No text is left out, spaces stay, and a mark shows
// a line that goes on in the next row.
func fleetRequestRows(a FleetAgent, inner int) []string {
	if a.PendingApproval == nil || a.PendingApproval.Request == "" {
		return nil
	}
	return commandRows(termsafe.Visible(strings.TrimRight(a.PendingApproval.Request, "\n")), inner)
}

// fleetRequestFits reports whether the screen shows all of the request that waits on a.
func (m model) fleetRequestFits(a FleetAgent) bool {
	const around, narrowest = 7, 40
	return a.PendingApproval == nil || a.PendingApproval.Request == "" || m.mainWidth() >= narrowest && len(fleetRequestRows(a, m.infoWidth()-4)) <= m.height-around
}

// fleetRefusalRows returns why the last approval did not start, in full.
func (m model) fleetRefusalRows(inner int) []string {
	if m.fleet.refusal == "" {
		return nil
	}
	return transcript.HardWrapCells(m.fleet.refusal, max(inner, 1))
}

func (m model) refuseLongRequest(a FleetAgent) model {
	m.fleet.clearConfirm()
	m.fleet.refusal = "This request does not fit here, so you cannot approve it here. Run: " + chat.SafeLine(a.PendingApproval.AnswerCommand)
	return m
}

func (m model) renderFleetConfirmBar(inner int) string {
	a := m.fleet.confirmAgent
	switch m.fleet.confirmMode {
	case fleetConfirmStop:
		msg := fmt.Sprintf("Stop %s? Press y to confirm · n/Esc cancel", chat.SafeLine(a.Name))
		return m.theme.Error.Render(ansi.Truncate(msg, inner, "…"))
	case fleetConfirmApprove:
		summary := ""
		if a.PendingApproval != nil {
			summary = chat.SafeLine(a.PendingApproval.Summary)
		}
		msg := fmt.Sprintf("Approve %s (%s)? Press y confirm · n/Esc cancel", chat.SafeLine(a.Name), summary)
		return m.theme.Accent.Render(ansi.Truncate(msg, inner, "…"))
	case fleetConfirmDeny:
		summary := ""
		if a.PendingApproval != nil {
			summary = chat.SafeLine(a.PendingApproval.Summary)
		}
		msg := fmt.Sprintf("Deny %s (%s)? Press y confirm · n/Esc cancel", chat.SafeLine(a.Name), summary)
		return m.theme.Error.Render(ansi.Truncate(msg, inner, "…"))
	case fleetConfirmSpawn:
		msg := "Spawn: 1 Local (/agent) · 2 Daemon (/daemon new) · 3 Sandbox (/sandbox new) · Esc cancel"
		return m.theme.Accent.Render(ansi.Truncate(msg, inner, "…"))
	default:
		return ""
	}
}

func (m model) renderFleetPromptBar(inner int) string {
	var prefix, suffix string
	switch m.fleet.promptMode {
	case fleetPromptSteer:
		prefix = fmt.Sprintf("Steer %s: ", m.fleet.promptTarget)
		suffix = " · Enter send · Esc cancel"
	case fleetPromptBroadcast:
		n := len(m.filteredRunningRemoteFleetAgents())
		prefix = fmt.Sprintf("Broadcast to %d running %s: ", n, plural(n, "agent"))
		suffix = " · Enter send · Esc cancel"
	case fleetPromptSearch:
		prefix = "Search: "
		suffix = " · Enter apply · Esc clear"
	}
	runes := []rune(chat.SafeLine(m.fleet.promptText))
	cur := max(0, min(m.fleet.promptCursor, len(runes)))
	shown := string(runes)
	if cur < len(runes) {
		shown = string(runes[:cur]) + "▏" + string(runes[cur:])
	}
	avail := max(8, inner-transcript.Cells(prefix)-transcript.Cells(suffix))
	scrolled := transcript.TailCells(shown, avail)
	return m.theme.Accent.Render(prefix + scrolled + suffix)
}

func (m model) pointFleetList(msg tea.MouseMsg) model {
	agents := m.filteredFleetAgents()
	if len(agents) == 0 {
		return m
	}
	win, drows, selected := m.fleetOverlayWindow(agents)
	m.fleet.first = win.first
	e := msg.Mouse()
	if e.Y >= m.height-1 || e.X < 1 || e.X >= win.width-1 {
		return m
	}
	switch msg.(type) {
	case tea.MouseClickMsg:
		if e.Button == tea.MouseLeft {
			rowIdx := win.first + e.Y - win.top
			if rowIdx >= win.first && rowIdx < win.last && rowIdx < len(drows) {
				if aIdx := drows[rowIdx].agentIndex; aIdx >= 0 {
					m.selectFleetIndex(agents, aIdx)
				}
			}
		}
	case tea.MouseWheelMsg:
		switch e.Button {
		case tea.MouseWheelUp:
			m.selectFleetIndex(agents, max(0, selected-1))
		case tea.MouseWheelDown:
			m.selectFleetIndex(agents, min(len(agents)-1, selected+1))
		}
		m.persistFleetWindow(agents)
	}
	return m
}

func (m *model) persistFleetWindow(agents []FleetAgent) {
	if len(agents) == 0 {
		m.fleet.first = 0
		return
	}
	win, _, _ := m.fleetOverlayWindow(agents)
	m.fleet.first = win.first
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
	if a.SpentMicrocredits > 0 {
		cost = " " + output.Credits(a.SpentMicrocredits)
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

// filteredRunningRemoteFleetAgents returns running remote agents matching the currently active Fleet filter tab and search query.
func (m model) filteredRunningRemoteFleetAgents() []FleetAgent {
	filtered := m.filteredFleetAgents()
	out := make([]FleetAgent, 0, len(filtered))
	for _, a := range filtered {
		if a.Status != FleetStatusRunning {
			continue
		}
		if j, _ := m.findLocalJobByFleetID(a.ID); j != nil {
			continue
		}
		out = append(out, a)
	}
	return out
}

func (m model) fleetOverlayKeyMsg(k tea.KeyPressMsg, quiet bool) (tea.Model, tea.Cmd) {
	if m.fleet.confirmMode != fleetConfirmNone {
		return m.fleetConfirmKey(k.String(), quiet)
	}
	if m.fleet.promptMode != fleetPromptNone {
		switch k.String() {
		case "esc", "enter", "backspace", "delete", "ctrl+u", "ctrl+w", "left", "right", "home", "end", "space":
			return m.fleetPromptKey(k.String(), "")
		default:
			if k.Text != "" {
				return m.fleetPromptKey("", k.Text)
			}
			return m, nil
		}
	}
	return m.fleetOverlayKeyWithQuiet(k.String(), quiet)
}

func (m model) fleetConfirmKey(key string, quiet bool) (tea.Model, tea.Cmd) {
	mode := m.fleet.confirmMode
	agent := m.fleet.confirmAgent

	if mode == fleetConfirmSpawn {
		switch key {
		case "esc", "n", "q":
			m.fleet.clearConfirm()
			return m, nil
		case "1":
			m.fleet.clearConfirm()
			m = m.closeInfo()
			m.input.SetValue("/agent ")
			m.input.CursorEnd()
			m.setHint("Pick a role and enter a task.")
			return m, m.refreshCompletions()
		case "2":
			m.fleet.clearConfirm()
			m = m.closeInfo()
			m.input.SetValue("/daemon new ")
			m.input.CursorEnd()
			m.setHint("Enter a session name and optional --agent flag.")
			return m, m.refreshCompletions()
		case "3":
			m.fleet.clearConfirm()
			m = m.closeInfo()
			m.input.SetValue("/sandbox new ")
			m.input.CursorEnd()
			m.setHint("Enter a prompt for the cloud sandbox.")
			return m, m.refreshCompletions()
		default:
			return m, nil
		}
	}

	switch key {
	case "esc", "n", "q":
		m.fleet.clearConfirm()
		if m.info != nil {
			m.info.help = "Cancelled · Esc close"
		}
		return m, nil
	case "y", "enter":
		if !quiet {
			m.setHint("Wait a moment, then press y to confirm.")
			return m, nil
		}
		m.fleet.clearConfirm()
		switch mode {
		case fleetConfirmStop:
			if localJob, localIdx := m.findLocalJobByFleetID(agent.ID); localJob != nil {
				return agentKey(m, "x", localIdx)
			}
			return m.stopRemoteAgent(agent)
		case fleetConfirmApprove:
			if !m.fleetRequestFits(agent) {
				return m.refuseLongRequest(agent), nil
			}
			return m.approveFleetAgent(agent)
		case fleetConfirmDeny:
			return m.denyFleetAgent(agent)
		}
	}
	return m, nil
}

func (m *model) insertFleetPromptText(s string) {
	s = chat.SafeLine(s)
	if s == "" {
		return
	}
	runes := []rune(m.fleet.promptText)
	cur := max(0, min(m.fleet.promptCursor, len(runes)))
	ins := []rune(s)
	out := make([]rune, 0, len(runes)+len(ins))
	out = append(out, runes[:cur]...)
	out = append(out, ins...)
	out = append(out, runes[cur:]...)
	m.fleet.promptText = string(out)
	m.fleet.promptCursor = cur + len(ins)
	if m.fleet.promptMode == fleetPromptSearch {
		m.fleet.searchQuery = m.fleet.promptText
		m.fleet.first = 0
		m.syncFleetSelection(m.filteredFleetAgents())
	}
}

func (m model) fleetPromptKey(key, text string) (tea.Model, tea.Cmd) {
	runes := []rune(m.fleet.promptText)
	cur := max(0, min(m.fleet.promptCursor, len(runes)))

	switch key {
	case "esc":
		wasSearch := m.fleet.promptMode == fleetPromptSearch
		m.fleet.clearPrompt()
		if wasSearch {
			m.fleet.searchQuery = ""
			m.fleet.first = 0
			m.syncFleetSelection(m.filteredFleetAgents())
		}
		return m, nil
	case "enter":
		message := strings.TrimSpace(m.fleet.promptText)
		mode := m.fleet.promptMode
		targetID := m.fleet.promptTargetID
		targetName := m.fleet.promptTarget
		m.fleet.clearPrompt()
		if mode == fleetPromptSearch {
			m.fleet.searchQuery = message
			m.fleet.first = 0
			m.syncFleetSelection(m.filteredFleetAgents())
			return m, nil
		}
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
	case "left":
		m.fleet.promptCursor = max(0, cur-1)
		return m, nil
	case "right":
		m.fleet.promptCursor = min(len(runes), cur+1)
		return m, nil
	case "home":
		m.fleet.promptCursor = 0
		return m, nil
	case "end":
		m.fleet.promptCursor = len(runes)
		return m, nil
	case "backspace":
		if cur > 0 {
			m.fleet.promptText = string(append(runes[:cur-1], runes[cur:]...))
			m.fleet.promptCursor = cur - 1
			if m.fleet.promptMode == fleetPromptSearch {
				m.fleet.searchQuery = m.fleet.promptText
				m.fleet.first = 0
				m.syncFleetSelection(m.filteredFleetAgents())
			}
		}
		return m, nil
	case "delete":
		if cur < len(runes) {
			m.fleet.promptText = string(append(runes[:cur], runes[cur+1:]...))
			if m.fleet.promptMode == fleetPromptSearch {
				m.fleet.searchQuery = m.fleet.promptText
				m.fleet.first = 0
				m.syncFleetSelection(m.filteredFleetAgents())
			}
		}
		return m, nil
	case "ctrl+w":
		if cur > 0 {
			i := cur
			for i > 0 && unicode.IsSpace(runes[i-1]) {
				i--
			}
			for i > 0 && !unicode.IsSpace(runes[i-1]) {
				i--
			}
			m.fleet.promptText = string(append(runes[:i], runes[cur:]...))
			m.fleet.promptCursor = i
			if m.fleet.promptMode == fleetPromptSearch {
				m.fleet.searchQuery = m.fleet.promptText
				m.fleet.first = 0
				m.syncFleetSelection(m.filteredFleetAgents())
			}
		}
		return m, nil
	case "ctrl+u":
		m.fleet.promptText = string(runes[cur:])
		m.fleet.promptCursor = 0
		if m.fleet.promptMode == fleetPromptSearch {
			m.fleet.searchQuery = m.fleet.promptText
			m.fleet.first = 0
			m.syncFleetSelection(m.filteredFleetAgents())
		}
		return m, nil
	case "space", " ":
		m.insertFleetPromptText(" ")
		return m, nil
	}
	if text != "" {
		m.insertFleetPromptText(text)
		return m, nil
	}
	if isPrintableFleetPromptKey(key) {
		m.insertFleetPromptText(key)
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
	return m.fleetOverlayKeyWithQuiet(key, true)
}

func (m model) fleetOverlayKeyWithQuiet(key string, quiet bool) (tea.Model, tea.Cmd) {
	if m.fleet.confirmMode != fleetConfirmNone {
		return m.fleetConfirmKey(key, quiet)
	}
	if m.fleet.promptMode != fleetPromptNone {
		return m.fleetPromptKey(key, "")
	}
	m.fleet.refusal = ""
	agents := m.filteredFleetAgents()
	selectedIdx := m.fleetSelectedIndex(agents)
	switch key {
	case "esc":
		if m.fleet.searchQuery != "" {
			m.fleet.searchQuery = ""
			m.fleet.first = 0
			m.syncFleetSelection(m.filteredFleetAgents())
			return m, nil
		}
		m.fleet.clearPrompt()
		m.fleet.clearConfirm()
		return m.closeInfo(), nil
	case "q", "f5", "alt+f":
		m.fleet.clearPrompt()
		m.fleet.clearConfirm()
		return m.closeInfo(), nil
	case "1":
		m.fleet.filter, m.fleet.first = fleetFilterAll, 0
		m.fleet.selectedID, m.fleet.selected = "", 0
		m.syncFleetSelection(m.filteredFleetAgents())
		return m, nil
	case "2":
		m.fleet.filter, m.fleet.first = fleetFilterLocal, 0
		m.fleet.selectedID, m.fleet.selected = "", 0
		m.syncFleetSelection(m.filteredFleetAgents())
		return m, nil
	case "3":
		m.fleet.filter, m.fleet.first = fleetFilterDaemon, 0
		m.fleet.selectedID, m.fleet.selected = "", 0
		m.syncFleetSelection(m.filteredFleetAgents())
		return m, nil
	case "4":
		m.fleet.filter, m.fleet.first = fleetFilterSandbox, 0
		m.fleet.selectedID, m.fleet.selected = "", 0
		m.syncFleetSelection(m.filteredFleetAgents())
		return m, nil
	case "5":
		m.fleet.filter, m.fleet.first = fleetFilterWorkflow, 0
		m.fleet.selectedID, m.fleet.selected = "", 0
		m.syncFleetSelection(m.filteredFleetAgents())
		return m, nil
	case "/":
		m.fleet.promptMode = fleetPromptSearch
		m.fleet.promptText = m.fleet.searchQuery
		m.fleet.promptCursor = utf8.RuneCountInString(m.fleet.searchQuery)
		return m, nil
	case "N":
		m.fleet.confirmMode = fleetConfirmSpawn
		m.lastKey = m.now()
		return m, nil
	case "n":
		if len(agents) == 0 {
			return m, nil
		}
		for step := 1; step <= len(agents); step++ {
			cand := (selectedIdx + step) % len(agents)
			if agents[cand].Status == FleetStatusNeedsApproval {
				m.selectFleetIndex(agents, cand)
				m.persistFleetWindow(agents)
				return m, nil
			}
		}
		if m.info != nil {
			m.info.help = "No agents currently need approval · Esc close"
		}
		return m, nil
	case "r":
		m.fleet.loading = true
		return m, m.refreshFleet()
	case "b":
		running := m.filteredRunningRemoteFleetAgents()
		if m.opts.Fleet == nil || len(running) == 0 {
			if m.info != nil {
				m.info.help = "No running remote agents in this tab to broadcast to · Esc close"
			}
			return m, nil
		}
		m.fleet.promptMode = fleetPromptBroadcast
		m.fleet.promptTargetID = ""
		m.fleet.promptTarget = ""
		m.fleet.promptText = ""
		m.fleet.promptCursor = 0
		return m, nil
	case "up", "k":
		if len(agents) > 0 {
			m.selectFleetIndex(agents, max(0, selectedIdx-1))
			m.persistFleetWindow(agents)
		}
		return m, nil
	case "down", "j":
		if len(agents) > 0 {
			m.selectFleetIndex(agents, min(len(agents)-1, selectedIdx+1))
			m.persistFleetWindow(agents)
		}
		return m, nil
	case "pgup":
		if len(agents) > 0 {
			win, _, _ := m.fleetOverlayWindow(agents)
			step := max(1, win.last-win.first-1)
			m.selectFleetIndex(agents, max(0, selectedIdx-step))
			m.persistFleetWindow(agents)
		}
		return m, nil
	case "pgdown":
		if len(agents) > 0 {
			win, _, _ := m.fleetOverlayWindow(agents)
			step := max(1, win.last-win.first-1)
			m.selectFleetIndex(agents, min(len(agents)-1, selectedIdx+step))
			m.persistFleetWindow(agents)
		}
		return m, nil
	case "home":
		if len(agents) > 0 {
			m.selectFleetIndex(agents, 0)
			m.persistFleetWindow(agents)
		}
		return m, nil
	case "end":
		if len(agents) > 0 {
			m.selectFleetIndex(agents, len(agents)-1)
			m.persistFleetWindow(agents)
		}
		return m, nil
	}

	if len(agents) == 0 {
		return m, nil
	}
	selected := agents[selectedIdx]
	localJob, localIdx := m.findLocalJobByFleetID(selected.ID)

	switch key {
	case "enter":
		if localJob != nil {
			return showAgentJobFromFleet(m, localIdx)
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
		m.fleet.promptCursor = 0
		return m, nil
	case "a":
		if selected.PendingApproval == nil {
			if m.info != nil {
				m.info.help = "Selected agent has no pending approval · Esc close"
			}
			return m, nil
		}
		if m.opts.Fleet == nil {
			return m, nil
		}
		if !m.fleetRequestFits(selected) {
			return m.refuseLongRequest(selected), nil
		}
		m.fleet.confirmMode = fleetConfirmApprove
		m.fleet.confirmAgent = selected
		m.lastKey = m.now()
		return m, nil
	case "d":
		if selected.PendingApproval == nil {
			if m.info != nil {
				m.info.help = "Selected agent has no pending approval · Esc close"
			}
			return m, nil
		}
		if m.opts.Fleet == nil {
			return m, nil
		}
		m.fleet.confirmMode = fleetConfirmDeny
		m.fleet.confirmAgent = selected
		m.lastKey = m.now()
		return m, nil
	case "p":
		if localJob != nil {
			return m.togglePauseLocalJob(localJob)
		}
		return m.togglePauseRemoteAgent(selected)
	case "x":
		if localJob == nil && m.opts.Fleet == nil {
			return m, nil
		}
		m.fleet.confirmMode = fleetConfirmStop
		m.fleet.confirmAgent = selected
		m.lastKey = m.now()
		return m, nil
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
	targets := m.filteredRunningRemoteFleetAgents()
	if len(targets) == 0 {
		if m.info != nil {
			m.info.help = "No running remote agents in this tab to broadcast to · Esc close"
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
	fromFleet := m.info != nil && m.info.kind == infoFleet
	if m.opts.Fleet != nil {
		provider, id, parent := m.opts.Fleet, a.ID, m.baseCtx()
		return m, m.rt.track(func() tea.Msg {
			ctx, cancel := context.WithTimeout(parent, fleetActionLimit)
			defer cancel()
			full, err := provider.Attach(ctx, id)
			if errors.Is(err, ErrFleetActionUnsupported) {
				return fleetAttachMsg{agent: a, returnToFleet: fromFleet}
			}
			return fleetAttachMsg{agent: full, err: err, returnToFleet: fromFleet}
		})
	}
	return m.showRemoteAgentPager(a, fromFleet), nil
}

func (m model) showRemoteAgentPager(a FleetAgent, returnToFleet bool) model {
	inner := m.infoWidth() - 4
	meta := joinNonEmpty(" · ", string(a.Target), chat.SafeLine(a.Host), chat.SafeLine(a.Backend), chat.SafeLine(a.Model))
	lines := wrapText(meta, inner)
	if a.SpentMicrocredits > 0 {
		lines = append(lines, m.theme.Muted.Render("Used: "+output.Credits(a.SpentMicrocredits)))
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
	pager := newPager(fmt.Sprintf("%s · %s", chat.SafeLine(a.Name), string(a.Status)), lines)
	if returnToFleet {
		pager.returnToFleet = true
		pager.help = "Esc back to Agent Fleet"
	}
	return m.openInfo(pager)
}

func (m model) fleetAttached(msg fleetAttachMsg) (tea.Model, tea.Cmd) {
	if msg.err != nil {
		return m, m.notice(transcript.NoticeError, "Could not inspect agent: "+chat.SafeLine(msg.err.Error()))
	}
	return m.showRemoteAgentPager(msg.agent, msg.returnToFleet), nil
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
	provider, id, approval, parent := m.opts.Fleet, a.ID, *a.PendingApproval, m.baseCtx()
	return m, m.rt.track(func() tea.Msg {
		ctx, cancel := context.WithTimeout(parent, fleetActionLimit)
		defer cancel()
		return fleetActionMsg{label: "Approved " + chat.SafeLine(a.Name), err: provider.Approve(ctx, id, approval)}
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
	provider, id, approval, parent := m.opts.Fleet, a.ID, *a.PendingApproval, m.baseCtx()
	return m, m.rt.track(func() tea.Msg {
		ctx, cancel := context.WithTimeout(parent, fleetActionLimit)
		defer cancel()
		return fleetActionMsg{label: "Denied " + chat.SafeLine(a.Name), err: provider.Deny(ctx, id, approval)}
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
	fromFleet := m.info != nil && m.info.kind == infoFleet
	if m.opts.Fleet == nil {
		if a.DiffSummary != "" {
			pager := newPager("Diff · "+chat.SafeLine(a.Name), wrapText(a.DiffSummary, m.infoWidth()-4))
			if fromFleet {
				pager.returnToFleet = true
				pager.help = "Esc back to Agent Fleet"
			}
			return m.openInfo(pager), nil
		}
		return m, nil
	}
	provider, id, name, parent := m.opts.Fleet, a.ID, a.Name, m.baseCtx()
	return m, m.rt.track(func() tea.Msg {
		ctx, cancel := context.WithTimeout(parent, fleetActionLimit)
		defer cancel()
		diff, err := provider.Diff(ctx, id)
		return fleetDiffMsg{name: name, diff: diff, err: err, returnToFleet: fromFleet}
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
	pager := newPager("Diff · "+chat.SafeLine(msg.name), lines)
	if msg.returnToFleet {
		pager.returnToFleet = true
		pager.help = "Esc back to Agent Fleet"
	}
	return m.openInfo(pager), nil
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
