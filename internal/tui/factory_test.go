package tui

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	tea "charm.land/bubbletea/v2"
	"github.com/charmbracelet/x/ansi"
	"github.com/stretchr/testify/require"

	"github.com/nullify-platform/cli/internal/ailimits"
	"github.com/nullify-platform/cli/internal/auth"
	"github.com/nullify-platform/cli/internal/chat"
	"github.com/nullify-platform/cli/internal/localtools"
	"github.com/nullify-platform/cli/internal/output"
	"github.com/nullify-platform/cli/internal/permissions"
	"github.com/nullify-platform/cli/internal/tui/transcript"
)

func TestPersonaModesWelcomeStatusHomeAndHotSwitch(t *testing.T) {
	dir := t.TempDir()
	var switched []auth.PersonaMode

	opts := chatOnly(t)
	opts.StateDir = dir
	opts.PersonaMode = auth.ModeDev
	opts.OnModeChange = func(mode auth.PersonaMode) error {
		switched = append(switched, mode)
		return auth.SelectModeIn(dir, mode)
	}
	opts.Budget = func(context.Context) (BudgetStatus, error) {
		return BudgetStatus{Daily: ailimits.Period{Spent: 4_200_000, Limit: new(int64(25_000_000))}, SoftWarning: true}, nil
	}
	opts.HomeWidgets = func(_ context.Context, mode auth.PersonaMode) ([]HomeSection, error) {
		if mode == auth.ModeDev {
			return []HomeSection{{Command: "firewall", Label: "Git & Pkg Firewall", Summary: "Active · 0 blocks"}}, nil
		}
		return []HomeSection{{Command: "overrides", Label: "Firewall override queue", Summary: "2 pending review"}}, nil
	}
	opts.Commands = []ExternalCommand{
		{Name: "inbox", HomeLabel: "AppSec inbox", Run: func(context.Context, string) (CommandResult, error) {
			return CommandResult{Work: &output.WorkPage{Items: []output.WorkItem{{Title: "Triage SQLi"}}}}, nil
		}},
		{Name: "reviews", HomeLabel: "PR reviews", Run: func(context.Context, string) (CommandResult, error) {
			return CommandResult{Work: &output.WorkPage{Items: []output.WorkItem{{Title: "PR #42 auth refactor"}}}}, nil
		}},
		{Name: "tickets", HomeLabel: "Assigned tickets", Run: func(context.Context, string) (CommandResult, error) {
			return CommandResult{Work: &output.WorkPage{Items: []output.WorkItem{{Title: "ENG-101 rotate token"}}}}, nil
		}},
		{Name: "campaigns", HomeLabel: "Active campaigns", Run: func(context.Context, string) (CommandResult, error) {
			return CommandResult{Work: &output.WorkPage{Items: []output.WorkItem{{Title: "Q4 TLS upgrade"}}}}, nil
		}},
	}

	m := newModel(t.Context(), opts, &backgroundWork{})
	m.width, m.height = 110, 32

	// Developer mode welcome & status bar.
	view := ansi.Strip(m.View().Content)
	require.Contains(t, view, "[DEV]")
	require.Contains(t, view, "Developer Mode")
	require.Contains(t, ansi.Strip(m.statusView()), "[DEV]")

	// Load async budget and verify status bar + home meter.
	budgetCmd := m.refreshBudget()
	require.NotNil(t, budgetCmd)
	next, _ := m.Update(budgetCmd())
	m = next.(model)
	require.Contains(t, ansi.Strip(m.statusView()), "AI 4.2/25 credits (16%) !")

	// Refresh Home in Dev mode: reviews and tickets prioritized before inbox/campaigns.
	m, homeCmd := runHome(m, "")
	for _, msg := range drain(homeCmd) {
		n, _ := m.Update(msg)
		m = n.(model)
	}
	require.Len(t, m.home.rows, 3)
	require.Equal(t, "reviews", m.home.rows[0].name)
	require.Equal(t, "tickets", m.home.rows[1].name)
	require.Equal(t, "inbox", m.home.rows[2].name)

	devLines, _ := m.welcome(26)
	devText := ansi.Strip(strings.Join(devLines, "\n"))
	require.Contains(t, devText, "Git & Pkg Firewall")
	require.Contains(t, devText, "Coding & sandbox agents")
	require.Contains(t, devText, "AI budget")

	// Hot-switch to Security Engineer mode via /mode sec.
	m, modeCmd := m.runSlash("/mode sec")
	for _, msg := range drain(modeCmd) {
		n, _ := m.Update(msg)
		m = n.(model)
	}
	require.Equal(t, auth.ModeSec, m.personaMode)
	require.Equal(t, []auth.PersonaMode{auth.ModeSec}, switched)

	persisted, err := auth.LoadModeIn(dir)
	require.NoError(t, err)
	require.Equal(t, auth.ModeSec, persisted)

	secView := ansi.Strip(m.View().Content)
	require.Contains(t, secView, "[SEC]")
	require.Contains(t, secView, "Security Engineer Mode")
	require.Equal(t, "inbox", m.home.rows[0].name)
	require.Equal(t, "campaigns", m.home.rows[1].name)
	require.Contains(t, secView, "Firewall override queue")

	// Mode-scoped slash-command completion ordering.
	m.personaMode = auth.ModeDev
	m.input.SetValue("/")
	m.refreshCompletions()
	devReviewIdx := indexOf(m.completions, "/review")
	devInboxIdx := indexOf(m.completions, "/inbox")
	require.NotEqual(t, -1, devReviewIdx)
	require.NotEqual(t, -1, devInboxIdx)
	require.Less(t, devReviewIdx, devInboxIdx)

	m.personaMode = auth.ModeSec
	m.input.SetValue("/")
	m.refreshCompletions()
	secInboxIdx := indexOf(m.completions, "/inbox")
	secReviewIdx := indexOf(m.completions, "/review")
	require.NotEqual(t, -1, secInboxIdx)
	require.NotEqual(t, -1, secReviewIdx)
	require.Less(t, secInboxIdx, secReviewIdx)

	// Hot-switch to Workforce mode via /mode workforce.
	m.input.SetValue("")
	m, modeCmd = m.runSlash("/mode workforce")
	for _, msg := range drain(modeCmd) {
		n, _ := m.Update(msg)
		m = n.(model)
	}
	require.Equal(t, auth.ModeWorkforce, m.personaMode)
	workView := ansi.Strip(m.View().Content)
	require.Contains(t, workView, "[WORK]")
	require.Contains(t, workView, "Workforce Mode")
	require.Contains(t, ansi.Strip(m.statusView()), "[WORK]")
	require.Len(t, m.home.rows, 1)
	require.Equal(t, "inbox", m.home.rows[0].name)

	m.input.SetValue("/")
	m.refreshCompletions()
	workInboxIdx := indexOf(m.completions, "/inbox")
	workStatusIdx := indexOf(m.completions, "/status")
	workReviewIdx := indexOf(m.completions, "/review")
	require.NotEqual(t, -1, workInboxIdx)
	require.NotEqual(t, -1, workStatusIdx)
	require.Less(t, workInboxIdx, workReviewIdx)
	require.Less(t, workStatusIdx, workReviewIdx)
}

func TestUserTypeSpecificWelcomeSubtitlesAndPromptContext(t *testing.T) {
	for _, tt := range []struct {
		userType string
		mode     auth.PersonaMode
		wantSub  string
		wantHead string
	}{
		{userType: auth.UserTypeSecurityLeader, mode: auth.ModeSec, wantSub: "Security leader", wantHead: "Security leadership"},
		{userType: auth.UserTypeEngineeringLeader, mode: auth.ModeDev, wantSub: "Engineering leader", wantHead: "Engineering leadership"},
		{userType: auth.UserTypeSecurityEngineer, mode: auth.ModeSec, wantSub: "Security engineer", wantHead: "SecOps"},
		{userType: auth.UserTypeSoftwareEngineer, mode: auth.ModeDev, wantSub: "Software engineer", wantHead: "Developer"},
		{userType: auth.UserTypeEmployee, mode: auth.ModeWorkforce, wantSub: "Employee", wantHead: "Workforce"},
	} {
		t.Run(tt.userType, func(t *testing.T) {
			session := newStubSession("c-ut")
			opts := chatOnly(t)
			opts.Session = session
			opts.PersonaMode = tt.mode
			opts.UserType = tt.userType
			opts.LeadTeamIDs = []string{"t-1"}
			opts.Commands = []ExternalCommand{
				{Name: "inbox", Description: "Inbox"},
				{Name: "reviews", Description: "Reviews"},
				{Name: "posture", Description: "Posture"},
				{Name: "search", Description: "Search"},
				{Name: "rules", Description: "Rules"},
			}
			m := newModel(t.Context(), opts, &backgroundWork{})
			m.width, m.height = 110, 32

			lines, _ := m.welcome(28)
			text := ansi.Strip(strings.Join(lines, "\n"))
			require.Contains(t, text, tt.wantSub)
			require.Contains(t, text, tt.wantHead)

			_, turnCmd := m.startTurn("hello", chat.Message{RequestID: "r-1", Text: "hello"}, false, nil)
			_ = drain(turnCmd)
			require.Len(t, session.sent, 1)
			require.Contains(t, session.sent[0].ExtraSystemPrompt, "Role: "+tt.userType+".")
			require.Contains(t, session.sent[0].ExtraSystemPrompt, "LeadTeams: t-1.")
		})
	}
}

func indexOf(list []string, target string) int {
	for i, s := range list {
		if s == target {
			return i
		}
	}
	return -1
}

func TestParallelAuditWorkflowRunsConcurrently(t *testing.T) {
	var mu sync.Mutex
	var active, peak int
	var seen []string

	m := agentTestModel(t, func(_ context.Context, prompt string) (string, error) {
		mu.Lock()
		active++
		if active > peak {
			peak = active
		}
		seen = append(seen, prompt)
		mu.Unlock()

		time.Sleep(15 * time.Millisecond)

		mu.Lock()
		active--
		mu.Unlock()
		return "findings from role", nil
	})

	m, cmd := m.runSlash("/workflow audit check auth middleware")
	require.NotNil(t, cmd)
	require.Len(t, m.agentJobs, 1)
	require.Equal(t, []string{"explorer", "reviewer", "tester"}, m.agentJobs[0].roles)

	// Drain batch concurrently to observe parallel fan-out.
	var batch tea.BatchMsg
	collect := func(c tea.Cmd) []tea.Cmd {
		if c == nil {
			return nil
		}
		msg := c()
		if b, ok := msg.(tea.BatchMsg); ok {
			return b
		}
		return []tea.Cmd{func() tea.Msg { return msg }}
	}
	top := collect(cmd)
	var stepCmds []tea.Cmd
	for _, c := range top {
		if c == nil {
			continue
		}
		msg := c()
		if b, ok := msg.(tea.BatchMsg); ok {
			batch = b
			stepCmds = append(stepCmds, batch...)
		} else if sm, ok := msg.(agentStepMsg); ok {
			stepCmds = append(stepCmds, func() tea.Msg { return sm })
		}
	}
	require.Len(t, stepCmds, 3)

	results := make(chan agentStepMsg, len(stepCmds))
	var wg sync.WaitGroup
	for _, sc := range stepCmds {
		wg.Add(1)
		go func(fn tea.Cmd) {
			defer wg.Done()
			results <- fn().(agentStepMsg)
		}(sc)
	}
	wg.Wait()
	close(results)

	for msg := range results {
		var nextCmd tea.Cmd
		m, nextCmd = m.agentStepDone(msg)
		_ = nextCmd
	}

	require.Equal(t, "done", m.agentJobs[0].state)
	require.GreaterOrEqual(t, peak, 2, "parallel audit roles should execute concurrently")
	require.Len(t, seen, 3)
	m.shutdown()
}

func TestMultiAgentFleetRailOverlayAndActions(t *testing.T) {
	now := viewNow
	var approved, denied, paused, resumed, stopped []string

	remote := []FleetAgent{
		{
			ID: "sbx-1", Name: "fix-sqli", Target: FleetTargetSandbox, Host: "k8s-us-east",
			Backend: "claude-code", Model: "sonnet", Status: FleetStatusRunning,
			StartedAt: now.Add(-2 * time.Minute), UpdatedAt: now.Add(-10 * time.Second),
			LiveLine: "Running go test ./...", ProgressPct: 65, SpentMicrocredits: 1_450_000,
			DiffSummary: "2 files +18 -4", Output: "Patched SQL query in users.go",
		},
		{
			ID: "dmn-1", Name: "office2-build", Target: FleetTargetDaemon, Host: "office2",
			Backend: "codex", Model: "gpt-5", Status: FleetStatusNeedsApproval,
			StartedAt: now.Add(-5 * time.Minute), UpdatedAt: now.Add(-2 * time.Second),
			PendingApproval:   &FleetApproval{ID: "apr-9", Summary: "Run git push origin feat/fix"},
			SpentMicrocredits: 800_000,
		},
		{
			ID: "sbx-2", Name: "paused-job", Target: FleetTargetSandbox, Host: "k8s-us-east",
			Status: FleetStatusPaused, UpdatedAt: now.Add(-1 * time.Minute), LiveLine: "Paused by user",
		},
	}

	provider := FleetCallbacks{
		ListFn:   func(context.Context) ([]FleetAgent, error) { return remote, nil },
		AttachFn: func(_ context.Context, id string) (FleetAgent, error) { return remote[0], nil },
		ApproveFn: func(_ context.Context, id string, approval FleetApproval) error {
			approved = append(approved, id+":"+approval.ID)
			return nil
		},
		DenyFn: func(_ context.Context, id string, approval FleetApproval) error {
			denied = append(denied, id+":"+approval.ID)
			return nil
		},
		PauseFn:  func(_ context.Context, id string) error { paused = append(paused, id); return nil },
		ResumeFn: func(_ context.Context, id string) error { resumed = append(resumed, id); return nil },
		StopFn:   func(_ context.Context, id string) error { stopped = append(stopped, id); return nil },
		DiffFn: func(_ context.Context, id string) (string, error) {
			return "diff --git a/users.go b/users.go\n+safe\n-unsafe", nil
		},
	}

	opts := chatOnly(t)
	opts.Fleet = provider
	m := newModel(t.Context(), opts, &backgroundWork{})
	m.width, m.height = 130, 30

	// Toggle wide right-hand Fleet Rail via F5.
	next, cmd := m.handleKey(tea.KeyPressMsg{Code: tea.KeyF5})
	m = next.(model)
	require.True(t, m.fleetRailVisible())
	require.NotNil(t, cmd)
	next, _ = m.Update(cmd())
	m = next.(model)

	// Priority ordering: needs_approval first, then running, then paused.
	all := m.allFleetAgents()
	require.Len(t, all, 3)
	require.Equal(t, "dmn-1", all[0].ID)
	require.Equal(t, "sbx-1", all[1].ID)
	require.Equal(t, "sbx-2", all[2].ID)

	screen := ansi.Strip(m.screen())
	require.Contains(t, screen, "Fleet (3)")
	require.Contains(t, screen, "[dmn]")
	require.Contains(t, screen, "[vm]")
	require.Contains(t, screen, "office2-build")
	require.Contains(t, screen, "APPROVE: Run git push")
	require.Contains(t, ansi.Strip(m.footerView()), "1 agent approval")
	for _, row := range strings.Split(screen, "\n") {
		require.LessOrEqual(t, ansi.StringWidth(row), m.width)
	}

	// Open interactive Fleet Overlay via /agents.
	m, _ = m.runSlash("/agents")
	require.NotNil(t, m.info)
	require.Equal(t, infoFleet, m.info.kind)
	require.LessOrEqual(t, m.infoWidth(), m.mainWidth())

	// Approve selected agent (dmn-1, index 0) with confirmation.
	next, _ = m.fleetOverlayKey("a")
	m = next.(model)
	require.Equal(t, fleetConfirmApprove, m.fleet.confirmMode)
	require.Contains(t, ansi.Strip(m.fleetOverlayView()), "Run git push origin feat/fix")
	next, cmd = m.fleetOverlayKey("y")
	m = next.(model)
	require.NotNil(t, cmd)
	next, _ = m.Update(cmd())
	m = next.(model)
	require.Equal(t, []string{"dmn-1:apr-9"}, approved)

	// Deny selected agent with confirmation.
	next, _ = m.fleetOverlayKey("d")
	m = next.(model)
	require.Equal(t, fleetConfirmDeny, m.fleet.confirmMode)
	next, cmd = m.fleetOverlayKey("y")
	m = next.(model)
	next, _ = m.Update(cmd())
	m = next.(model)
	require.Equal(t, []string{"dmn-1:apr-9"}, denied)

	// Filter to sandbox only ('4'): should show sbx-1 and sbx-2.
	next, _ = m.fleetOverlayKey("4")
	m = next.(model)
	require.Len(t, m.filteredFleetAgents(), 2)
	require.Equal(t, "sbx-1", m.filteredFleetAgents()[0].ID)

	// Pause sbx-1, resume sbx-2, stop sbx-1 (with confirm), view diff (Esc returns to Fleet), and insert output.
	next, cmd = m.fleetOverlayKey("p")
	m = next.(model)
	_, _ = m.Update(cmd())
	require.Equal(t, []string{"sbx-1"}, paused)

	next, _ = m.fleetOverlayKey("down")
	m = next.(model)
	next, cmd = m.fleetOverlayKey("p")
	m = next.(model)
	_, _ = m.Update(cmd())
	require.Equal(t, []string{"sbx-2"}, resumed)

	next, _ = m.fleetOverlayKey("up")
	m = next.(model)
	next, _ = m.fleetOverlayKey("x")
	m = next.(model)
	require.Equal(t, fleetConfirmStop, m.fleet.confirmMode)
	next, cmd = m.fleetOverlayKey("y")
	m = next.(model)
	_, _ = m.Update(cmd())
	require.Equal(t, []string{"sbx-1"}, stopped)

	next, cmd = m.fleetOverlayKey("v")
	m = next.(model)
	next, _ = m.Update(cmd())
	m = next.(model)
	require.Equal(t, infoPager, m.info.kind)
	require.True(t, m.info.returnToFleet)
	require.Contains(t, ansi.Strip(m.infoView()), "+safe")

	// Esc from diff pager returns directly to Agent Fleet Overlay!
	m = m.closeInfo()
	require.NotNil(t, m.info)
	require.Equal(t, infoFleet, m.info.kind)
	next, _ = m.fleetOverlayKey("4")
	m = next.(model)
	next, _ = m.fleetOverlayKey("i")
	m = next.(model)
	require.Contains(t, m.input.Value(), "Patched SQL query in users.go")
}

func TestLazyViewportResizeAndScrollbackMaterialization(t *testing.T) {
	r := &transcript.Renderer{Theme: transcript.NewTheme(false)}
	var buf transcriptBuffer
	for i := range 500 {
		buf.append(outputMsg{item: transcript.NoticeItem{Kind: transcript.NoticeDim, Text: fmt.Sprintf("entry-%04d", i)}}, r, 90)
	}
	require.Equal(t, 0, buf.renderedStart)

	// Resize to 60 cols with viewport 24: should only materialize a tail window, NOT all 500 entries.
	buf.resizeViewport(r, 60, 24)
	require.Greater(t, buf.renderedStart, 350, "resize should lazily render only the tail window")
	require.Contains(t, buf.lines[len(buf.lines)-1], "entry-0499")

	// Scrolling upwards materializes earlier entries on demand.
	buf.ensureWindow(r, 60, 24, 200)
	require.GreaterOrEqual(t, len(buf.lines), 224)

	// ensureAll materializes everything back to entry 0 (for /find).
	buf.ensureAll(r, 60)
	require.Equal(t, 0, buf.renderedStart)
	require.Contains(t, buf.lines[0], "entry-0000")
}

func TestFileIndexSkipsIgnoredDirsAndRespectsGitignore(t *testing.T) {
	dir := t.TempDir()
	mustWrite := func(rel, content string) {
		p := filepath.Join(dir, rel)
		require.NoError(t, os.MkdirAll(filepath.Dir(p), 0o700))
		require.NoError(t, os.WriteFile(p, []byte(content), 0o600))
	}

	mustWrite(".gitignore", "*.log\n!keep.log\nignored_dir/\nsub/*.tmp\n")
	mustWrite("main.go", "package main")
	mustWrite("keep.log", "kept")
	mustWrite("debug.log", "skip")
	mustWrite("ignored_dir/secret.txt", "skip")
	mustWrite("sub/a.tmp", "skip")
	mustWrite("sub/ok.go", "package sub")
	mustWrite("sub/.gitignore", "local_only.txt\n")
	mustWrite("sub/local_only.txt", "skip")
	for _, skipDir := range []string{".git", "node_modules", "vendor", "target", "dist", ".venv", ".next", "build", "__pycache__"} {
		mustWrite(filepath.Join(skipDir, "file.txt"), "skip")
	}

	files := loadFiles([]string{dir}, dir)().(filesMsg).files
	require.Contains(t, files, "main.go")
	require.Contains(t, files, "keep.log")
	require.Contains(t, files, "sub/ok.go")
	require.NotContains(t, files, "debug.log")
	require.NotContains(t, files, "ignored_dir/secret.txt")
	require.NotContains(t, files, "sub/a.tmp")
	require.NotContains(t, files, "sub/local_only.txt")
	for _, f := range files {
		for _, skipDir := range []string{".git/", "node_modules/", "vendor/", "target/", "dist/", ".venv/", ".next/", "build/", "__pycache__/"} {
			require.False(t, strings.HasPrefix(f, skipDir), "unexpected file from skipped dir: %s", f)
		}
	}
}

func TestParallelReadOnlyLocalTools(t *testing.T) {
	now := viewNow
	session := newStubSession("c1")
	opts := trusted(permissions.ModeDefault)(t)
	opts.Session = session
	opts.Now = func() time.Time { return now }
	opts.Local.Declarations = []chat.LocalToolDeclaration{{Name: "read"}, {Name: "glob"}, {Name: "grep"}, {Name: "edit"}}

	var m tea.Model = newModel(t.Context(), opts, &backgroundWork{})
	m, _ = m.Update(tea.WindowSizeMsg{Width: 90, Height: 30})
	m, _ = m.Update(tea.PasteMsg{Content: "inspect repo"})
	m, _ = m.Update(tea.KeyPressMsg{Code: tea.KeyEnter})
	reqID := m.(model).state.Turn.RequestID
	deadline := now.Add(5 * time.Minute).Format(time.RFC3339)

	// Send 3 read-only calls followed by 1 mutating edit call.
	for _, frame := range []chat.LocalToolCallFrame{
		{RequestID: reqID, CallID: "r1", ToolName: "read", Deadline: deadline},
		{RequestID: reqID, CallID: "r2", ToolName: "glob", Deadline: deadline},
		{RequestID: reqID, CallID: "r3", ToolName: "grep", Deadline: deadline},
		{RequestID: reqID, CallID: "e1", ToolName: "edit", Deadline: deadline},
	} {
		m, _ = m.Update(sessionEventMsg{session: session, event: chat.FrameEvent{Frame: frame}})
	}

	nm := m.(model)
	require.Len(t, nm.runningCalls, 3, "read, glob, and grep should start concurrently")
	require.Len(t, nm.calls, 1, "mutating edit call must wait in queue until read-only calls finish")
	require.Equal(t, "e1", nm.calls[0].CallID)

	// Finish all 3 read-only calls -> edit call starts.
	for _, id := range []string{"r1", "r2", "r3"} {
		m, _ = m.Update(localDoneMsg{
			call:   chat.LocalToolCallFrame{RequestID: reqID, CallID: id, ToolName: "read"},
			result: localtools.Result{Outcome: localtools.OutcomeOK, Ran: true},
		})
	}
	nm = m.(model)
	require.Len(t, nm.runningCalls, 1)
	require.Equal(t, "e1", nm.runningCalls[0].call.CallID)
	require.Empty(t, nm.calls)
	nm.shutdown()
}

func TestLiveViewMemoizesStreamOnSpinnerTicks(t *testing.T) {
	opts := chatOnly(t)
	m := newModel(t.Context(), opts, &backgroundWork{})
	m.width, m.height = 100, 30
	m.state.Turn = &transcript.Turn{
		RequestID: "req-1",
		Started:   viewNow,
		Stream:    strings.Repeat("Streaming markdown chunk with multiple words. ", 120),
	}

	first := m.liveView(true)
	require.NotEmpty(t, first)
	m.cache.mu.Lock()
	firstKey := m.cache.liveKey
	firstPtr := &m.cache.liveLines[0]
	m.cache.mu.Unlock()

	// Advance spinner without changing stream: cache hit must reuse the exact memoized slice.
	m.spinner++
	second := m.liveView(true)
	require.NotEqual(t, first, second, "spinner frame should update")
	m.cache.mu.Lock()
	secondKey := m.cache.liveKey
	secondPtr := &m.cache.liveLines[0]
	m.cache.mu.Unlock()
	require.Equal(t, firstKey, secondKey)
	require.Same(t, firstPtr, secondPtr)
}

func TestMouseClickReadsCachedFrameLines(t *testing.T) {
	m := newModel(t.Context(), chatOnly(t), &backgroundWork{})
	m.width, m.height = 90, 24
	_ = m.screen()

	rows, _, ok := m.cache.cachedFrame(m.width, m.height)
	require.True(t, ok)
	require.Len(t, rows, m.height)

	next, _ := m.mouse(tea.MouseClickMsg{X: 10, Y: 5, Button: tea.MouseLeft})
	require.True(t, next.pointer.dragging)
	require.NotEmpty(t, next.pointer.rows)
}

func TestFleetLiveAutoRefreshTickAndCancellation(t *testing.T) {
	var listCalls int
	provider := FleetCallbacks{
		ListFn: func(context.Context) ([]FleetAgent, error) {
			listCalls++
			return []FleetAgent{{
				ID:     "sandbox:sbx-1",
				Name:   "acme/api",
				Target: FleetTargetSandbox,
				Status: FleetStatusRunning,
			}}, nil
		},
	}

	t.Run("rail open ticks and close cancels in-flight timer with zero leak", func(t *testing.T) {
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()

		opts := chatOnly(t)
		opts.Fleet = provider
		rt := &backgroundWork{}
		m := newModel(ctx, opts, rt)
		m.width, m.height = 130, 30
		m.fleet.tickInterval = 15 * time.Millisecond

		// Open Fleet Rail via F5 -> refreshFleet -> fleetLoaded schedules tick.
		next, refreshCmd := m.handleKey(tea.KeyPressMsg{Code: tea.KeyF5})
		m = next.(model)
		require.True(t, m.fleetRailVisible())
		require.NotNil(t, refreshCmd)

		loadedMsg := refreshCmd()
		next, tickCmd := m.Update(loadedMsg)
		m = next.(model)
		require.NotNil(t, tickCmd)
		activeGen := m.fleet.tickGen

		// Execute tick cmd: returns fleetTickMsg with matching generation.
		tickMsg := tickCmd()
		ft, ok := tickMsg.(fleetTickMsg)
		require.True(t, ok)
		require.Equal(t, activeGen, ft.gen)

		// Matching tick triggers another refresh.
		next, nextRefreshCmd := m.Update(ft)
		m = next.(model)
		require.NotNil(t, nextRefreshCmd)

		// Stale tick generation is ignored.
		next, staleCmd := m.Update(fleetTickMsg{gen: activeGen - 1})
		m = next.(model)
		require.Nil(t, staleCmd)

		// Arm a long timer and verify closing the rail cancels it immediately.
		m.fleet.tickInterval = 5 * time.Second
		next, longTickCmd := m.Update(nextRefreshCmd())
		m = next.(model)
		require.NotNil(t, longTickCmd)

		done := make(chan tea.Msg, 1)
		go func() {
			done <- longTickCmd()
		}()

		// Close Fleet Rail via F5.
		next, closeCmd := m.handleKey(tea.KeyPressMsg{Code: tea.KeyF5})
		m = next.(model)
		require.False(t, m.fleetRailVisible())
		require.Nil(t, closeCmd)

		select {
		case msg := <-done:
			require.Nil(t, msg)
		case <-time.After(500 * time.Millisecond):
			t.Fatal("fleet tick timer did not cancel immediately when rail closed")
		}

		// A late fleetLoadedMsg after close schedules no further ticks.
		_, afterCloseCmd := m.Update(fleetLoadedMsg{})
		require.Nil(t, afterCloseCmd)
		m.shutdown()
		rt.wait(time.Second)
	})

	t.Run("overlay ticks and esc cancels immediately", func(t *testing.T) {
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()

		opts := chatOnly(t)
		opts.Fleet = provider
		rt := &backgroundWork{}
		m := newModel(ctx, opts, rt)
		m.width, m.height = 100, 30
		m.fleet.tickInterval = 5 * time.Second

		m, refreshCmd := m.openFleetOverlay()
		require.NotNil(t, refreshCmd)
		next, tickCmd := m.Update(refreshCmd())
		m = next.(model)
		require.NotNil(t, tickCmd)

		done := make(chan tea.Msg, 1)
		go func() {
			done <- tickCmd()
		}()

		next, _ = m.fleetOverlayKey("esc")
		m = next.(model)
		require.Nil(t, m.info)

		select {
		case msg := <-done:
			require.Nil(t, msg)
		case <-time.After(500 * time.Millisecond):
			t.Fatal("fleet tick timer did not cancel immediately when overlay closed")
		}
		m.shutdown()
		rt.wait(time.Second)
	})

	t.Run("no fleet provider never schedules ticks", func(t *testing.T) {
		opts := chatOnly(t)
		m := newModel(t.Context(), opts, &backgroundWork{})
		m.width, m.height = 130, 30
		next, cmd := m.handleKey(tea.KeyPressMsg{Code: tea.KeyF5})
		m = next.(model)
		require.Nil(t, cmd)
		_, after := m.Update(fleetLoadedMsg{})
		require.Nil(t, after)
	})

	t.Run("sandbox and daemon slash completion triggers fleet refresh", func(t *testing.T) {
		before := listCalls
		opts := chatOnly(t)
		opts.Fleet = provider
		m := newModel(t.Context(), opts, &backgroundWork{})
		m.width, m.height = 130, 30

		next, cmd := m.Update(externalDoneMsg{name: "sandbox", result: CommandResult{Text: "Created sandbox sbx-2"}})
		m = next.(model)
		require.NotNil(t, cmd)
		for _, msg := range drain(cmd) {
			next, _ = m.Update(msg)
			m = next.(model)
		}
		require.Greater(t, listCalls, before)
	})
}

func TestFleetOverlayInlineSteerAndBroadcast(t *testing.T) {
	var (
		mu       sync.Mutex
		steered  []string
		active   int
		peak     int
		failOnID string
	)

	remote := []FleetAgent{
		{ID: "sandbox:sbx-1", Name: "fix-sqli", Target: FleetTargetSandbox, Status: FleetStatusRunning},
		{ID: "daemon:dmn-1", Name: "api-worker", Target: FleetTargetDaemon, Status: FleetStatusRunning},
		{ID: "sandbox:sbx-2", Name: "paused-job", Target: FleetTargetSandbox, Status: FleetStatusPaused},
	}

	provider := FleetCallbacks{
		ListFn: func(context.Context) ([]FleetAgent, error) { return remote, nil },
		SteerFn: func(_ context.Context, id, message string) error {
			mu.Lock()
			active++
			if active > peak {
				peak = active
			}
			fail := failOnID == id
			mu.Unlock()

			time.Sleep(15 * time.Millisecond)

			mu.Lock()
			active--
			steered = append(steered, id+"="+message)
			mu.Unlock()
			if fail {
				return fmt.Errorf("agent %s rejected steer", id)
			}
			return nil
		},
	}

	opts := chatOnly(t)
	opts.Fleet = provider
	m := newModel(t.Context(), opts, &backgroundWork{})
	m.width, m.height = 140, 30

	m, refreshCmd := m.openFleetOverlay()
	next, _ := m.Update(refreshCmd())
	m = next.(model)

	// Help footer documents s steer and b broadcast.
	overlayText := ansi.Strip(m.fleetOverlayView())
	require.Contains(t, overlayText, "s steer")
	require.Contains(t, overlayText, "b broadcast")

	// Open inline steer prompt on selected agent (daemon:dmn-1 or sandbox:sbx-1, first in sorted order).
	firstTarget := m.filteredFleetAgents()[0]
	next, _ = m.fleetOverlayKey("s")
	m = next.(model)
	require.Equal(t, fleetPromptSteer, m.fleet.promptMode)
	require.Contains(t, ansi.Strip(m.fleetOverlayView()), "Steer "+firstTarget.Name+":  · Enter send · Esc cancel")

	// Type, backspace, paste, then cancel with Esc.
	next, _ = m.Update(tea.KeyPressMsg{Code: 'h', Text: "h"})
	m = next.(model)
	next, _ = m.Update(tea.KeyPressMsg{Code: 'x', Text: "x"})
	m = next.(model)
	next, _ = m.Update(tea.KeyPressMsg{Code: tea.KeyBackspace})
	m = next.(model)
	next, _ = m.Update(tea.PasteMsg{Content: "old on"})
	m = next.(model)
	require.Equal(t, "hold on", m.fleet.promptText)
	next, _ = m.fleetOverlayKey("esc")
	m = next.(model)
	require.Equal(t, fleetPromptNone, m.fleet.promptMode)
	require.NotNil(t, m.info)
	require.Empty(t, steered)

	// Steer for real and press Enter.
	next, _ = m.fleetOverlayKey("s")
	m = next.(model)
	next, _ = m.Update(tea.PasteMsg{Content: "add regression tests"})
	m = next.(model)
	require.Contains(t, ansi.Strip(m.fleetOverlayView()), "Steer "+firstTarget.Name+": add regression tests · Enter send · Esc cancel")
	next, steerCmd := m.fleetOverlayKey("enter")
	m = next.(model)
	require.Equal(t, fleetPromptNone, m.fleet.promptMode)
	require.NotNil(t, steerCmd)

	actionMsg := steerCmd()
	next, postRefreshCmd := m.Update(actionMsg)
	m = next.(model)
	require.Contains(t, m.hint, "Steered "+firstTarget.Name)
	require.NotNil(t, postRefreshCmd)
	require.Equal(t, []string{firstTarget.ID + "=add regression tests"}, steered)

	// Broadcast to all 2 running remote agents concurrently (paused agent excluded).
	steered = nil
	peak = 0
	next, _ = m.fleetOverlayKey("b")
	m = next.(model)
	require.Equal(t, fleetPromptBroadcast, m.fleet.promptMode)
	require.Contains(t, ansi.Strip(m.fleetOverlayView()), "Broadcast to 2 running agents:  · Enter send · Esc cancel")

	next, _ = m.Update(tea.PasteMsg{Content: "focus on auth"})
	m = next.(model)
	next, bcastCmd := m.fleetOverlayKey("enter")
	m = next.(model)
	require.NotNil(t, bcastCmd)

	bcastMsg := bcastCmd()
	next, _ = m.Update(bcastMsg)
	m = next.(model)
	require.Equal(t, "Broadcast sent to 2/2 running agents", m.hint)
	require.GreaterOrEqual(t, peak, 2, "broadcast should steer running agents concurrently")
	require.ElementsMatch(t, []string{
		"sandbox:sbx-1=focus on auth",
		"daemon:dmn-1=focus on auth",
	}, steered)

	// Partial failure reporting.
	steered = nil
	failOnID = "daemon:dmn-1"
	next, _ = m.fleetOverlayKey("b")
	m = next.(model)
	next, _ = m.Update(tea.PasteMsg{Content: "wrap up"})
	m = next.(model)
	next, bcastCmd = m.fleetOverlayKey("enter")
	m = next.(model)
	next, _ = m.Update(bcastCmd())
	m = next.(model)
	require.Equal(t, "Broadcast sent to 1/2 running agents (1 failed)", m.hint)

	m.shutdown()
}

func TestDiffTextPrependsPerFileSummaryHeader(t *testing.T) {
	m := newModel(t.Context(), chatOnly(t), &backgroundWork{})

	t.Run("git unified diff prepends per-file diffstat header", func(t *testing.T) {
		diff := strings.Join([]string{
			"diff --git a/pkg/auth.go b/pkg/auth.go",
			"index 1111111..2222222 100644",
			"--- a/pkg/auth.go",
			"+++ b/pkg/auth.go",
			"@@ -1,3 +1,4 @@",
			" package auth",
			"-oldLine()",
			"+newLine1()",
			"+newLine2()",
			"diff --git a/pkg/db.go b/pkg/db.go",
			"--- a/pkg/db.go",
			"+++ b/pkg/db.go",
			"@@ -10,2 +10,2 @@",
			"-unsafeSQL()",
			"+safeSQL()",
		}, "\n")

		lines := m.diffText(diff, 90)
		plain := make([]string, len(lines))
		for i, l := range lines {
			plain[i] = ansi.Strip(l)
		}
		require.GreaterOrEqual(t, len(plain), 6)
		require.Equal(t, "Files changed (2 · +3/-2):", plain[0])
		require.Equal(t, "  pkg/auth.go (+2/-1)", plain[1])
		require.Equal(t, "  pkg/db.go (+1/-1)", plain[2])
		require.Equal(t, "", plain[3])
		require.Equal(t, "diff --git a/pkg/auth.go b/pkg/auth.go", plain[4])
	})

	t.Run("plain unified diff with --- and +++ headers only", func(t *testing.T) {
		diff := "--- /dev/null\n+++ b/newfile.go\n@@ -0,0 +1,2 @@\n+package p\n+var x = 1\n--- a/deleted.go\n+++ /dev/null\n@@ -1 +0,0 @@\n-old\n"
		lines := m.diffText(diff, 90)
		joined := ansi.Strip(strings.Join(lines, "\n"))
		require.Contains(t, joined, "Files changed (2 · +2/-1):")
		require.Contains(t, joined, "  newfile.go (+2/-0)")
		require.Contains(t, joined, "  deleted.go (+0/-1)")
	})

	t.Run("non-diff text has no diffstat header", func(t *testing.T) {
		lines := m.diffText("plain text\nsecond line", 90)
		require.Len(t, lines, 2)
		require.NotContains(t, ansi.Strip(lines[0]), "Files changed")
	})
}

func TestFleetIdentityStableCursorConfirmationBackStackAndFilter(t *testing.T) {
	var stopped []string
	now := time.Date(2026, 12, 19, 10, 0, 0, 0, time.UTC)
	opts := chatOnly(t)
	opts.Now = func() time.Time { return now }
	opts.Fleet = FleetCallbacks{
		ListFn: func(context.Context) ([]FleetAgent, error) { return nil, nil },
		AttachFn: func(_ context.Context, id string) (FleetAgent, error) {
			return FleetAgent{ID: id, Name: "payments-api", Target: FleetTargetSandbox, Status: FleetStatusRunning, Output: "live output line"}, nil
		},
		StopFn: func(_ context.Context, id string) error {
			stopped = append(stopped, id)
			return nil
		},
	}

	m := newModel(t.Context(), opts, &backgroundWork{})
	m.width, m.height = 140, 32
	m.fleet.remote = []FleetAgent{
		{ID: "sandbox:s1", Name: "alpha-worker", Target: FleetTargetSandbox, Host: "cloud", Status: FleetStatusRunning},
		{ID: "sandbox:s2", Name: "payments-api", Target: FleetTargetSandbox, Host: "cloud", Status: FleetStatusRunning},
	}
	m.bumpFleetVersion()
	m, _ = m.openFleetOverlay()

	// Move cursor to payments-api (index 1).
	next, _ := m.Update(tea.KeyPressMsg{Code: tea.KeyDown})
	m = next.(model)
	require.Equal(t, "sandbox:s2", m.fleet.selectedID)

	// New high-priority agent needing approval arrives at the top of the list.
	m.fleet.inFlight = true
	m.fleet.refreshSeq = 1
	next, _ = m.Update(fleetLoadedMsg{
		seq: 1,
		agents: []FleetAgent{
			{ID: "daemon:d-urgent", Name: "urgent-fix", Target: FleetTargetDaemon, Host: "office2", Status: FleetStatusNeedsApproval, PendingApproval: &FleetApproval{ID: "ap-1", Summary: "Run migration"}},
			{ID: "sandbox:s1", Name: "alpha-worker", Target: FleetTargetSandbox, Host: "cloud", Status: FleetStatusRunning},
			{ID: "sandbox:s2", Name: "payments-api", Target: FleetTargetSandbox, Host: "cloud", Status: FleetStatusRunning},
		},
	})
	m = next.(model)
	require.Equal(t, "sandbox:s2", m.fleet.selectedID)

	// Press 'n' to jump directly to the agent needing approval.
	next, _ = m.Update(tea.KeyPressMsg{Code: 'n', Text: "n"})
	m = next.(model)
	require.Equal(t, "daemon:d-urgent", m.fleet.selectedID)

	// Live '/' filter narrows to payments-api.
	next, _ = m.Update(tea.KeyPressMsg{Code: '/', Text: "/"})
	m = next.(model)
	for _, r := range "payments" {
		next, _ = m.Update(tea.KeyPressMsg{Code: r, Text: string(r)})
		m = next.(model)
	}
	next, _ = m.Update(tea.KeyPressMsg{Code: tea.KeyEnter})
	m = next.(model)
	require.Equal(t, "payments", m.fleet.searchQuery)
	require.Equal(t, "sandbox:s2", m.fleet.selectedID)

	// Stop confirmation: 'x' opens confirm, 'n' cancels, 'x' + 'y' executes stop.
	next, _ = m.Update(tea.KeyPressMsg{Code: 'x', Text: "x"})
	m = next.(model)
	require.Equal(t, fleetConfirmStop, m.fleet.confirmMode)
	next, _ = m.Update(tea.KeyPressMsg{Code: 'n', Text: "n"})
	m = next.(model)
	require.Equal(t, fleetConfirmNone, m.fleet.confirmMode)
	require.Empty(t, stopped)

	next, _ = m.Update(tea.KeyPressMsg{Code: 'x', Text: "x"})
	m = next.(model)
	now = now.Add(time.Second)
	next, cmd := m.Update(tea.KeyPressMsg{Code: 'y', Text: "y"})
	m = next.(model)
	require.NotNil(t, cmd)
	for _, msg := range drain(cmd) {
		next, _ = m.Update(msg)
		m = next.(model)
	}
	require.Equal(t, []string{"sandbox:s2"}, stopped)

	// Enter inspect opens pager panel with returnToFleet; Esc returns to Fleet Overlay.
	next, cmd = m.Update(tea.KeyPressMsg{Code: tea.KeyEnter})
	m = next.(model)
	for _, msg := range drain(cmd) {
		next, _ = m.Update(msg)
		m = next.(model)
	}
	require.NotNil(t, m.info)
	require.Equal(t, infoPager, m.info.kind)
	require.True(t, m.info.returnToFleet)

	next, _ = m.Update(tea.KeyPressMsg{Code: tea.KeyEsc})
	m = next.(model)
	require.NotNil(t, m.info)
	require.Equal(t, infoFleet, m.info.kind)

	// F5 closes Fleet Overlay cleanly.
	next, _ = m.Update(tea.KeyPressMsg{Code: tea.KeyF5})
	m = next.(model)
	require.Nil(t, m.info)

	// Clicking inside Fleet Rail when rail is open opens Fleet Overlay.
	m.fleet.railOpen = true
	_ = m.View()
	clickX := m.mainWidth() + 4
	next, _ = m.Update(tea.MouseClickMsg(tea.Mouse{X: clickX, Y: 3, Button: tea.MouseLeft}))
	m = next.(model)
	require.NotNil(t, m.info)
	require.Equal(t, infoFleet, m.info.kind)
}

func TestGatewayBackendKeepsInteractiveCommandsAndSupportsLiveSwitch(t *testing.T) {
	opts := chatOnly(t)
	opts.Backend = auth.BackendGateway
	opts.Models = []chat.ModelOption{{ID: "claude-sonnet-4-5", Name: "Claude Sonnet 4.5"}}

	m := newModel(t.Context(), opts, &backgroundWork{})
	require.True(t, m.isGateway())
	require.False(t, m.isExternalCLI())

	cmdNames := make(map[string]bool)
	for _, c := range m.cmds {
		cmdNames[c.name] = true
	}
	for _, want := range []string{"model", "diff", "permissions", "init", "memory", "doctor", "status", "agents"} {
		require.True(t, cmdNames[want], "gateway backend missing /%s command", want)
	}

	// Live SwitchOptions replaces the active session and backend.
	nextOpts := chatOnly(t)
	nextOpts.Session = quietSession("switched-session")
	nextOpts.Backend = ""
	next, cmd := m.Update(externalDoneMsg{
		name: "backend",
		result: CommandResult{
			Text:          "Switched active backend to websocket.",
			SwitchOptions: &nextOpts,
		},
	})
	m = next.(model)
	require.NotNil(t, cmd)
	require.Equal(t, "switched-session", m.chatID)
	require.Empty(t, m.opts.Backend)
}

func TestFleetApprovalNeedsTheWholeRequestOnScreen(t *testing.T) {
	const answer = "nullify agent answer 01JFQ3Y0A1B2C3D4E5F6G7H8J9 01JFQ3ZK5M6N7P8Q9R0S1T2V3W"
	short := "Tool:     Bash\n  rm \"a  b\"  \nmake deploy --to " + strings.Repeat("x", 200) + " END"
	tests := []struct {
		name         string
		request      string
		width        int
		wantScreen   []string
		wantApproved []string
	}{
		{name: "a request that fits shows in full", request: short, width: 100, wantScreen: []string{"Tool:     Bash", `  rm "a  b"··`, "↪ ", "END"}, wantApproved: []string{"q1"}},
		{name: "a request that does not fit cannot be approved here", request: strings.Repeat("line\n", 200), width: 80, wantScreen: []string{"cannot approve it here", "H8J9", "2V3W"}},
		{name: "a window that is too narrow", request: "ok", width: 30, wantScreen: []string{"cannot"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var approved []string
			agent := FleetAgent{ID: "sandbox:s1", Name: "fix", Target: FleetTargetSandbox, Status: FleetStatusNeedsApproval,
				PendingApproval: &FleetApproval{ID: "q1", Summary: "Run a command", Request: tt.request, AnswerCommand: answer}}
			opts := chatOnly(t)
			opts.Fleet = FleetCallbacks{
				ListFn: func(context.Context) ([]FleetAgent, error) { return []FleetAgent{agent}, nil },
				ApproveFn: func(_ context.Context, _ string, a FleetApproval) error {
					approved = append(approved, a.ID)
					return nil
				},
			}
			m := newModel(t.Context(), opts, &backgroundWork{})
			m.width, m.height = tt.width, 30
			next, cmd := m.handleKey(tea.KeyPressMsg{Code: tea.KeyF5})
			next, _ = next.(model).Update(cmd())
			m, _ = next.(model).runSlash("/agents")

			next, _ = m.fleetOverlayKey("a")
			view := ansi.Strip(next.(model).fleetOverlayView())
			for _, text := range tt.wantScreen {
				require.Contains(t, view, text)
			}
			require.LessOrEqual(t, strings.Count(view, "\n")+1, m.height)
			_, cmd = next.(model).fleetOverlayKey("y")
			runCommand(cmd)
			require.Equal(t, tt.wantApproved, approved)
		})
	}
}

func runCommand(cmd tea.Cmd) {
	if cmd != nil {
		cmd()
	}
}

func TestBudgetStatusUnits(t *testing.T) {
	limit := new(int64(2500))
	tests := []struct {
		name      string
		status    BudgetStatus
		wantShort string
		wantMeter string
	}{
		{name: "daily dollars", status: BudgetStatus{Daily: ailimits.Period{Unit: ailimits.Dollars, Spent: 420, Limit: limit}, SoftWarning: true},
			wantShort: "AI $4.20/$25.00 (16%) !", wantMeter: "[██░░░░░░░░] $4.20/$25.00 daily (16%) · warning"},
		{name: "monthly dollars", status: BudgetStatus{Monthly: ailimits.Period{Unit: ailimits.Dollars, Spent: 420, Limit: limit}},
			wantShort: "AI $4.20/$25.00/mo (16%)", wantMeter: "[██░░░░░░░░] $4.20/$25.00 monthly (16%)"},
		{name: "monthly credits", status: BudgetStatus{Monthly: ailimits.Period{Spent: 12_000_000, Limit: new(int64(50_000_000))}},
			wantShort: "AI 12/50 credits/mo (24%)", wantMeter: "[██░░░░░░░░] 12/50 credits monthly (24%)"},
		{name: "no limit", status: BudgetStatus{Daily: ailimits.Period{Unit: ailimits.Dollars, Spent: 420}},
			wantShort: "AI $4.20 today", wantMeter: "AI $4.20 today"},
		{name: "blocked without amounts", status: BudgetStatus{HardBlocked: true}, wantShort: "AI LIMIT", wantMeter: "AI LIMIT"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			require.Equal(t, tt.wantShort, tt.status.FormatShort())
			require.Equal(t, tt.wantMeter, tt.status.FormatMeter())
		})
	}
}
