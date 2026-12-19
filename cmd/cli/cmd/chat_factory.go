package cmd

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"text/tabwriter"
	"time"

	"github.com/nullify-platform/cli/internal/api"
	"github.com/nullify-platform/cli/internal/auth"
	"github.com/nullify-platform/cli/internal/chat"
	"github.com/nullify-platform/cli/internal/daemon"
	"github.com/nullify-platform/cli/internal/gitfirewall"
	"github.com/nullify-platform/cli/internal/localfirewall"
	"github.com/nullify-platform/cli/internal/logger"
	"github.com/nullify-platform/cli/internal/pkgpolicy"
	"github.com/nullify-platform/cli/internal/remotehosts"
	"github.com/nullify-platform/cli/internal/sandboxcli"
	"github.com/nullify-platform/cli/internal/tui"
)

const (
	fleetDaemonPrefix       = "daemon:"
	fleetRemoteDaemonPrefix = "daemon@"
	fleetSandboxPrefix      = "sandbox:"

	budgetFetchTimeout       = 2 * time.Second
	fleetDaemonTimeout       = 2 * time.Second
	fleetRemoteDaemonTimeout = 3 * time.Second
	fleetSandboxTimeout      = 3 * time.Second
	fleetJournalTailTimeout  = 2 * time.Second
	homeWidgetTimeout        = 2 * time.Second
)

func sandboxClientForSetup(setup chatSetup) *sandboxcli.Client {
	if setup.rest == nil || setup.rest.BaseURL == "" {
		return nil
	}
	return &sandboxcli.Client{
		BaseURL:       setup.rest.BaseURL,
		DefaultParams: setup.rest.Query,
		HTTPClient:    setup.rest.HTTPClient,
		UserAgent:     "Nullify-CLI/" + logger.Version,
	}
}

func defaultLocalDaemonClient() (*daemon.Client, error) {
	dir, err := daemon.DefaultBaseDir()
	if err != nil {
		return nil, err
	}
	sock := daemon.SocketPath(dir)
	if _, err := os.Stat(sock); err != nil {
		return nil, daemon.ErrDaemonNotRunning
	}
	return daemon.NewLocalClient(sock, dir), nil
}

// chatBudgetFetcher returns a TUI budget callback backed by GET /admin/ai-limits/me.
// It uses a short timeout and ignores 404/offline errors so older servers never error.
func chatBudgetFetcher(clientFn func(context.Context) (*api.Client, error)) func(context.Context) (tui.BudgetStatus, error) {
	if clientFn == nil {
		return nil
	}
	return func(ctx context.Context) (tui.BudgetStatus, error) {
		bCtx, cancel := context.WithTimeout(ctx, budgetFetchTimeout)
		defer cancel()

		c, err := clientFn(bCtx)
		if err != nil || c == nil {
			return tui.BudgetStatus{}, nil
		}
		st, _, err := fetchAILimitsMe(bCtx, c)
		if err != nil {
			return tui.BudgetStatus{}, nil
		}
		return tui.BudgetStatus{
			DailySpentCents:   st.DailySpentCents,
			DailyLimitCents:   st.DailyLimitCents,
			MonthlySpentCents: st.MonthlySpentCents,
			MonthlyLimitCents: st.MonthlyLimitCents,
			SoftWarning:       st.SoftWarningActive,
			HardBlocked:       st.HardBlocked || st.IsBlocked,
		}, nil
	}
}

type remoteDaemonHost struct {
	Name   string
	Client func() (*daemon.Client, error)
}

func defaultRemoteDaemonHosts() []remoteDaemonHost {
	store, err := remotehosts.DefaultStore()
	if err != nil {
		return nil
	}
	hosts, err := store.List()
	if err != nil || len(hosts) == 0 {
		return nil
	}
	baseDir, _ := daemon.DefaultBaseDir()
	out := make([]remoteDaemonHost, 0, len(hosts))
	for _, h := range hosts {
		hostCfg := h
		out = append(out, remoteDaemonHost{
			Name: hostCfg.Name,
			Client: func() (*daemon.Client, error) {
				return daemon.NewSSHClient(hostCfg.SSH, hostCfg.RemoteBin, baseDir), nil
			},
		})
	}
	return out
}

// chatFleetProvider unifies local daemon sessions, registered remote SSH daemon sessions, and cloud sandbox sessions for the TUI Fleet Rail and Overlay.
func chatFleetProvider(daemonFactory func() (*daemon.Client, error), sc *sandboxcli.Client) tui.FleetCallbacks {
	return chatFleetProviderWithHosts(daemonFactory, defaultRemoteDaemonHosts, sc)
}

func chatFleetProviderWithHosts(daemonFactory func() (*daemon.Client, error), remoteHostsFn func() []remoteDaemonHost, sc *sandboxcli.Client) tui.FleetCallbacks {
	var (
		remoteMu      sync.RWMutex
		remoteClients = make(map[string]func() (*daemon.Client, error))
	)
	lookupRemote := func(host string) (*daemon.Client, error) {
		remoteMu.RLock()
		fn := remoteClients[host]
		remoteMu.RUnlock()
		if fn == nil && remoteHostsFn != nil {
			for _, rh := range remoteHostsFn() {
				if rh.Name == host {
					fn = rh.Client
					remoteMu.Lock()
					remoteClients[host] = fn
					remoteMu.Unlock()
					break
				}
			}
		}
		if fn == nil {
			return nil, tui.ErrFleetActionUnsupported
		}
		return fn()
	}

	parseTarget := func(id string) (kind, hostName, rawID string) {
		switch {
		case strings.HasPrefix(id, fleetRemoteDaemonPrefix):
			rest := strings.TrimPrefix(id, fleetRemoteDaemonPrefix)
			h, sid, ok := strings.Cut(rest, ":")
			if ok && h != "" && sid != "" {
				return "remote-daemon", h, sid
			}
			return "", "", id
		case strings.HasPrefix(id, fleetDaemonPrefix):
			return "daemon", "local", strings.TrimPrefix(id, fleetDaemonPrefix)
		case strings.HasPrefix(id, fleetSandboxPrefix):
			return "sandbox", "", strings.TrimPrefix(id, fleetSandboxPrefix)
		default:
			return "", "", id
		}
	}

	resolveDaemonClient := func(kind, hostName string) (*daemon.Client, error) {
		if kind == "remote-daemon" {
			return lookupRemote(hostName)
		}
		if daemonFactory == nil {
			return nil, tui.ErrFleetActionUnsupported
		}
		return daemonFactory()
	}

	return tui.FleetCallbacks{
		ListFn: func(ctx context.Context) ([]tui.FleetAgent, error) {
			var (
				wg           sync.WaitGroup
				mu           sync.Mutex
				daemonAgents []tui.FleetAgent
				remoteAgents []tui.FleetAgent
				sbAgents     []tui.FleetAgent
			)

			if daemonFactory != nil {
				wg.Add(1)
				go func() {
					defer wg.Done()
					dCtx, cancel := context.WithTimeout(ctx, fleetDaemonTimeout)
					defer cancel()
					dc, err := daemonFactory()
					if err != nil || dc == nil {
						return
					}
					sessions, err := dc.ListSessions(dCtx)
					if err != nil {
						return
					}
					out := make([]tui.FleetAgent, 0, len(sessions))
					for _, s := range sessions {
						out = append(out, daemonSessionToFleetAgent(s))
					}
					daemonAgents = out
				}()
			}

			if remoteHostsFn != nil {
				hosts := remoteHostsFn()
				for _, rh := range hosts {
					if rh.Name == "" || rh.Client == nil {
						continue
					}
					remoteMu.Lock()
					remoteClients[rh.Name] = rh.Client
					remoteMu.Unlock()
					host := rh
					wg.Add(1)
					go func() {
						defer wg.Done()
						rCtx, cancel := context.WithTimeout(ctx, fleetRemoteDaemonTimeout)
						defer cancel()
						dc, err := host.Client()
						if err != nil || dc == nil {
							return
						}
						sessions, err := dc.ListSessions(rCtx)
						if err != nil {
							return
						}
						mu.Lock()
						for _, s := range sessions {
							remoteAgents = append(remoteAgents, remoteDaemonSessionToFleetAgent(host.Name, s))
						}
						mu.Unlock()
					}()
				}
			}

			if sc != nil {
				wg.Add(1)
				go func() {
					defer wg.Done()
					sCtx, cancel := context.WithTimeout(ctx, fleetSandboxTimeout)
					defer cancel()
					resp, err := sc.List(sCtx, sandboxcli.ListParams{Limit: 50})
					if err != nil {
						return
					}
					items := resp.All()
					out := make([]tui.FleetAgent, 0, len(items))
					for _, sb := range items {
						out = append(out, sandboxToFleetAgent(sb))
					}
					sbAgents = out
				}()
			}

			wg.Wait()
			agents := make([]tui.FleetAgent, 0, len(daemonAgents)+len(remoteAgents)+len(sbAgents))
			agents = append(agents, daemonAgents...)
			agents = append(agents, remoteAgents...)
			agents = append(agents, sbAgents...)
			return agents, nil
		},
		AttachFn: func(ctx context.Context, id string) (tui.FleetAgent, error) {
			kind, hostName, rawID := parseTarget(id)
			switch kind {
			case "daemon", "remote-daemon":
				dc, err := resolveDaemonClient(kind, hostName)
				if err != nil {
					return tui.FleetAgent{}, err
				}
				info, err := dc.GetSession(ctx, rawID)
				if err != nil {
					return tui.FleetAgent{}, err
				}
				var agent tui.FleetAgent
				if kind == "remote-daemon" {
					agent = remoteDaemonSessionToFleetAgent(hostName, info)
				} else {
					agent = daemonSessionToFleetAgent(info)
				}
				details := []string{
					fmt.Sprintf("Status: %s", cmp.Or(info.Status, "unknown")),
					fmt.Sprintf("Host: %s", cmp.Or(agent.Host, "local")),
				}
				if info.Agent != "" {
					details = append(details, fmt.Sprintf("Agent: %s", info.Agent))
				}
				if info.WorkDir != "" {
					details = append(details, fmt.Sprintf("WorkDir: %s", info.WorkDir))
				}
				if info.PID > 0 {
					details = append(details, fmt.Sprintf("PID: %d", info.PID))
				}
				if info.LastSeq > 0 {
					details = append(details, fmt.Sprintf("Events: %d", info.LastSeq))
				}
				if tailLines := fetchDaemonJournalTail(ctx, dc, rawID, 25); len(tailLines) > 0 {
					details = append(details, "", "Recent output:")
					details = append(details, tailLines...)
				}
				if diffResp, diffErr := dc.SessionDiff(ctx, rawID); diffErr == nil && strings.TrimSpace(diffResp.Diff) != "" {
					summary := summarizeDiffBrief(diffResp.Diff)
					agent.DiffSummary = summary
					details = append(details, "", "Diff summary:", summary)
				}
				agent.Output = strings.Join(details, "\n")
				return agent, nil
			case "sandbox":
				if sc == nil {
					return tui.FleetAgent{}, tui.ErrFleetActionUnsupported
				}
				sb, err := sc.Get(ctx, rawID)
				if err != nil {
					return tui.FleetAgent{}, err
				}
				agent := sandboxToFleetAgent(sb)
				if evResp, evErr := sc.Events(ctx, rawID, 0, 30); evErr == nil && len(evResp.Events) > 0 {
					lines := make([]string, 0, len(evResp.Events))
					for _, ev := range evResp.Events {
						if line := formatSandboxEventLine(ev); line != "" {
							lines = append(lines, line)
						}
					}
					if len(lines) > 0 {
						block := "Recent events:\n" + strings.Join(lines, "\n")
						if strings.TrimSpace(agent.Output) != "" {
							agent.Output = strings.TrimRight(agent.Output, "\n") + "\n\n" + block
						} else {
							agent.Output = block
						}
					}
				}
				return agent, nil
			default:
				return tui.FleetAgent{}, tui.ErrFleetActionUnsupported
			}
		},
		ApproveFn: func(ctx context.Context, id, approvalID string) error {
			kind, hostName, rawID := parseTarget(id)
			switch kind {
			case "daemon", "remote-daemon":
				dc, err := resolveDaemonClient(kind, hostName)
				if err != nil {
					return err
				}
				return dc.ApproveSession(ctx, rawID, daemon.ApproveRequest{
					ApprovalID: approvalID,
					Decision:   "approved",
				})
			case "sandbox":
				if sc == nil {
					return tui.ErrFleetActionUnsupported
				}
				return sc.RespondApproval(ctx, rawID, approvalID, sandboxcli.ApprovalRequest{
					Decision: sandboxcli.DecisionApproved,
				})
			default:
				return tui.ErrFleetActionUnsupported
			}
		},
		DenyFn: func(ctx context.Context, id, approvalID string) error {
			kind, hostName, rawID := parseTarget(id)
			switch kind {
			case "daemon", "remote-daemon":
				dc, err := resolveDaemonClient(kind, hostName)
				if err != nil {
					return err
				}
				return dc.ApproveSession(ctx, rawID, daemon.ApproveRequest{
					ApprovalID: approvalID,
					Decision:   "denied",
				})
			case "sandbox":
				if sc == nil {
					return tui.ErrFleetActionUnsupported
				}
				return sc.RespondApproval(ctx, rawID, approvalID, sandboxcli.ApprovalRequest{
					Decision: sandboxcli.DecisionDenied,
				})
			default:
				return tui.ErrFleetActionUnsupported
			}
		},
		SteerFn: func(ctx context.Context, id, message string) error {
			kind, hostName, rawID := parseTarget(id)
			switch kind {
			case "daemon", "remote-daemon":
				dc, err := resolveDaemonClient(kind, hostName)
				if err != nil {
					return err
				}
				return dc.SteerSession(ctx, rawID, message)
			case "sandbox":
				if sc == nil {
					return tui.ErrFleetActionUnsupported
				}
				return sc.SendMessage(ctx, rawID, sandboxcli.MessageRequest{
					Content: message,
					Steer:   true,
				})
			default:
				return tui.ErrFleetActionUnsupported
			}
		},
		PauseFn: func(ctx context.Context, id string) error {
			kind, hostName, rawID := parseTarget(id)
			switch kind {
			case "daemon", "remote-daemon":
				dc, err := resolveDaemonClient(kind, hostName)
				if err != nil {
					return err
				}
				return dc.PauseSession(ctx, rawID)
			case "sandbox":
				if sc == nil {
					return tui.ErrFleetActionUnsupported
				}
				return sc.Control(ctx, rawID, sandboxcli.ControlRequest{Action: sandboxcli.ActionPause})
			default:
				return tui.ErrFleetActionUnsupported
			}
		},
		ResumeFn: func(ctx context.Context, id string) error {
			kind, hostName, rawID := parseTarget(id)
			switch kind {
			case "daemon", "remote-daemon":
				dc, err := resolveDaemonClient(kind, hostName)
				if err != nil {
					return err
				}
				return dc.ResumeSession(ctx, rawID)
			case "sandbox":
				if sc == nil {
					return tui.ErrFleetActionUnsupported
				}
				return sc.Control(ctx, rawID, sandboxcli.ControlRequest{Action: sandboxcli.ActionResume})
			default:
				return tui.ErrFleetActionUnsupported
			}
		},
		StopFn: func(ctx context.Context, id string) error {
			kind, hostName, rawID := parseTarget(id)
			switch kind {
			case "daemon", "remote-daemon":
				dc, err := resolveDaemonClient(kind, hostName)
				if err != nil {
					return err
				}
				return dc.StopSession(ctx, rawID, false)
			case "sandbox":
				if sc == nil {
					return tui.ErrFleetActionUnsupported
				}
				return sc.Control(ctx, rawID, sandboxcli.ControlRequest{Action: sandboxcli.ActionStop})
			default:
				return tui.ErrFleetActionUnsupported
			}
		},
		DiffFn: func(ctx context.Context, id string) (string, error) {
			kind, hostName, rawID := parseTarget(id)
			switch kind {
			case "daemon", "remote-daemon":
				dc, err := resolveDaemonClient(kind, hostName)
				if err != nil {
					return "", err
				}
				resp, err := dc.SessionDiff(ctx, rawID)
				if err != nil {
					return "", err
				}
				return resp.Diff, nil
			case "sandbox":
				if sc == nil {
					return "", tui.ErrFleetActionUnsupported
				}
				diff, err := sc.Diff(ctx, rawID)
				if err != nil {
					return "", err
				}
				return diff.Text(), nil
			default:
				return "", tui.ErrFleetActionUnsupported
			}
		},
	}
}

func remoteDaemonSessionToFleetAgent(hostName string, s daemon.SessionInfo) tui.FleetAgent {
	agent := daemonSessionToFleetAgent(s)
	agent.ID = fleetRemoteDaemonPrefix + hostName + ":" + s.ID
	agent.Host = hostName
	return agent
}

func fetchDaemonJournalTail(ctx context.Context, dc *daemon.Client, sessionID string, maxLines int) []string {
	if dc == nil || sessionID == "" || maxLines <= 0 {
		return nil
	}
	tailCtx, cancel := context.WithTimeout(ctx, fleetJournalTailTimeout)
	defer cancel()

	var (
		mu    sync.Mutex
		lines []string
	)
	appendLine := func(s string) {
		s = strings.TrimSpace(s)
		if s == "" {
			return
		}
		mu.Lock()
		lines = append(lines, s)
		if len(lines) > maxLines {
			lines = lines[len(lines)-maxLines:]
		}
		mu.Unlock()
	}

	as := dc.NewAttachSession(sessionID, daemon.AttachCallbacks{
		InitialCursor: &daemon.Cursor{},
		StopOnExit:    true,
		OnEvent: func(ev daemon.JournalEvent) {
			for _, line := range formatDaemonJournalEvent(ev) {
				appendLine(line)
			}
		},
		OnReplayDone: func(uint64) { cancel() },
		OnDisconnect: func(error, time.Duration) { cancel() },
	})
	_ = as.Run(tailCtx)

	mu.Lock()
	defer mu.Unlock()
	return append([]string(nil), lines...)
}

func formatDaemonJournalEvent(ev daemon.JournalEvent) []string {
	if text := strings.TrimSpace(ev.Data); text != "" {
		raw := strings.Split(strings.ReplaceAll(text, "\r\n", "\n"), "\n")
		out := make([]string, 0, len(raw))
		for _, line := range raw {
			line = strings.TrimSpace(line)
			if line == "" {
				continue
			}
			if ev.Stream != "" && ev.Stream != "stdout" {
				out = append(out, fmt.Sprintf("[#%d %s] %s", ev.Seq, ev.Stream, line))
			} else {
				out = append(out, fmt.Sprintf("[#%d] %s", ev.Seq, line))
			}
		}
		return out
	}
	switch {
	case ev.ApprovalID != "":
		return []string{fmt.Sprintf("[#%d approval:%s] %s", ev.Seq, ev.ApprovalID, cmp.Or(ev.Reason, ev.Decision, ev.Kind))}
	case ev.ExitCode != nil:
		return []string{fmt.Sprintf("[#%d exit] code=%d", ev.Seq, *ev.ExitCode)}
	case ev.Status != "":
		return []string{fmt.Sprintf("[#%d status] %s", ev.Seq, ev.Status)}
	}
	return nil
}

func daemonSessionToFleetAgent(s daemon.SessionInfo) tui.FleetAgent {
	agent := tui.FleetAgent{
		ID:        fleetDaemonPrefix + s.ID,
		Name:      cmp.Or(s.Name, s.ID),
		Target:    tui.FleetTargetDaemon,
		Host:      "local",
		Backend:   s.Agent,
		Status:    mapDaemonStatus(s.Status),
		StartedAt: s.CreatedAt,
		UpdatedAt: s.UpdatedAt,
		LiveLine:  s.WorkDir,
	}
	if s.PendingApproval != nil {
		agent.PendingApproval = &tui.FleetApproval{
			ID:      s.PendingApproval.ID,
			Summary: s.PendingApproval.Summary,
		}
	}
	return agent
}

func mapDaemonStatus(status string) tui.FleetStatus {
	switch strings.ToLower(strings.TrimSpace(status)) {
	case daemon.StatusWaitingApproval:
		return tui.FleetStatusNeedsApproval
	case daemon.StatusPaused:
		return tui.FleetStatusPaused
	case daemon.StatusCompleted:
		return tui.FleetStatusCompleted
	case daemon.StatusFailed:
		return tui.FleetStatusFailed
	case daemon.StatusStopped:
		return tui.FleetStatusStopped
	default:
		return tui.FleetStatusRunning
	}
}

func sandboxToFleetAgent(sb sandboxcli.Sandbox) tui.FleetAgent {
	id := sb.EffectiveID()
	agent := tui.FleetAgent{
		ID:          fleetSandboxPrefix + id,
		Name:        cmp.Or(sb.RepoName, id),
		Target:      tui.FleetTargetSandbox,
		Host:        cmp.Or(sb.RuntimeKind, "cloud"),
		Backend:     sb.AgentBackend,
		Model:       sb.Model,
		Status:      mapSandboxStatus(sb.Status),
		SpentCents:  sb.SpentCents,
		LiveLine:    sb.EffectiveSummary(),
		DiffSummary: sb.DiffSummary,
		PRURL:       sb.PRURL,
		Output:      cmp.Or(sb.Summary, sb.DiffSummary, sb.Error),
	}
	if pending := sb.ActivePendingApproval(); pending != nil && pending.ID != "" {
		agent.PendingApproval = &tui.FleetApproval{
			ID:      pending.ID,
			Summary: pending.EffectiveSummary(),
		}
	}
	if sb.CreatedAt != nil {
		agent.StartedAt = *sb.CreatedAt
	}
	if sb.UpdatedAt != nil {
		agent.UpdatedAt = *sb.UpdatedAt
	} else {
		agent.UpdatedAt = agent.StartedAt
	}
	return agent
}

func formatSandboxEventLine(ev sandboxcli.Event) string {
	evType := ev.EffectiveType()
	text := strings.TrimSpace(ev.Text())
	if text == "" && ev.Status != "" {
		text = "status=" + ev.Status
	}
	if text == "" && ev.ApprovalID == "" && evType == "" {
		return ""
	}
	if ev.ApprovalID != "" {
		return fmt.Sprintf("[#%d] [approval:%s] %s", ev.Seq, ev.ApprovalID, text)
	}
	if evType != "" {
		if text != "" {
			return fmt.Sprintf("[#%d] [%s] %s", ev.Seq, evType, text)
		}
		return fmt.Sprintf("[#%d] [%s]", ev.Seq, evType)
	}
	return fmt.Sprintf("[#%d] %s", ev.Seq, text)
}

func summarizeDiffBrief(diff string) string {
	var (
		files     []string
		additions int
		deletions int
		pending   string
		inGit     bool
	)
	for _, line := range strings.Split(strings.TrimRight(diff, "\n"), "\n") {
		switch {
		case strings.HasPrefix(line, "diff --git "):
			rest := strings.TrimSpace(strings.TrimPrefix(line, "diff --git "))
			path := ""
			if _, bPart, ok := strings.Cut(rest, " b/"); ok {
				path = strings.Trim(strings.TrimSpace(bPart), `"`)
			}
			if path != "" {
				files = append(files, path)
			}
			inGit = true
			pending = ""
		case strings.HasPrefix(line, "--- "):
			if !inGit {
				p, _, _ := strings.Cut(strings.TrimSpace(strings.TrimPrefix(line, "--- ")), "\t")
				pending = strings.TrimPrefix(strings.Trim(p, `"`), "a/")
			}
		case strings.HasPrefix(line, "+++ "):
			p, _, _ := strings.Cut(strings.TrimSpace(strings.TrimPrefix(line, "+++ ")), "\t")
			p = strings.TrimPrefix(strings.Trim(p, `"`), "b/")
			if p == "" || p == "/dev/null" {
				p = pending
			}
			if !inGit && p != "" && p != "/dev/null" {
				files = append(files, p)
			}
			inGit = false
			pending = ""
		case strings.HasPrefix(line, "+") && !strings.HasPrefix(line, "+++"):
			additions++
		case strings.HasPrefix(line, "-") && !strings.HasPrefix(line, "---"):
			deletions++
		}
	}
	if len(files) == 0 {
		return fmt.Sprintf("+%d/-%d lines", additions, deletions)
	}
	shown := files
	suffix := ""
	if len(shown) > 4 {
		suffix = fmt.Sprintf(", +%d more", len(shown)-4)
		shown = shown[:4]
	}
	unit := "files"
	if len(files) == 1 {
		unit = "file"
	}
	return fmt.Sprintf("%d %s (+%d/-%d): %s%s", len(files), unit, additions, deletions, strings.Join(shown, ", "), suffix)
}

func mapSandboxStatus(status string) tui.FleetStatus {
	switch strings.ToLower(strings.TrimSpace(status)) {
	case "waiting_approval", "needs_approval", "awaiting_approval":
		return tui.FleetStatusNeedsApproval
	case "paused":
		return tui.FleetStatusPaused
	case "completed", "succeeded", "done":
		return tui.FleetStatusCompleted
	case "failed", "error", "errored":
		return tui.FleetStatusFailed
	case "stopped", "killed", "cancelled", "canceled":
		return tui.FleetStatusStopped
	default:
		return tui.FleetStatusRunning
	}
}

// chatHomeWidgets returns persona-tailored live rows for the TUI Home dashboard (F3).
func chatHomeWidgets(clientFn func(context.Context) (*api.Client, error), fleet tui.FleetProvider) func(context.Context, auth.PersonaMode) ([]tui.HomeSection, error) {
	return func(ctx context.Context, mode auth.PersonaMode) ([]tui.HomeSection, error) {
		wCtx, cancel := context.WithTimeout(ctx, homeWidgetTimeout)
		defer cancel()

		var fleetSummary string
		if fleet != nil {
			if agents, err := fleet.List(wCtx); err == nil {
				fleetSummary = summarizeRemoteFleet(agents)
			}
		}

		switch mode {
		case auth.ModeDev:
			sections := []tui.HomeSection{
				{
					Command: "firewall",
					Label:   "Local firewall",
					Summary: localFirewallSummary(),
				},
			}
			if fleetSummary != "" {
				sections = append(sections, tui.HomeSection{
					Command: "agents",
					Label:   "Sandboxes & daemon",
					Summary: fleetSummary,
				})
			}
			return sections, nil

		case auth.ModeSec:
			sections := []tui.HomeSection{
				{
					Command: "firewall",
					Label:   "Firewall policy",
					Summary: remoteFirewallPolicySummary(wCtx, clientFn),
				},
				{
					Command: "overrides",
					Label:   "Firewall overrides",
					Summary: remoteOverridesSummary(wCtx, clientFn),
				},
			}
			if fleetSummary != "" {
				sections = append(sections, tui.HomeSection{
					Command: "agents",
					Label:   "Sandboxes & fleet",
					Summary: fleetSummary,
				})
			}
			return sections, nil

		default:
			return nil, nil
		}
	}
}

func summarizeRemoteFleet(agents []tui.FleetAgent) string {
	var daemonCount, sandboxCount, running, approvals int
	for _, a := range agents {
		switch a.Target {
		case tui.FleetTargetDaemon:
			daemonCount++
		case tui.FleetTargetSandbox:
			sandboxCount++
		}
		switch a.Status {
		case tui.FleetStatusNeedsApproval:
			approvals++
		case tui.FleetStatusRunning:
			running++
		}
	}
	if daemonCount == 0 && sandboxCount == 0 {
		return "None active · nullify sandbox create or nullify daemon start"
	}
	var parts []string
	if approvals > 0 {
		parts = append(parts, fmt.Sprintf("%d needs approval", approvals))
	}
	if running > 0 {
		parts = append(parts, fmt.Sprintf("%d running", running))
	}
	if sandboxCount > 0 {
		parts = append(parts, fmt.Sprintf("%d sandbox", sandboxCount))
	}
	if daemonCount > 0 {
		parts = append(parts, fmt.Sprintf("%d daemon", daemonCount))
	}
	return strings.Join(parts, " · ")
}

func localFirewallSummary() string {
	if managedSettings.Present() {
		return "Managed device policy active · /firewall for details"
	}
	home, err := os.UserHomeDir()
	if err != nil {
		return "Run /firewall to inspect policy"
	}
	self, err := os.Executable()
	if err != nil {
		return "Run /firewall to inspect policy"
	}
	if resolved, err := filepath.EvalSymlinks(self); err == nil {
		self = resolved
	}
	bin := localfirewall.BinDir(home)
	gitOK := localfirewall.Check(bin, self, "git") == nil
	pkgShims := 0
	for name := range packageManagers {
		if localfirewall.LauncherPresent(bin, name) {
			pkgShims++
		}
	}
	switch {
	case gitOK && pkgShims > 0:
		return fmt.Sprintf("Active · git + %d package manager shims", pkgShims)
	case gitOK:
		return "Git shim active · run 'nullify firewall doctor'"
	case pkgShims > 0:
		return fmt.Sprintf("%d package shims installed · git shim inactive", pkgShims)
	default:
		return "Not configured · run 'nullify firewall setup'"
	}
}

func remoteFirewallPolicySummary(ctx context.Context, clientFn func(context.Context) (*api.Client, error)) string {
	if clientFn == nil {
		return "Run /firewall to inspect policy"
	}
	c, err := clientFn(ctx)
	if err != nil || c == nil {
		return "Run /firewall to inspect policy"
	}

	var (
		wg      sync.WaitGroup
		gitPart string
		pkgPart string
	)

	wg.Add(2)
	go func() {
		defer wg.Done()
		policy, err := gitfirewall.FetchPolicy(ctx, c)
		if err != nil {
			return
		}
		hardBlock, blockOverride, warnCount, _, _ := policy.RuleBreakdown()
		gitPart = fmt.Sprintf("Git rev %d (%d block, %d override, %d warn)", policy.Revision, hardBlock, blockOverride, warnCount)
	}()
	go func() {
		defer wg.Done()
		settings, err := pkgpolicy.FetchPolicySettings(ctx, c)
		if err != nil {
			return
		}
		if settings.EnforcementTier != "" {
			pkgPart = "Pkg " + string(settings.EnforcementTier)
		}
	}()
	wg.Wait()

	switch {
	case gitPart != "" && pkgPart != "":
		return gitPart + " · " + pkgPart
	case gitPart != "":
		return gitPart
	case pkgPart != "":
		return pkgPart
	default:
		return "Run /firewall to inspect policy"
	}
}

func remoteOverridesSummary(ctx context.Context, clientFn func(context.Context) (*api.Client, error)) string {
	if clientFn == nil {
		return "Run /overrides to inspect break-glass events"
	}
	c, err := clientFn(ctx)
	if err != nil || c == nil {
		return "Run /overrides to inspect break-glass events"
	}
	var (
		wg       sync.WaitGroup
		gitCount int
		pkgCount int
		gitOK    bool
		pkgOK    bool
	)
	wg.Add(2)
	go func() {
		defer wg.Done()
		data, err := doCmdAPIGet(ctx, c, "/admin/git-firewall/events", nil)
		if err != nil {
			return
		}
		var resp struct {
			Events []json.RawMessage `json:"events"`
		}
		if json.Unmarshal(data, &resp) == nil {
			gitCount = len(resp.Events)
			gitOK = true
		}
	}()
	go func() {
		defer wg.Done()
		data, err := doCmdAPIGet(ctx, c, "/pkgfirewall/overrides", nil)
		if err != nil {
			return
		}
		var resp struct {
			Overrides []json.RawMessage `json:"overrides"`
		}
		if json.Unmarshal(data, &resp) == nil {
			pkgCount = len(resp.Overrides)
			pkgOK = true
		}
	}()
	wg.Wait()
	if !gitOK && !pkgOK {
		return "Run /overrides to inspect break-glass events"
	}
	total := gitCount + pkgCount
	if total == 0 {
		return "0 recent overrides"
	}
	return fmt.Sprintf("%d recent (%d git · %d package)", total, gitCount, pkgCount)
}

const (
	sandboxSlashUsage = "/sandbox [list | new [--template <t>] [--mode coding|security] [--repo <r>] [--branch <b>] <prompt> | diff <id> | pr <id> <title>]"
	daemonSlashUsage  = "/daemon [status | start | new <name> [--agent <agent>] | sessions]"
)

func detectRepoAndBranch(cwd string) (repoName, branch string) {
	if strings.TrimSpace(cwd) == "" {
		return "", ""
	}
	repo := chat.ReadRepo(cwd)
	if repo.Remote != "" {
		if _, rest, ok := strings.Cut(repo.Remote, "/"); ok && rest != "" {
			repoName = rest
		} else {
			repoName = repo.Remote
		}
	}
	return repoName, repo.Branch
}

func chatSandboxCommand(sc *sandboxcli.Client, cwd string) tui.ExternalCommand {
	return chatSandboxCommandForPersona(sc, cwd, nil)
}

func chatSandboxCommandForPersona(sc *sandboxcli.Client, cwd string, personaFn func() auth.PersonaMode) tui.ExternalCommand {
	return tui.ExternalCommand{
		Name:        "sandbox",
		Usage:       sandboxSlashUsage,
		Description: "Launch, list, inspect diffs, or publish PRs for cloud agent sandboxes",
		Run: func(ctx context.Context, args string) (tui.CommandResult, error) {
			if sc == nil {
				return tui.CommandResult{}, errors.New("cloud sandbox client is not configured for this session")
			}

			trimmed := strings.TrimSpace(args)
			if trimmed == "" || trimmed == "list" {
				return runSandboxSlashList(ctx, sc)
			}
			sub, rest, _ := strings.Cut(trimmed, " ")
			rest = strings.TrimSpace(rest)

			switch strings.ToLower(sub) {
			case "list":
				if rest != "" {
					return tui.CommandResult{}, fmt.Errorf("usage: %s", sandboxSlashUsage)
				}
				return runSandboxSlashList(ctx, sc)
			case "new", "create":
				var persona auth.PersonaMode
				if personaFn != nil {
					persona = personaFn()
				}
				return runSandboxSlashNew(ctx, sc, cwd, persona, rest)
			case "diff":
				return runSandboxSlashDiff(ctx, sc, rest)
			case "pr":
				return runSandboxSlashPR(ctx, sc, rest)
			default:
				return tui.CommandResult{}, fmt.Errorf("unknown subcommand %q; usage: %s", sub, sandboxSlashUsage)
			}
		},
	}
}

func runSandboxSlashList(ctx context.Context, sc *sandboxcli.Client) (tui.CommandResult, error) {
	resp, err := sc.List(ctx, sandboxcli.ListParams{Limit: 30})
	if err != nil {
		return tui.CommandResult{}, fmt.Errorf("list sandboxes: %w", err)
	}
	items := resp.All()
	if len(items) == 0 {
		return tui.CommandResult{Text: "No active cloud sandboxes. Start one with /sandbox new <prompt>."}, nil
	}

	var b strings.Builder
	fmt.Fprintf(&b, "Cloud Sandboxes (%d):\n", len(items))
	tw := tabwriter.NewWriter(&b, 0, 0, 2, ' ', 0)
	_, _ = fmt.Fprintln(tw, "  ID\tSTATUS\tMODE\tAGENT\tREPO\tBRANCH")
	for _, sb := range items {
		_, _ = fmt.Fprintf(tw, "  %s\t%s\t%s\t%s\t%s\t%s\n",
			sb.EffectiveID(),
			cmp.Or(sb.Status, "-"),
			cmp.Or(sb.Mode, "-"),
			cmp.Or(sb.AgentBackend, "-"),
			cmp.Or(sb.RepoName, "-"),
			cmp.Or(sb.Branch, "-"),
		)
	}
	_ = tw.Flush()
	b.WriteString("Press F5 or run /agents to inspect, steer, approve, or view diffs.")
	return tui.CommandResult{Text: strings.TrimRight(b.String(), "\n")}, nil
}

func runSandboxSlashNew(ctx context.Context, sc *sandboxcli.Client, cwd string, persona auth.PersonaMode, rest string) (tui.CommandResult, error) {
	var (
		template  string
		mode      string
		modeSet   bool
		repo      string
		branch    string
		agentName string
		modelName string
	)
	for strings.HasPrefix(rest, "-") {
		flag, after, _ := strings.Cut(rest, " ")
		if flag == "--" {
			rest = strings.TrimSpace(after)
			break
		}
		key, val, inline := strings.Cut(flag, "=")
		if !inline {
			val, after, _ = strings.Cut(strings.TrimSpace(after), " ")
		}
		switch key {
		case "--template", "-t":
			if val == "" {
				return tui.CommandResult{}, fmt.Errorf("missing value for %s; usage: %s", key, sandboxSlashUsage)
			}
			template = val
		case "--mode", "-m":
			if val != sandboxcli.ModeCoding && val != sandboxcli.ModeSecurity {
				return tui.CommandResult{}, fmt.Errorf("--mode must be coding or security; usage: %s", sandboxSlashUsage)
			}
			mode = val
			modeSet = true
		case "--repo", "-r":
			if val == "" {
				return tui.CommandResult{}, fmt.Errorf("missing value for %s; usage: %s", key, sandboxSlashUsage)
			}
			repo = val
		case "--branch", "-b":
			if val == "" {
				return tui.CommandResult{}, fmt.Errorf("missing value for %s; usage: %s", key, sandboxSlashUsage)
			}
			branch = val
		case "--agent":
			if val == "" {
				return tui.CommandResult{}, fmt.Errorf("missing value for %s; usage: %s", key, sandboxSlashUsage)
			}
			agentName = val
		case "--model":
			if val == "" {
				return tui.CommandResult{}, fmt.Errorf("missing value for %s; usage: %s", key, sandboxSlashUsage)
			}
			modelName = val
		default:
			return tui.CommandResult{}, fmt.Errorf("unknown flag %s; usage: %s", key, sandboxSlashUsage)
		}
		rest = strings.TrimSpace(after)
	}

	prompt := strings.TrimSpace(rest)
	var budgetCents int64
	if template != "" {
		tpl, ok := sandboxcli.LookupTemplate(template)
		if !ok {
			return tui.CommandResult{}, fmt.Errorf("unknown template %q (available: %s)", template, strings.Join(sandboxcli.TemplateNames(), ", "))
		}
		builtPrompt, err := tpl.BuildPrompt(prompt)
		if err != nil {
			return tui.CommandResult{}, err
		}
		prompt = builtPrompt
		if !modeSet {
			mode = tpl.Mode
			modeSet = true
		}
		budgetCents = tpl.DefaultBudgetCents
		template = tpl.Name
	}
	if prompt == "" {
		return tui.CommandResult{}, fmt.Errorf("prompt is required; usage: %s", sandboxSlashUsage)
	}
	if !modeSet {
		if persona == auth.ModeSec {
			mode = sandboxcli.ModeSecurity
		} else {
			mode = sandboxcli.ModeCoding
		}
	}

	detectedRepo, detectedBranch := detectRepoAndBranch(cwd)
	if repo == "" {
		repo = detectedRepo
	}
	if branch == "" {
		branch = detectedBranch
	}

	req := sandboxcli.CreateRequest{
		Mode:             mode,
		AgentBackend:     agentName,
		Model:            modelName,
		RepoName:         repo,
		Branch:           branch,
		Prompt:           prompt,
		BudgetLimitCents: budgetCents,
	}

	sb, err := sc.Create(ctx, req)
	if err != nil {
		return tui.CommandResult{}, fmt.Errorf("create sandbox: %w", err)
	}

	parts := []string{"mode=" + cmp.Or(sb.Mode, mode)}
	if template != "" {
		parts = append(parts, "template="+template)
	}
	if r := cmp.Or(sb.RepoName, repo); r != "" {
		parts = append(parts, "repo="+r)
	}
	if br := cmp.Or(sb.Branch, branch); br != "" {
		parts = append(parts, "branch="+br)
	}
	parts = append(parts, "status="+cmp.Or(sb.Status, "starting"))
	text := fmt.Sprintf("Created sandbox %s (%s).\nPress F5 or run /agents to monitor.", sb.EffectiveID(), strings.Join(parts, ", "))
	return tui.CommandResult{Text: text}, nil
}

func runSandboxSlashDiff(ctx context.Context, sc *sandboxcli.Client, rest string) (tui.CommandResult, error) {
	fields := strings.Fields(rest)
	if len(fields) != 1 {
		return tui.CommandResult{}, fmt.Errorf("usage: /sandbox diff <id>")
	}
	id := fields[0]
	diff, err := sc.Diff(ctx, id)
	if err != nil {
		return tui.CommandResult{}, fmt.Errorf("read sandbox diff: %w", err)
	}
	body := strings.TrimRight(diff.Text(), "\n")
	if strings.TrimSpace(body) == "" {
		return tui.CommandResult{Text: fmt.Sprintf("No diff yet for sandbox %s.", id)}, nil
	}
	const maxBody = 32 << 10
	truncated := ""
	if len(body) > maxBody {
		body = body[:maxBody]
		truncated = "\n[diff truncated; run 'nullify sandbox diff " + id + "' for full output]"
	}
	text := fmt.Sprintf("Sandbox %s diff (%s):\n\n%s%s", id, summarizeDiffBrief(body), body, truncated)
	return tui.CommandResult{Text: text}, nil
}

func runSandboxSlashPR(ctx context.Context, sc *sandboxcli.Client, rest string) (tui.CommandResult, error) {
	id, title, ok := strings.Cut(strings.TrimSpace(rest), " ")
	title = strings.TrimSpace(title)
	if !ok || id == "" || title == "" {
		return tui.CommandResult{}, fmt.Errorf("usage: /sandbox pr <id> <title>")
	}
	resp, err := sc.PublishPR(ctx, id, sandboxcli.PublishPRRequest{Title: title})
	if err != nil {
		return tui.CommandResult{}, fmt.Errorf("publish sandbox PR: %w", err)
	}
	if prURL := resp.EffectiveURL(); prURL != "" {
		return tui.CommandResult{Text: fmt.Sprintf("Published PR for sandbox %s: %s", id, prURL)}, nil
	}
	if num := resp.EffectiveNumber(); num > 0 {
		return tui.CommandResult{Text: fmt.Sprintf("Published PR #%d for sandbox %s (%s).", num, id, title)}, nil
	}
	return tui.CommandResult{Text: fmt.Sprintf("Published PR for sandbox %s (%s).", id, title)}, nil
}

type daemonSlashDeps struct {
	cwd         string
	baseDir     string
	client      func() (*daemon.Client, error)
	checkStatus func(ctx context.Context, baseDir string) (daemon.DaemonStatus, error)
	startDaemon func(ctx context.Context, binPath, baseDir string) (daemon.DaemonStatus, error)
}

func defaultDaemonSlashDeps(cwd string) daemonSlashDeps {
	return daemonSlashDeps{
		cwd:         cwd,
		client:      defaultLocalDaemonClient,
		checkStatus: daemon.CheckStatus,
		startDaemon: daemon.StartBackground,
	}
}

func chatDaemonCommand(deps daemonSlashDeps) tui.ExternalCommand {
	return tui.ExternalCommand{
		Name:        "daemon",
		Usage:       daemonSlashUsage,
		Description: "Start the local agent daemon or spawn and list persistent daemon sessions",
		Run: func(ctx context.Context, args string) (tui.CommandResult, error) {
			trimmed := strings.TrimSpace(args)
			if trimmed == "" || trimmed == "status" {
				return runDaemonSlashStatus(ctx, deps)
			}
			sub, rest, _ := strings.Cut(trimmed, " ")
			rest = strings.TrimSpace(rest)

			switch strings.ToLower(sub) {
			case "status":
				if rest != "" {
					return tui.CommandResult{}, fmt.Errorf("usage: %s", daemonSlashUsage)
				}
				return runDaemonSlashStatus(ctx, deps)
			case "start":
				if rest != "" {
					return tui.CommandResult{}, fmt.Errorf("usage: %s", daemonSlashUsage)
				}
				if deps.startDaemon == nil {
					return tui.CommandResult{}, errors.New("daemon start is not configured")
				}
				st, err := deps.startDaemon(ctx, "", deps.baseDir)
				if err != nil {
					return tui.CommandResult{}, fmt.Errorf("start daemon: %w", err)
				}
				return tui.CommandResult{
					Text: fmt.Sprintf("Daemon running (pid=%d, epoch=%s, sessions=%d, socket=%s).", st.PID, st.Epoch, st.Sessions, st.SocketPath),
				}, nil
			case "sessions", "list":
				if rest != "" {
					return tui.CommandResult{}, fmt.Errorf("usage: %s", daemonSlashUsage)
				}
				return runDaemonSlashSessions(ctx, deps)
			case "new", "create":
				return runDaemonSlashNew(ctx, deps, rest)
			default:
				return tui.CommandResult{}, fmt.Errorf("unknown subcommand %q; usage: %s", sub, daemonSlashUsage)
			}
		},
	}
}

func runDaemonSlashStatus(ctx context.Context, deps daemonSlashDeps) (tui.CommandResult, error) {
	if deps.checkStatus == nil {
		return tui.CommandResult{}, errors.New("daemon status check is not configured")
	}
	st, err := deps.checkStatus(ctx, deps.baseDir)
	if err != nil {
		return tui.CommandResult{}, fmt.Errorf("check daemon status: %w", err)
	}
	if st.Running {
		return tui.CommandResult{
			Text: fmt.Sprintf("Daemon running (pid=%d, epoch=%s, sessions=%d, socket=%s).", st.PID, st.Epoch, st.Sessions, st.SocketPath),
		}, nil
	}
	return tui.CommandResult{
		Text: fmt.Sprintf("Daemon stopped (socket=%s). Run /daemon start to launch it.", st.SocketPath),
	}, nil
}

func runDaemonSlashSessions(ctx context.Context, deps daemonSlashDeps) (tui.CommandResult, error) {
	if deps.client == nil {
		return tui.CommandResult{}, errors.New("daemon client is not configured")
	}
	dc, err := deps.client()
	if errors.Is(err, daemon.ErrDaemonNotRunning) {
		return tui.CommandResult{Text: "Daemon is not running. Run /daemon start first."}, nil
	}
	if err != nil {
		return tui.CommandResult{}, fmt.Errorf("connect daemon: %w", err)
	}
	sessions, err := dc.ListSessions(ctx)
	if errors.Is(err, daemon.ErrDaemonNotRunning) {
		return tui.CommandResult{Text: "Daemon is not running. Run /daemon start first."}, nil
	}
	if err != nil {
		return tui.CommandResult{}, fmt.Errorf("list daemon sessions: %w", err)
	}
	if len(sessions) == 0 {
		return tui.CommandResult{Text: "No daemon sessions. Run /daemon new <name> to spawn one."}, nil
	}

	var b strings.Builder
	fmt.Fprintf(&b, "Daemon Sessions (%d):\n", len(sessions))
	tw := tabwriter.NewWriter(&b, 0, 0, 2, ' ', 0)
	_, _ = fmt.Fprintln(tw, "  ID\tNAME\tAGENT\tSTATUS\tSEQ\tWORKDIR")
	for _, s := range sessions {
		_, _ = fmt.Fprintf(tw, "  %s\t%s\t%s\t%s\t%d\t%s\n",
			s.ID,
			cmp.Or(s.Name, s.ID),
			cmp.Or(s.Agent, "-"),
			cmp.Or(s.Status, "-"),
			s.LastSeq,
			cmp.Or(s.WorkDir, "-"),
		)
	}
	_ = tw.Flush()
	b.WriteString("Press F5 or run /agents to inspect, steer, pause, or stop sessions.")
	return tui.CommandResult{Text: strings.TrimRight(b.String(), "\n")}, nil
}

func runDaemonSlashNew(ctx context.Context, deps daemonSlashDeps, rest string) (tui.CommandResult, error) {
	tokens := strings.Fields(rest)
	var (
		name      string
		agentName string
		workDir   = deps.cwd
		extraArgs []string
	)
	for i := 0; i < len(tokens); i++ {
		tok := tokens[i]
		if tok == "--" {
			extraArgs = append(extraArgs, tokens[i+1:]...)
			break
		}
		if strings.HasPrefix(tok, "-") {
			key, val, inline := strings.Cut(tok, "=")
			if !inline {
				if i+1 >= len(tokens) {
					return tui.CommandResult{}, fmt.Errorf("missing value for %s; usage: %s", key, daemonSlashUsage)
				}
				i++
				val = tokens[i]
			}
			switch key {
			case "--agent", "-a":
				agentName = val
			case "--dir", "--workdir":
				workDir = val
			default:
				return tui.CommandResult{}, fmt.Errorf("unknown flag %s; usage: %s", key, daemonSlashUsage)
			}
			continue
		}
		if name == "" {
			name = tok
		} else {
			extraArgs = append(extraArgs, tok)
		}
	}
	if name == "" {
		return tui.CommandResult{}, fmt.Errorf("session name is required; usage: %s", daemonSlashUsage)
	}
	if deps.client == nil {
		return tui.CommandResult{}, errors.New("daemon client is not configured")
	}

	dc, err := deps.client()
	if errors.Is(err, daemon.ErrDaemonNotRunning) && deps.startDaemon != nil {
		if _, startErr := deps.startDaemon(ctx, "", deps.baseDir); startErr != nil {
			return tui.CommandResult{}, fmt.Errorf("auto-start daemon: %w", startErr)
		}
		dc, err = deps.client()
	}
	if err != nil {
		return tui.CommandResult{}, fmt.Errorf("connect daemon: %w", err)
	}

	info, err := dc.CreateSession(ctx, daemon.CreateSessionRequest{
		Name:    name,
		Agent:   agentName,
		Args:    extraArgs,
		WorkDir: workDir,
	})
	if err != nil {
		return tui.CommandResult{}, fmt.Errorf("create daemon session: %w", err)
	}
	text := fmt.Sprintf("Started daemon session %s (name=%s, agent=%s, status=%s, workdir=%s).\nPress F5 or run /agents to monitor.",
		info.ID, cmp.Or(info.Name, info.ID), cmp.Or(info.Agent, "default"), cmp.Or(info.Status, "running"), cmp.Or(info.WorkDir, workDir))
	return tui.CommandResult{Text: text}, nil
}
