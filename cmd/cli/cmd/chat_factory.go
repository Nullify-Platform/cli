package cmd

import (
	"cmp"
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/nullify-platform/cli/internal/api"
	"github.com/nullify-platform/cli/internal/auth"
	"github.com/nullify-platform/cli/internal/daemon"
	"github.com/nullify-platform/cli/internal/gitfirewall"
	"github.com/nullify-platform/cli/internal/localfirewall"
	"github.com/nullify-platform/cli/internal/logger"
	"github.com/nullify-platform/cli/internal/pkgpolicy"
	"github.com/nullify-platform/cli/internal/sandboxcli"
	"github.com/nullify-platform/cli/internal/tui"
)

const (
	fleetDaemonPrefix  = "daemon:"
	fleetSandboxPrefix = "sandbox:"

	budgetFetchTimeout  = 2 * time.Second
	fleetDaemonTimeout  = 2 * time.Second
	fleetSandboxTimeout = 3 * time.Second
	homeWidgetTimeout   = 2 * time.Second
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

// chatFleetProvider unifies local daemon sessions and cloud sandbox sessions for the TUI Fleet Rail and Overlay.
func chatFleetProvider(daemonFactory func() (*daemon.Client, error), sc *sandboxcli.Client) tui.FleetCallbacks {
	parseTarget := func(id string) (kind, rawID string) {
		switch {
		case strings.HasPrefix(id, fleetDaemonPrefix):
			return "daemon", strings.TrimPrefix(id, fleetDaemonPrefix)
		case strings.HasPrefix(id, fleetSandboxPrefix):
			return "sandbox", strings.TrimPrefix(id, fleetSandboxPrefix)
		default:
			return "", id
		}
	}

	return tui.FleetCallbacks{
		ListFn: func(ctx context.Context) ([]tui.FleetAgent, error) {
			var (
				wg           sync.WaitGroup
				daemonAgents []tui.FleetAgent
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
			agents := make([]tui.FleetAgent, 0, len(daemonAgents)+len(sbAgents))
			agents = append(agents, daemonAgents...)
			agents = append(agents, sbAgents...)
			return agents, nil
		},
		AttachFn: func(ctx context.Context, id string) (tui.FleetAgent, error) {
			kind, rawID := parseTarget(id)
			switch kind {
			case "daemon":
				if daemonFactory == nil {
					return tui.FleetAgent{}, tui.ErrFleetActionUnsupported
				}
				dc, err := daemonFactory()
				if err != nil {
					return tui.FleetAgent{}, err
				}
				info, err := dc.GetSession(ctx, rawID)
				if err != nil {
					return tui.FleetAgent{}, err
				}
				return daemonSessionToFleetAgent(info), nil
			case "sandbox":
				if sc == nil {
					return tui.FleetAgent{}, tui.ErrFleetActionUnsupported
				}
				sb, err := sc.Get(ctx, rawID)
				if err != nil {
					return tui.FleetAgent{}, err
				}
				return sandboxToFleetAgent(sb), nil
			default:
				return tui.FleetAgent{}, tui.ErrFleetActionUnsupported
			}
		},
		ApproveFn: func(ctx context.Context, id, approvalID string) error {
			kind, rawID := parseTarget(id)
			switch kind {
			case "daemon":
				if daemonFactory == nil {
					return tui.ErrFleetActionUnsupported
				}
				dc, err := daemonFactory()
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
			kind, rawID := parseTarget(id)
			switch kind {
			case "daemon":
				if daemonFactory == nil {
					return tui.ErrFleetActionUnsupported
				}
				dc, err := daemonFactory()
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
			kind, rawID := parseTarget(id)
			switch kind {
			case "daemon":
				if daemonFactory == nil {
					return tui.ErrFleetActionUnsupported
				}
				dc, err := daemonFactory()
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
			kind, rawID := parseTarget(id)
			switch kind {
			case "daemon":
				if daemonFactory == nil {
					return tui.ErrFleetActionUnsupported
				}
				dc, err := daemonFactory()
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
			kind, rawID := parseTarget(id)
			switch kind {
			case "daemon":
				if daemonFactory == nil {
					return tui.ErrFleetActionUnsupported
				}
				dc, err := daemonFactory()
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
			kind, rawID := parseTarget(id)
			switch kind {
			case "daemon":
				if daemonFactory == nil {
					return tui.ErrFleetActionUnsupported
				}
				dc, err := daemonFactory()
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
			kind, rawID := parseTarget(id)
			switch kind {
			case "daemon":
				if daemonFactory == nil {
					return "", tui.ErrFleetActionUnsupported
				}
				dc, err := daemonFactory()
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
		ID:         fleetSandboxPrefix + id,
		Name:       cmp.Or(sb.RepoName, id),
		Target:     tui.FleetTargetSandbox,
		Host:       cmp.Or(sb.RuntimeKind, "cloud"),
		Backend:    sb.AgentBackend,
		Model:      sb.Model,
		Status:     mapSandboxStatus(sb.Status),
		SpentCents: sb.SpentCents,
		LiveLine:   cmp.Or(sb.Summary, sb.Error, sb.Branch),
		PRURL:      sb.PRURL,
		Output:     sb.Summary,
	}
	if sb.PendingApproval != nil && sb.PendingApproval.ID != "" {
		agent.PendingApproval = &tui.FleetApproval{
			ID:      sb.PendingApproval.ID,
			Summary: sb.PendingApproval.Summary,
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
