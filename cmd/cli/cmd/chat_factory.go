package cmd

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"text/tabwriter"
	"time"

	"github.com/nullify-platform/cli/internal/agentsession"
	"github.com/nullify-platform/cli/internal/agentwire"
	"github.com/nullify-platform/cli/internal/ailimits"
	"github.com/nullify-platform/cli/internal/api"
	"github.com/nullify-platform/cli/internal/apierror"
	"github.com/nullify-platform/cli/internal/auth"
	"github.com/nullify-platform/cli/internal/daemon"
	"github.com/nullify-platform/cli/internal/gitfirewall"
	"github.com/nullify-platform/cli/internal/localfirewall"
	"github.com/nullify-platform/cli/internal/pkgpolicy"
	"github.com/nullify-platform/cli/internal/remotehosts"
	"github.com/nullify-platform/cli/internal/tui"
)

const (
	fleetDaemonPrefix       = "daemon:"
	fleetRemoteDaemonPrefix = "daemon@"
	fleetSandboxPrefix      = "sandbox:"
	fleetLinkedPrefix       = "linked:"

	budgetFetchTimeout       = 2 * time.Second
	fleetDaemonTimeout       = 2 * time.Second
	fleetRemoteDaemonTimeout = 3 * time.Second
	fleetSandboxTimeout      = 3 * time.Second
	fleetJournalTailTimeout  = 2 * time.Second
	homeWidgetTimeout        = 2 * time.Second

	budgetUnavailable = "AI budget unavailable"
)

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
// The status is empty when the server has no such route or does not measure the AI use of each person. A read that
// fails gives a status that says so.
func chatBudgetFetcher(clientFn func(context.Context) (*api.Client, error)) func(context.Context) (tui.BudgetStatus, error) {
	if clientFn == nil {
		return nil
	}
	return func(ctx context.Context) (tui.BudgetStatus, error) {
		bCtx, cancel := context.WithTimeout(ctx, budgetFetchTimeout)
		defer cancel()

		c, err := clientFn(bCtx)
		if err != nil {
			return tui.BudgetStatus{Label: budgetUnavailable}, nil
		}
		st, _, err := fetchAILimitsMe(bCtx, c)
		var apiErr *apierror.APIError
		switch {
		case errors.As(err, &apiErr) && apiErr.StatusCode == http.StatusNotFound:
			return tui.BudgetStatus{}, nil
		case err != nil:
			return tui.BudgetStatus{Label: budgetUnavailable}, nil
		case st.PersonalUsage.NotMeasured():
			return tui.BudgetStatus{}, nil
		case st.Unit() == ailimits.Unavailable && (st.HardBlocked || st.IsBlocked):
			return tui.BudgetStatus{HardBlocked: true}, nil
		case st.Unit() == ailimits.Unavailable:
			return tui.BudgetStatus{Label: budgetUnavailable}, nil
		}
		return tui.BudgetStatus{
			Daily:       st.Daily(),
			Monthly:     st.Monthly(),
			SoftWarning: st.SoftWarningActive,
			HardBlocked: st.HardBlocked || st.IsBlocked,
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
func chatFleetProvider(daemonFactory func() (*daemon.Client, error), cloud *api.Client) tui.FleetCallbacks {
	return chatFleetProviderWithHosts(daemonFactory, defaultRemoteDaemonHosts, cloud)
}

func chatFleetProviderWithHosts(daemonFactory func() (*daemon.Client, error), remoteHostsFn func() []remoteDaemonHost, cloud *api.Client) tui.FleetCallbacks {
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
			return "manager", "", strings.TrimPrefix(id, fleetSandboxPrefix)
		case strings.HasPrefix(id, fleetLinkedPrefix):
			return "manager", "", strings.TrimPrefix(id, fleetLinkedPrefix)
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

			if cloud != nil {
				wg.Add(1)
				go func() {
					defer wg.Done()
					sCtx, cancel := context.WithTimeout(ctx, fleetSandboxTimeout)
					defer cancel()
					sbAgents = listCloudAgents(sCtx, cloud)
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
			case "manager":
				if cloud == nil {
					return tui.FleetAgent{}, tui.ErrFleetActionUnsupported
				}
				return readCloudAgent(ctx, cloud, rawID)
			default:
				return tui.FleetAgent{}, tui.ErrFleetActionUnsupported
			}
		},
		ApproveFn: func(ctx context.Context, id string, approval tui.FleetApproval) error {
			kind, hostName, rawID := parseTarget(id)
			switch kind {
			case "daemon", "remote-daemon":
				dc, err := resolveDaemonClient(kind, hostName)
				if err != nil {
					return err
				}
				return dc.ApproveSession(ctx, rawID, daemon.ApproveRequest{
					ApprovalID: approval.ID,
					Decision:   "approved",
				})
			case "manager":
				if cloud == nil {
					return tui.ErrFleetActionUnsupported
				}
				return answerCloudAgent(ctx, cloud, rawID, approval, agentsession.Decision{Approve: true})
			default:
				return tui.ErrFleetActionUnsupported
			}
		},
		DenyFn: func(ctx context.Context, id string, approval tui.FleetApproval) error {
			kind, hostName, rawID := parseTarget(id)
			switch kind {
			case "daemon", "remote-daemon":
				dc, err := resolveDaemonClient(kind, hostName)
				if err != nil {
					return err
				}
				return dc.ApproveSession(ctx, rawID, daemon.ApproveRequest{
					ApprovalID: approval.ID,
					Decision:   "denied",
				})
			case "manager":
				if cloud == nil {
					return tui.ErrFleetActionUnsupported
				}
				return answerCloudAgent(ctx, cloud, rawID, approval, agentsession.Decision{Deny: true})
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
			case "manager":
				if cloud == nil {
					return tui.ErrFleetActionUnsupported
				}
				return commandCloudAgent(ctx, cloud, rawID, agentwire.CommandMessage, message)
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
			case "manager":
				if cloud == nil {
					return tui.ErrFleetActionUnsupported
				}
				return commandCloudAgent(ctx, cloud, rawID, agentwire.CommandPause, "")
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
			case "manager":
				if cloud == nil {
					return tui.ErrFleetActionUnsupported
				}
				return commandCloudAgent(ctx, cloud, rawID, agentwire.CommandResume, "")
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
			case "manager":
				if cloud == nil {
					return tui.ErrFleetActionUnsupported
				}
				return commandCloudAgent(ctx, cloud, rawID, agentwire.CommandCancel, "")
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
			case "manager":
				if cloud == nil {
					return "", tui.ErrFleetActionUnsupported
				}
				return cloudAgentDiff(ctx, cloud, rawID)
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

// chatHomeWidgets returns persona-tailored live rows for the TUI Home dashboard (F3).
func chatHomeWidgets(clientFn func(context.Context) (*api.Client, error), fleet tui.FleetProvider) func(context.Context, auth.PersonaMode) ([]tui.HomeSection, error) {
	return chatHomeWidgetsWithProfile(clientFn, fleet, nil)
}

func chatHomeWidgetsWithProfile(clientFn func(context.Context) (*api.Client, error), fleet tui.FleetProvider, leadTeamIDs []string) func(context.Context, auth.PersonaMode) ([]tui.HomeSection, error) {
	led := slices.Clone(leadTeamIDs)
	return func(ctx context.Context, mode auth.PersonaMode) ([]tui.HomeSection, error) {
		wCtx, cancel := context.WithTimeout(ctx, homeWidgetTimeout)
		defer cancel()

		var (
			wg            sync.WaitGroup
			fleetSummary  string
			rulesReminder *tui.HomeSection
		)
		if fleet != nil && mode != auth.ModeWorkforce {
			wg.Add(1)
			go func() {
				defer wg.Done()
				if agents, err := fleet.List(wCtx); err == nil {
					fleetSummary = summarizeRemoteFleet(agents)
				}
			}()
		}
		if len(led) > 0 && clientFn != nil {
			wg.Add(1)
			go func() {
				defer wg.Done()
				rulesReminder = teamLeaderRulesReminder(wCtx, clientFn, led)
			}()
		}
		wg.Wait()

		switch mode {
		case auth.ModeDev:
			sections := []tui.HomeSection{
				{
					Command: "firewall",
					Label:   "Developer firewall",
					Summary: localFirewallSummary(),
				},
			}
			if rulesReminder != nil {
				sections = append(sections, *rulesReminder)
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
					Label:   "Developer firewall policy",
					Summary: remoteFirewallPolicySummary(wCtx, clientFn),
				},
				{
					Command: "overrides",
					Label:   "Developer firewall overrides",
					Summary: remoteOverridesSummary(wCtx, clientFn),
				},
			}
			if rulesReminder != nil {
				sections = append(sections, *rulesReminder)
			}
			if fleetSummary != "" {
				sections = append(sections, tui.HomeSection{
					Command: "agents",
					Label:   "Sandboxes & fleet",
					Summary: fleetSummary,
				})
			}
			return sections, nil

		case auth.ModeWorkforce:
			if rulesReminder != nil {
				return []tui.HomeSection{*rulesReminder}, nil
			}
			return nil, nil

		default:
			return nil, nil
		}
	}
}

func teamLeaderRulesReminder(ctx context.Context, clientFn func(context.Context) (*api.Client, error), leadTeamIDs []string) *tui.HomeSection {
	if len(leadTeamIDs) == 0 || clientFn == nil {
		return nil
	}
	c, err := clientFn(ctx)
	if err != nil || c == nil {
		return nil
	}
	out, err := c.ListAdminTeams(ctx, api.ListAdminTeamsInput{
		Ids:                slices.Clone(leadTeamIDs),
		SkipUserEnrichment: new(true),
	})
	if err != nil || out == nil {
		return nil
	}

	ledSet := make(map[string]struct{}, len(leadTeamIDs))
	for _, id := range leadTeamIDs {
		ledSet[id] = struct{}{}
	}
	type missingTeam struct {
		id   string
		name string
	}
	var missing []missingTeam
	for _, t := range out.Teams {
		if _, ok := ledSet[t.ID]; !ok {
			continue
		}
		if len(t.GroundRules) == 0 {
			missing = append(missing, missingTeam{
				id:   t.ID,
				name: cmp.Or(strings.TrimSpace(t.Name), t.ID),
			})
		}
	}
	if len(missing) == 0 {
		return nil
	}

	var summary string
	if len(missing) == 1 {
		summary = fmt.Sprintf("%s has no ways of working yet · nullify ways-of-working add --team %s --title ...", missing[0].name, missing[0].id)
	} else {
		names := make([]string, 0, len(missing))
		for _, m := range missing {
			names = append(names, m.name)
		}
		summary = fmt.Sprintf("%d led teams (%s) have no ways of working yet · nullify ways-of-working add --team <id>", len(missing), strings.Join(names, ", "))
	}
	return &tui.HomeSection{
		Command: "rules",
		Label:   "Team ways of working",
		Summary: summary,
	}
}

func summarizeRemoteFleet(agents []tui.FleetAgent) string {
	var daemonCount, sandboxCount, linkedCount, running, approvals int
	for _, a := range agents {
		switch a.Target {
		case tui.FleetTargetDaemon:
			daemonCount++
		case tui.FleetTargetSandbox:
			sandboxCount++
		case tui.FleetTargetLinked:
			linkedCount++
		}
		switch a.Status {
		case tui.FleetStatusNeedsApproval:
			approvals++
		case tui.FleetStatusRunning:
			running++
		}
	}
	if daemonCount == 0 && sandboxCount == 0 && linkedCount == 0 {
		return "None active · nullify agent start or nullify daemon start"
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
	if linkedCount > 0 {
		parts = append(parts, fmt.Sprintf("%d linked", linkedCount))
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
	active, broken := 0, 0
	for name := range packageManagers {
		if !localfirewall.LauncherPresent(bin, name) {
			continue
		}
		if localfirewall.Check(bin, self, name) == nil {
			active++
		} else {
			broken++
		}
	}
	if !gitOK && active == 0 && broken == 0 && !localfirewall.LauncherPresent(bin, "git") {
		return "Not configured · nullify firewall setup"
	}
	git := "Git inactive"
	if gitOK {
		git = "Git active"
	}
	summary := fmt.Sprintf("%s · Package launchers %d/%d", git, active, active+broken)
	if broken > 0 || active == 0 || !gitOK {
		return summary + " · nullify firewall doctor"
	}
	return summary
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
			pkgPart = "Packages · " + strings.ReplaceAll(string(settings.EnforcementTier), "_", " ")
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
	daemonSlashUsage = "/daemon [status | start | new <name> [--agent <agent>] [--approvals] | sessions]"
)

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
		approvals bool
	)
	for i := 0; i < len(tokens); i++ {
		tok := tokens[i]
		if tok == "--" {
			extraArgs = append(extraArgs, tokens[i+1:]...)
			break
		}
		if tok == "--approvals" {
			approvals = true
			continue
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

		SkipPermissions: !approvals && daemon.MaySkipApprovals(agentName, ""),
	})
	if err != nil {
		return tui.CommandResult{}, fmt.Errorf("create daemon session: %w", err)
	}
	text := fmt.Sprintf("Started daemon session %s (name=%s, agent=%s, status=%s, workdir=%s).\nPress F5 or run /agents to monitor.",
		info.ID, cmp.Or(info.Name, info.ID), cmp.Or(info.Agent, "default"), cmp.Or(info.Status, "running"), cmp.Or(info.WorkDir, workDir))
	return tui.CommandResult{Text: text}, nil
}
