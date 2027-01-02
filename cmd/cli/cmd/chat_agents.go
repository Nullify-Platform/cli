package cmd

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"sync"
	"text/tabwriter"
	"time"

	"github.com/nullify-platform/cli/internal/agentsession"
	"github.com/nullify-platform/cli/internal/agentwire"
	"github.com/nullify-platform/cli/internal/api"
	"github.com/nullify-platform/cli/internal/api/models"
	"github.com/nullify-platform/cli/internal/auth"
	"github.com/nullify-platform/cli/internal/chat"
	"github.com/nullify-platform/cli/internal/tui"
)

const (
	sandboxSlashUsage = "/sandbox [list | new [--template <t>] [--mode coding|security] [--repo <r>] [--branch <b>] [--agent <a>] [--model <m>] <prompt> | diff <id> | pr <id> <title>]"

	// maxFleetAgents is the most cloud sessions that the chat lists.
	maxFleetAgents = 50
	// maxFleetEvents is how many of the newest events the chat shows for one session.
	maxFleetEvents = 60
	// maxSlashDiffBytes is the most of a diff that /sandbox prints.
	maxSlashDiffBytes = 32 << 10
)

// cloudSessions returns the sessions in the Nullify sandbox, the newest first.
func cloudSessions(ctx context.Context, client *api.Client) ([]models.EndpointsAgentSession, error) {
	kind := agentwire.HostSandbox
	sessions, _, err := agentsession.List(ctx, client, api.ListManagerAgentSessionsInput{HostKind: &kind}, maxFleetAgents)
	return sessions, err
}

// listCloudAgents returns the cloud sessions for the agent list of the chat. It reads the sessions that wait for the
// person in full, because a list does not carry their requests.
func listCloudAgents(ctx context.Context, client *api.Client) []tui.FleetAgent {
	sessions, _, err := agentsession.List(ctx, client, api.ListManagerAgentSessionsInput{}, maxFleetAgents)
	if err != nil {
		return nil
	}
	agents := make([]tui.FleetAgent, len(sessions))
	var wg sync.WaitGroup
	for i, session := range sessions {
		agents[i] = cloudAgent(session)
		if !session.NeedsMe {
			continue
		}
		wg.Go(func() {
			detail, err := agentsession.New(session.ID, client, nil).Get(ctx)
			if err == nil {
				agents[i].PendingApproval = cloudApproval(detail)
			}
		})
	}
	wg.Wait()
	return agents
}

func readCloudAgent(ctx context.Context, client *api.Client, id string) (tui.FleetAgent, error) {
	session := agentsession.New(id, client, nil)
	detail, err := session.Get(ctx)
	if err != nil {
		return tui.FleetAgent{}, err
	}
	fleetID, target := managerFleetTarget(detail.HostKind, detail.ID)
	agent := tui.FleetAgent{
		ID: fleetID, Name: cmp.Or(detail.Display.Title, detail.ID), Target: target,
		Host: cmp.Or(value(detail.HostLabel), detail.HostKind), Backend: detail.AgentBackend, Model: value(detail.Model),
		Status: cloudStatus(string(detail.Status), detail.NeedsMe), StartedAt: parseTime(detail.CreatedAt), UpdatedAt: parseTime(detail.UpdatedAt),
		DiffSummary: value(detail.DiffSummary), PRURL: value(detail.PrURL), PendingApproval: cloudApproval(detail),
	}
	if detail.Spend != nil {
		agent.SpentMicrocredits = detail.Spend.UsedMicrocredits
	}

	events, err := session.Newest(ctx, maxFleetEvents)
	if err != nil {
		return tui.FleetAgent{}, err
	}
	var text strings.Builder
	timeline := agentsession.NewTimeline(&text)
	if err := errors.Join(timeline.Add(events), timeline.Session(detail), timeline.Close()); err != nil {
		return tui.FleetAgent{}, err
	}
	agent.Output = text.String()
	return agent, nil
}

func managerFleetTarget(kind, id string) (string, tui.FleetTarget) {
	if kind == agentwire.HostLaptop || kind == agentwire.HostServer {
		return fleetLinkedPrefix + id, tui.FleetTargetLinked
	}
	return fleetSandboxPrefix + id, tui.FleetTargetSandbox
}

func cloudAgent(session models.EndpointsAgentSession) tui.FleetAgent {
	fleetID, target := managerFleetTarget(session.HostKind, session.ID)
	return tui.FleetAgent{
		ID: fleetID, Name: cmp.Or(session.Display.Title, session.ID), Target: target,
		Host: cmp.Or(value(session.HostLabel), session.HostKind), Backend: session.AgentBackend, Model: value(session.Model),
		Status: cloudStatus(string(session.Status), session.NeedsMe), StartedAt: parseTime(session.CreatedAt), UpdatedAt: parseTime(session.UpdatedAt),
		LiveLine: agentsession.StatusLine(session.Display), DiffSummary: value(session.DiffSummary), PRURL: value(session.PrURL),
	}
}

// cloudApproval returns the first open request, with its full text.
func cloudApproval(session *models.EndpointsAgentSessionDetail) *tui.FleetApproval {
	requests := session.OpenRequests
	if len(requests) == 0 {
		return nil
	}
	var full strings.Builder
	_ = agentsession.WriteRequest(&full, requests[0])
	return &tui.FleetApproval{ID: requests[0].ID, Summary: requests[0].Title, Request: full.String(), Digest: agentsession.Digest(requests[0]),
		AnswerCommand: fmt.Sprintf("nullify agent answer %s %s", session.ID, requests[0].ID)}
}

func cloudStatus(status string, needsMe bool) tui.FleetStatus {
	if needsMe {
		return tui.FleetStatusNeedsApproval
	}
	switch status {
	case agentwire.StatusPaused:
		return tui.FleetStatusPaused
	case agentwire.StatusCompleted:
		return tui.FleetStatusCompleted
	case agentwire.StatusFailed, agentwire.StatusTimedOut:
		return tui.FleetStatusFailed
	case agentwire.StatusStopped:
		return tui.FleetStatusStopped
	}
	return tui.FleetStatusRunning
}

func parseTime(s string) time.Time {
	at, err := time.Parse(time.RFC3339Nano, s)
	if err != nil {
		return time.Time{}
	}
	return at
}

func answerCloudAgent(ctx context.Context, client *api.Client, id string, approval tui.FleetApproval, decision agentsession.Decision) error {
	return agentsession.New(id, client, nil).Respond(ctx, approval.ID, approval.Digest, decision)
}

func commandCloudAgent(ctx context.Context, client *api.Client, id, kind, text string) error {
	_, err := agentsession.New(id, client, nil).Send(ctx, kind, text, "")
	return err
}

func cloudAgentDiff(ctx context.Context, client *api.Client, id string) (string, error) {
	diff, err := client.ListManagerAgentSessionsSessionIdDiff(ctx, api.ListManagerAgentSessionsSessionIdDiffInput{SessionID: id})
	if err != nil {
		return "", err
	}
	return cmp.Or(diff.Patch, value(diff.Summary)), nil
}

// chatSandboxCommand is /sandbox, the cloud sessions of the chat. persona picks the default mode and can be nil.
func chatSandboxCommand(clientFn func(context.Context) (*api.Client, error), cwd string, persona func() auth.PersonaMode) tui.ExternalCommand {
	return tui.ExternalCommand{
		Name:        "sandbox",
		Usage:       sandboxSlashUsage,
		Description: "Start and list agents in the Nullify sandbox, show their changes and open pull requests",
		Run: func(ctx context.Context, args string) (tui.CommandResult, error) {
			client, err := clientFn(ctx)
			if err != nil {
				return tui.CommandResult{}, err
			}
			if err := agentsession.CheckServer(ctx, client); err != nil {
				return tui.CommandResult{}, err
			}
			sub, rest, _ := strings.Cut(strings.TrimSpace(args), " ")
			rest = strings.TrimSpace(rest)
			var text string
			switch strings.ToLower(sub) {
			case "", "list":
				text, err = sandboxSlashList(ctx, client)
			case "new", "create":
				mode := agentwire.ModeCoding
				if persona != nil && persona() == auth.ModeSec {
					mode = agentwire.ModeSecurity
				}
				text, err = sandboxSlashNew(ctx, client, cwd, mode, rest)
			case "diff":
				text, err = sandboxSlashDiff(ctx, client, rest)
			case "pr":
				text, err = sandboxSlashPR(ctx, client, rest)
			default:
				err = fmt.Errorf("unknown subcommand %q; usage: %s", sub, sandboxSlashUsage)
			}
			return tui.CommandResult{Text: text}, err
		},
	}
}

func sandboxSlashList(ctx context.Context, client *api.Client) (string, error) {
	sessions, err := cloudSessions(ctx, client)
	if err != nil {
		return "", err
	}
	if len(sessions) == 0 {
		return "No agents in the Nullify sandbox. Start one with /sandbox new <prompt>.", nil
	}
	var b strings.Builder
	tw := tabwriter.NewWriter(&b, 0, 0, 2, ' ', 0)
	_, _ = fmt.Fprintln(tw, "ID\tSTATUS\tAGENT\tREPOSITORY\tTITLE")
	for _, session := range sessions {
		cells := []string{session.ID, session.Display.Status, session.AgentBackend, value(session.RepoName), session.Display.Title}
		for i := range cells {
			cells[i] = cmp.Or(chat.SafeLine(cells[i]), "-")
		}
		_, _ = fmt.Fprintln(tw, strings.Join(cells, "\t"))
	}
	_ = tw.Flush()
	return b.String() + "Press F5 or run /agents to inspect, steer, approve, or view diffs.", nil
}

func sandboxSlashNew(ctx context.Context, client *api.Client, cwd, defaultMode, rest string) (string, error) {
	var in agentsession.StartInput
	flags := map[string]*string{
		"--template": &in.Template, "-t": &in.Template, "--mode": &in.Mode, "-m": &in.Mode, "--repo": &in.Repository, "-r": &in.Repository,
		"--branch": &in.Branch, "-b": &in.Branch, "--agent": &in.Backend, "--model": &in.Model,
	}
	for strings.HasPrefix(rest, "-") {
		flag, after, _ := strings.Cut(rest, " ")
		rest = strings.TrimSpace(after)
		if flag == "--" {
			break
		}
		name, val, inline := strings.Cut(flag, "=")
		target, ok := flags[name]
		if !ok {
			return "", fmt.Errorf("unknown flag %s; usage: %s", name, sandboxSlashUsage)
		}
		if !inline {
			val, after, _ = strings.Cut(rest, " ")
			rest = strings.TrimSpace(after)
		}
		if val == "" {
			return "", fmt.Errorf("missing value for %s; usage: %s", name, sandboxSlashUsage)
		}
		*target = val
	}
	if in.Mode != "" && !slices.Contains(agentwire.Modes, in.Mode) {
		return "", fmt.Errorf("--mode must be coding or security; usage: %s", sandboxSlashUsage)
	}
	if in.Mode == "" && in.Template == "" {
		in.Mode = defaultMode
	}
	if in.Repository == "" {
		repo := chat.ReadRepo(cwd)
		in.Repository, in.Branch = repoFullName(repo), cmp.Or(in.Branch, repo.Branch)
	}
	on := startedOn(in)
	if in.Branch == "" {
		on += " (the default branch)"
	}

	in.Prompt = rest
	session, err := agentsession.Start(ctx, client, in)
	if err != nil {
		return "", err
	}
	return fmt.Sprintf("Started session %s on %s.\nPress F5 or run /agents to watch it.", chat.SafeLine(session.ID), on), nil
}

func sandboxSlashDiff(ctx context.Context, client *api.Client, rest string) (string, error) {
	fields := strings.Fields(rest)
	if len(fields) != 1 {
		return "", errors.New("usage: /sandbox diff <id>")
	}
	diff, err := cloudAgentDiff(ctx, client, fields[0])
	if err != nil {
		return "", err
	}
	diff = strings.TrimRight(diff, "\n")
	if diff == "" {
		return fmt.Sprintf("Session %s has no changes.", fields[0]), nil
	}
	text := fmt.Sprintf("Changes of session %s (%s):\n\n%s", fields[0], summarizeDiffBrief(diff), diff[:min(len(diff), maxSlashDiffBytes)])
	if len(diff) > maxSlashDiffBytes {
		text += fmt.Sprintf("\n[cut here; 'nullify agent diff %s' shows everything]", fields[0])
	}
	return text, nil
}

func sandboxSlashPR(ctx context.Context, client *api.Client, rest string) (string, error) {
	id, title, _ := strings.Cut(rest, " ")
	title = strings.TrimSpace(title)
	if id == "" || title == "" {
		return "", errors.New("usage: /sandbox pr <id> <title>")
	}
	draft := true
	published, err := client.CreateManagerAgentSessionsSessionIdPublishPr(ctx, api.CreateManagerAgentSessionsSessionIdPublishPrInput{SessionID: id, Title: title, Draft: &draft})
	if err != nil {
		return "", err
	}
	return fmt.Sprintf("Opened draft pull request #%d: %s", published.PrNumber, chat.SafeLine(published.PrURL)), nil
}
