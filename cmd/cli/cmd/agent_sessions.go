package cmd

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"slices"
	"strings"
	"time"

	"github.com/spf13/cobra"
	"golang.org/x/term"

	"github.com/nullify-platform/cli/internal/agentsession"
	"github.com/nullify-platform/cli/internal/api"
	"github.com/nullify-platform/cli/internal/api/models"
	"github.com/nullify-platform/cli/internal/apierror"
	"github.com/nullify-platform/cli/internal/auth"
	"github.com/nullify-platform/cli/internal/broadcast"
	"github.com/nullify-platform/cli/internal/chat"
	"github.com/nullify-platform/cli/internal/output"
	"github.com/nullify-platform/cli/internal/terminal"
)

const agentSessionExitCodes = "Exit codes: 0 success, 1 the server or the session refused it, 2 sign-in or permission, " +
	"3 network, server or timeout, 4 wrong use of the command."

var agentSessionColumns = []output.Column{
	{Header: "ID", Fields: []string{"id"}},
	{Header: "STATUS", Fields: []string{"display.status", "status"}, Width: 24},
	{Header: "NEEDS YOU", Fields: []string{"needsMe"}},
	{Header: "AGENT", Fields: []string{"agentBackend"}, Width: 16},
	{Header: "RUNS ON", Fields: []string{"hostLabel", "hostKind"}, Width: 20},
	{Header: "REPOSITORY", Fields: []string{"repoName"}, Width: 32},
	{Header: "OWNER", Fields: []string{"owner.name"}, Width: 24},
	{Header: "TITLE", Fields: []string{"display.title"}, Width: 48},
}

// agentAPI returns the API client of the organisation that the command runs as, with a token that refreshes. It stops
// the command when the server does not support it, before the command changes anything.
func agentAPI(ctx context.Context) (*api.Client, *commandAuthContext, error) {
	authCtx, err := resolveCommandAuth(ctx)
	if err != nil {
		return nil, nil, err
	}
	client, err := orgAPIClient(ctx, authCtx, authCtx.QueryParams)
	if err != nil {
		return nil, nil, authError("%w", err)
	}
	if err := agentsession.CheckServer(ctx, client); err != nil {
		return nil, nil, agentError(err)
	}
	return client, authCtx, nil
}

// openAgentSession returns the session id for the commands that read it live.
func openAgentSession(ctx context.Context, id string) (session *agentsession.Session, noLive, err error) {
	client, authCtx, err := agentAPI(ctx)
	if err != nil {
		return nil, nil, err
	}
	session, noLive = liveAgentSession(ctx, client, authCtx, id)
	return session, noLive, nil
}

// liveAgentSession returns the session id with a live connection. A login whose organisation gives none still reads
// the session at intervals, and noLive says why.
func liveAgentSession(ctx context.Context, client *api.Client, authCtx *commandAuthContext, id string) (session *agentsession.Session, noLive error) {
	_, tenant, noLive := chatTenant(ctx, authCtx)
	if noLive != nil {
		return agentsession.New(id, client, nil), noLive
	}
	getToken, refreshToken := mcpTokenProviders(authCtx.AuthHost)
	return agentsession.New(id, client, &broadcast.Dialer{
		URL: broadcast.URL(authCtx.DataHost, tenant.ID), Origin: broadcast.Origin(authCtx.DataHost), UserAgent: agentUserAgent(),
		Tokens: chat.TokenFuncs{Get: getToken, Fresh: refreshToken}, HTTPClient: &http.Client{},
	}), nil
}

// agentError gives an error of an agent session its exit code.
func agentError(err error) error {
	var apiErr *apierror.APIError
	switch {
	case err == nil:
		return nil
	case errors.As(err, &apiErr) && apiErr.IsRouteMissing():
		return err
	case errors.Is(err, broadcast.ErrRefused):
		return authError("%w: your sign-in may have expired (run 'nullify auth login'), or you may have no access to this organization", err)
	case errors.Is(err, agentsession.ErrChooseRequest), errors.Is(err, agentsession.ErrDecision), errors.Is(err, agentsession.ErrStart):
		return withExitCode(ExitUsageError, err)
	case apiErr == nil && (errors.Is(err, agentsession.ErrMayRun) || errors.Is(err, agentsession.ErrServerVersion)):
		return withExitCode(ExitNetworkError, err)
	case apiErr == nil && (agentsession.Transient(err) || errors.Is(err, agentsession.ErrConnectionLost) || errors.Is(err, context.DeadlineExceeded)):
		return withExitCode(ExitNetworkError, err)
	case apiErr == nil:
		return err
	}

	transient := agentsession.Transient(err)
	if apiErr.Code != "" {
		message := chat.SafeLine(apiErr.Message)
		if apiErr.RetryAt != "" {
			message += " Try again after " + chat.SafeLine(apiErr.RetryAt) + "."
		}
		err = errors.New(strings.Replace(err.Error(), apiErr.Error(), message, 1))
	}
	if transient {
		return withExitCode(ExitNetworkError, err)
	}
	switch apiErr.StatusCode {
	case http.StatusUnauthorized, http.StatusForbidden:
		return withExitCode(ExitAuthError, err)
	case http.StatusBadRequest, http.StatusUnprocessableEntity:
		return withExitCode(ExitUsageError, err)
	}
	return err
}

func addAgentSessionCommands(root *cobra.Command) {
	sessions := []*cobra.Command{
		newAgentListCmd(), newAgentStartCmd(), newAgentTemplatesCmd(), newAgentShowCmd(), newAgentFollowCmd(), newAgentAttachCmd(),
		newAgentSendCmd(), newAgentAnswerCmd(),
		newAgentControlCmd("pause", "Pause a session after its current step"),
		newAgentControlCmd("resume", "Let a paused session go on"),
		newAgentStopCmd(), newAgentDiffCmd(), newAgentPublishCmd(), newAgentOpenCmd(), newAgentDeleteCmd(),
	}
	for _, command := range sessions {
		checkArgs := command.Args
		command.Args = func(cmd *cobra.Command, args []string) error {
			return withExitCode(ExitUsageError, checkArgs(cmd, args))
		}
		command.SetFlagErrorFunc(usageFlagError)
	}
	root.AddCommand(sessions...)
}

func newAgentListCmd() *cobra.Command {
	var mine, needsMe, asJSON bool
	var state, repo string
	var limit int
	cmd := &cobra.Command{
		Use:   "list",
		Short: "List agent sessions, wherever they run",
		Long:  "List the agent sessions that you may see, the newest first: in the Nullify sandbox and on linked laptops and servers.\n\n" + agentSessionExitCodes,
		Example: "  nullify agent list --mine\n" +
			"  nullify agent list --needs-me --json",
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			if limit < 1 {
				return usageError("invalid --limit %d: must be greater than zero", limit)
			}
			if needsMe && state != "" {
				return usageError("pass --needs-me or --state, not both")
			}
			in := api.ListManagerAgentSessionsInput{}
			if mine {
				in.Owner = new("me")
			}
			if needsMe {
				state = "needs-me"
			}
			if state != "" {
				group, ok := map[string]string{"needs-me": "needs_you", "running": "running", "finished": "finished"}[state]
				if !ok {
					return usageError("invalid --state %q: choose needs-me, running or finished", state)
				}
				in.Group = &group
			}

			client, _, err := agentAPI(cmd.Context())
			if err != nil {
				return err
			}
			if repo != "" {
				id, err := agentsession.FindRepository(cmd.Context(), client, repo)
				if err != nil {
					return agentError(err)
				}
				in.RepositoryID = &id
			}
			sessions, more, err := agentsession.List(cmd.Context(), client, in, limit)
			if err != nil {
				return agentError(err)
			}
			if more {
				output.Msg(cmd, "Showing the newest %d sessions; raise --limit to read more", len(sessions))
			}

			if resolvedOutputFormat(cmd, asJSON) == "table" {
				if len(sessions) == 0 {
					_, err := fmt.Fprintln(cmd.OutOrStdout(), "No agent sessions. Start one with 'nullify agent start'.")
					return err
				}
				if out, ok := cmd.OutOrStdout().(*os.File); ok {
					if cols, _, err := term.GetSize(int(out.Fd())); err == nil && cols > 0 && cols < 120 {
						return agentsession.WriteCompactSessions(out, sessions, cols)
					}
				}
			}
			return printAgentData(cmd, asJSON, map[string]any{"sessions": sessions}, output.Table{Rows: "sessions", Columns: agentSessionColumns})
		},
	}
	cmd.Flags().BoolVar(&mine, "mine", false, "only the sessions that you started")
	cmd.Flags().BoolVar(&needsMe, "needs-me", false, "only the sessions that wait for your answer")
	cmd.Flags().StringVar(&state, "state", "", "only the sessions in this state: needs-me, running or finished")
	cmd.Flags().StringVar(&repo, "repo", "", "only the sessions of this repository (owner/name)")
	cmd.Flags().IntVar(&limit, "limit", 50, "the most sessions to show")
	cmd.Flags().BoolVar(&asJSON, "json", false, "output JSON")
	return cmd
}

func newAgentTemplatesCmd() *cobra.Command {
	var asJSON bool
	cmd := &cobra.Command{
		Use:   "templates",
		Short: "List the task templates of 'nullify agent start'",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			return printAgentData(cmd, asJSON, agentsession.Templates(), output.Table{Columns: []output.Column{
				{Header: "NAME", Fields: []string{"name"}},
				{Header: "MODE", Fields: []string{"mode"}},
				{Header: "BUDGET (CREDITS)", Fields: []string{"defaultBudgetMicrocredits"}, Credits: true},
				{Header: "DESCRIPTION", Fields: []string{"description"}, Width: 100},
			}})
		},
	}
	cmd.Flags().BoolVar(&asJSON, "json", false, "output JSON")
	return cmd
}

func newAgentShowCmd() *cobra.Command {
	var asJSON bool
	cmd := &cobra.Command{
		Use:     "show <session-id>",
		Short:   "Show a session and the requests that wait for an answer",
		Long:    "Show a session. A request that waits for an answer is shown in full: the exact tool name and the whole tool call.\n\n" + agentSessionExitCodes,
		Example: "  nullify agent show 01JFQ3Y0A1B2C3D4E5F6G7H8J9",
		Args:    cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			client, _, err := agentAPI(cmd.Context())
			if err != nil {
				return err
			}
			session, err := agentsession.New(args[0], client, nil).Get(cmd.Context())
			if err != nil {
				return agentError(err)
			}
			if format := resolvedOutputFormat(cmd, asJSON); format != "table" {
				return printStructuredData(cmd, format, session)
			}
			return writeAgentSession(cmd.OutOrStdout(), session)
		},
	}
	cmd.Flags().BoolVar(&asJSON, "json", false, "output JSON")
	return cmd
}

func writeAgentSession(w io.Writer, session *models.EndpointsAgentSessionDetail) error {
	var b strings.Builder
	field := func(label, value string) {
		if value = chat.SafeLine(value); value != "" {
			fmt.Fprintf(&b, "%-11s %s\n", label+":", value)
		}
	}
	field("Session", session.ID)
	field("Title", session.Display.Title)
	field("Status", agentsession.StatusLine(session.Display))
	field("Agent", strings.TrimSpace(session.AgentBackend+" "+value(session.Model)))
	field("Runs on", strings.TrimSpace(session.HostKind+" "+value(session.HostLabel)))
	field("Owner", session.Owner.Name)
	field("Repository", value(session.RepoName))
	field("Branch", value(session.Branch))
	field("Created", session.CreatedAt)
	field("Expires", value(session.ExpiresAt))
	if session.Spend != nil {
		field("Used", output.Credits(session.Spend.UsedMicrocredits))
	}
	if session.BudgetMicrocredits != nil && *session.BudgetMicrocredits > 0 {
		field("Budget", output.Credits(*session.BudgetMicrocredits))
	}
	field("Changes", value(session.DiffSummary))
	field("Pull request", value(session.PrURL))
	actions := make([]string, len(session.ViewerCan))
	for i, action := range session.ViewerCan {
		actions[i] = string(action)
	}
	field("You can", strings.Join(actions, ", "))
	if _, err := io.WriteString(w, b.String()); err != nil {
		return err
	}

	for _, request := range session.OpenRequests {
		if _, err := fmt.Fprintln(w, "\nWaits for an answer:"); err != nil {
			return err
		}
		if err := agentsession.WriteRequest(w, request); err != nil {
			return err
		}
		if _, err := fmt.Fprintf(w, "Answer it with: nullify agent answer %s %s\n", chat.SafeLine(session.ID), chat.SafeLine(request.ID)); err != nil {
			return err
		}
	}
	return nil
}

func newAgentDiffCmd() *cobra.Command {
	var asJSON bool
	cmd := &cobra.Command{
		Use:   "diff <session-id>",
		Short: "Show the changes of a session as a git diff",
		Long: "Show the changes of a session. A sandbox session gives the full patch. A session on a linked laptop or server gives the summary that its host reported.\n\n" +
			agentSessionExitCodes,
		Example: "  nullify agent diff 01JFQ3Y0A1B2C3D4E5F6G7H8J9 > change.patch",
		Args:    cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			client, _, err := agentAPI(cmd.Context())
			if err != nil {
				return err
			}
			diff, err := client.ListManagerAgentSessionsSessionIdDiff(cmd.Context(), api.ListManagerAgentSessionsSessionIdDiffInput{SessionID: args[0]})
			if err != nil {
				return agentError(err)
			}
			if format := resolvedOutputFormat(cmd, asJSON); format != "table" && (asJSON || cmd.Flags().Changed("output")) {
				return printStructuredData(cmd, format, diff)
			}
			if diff.Patch == "" {
				summary := chat.SafeLine(value(diff.Summary))
				if summary == "" {
					summary = "No diff was reported. For linked sessions, check the working folder on the linked machine."
				}
				output.Msg(cmd, "%s", summary)
				return nil
			}
			return writePatch(cmd.OutOrStdout(), diff.Patch)
		},
	}
	cmd.Flags().BoolVar(&asJSON, "json", false, "output JSON")
	return cmd
}

// writePatch writes the exact patch to a file or a pipe, and a safe copy of it to a terminal.
func writePatch(w io.Writer, patch string) error {
	if file, ok := w.(*os.File); ok && terminal.IsInteractive(file) {
		patch = chat.SafeText(patch)
	}
	if !strings.HasSuffix(patch, "\n") {
		patch += "\n"
	}
	_, err := io.WriteString(w, patch)
	return err
}

func newAgentPublishCmd() *cobra.Command {
	var title, body, base string
	var ready, asJSON bool
	cmd := &cobra.Command{
		Use:   "publish <session-id>",
		Short: "Open a draft pull request with the changes of a sandbox session",
		Long:  "Open a draft pull request with the changes of a sandbox session that has ended. Only the person who started the session can.\n\n" + agentSessionExitCodes,
		Example: "  nullify agent publish 01JFQ3Y0A1B2C3D4E5F6G7H8J9 --title \"fix: check the token before use\"\n" +
			"  nullify agent publish 01JFQ3Y0A1B2C3D4E5F6G7H8J9 --ready",
		Args: cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			client, _, err := agentAPI(cmd.Context())
			if err != nil {
				return err
			}
			session, err := agentsession.New(args[0], client, nil).Get(cmd.Context())
			if err != nil {
				return agentError(err)
			}
			if !slices.Contains(session.ViewerCan, "publish") {
				return errors.New("this session cannot be published now: it must be your own sandbox session, it must have ended, and it must have changes")
			}
			if title == "" {
				title = session.Display.Title
			}

			draft := !ready
			in := api.CreateManagerAgentSessionsSessionIdPublishPrInput{SessionID: args[0], Title: title, Draft: &draft}
			if body != "" {
				in.Body = &body
			}
			if base != "" {
				in.BaseBranch = &base
			}
			published, err := client.CreateManagerAgentSessionsSessionIdPublishPr(cmd.Context(), in)
			if err != nil {
				return agentError(err)
			}
			if format := resolvedOutputFormat(cmd, asJSON); format != "table" {
				return printStructuredData(cmd, format, published)
			}
			_, err = fmt.Fprintf(cmd.OutOrStdout(), "Opened pull request #%d: %s\n", published.PrNumber, chat.SafeLine(published.PrURL))
			return err
		},
	}
	cmd.Flags().StringVar(&title, "title", "", "title of the pull request (default: the title of the session)")
	cmd.Flags().StringVar(&body, "body", "", "description of the pull request")
	cmd.Flags().StringVar(&base, "base", "", "branch to merge into (default: the branch that the session started from)")
	cmd.Flags().BoolVar(&ready, "ready", false, "open the pull request ready for review instead of as a draft")
	cmd.Flags().BoolVar(&asJSON, "json", false, "output JSON")
	return cmd
}

func newAgentOpenCmd() *cobra.Command {
	var printURL bool
	cmd := &cobra.Command{
		Use:     "open <session-id>",
		Short:   "Open a session in the Nullify web app",
		Example: "  nullify agent open 01JFQ3Y0A1B2C3D4E5F6G7H8J9\n  nullify agent open 01JFQ3Y0A1B2C3D4E5F6G7H8J9 --url",
		Args:    cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			if _, _, err := agentAPI(cmd.Context()); err != nil {
				return err
			}
			openHost, err := resolveHostE(cmd.Context())
			if err != nil {
				return err
			}
			link := strings.TrimSuffix(dashboardURL(openHost), "/") + "/operator/agents/" + url.PathEscape(args[0])
			if printURL {
				_, err := fmt.Fprintln(cmd.OutOrStdout(), link)
				return err
			}
			output.Msg(cmd, "Opening %s", link)
			if err := auth.OpenBrowser(link); err != nil {
				return fmt.Errorf("could not open the browser; visit %s: %w", link, err)
			}
			return nil
		},
	}
	cmd.Flags().BoolVar(&printURL, "url", false, "print the link and do not open the browser")
	return cmd
}

func newAgentDeleteCmd() *cobra.Command {
	var yes, asJSON bool
	cmd := &cobra.Command{
		Use:     "delete <session-id>",
		Short:   "Delete a session that has ended",
		Long:    "Delete the record of a session that has ended: its timeline and its changes. Stop a session that still runs first. Without a terminal it needs --yes.\n\n" + agentSessionExitCodes,
		Example: "  nullify agent delete 01JFQ3Y0A1B2C3D4E5F6G7H8J9 --yes",
		Args:    cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			if err := confirmAgentAction(cmd, yes, fmt.Sprintf("Delete session %s for everyone?", chat.SafeLine(args[0]))); err != nil {
				return err
			}
			client, _, err := agentAPI(cmd.Context())
			if err != nil {
				return err
			}
			deleted, err := client.DeleteManagerAgentSessionsSessionId(cmd.Context(), api.DeleteManagerAgentSessionsSessionIdInput{SessionID: args[0]})
			if err != nil {
				return agentError(err)
			}
			if format := resolvedOutputFormat(cmd, asJSON); format != "table" {
				return printStructuredData(cmd, format, deleted)
			}
			_, err = fmt.Fprintf(cmd.OutOrStdout(), "Deleted session %s.\n", chat.SafeLine(args[0]))
			return err
		},
	}
	cmd.Flags().BoolVar(&yes, "yes", false, "do not ask first")
	cmd.Flags().BoolVar(&asJSON, "json", false, "output JSON")
	return cmd
}

// printAgentData writes v as the table t, or in the format that the person asked for.
func printAgentData(cmd *cobra.Command, asJSON bool, v any, t output.Table) error {
	if format := resolvedOutputFormat(cmd, asJSON); format == "json" || format == "yaml" {
		return printStructuredData(cmd, format, v)
	}
	raw, err := json.Marshal(v)
	if err != nil {
		return err
	}
	return output.PrintTable(cmd, raw, t)
}

// confirmAgentAction asks before an action that cannot be undone. Without a terminal the caller must say yes.
func confirmAgentAction(cmd *cobra.Command, yes bool, question string) error {
	if yes {
		return nil
	}
	if !stdinIsTTY() {
		return usageError("pass --yes to do this without a terminal")
	}
	ok, err := confirm(bufio.NewReader(cmd.InOrStdin()), cmd.ErrOrStderr(), question+" [y/N] ")
	if err != nil {
		return err
	}
	if !ok {
		return errors.New("cancelled; nothing changed")
	}
	return nil
}

// untilDone returns a context that ends after limit, or ctx when limit is zero.
func untilDone(ctx context.Context, limit time.Duration) (context.Context, context.CancelFunc) {
	if limit <= 0 {
		return context.WithCancel(ctx)
	}
	return context.WithTimeout(ctx, limit)
}

func value[T any](p *T) T {
	if p == nil {
		var zero T
		return zero
	}
	return *p
}
