package cmd

import (
	"bufio"
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"os"
	"slices"
	"strings"
	"time"

	"github.com/spf13/cobra"
	"golang.org/x/term"

	"github.com/nullify-platform/cli/internal/agentsession"
	"github.com/nullify-platform/cli/internal/agentwire"
	"github.com/nullify-platform/cli/internal/api/models"
	"github.com/nullify-platform/cli/internal/chat"
	"github.com/nullify-platform/cli/internal/lib"
	"github.com/nullify-platform/cli/internal/output"
	"github.com/nullify-platform/cli/internal/termsafe"
)

// attachSizePoll is how often attach reads the size of the terminal.
const attachSizePoll = 500 * time.Millisecond

func newAgentStartCmd() *cobra.Command {
	var in agentsession.StartInput
	var budgetCredits float64
	var ttl, timeout time.Duration
	var wait, asJSON bool
	cmd := &cobra.Command{
		Use:   "start",
		Short: "Start an agent session in the Nullify sandbox or on a linked host",
		Long: "Start an agent in the Nullify sandbox or on a linked server host (with --host-id). " +
			"For sandbox sessions, without --repo it takes the repository of this folder and the branch that is checked out here, which must be pushed. " +
			"With --repo it takes the default branch, unless you pass --branch. " +
			"Without --prompt, the task comes from standard input, except for a template that needs no task.\n\n" +
			"With --wait the command ends when the session ends: exit code 0 when it completed, 1 when it did not. " +
			"The session goes on when you stop waiting.\n\n" +
			"When the answer to the start is lost, the command says that the session may be running and does not try again. Check 'nullify agent list' before you start it again.\n\n" + agentSessionExitCodes,
		Example: "  nullify agent start --repo acme/api --prompt \"fix the flaky login test\" --budget-credits 5\n" +
			"  nullify agent start --host-id host-01JFQ --cwd /srv/work/api --agent claude-code --token-source customer --prompt \"run the test suite\"\n" +
			"  nullify agent start --repo acme/api --size large --chrome-profile qa --template dep-upgrade --wait --json\n" +
			"  nullify agent start --repo acme/api < task.md",
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			if in.Mode != "" && !slices.Contains(agentwire.Modes, in.Mode) {
				return usageError("invalid --mode %q: choose %s", in.Mode, strings.Join(agentwire.Modes, " or "))
			}
			if in.TokenSource != "" && !slices.Contains(agentwire.TokenSources, in.TokenSource) {
				return usageError("invalid --token-source %q: choose %s", in.TokenSource, strings.Join(agentwire.TokenSources, " or "))
			}
			if in.Size != "" && !slices.Contains(agentsession.SandboxSizes, in.Size) {
				return usageError("invalid --size %q: choose %s", in.Size, strings.Join(agentsession.SandboxSizes, ", "))
			}
			if strings.TrimSpace(in.Cwd) != "" && strings.TrimSpace(in.HostID) == "" {
				return usageError("--cwd requires --host-id")
			}
			if math.IsNaN(budgetCredits) || budgetCredits < 0 || budgetCredits > math.MaxInt32 {
				return usageError("invalid --budget-credits %v", budgetCredits)
			}
			if ttl < 0 || ttl.Seconds() > math.MaxInt32 {
				return usageError("invalid --ttl %s", ttl)
			}
			if timeout < 0 || timeout > 0 && !wait {
				return usageError("--timeout must be positive and needs --wait")
			}
			in.BudgetMicrocredits = int64(math.Round(budgetCredits*100)) * output.MicrocreditsPerCredit / 100
			in.TTLSeconds = int32(ttl.Seconds())
			if cmd.Flags().Changed("budget-credits") && in.BudgetMicrocredits == 0 {
				return usageError("--budget-credits must be at least 0.01")
			}
			if cmd.Flags().Changed("ttl") && in.TTLSeconds == 0 {
				return usageError("--ttl must be at least 1s")
			}
			template, _ := agentsession.LookupTemplate(in.Template)
			if in.Prompt == "" && !template.SelfContained && !stdinIsTTY() {
				prompt, err := io.ReadAll(io.LimitReader(cmd.InOrStdin(), maxPromptBytes+1))
				if err != nil {
					return fmt.Errorf("read the prompt from standard input: %w", err)
				}
				if len(prompt) > maxPromptBytes {
					return usageError("the prompt on standard input is over %d KiB", maxPromptBytes>>10)
				}
				in.Prompt = string(prompt)
			}
			if in.Repository == "" && strings.TrimSpace(in.HostID) == "" {
				dir, err := os.Getwd()
				if err != nil {
					return err
				}
				in.Repository, in.Branch = lib.DetectRepoFullNameFromGit(), cmp.Or(in.Branch, chat.ReadRepo(dir).Branch)
				if in.Repository != "" && in.Branch == "" {
					output.Msg(cmd, "No branch is checked out here, so the session starts on the default branch. Pass --branch to choose one.")
				}
			}

			ctx, stop := withStopSignals(cmd.Context())
			defer stop()
			client, authCtx, err := agentAPI(ctx)
			if err != nil {
				return err
			}
			started, err := agentsession.Start(ctx, client, in)
			if err != nil {
				return agentError(err)
			}
			if !wait {
				if format := resolvedOutputFormat(cmd, asJSON); format != "table" {
					return printStructuredData(cmd, format, started)
				}
				_, err := fmt.Fprintf(cmd.OutOrStdout(), "Started session %s on %s.\nFollow it with: nullify agent follow %s\n",
					chat.SafeLine(started.ID), startedOn(in), chat.SafeLine(started.ID))
				return err
			}

			output.Msg(cmd, "Started session %s. Waiting for it to end; the session goes on if you stop this command.", chat.SafeLine(started.ID))
			running, _ := liveAgentSession(ctx, client, authCtx, started.ID)
			session, err := waitForSession(ctx, cmd, running, started.ID, timeout)
			if err != nil {
				return err
			}
			if err := printAgentSession(cmd, asJSON, session); err != nil {
				return err
			}
			if session.Status != agentwire.StatusCompleted {
				return fmt.Errorf("the session ended without completing: %s", agentsession.StatusLine(session.Display))
			}
			return nil
		},
	}
	cmd.Flags().StringVar(&in.HostID, "host-id", "", "linked server host ID to run the session on instead of a cloud sandbox")
	cmd.Flags().StringVar(&in.Cwd, "cwd", "", "working directory on the linked host (requires --host-id)")
	cmd.Flags().StringVar(&in.Repository, "repo", "", "repository, as owner/name (default: the git origin of this folder for sandbox sessions)")
	cmd.Flags().StringVar(&in.Branch, "branch", "", "branch to start from (default: the branch of this folder, or the default branch with --repo)")
	cmd.Flags().StringVar(&in.Prompt, "prompt", "", "the task (default: standard input)")
	cmd.Flags().StringVar(&in.Template, "template", "", "task template: "+strings.Join(agentsession.TemplateNames(), ", "))
	cmd.Flags().StringVar(&in.Backend, "agent", "", "agent to run, such as nullify or claude-code (default nullify)")
	cmd.Flags().StringVar(&in.Model, "model", "", "model of the agent (default: the choice of your organization)")
	cmd.Flags().StringVar(&in.Mode, "mode", "", "kind of work: coding or security (default coding, or that of the template)")
	cmd.Flags().StringVar(&in.Title, "title", "", "title to show for the session")
	cmd.Flags().StringVar(&in.TokenSource, "token-source", "", "where AI tokens come from: nullify or customer")
	cmd.Flags().StringVar(&in.Size, "size", "", "sandbox size: small, medium, large or xlarge")
	cmd.Flags().StringVar(&in.ChromeProfile, "chrome-profile", "", "persistent Chrome profile name for browser tools")
	cmd.Flags().Float64Var(&budgetCredits, "budget-credits", 0, "most to spend on AI, in credits (default: the limit of your organization)")
	cmd.Flags().DurationVar(&ttl, "ttl", 0, "longest time the session may run, such as 90m (default: the limit of your organization)")
	cmd.Flags().BoolVar(&wait, "wait", false, "wait until the session ends")
	cmd.Flags().DurationVar(&timeout, "timeout", 0, "with --wait, stop waiting after this time and exit with 3; the session goes on")
	cmd.Flags().BoolVar(&asJSON, "json", false, "output JSON")
	return cmd
}

// startedOn names the repository, branch, or linked host of a session that started.
func startedOn(in agentsession.StartInput) string {
	if in.Repository == "" && in.HostID != "" {
		target := "host " + chat.SafeLine(in.HostID)
		if in.Cwd != "" {
			return target + " (" + chat.SafeLine(in.Cwd) + ")"
		}
		return target
	}
	if in.Branch == "" {
		return chat.SafeLine(in.Repository)
	}
	return chat.SafeLine(in.Repository) + " (branch " + chat.SafeLine(in.Branch) + ")"
}

// waitForSession waits until the session ends. It says on standard error when a request waits for an answer.
func waitForSession(ctx context.Context, cmd *cobra.Command, session *agentsession.Session, id string, timeout time.Duration) (*models.EndpointsAgentSessionDetail, error) {
	ctx, cancel := untilDone(ctx, timeout)
	defer cancel()
	told := map[string]bool{}
	ended, err := session.Follow(ctx, "", false, func(step agentsession.Step) error {
		for _, request := range newRequests(step.Session, told) {
			output.Msg(cmd, "The session waits for an answer. Read and answer it with: nullify agent answer %s %s", chat.SafeLine(id), chat.SafeLine(request.ID))
		}
		return nil
	})
	switch {
	case err != nil && errors.Is(ctx.Err(), context.DeadlineExceeded):
		return nil, networkError("the session did not end within %s; it goes on: nullify agent follow %s", timeout, chat.SafeLine(id))
	case err != nil && ctx.Err() != nil:
		return nil, fmt.Errorf("stopped waiting; the session goes on: nullify agent follow %s", chat.SafeLine(id))
	}
	return ended, agentError(err)
}

// newRequests returns the open requests of session that told does not have, and adds them to it.
func newRequests(session *models.EndpointsAgentSessionDetail, told map[string]bool) []models.EndpointsActionItem {
	if session == nil {
		return nil
	}
	found := []models.EndpointsActionItem{}
	for _, request := range session.OpenRequests {
		if !told[request.ID] {
			told[request.ID] = true
			found = append(found, request)
		}
	}
	return found
}

func printAgentSession(cmd *cobra.Command, asJSON bool, session *models.EndpointsAgentSessionDetail) error {
	if format := resolvedOutputFormat(cmd, asJSON); format != "table" {
		return printStructuredData(cmd, format, session)
	}
	return writeAgentSession(cmd.OutOrStdout(), session)
}

func newAgentFollowCmd() *cobra.Command {
	var after string
	var once, asJSON bool
	cmd := &cobra.Command{
		Use:   "follow <session-id>",
		Short: "Show the timeline of a session and follow it until the session ends",
		Long: "Show what a session did and follow it live until it ends. The timeline removes every escape sequence of the session, and shortens long tool output.\n\n" +
			"With --json each event is one line of JSON with everything in it. To continue later, pass the id of the last event to --after.\n\n" + agentSessionExitCodes,
		Example: "  nullify agent follow 01JFQ3Y0A1B2C3D4E5F6G7H8J9\n" +
			"  nullify agent follow 01JFQ3Y0A1B2C3D4E5F6G7H8J9 --once --json | jq .type",
		Args: cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			ctx, stop := withStopSignals(cmd.Context())
			defer stop()
			session, _, err := openAgentSession(ctx, args[0])
			if err != nil {
				return err
			}

			out := cmd.OutOrStdout()
			timeline := agentsession.NewTimeline(out)
			told := map[string]bool{}
			_, err = session.Follow(ctx, after, once, func(step agentsession.Step) error {
				if asJSON {
					return writeEventLines(out, step.Events)
				}
				if err := timeline.Add(step.Events); err != nil || step.Session == nil {
					return err
				}
				if err := timeline.Session(step.Session); err != nil {
					return err
				}
				for _, request := range newRequests(step.Session, told) {
					if err := timeline.Note("the session waits for an answer: nullify agent answer %s %s", args[0], request.ID); err != nil {
						return err
					}
				}
				return nil
			})
			if closeErr := timeline.Close(); err == nil {
				err = closeErr
			}
			if errors.Is(err, context.Canceled) {
				return nil
			}
			return agentError(err)
		},
	}
	cmd.Flags().StringVar(&after, "after", "", "start after the event with this id")
	cmd.Flags().BoolVar(&once, "once", false, "stop at the newest event")
	cmd.Flags().BoolVar(&asJSON, "json", false, "output one line of JSON for each event")
	return cmd
}

func writeEventLines(w io.Writer, events []models.EndpointsAgentSessionEvent) error {
	for _, event := range events {
		line, err := json.Marshal(event)
		if err != nil {
			return err
		}
		if _, err := w.Write(append(termsafe.JSON(line), '\n')); err != nil {
			return err
		}
	}
	return nil
}

func newAgentSendCmd() *cobra.Command {
	var asJSON bool
	cmd := &cobra.Command{
		Use:     "send <session-id> <message>",
		Short:   "Send a message to the agent of a session",
		Long:    "Send a message to the agent of a session. It does not answer a request: use 'nullify agent answer' for that.\n\n" + agentSessionExitCodes,
		Example: "  nullify agent send 01JFQ3Y0A1B2C3D4E5F6G7H8J9 \"also add a test for the empty case\"",
		Args:    cobra.MinimumNArgs(2),
		RunE: func(cmd *cobra.Command, args []string) error {
			text := strings.TrimSpace(strings.Join(args[1:], " "))
			if text == "" {
				return usageError("the message is empty")
			}
			return runAgentCommand(cmd, args[0], agentwire.CommandMessage, text, "", asJSON)
		},
	}
	cmd.Flags().BoolVar(&asJSON, "json", false, "output JSON")
	return cmd
}

func newAgentControlCmd(kind, short string) *cobra.Command {
	var reason string
	var asJSON bool
	cmd := &cobra.Command{
		Use:     kind + " <session-id>",
		Short:   short,
		Long:    short + ".\n\n" + agentSessionExitCodes,
		Example: "  nullify agent " + kind + " 01JFQ3Y0A1B2C3D4E5F6G7H8J9",
		Args:    cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			return runAgentCommand(cmd, args[0], kind, "", reason, asJSON)
		},
	}
	cmd.Flags().StringVar(&reason, "reason", "", "why, for the timeline")
	cmd.Flags().BoolVar(&asJSON, "json", false, "output JSON")
	return cmd
}

func newAgentStopCmd() *cobra.Command {
	var reason string
	var yes, asJSON bool
	cmd := &cobra.Command{
		Use:     "stop <session-id>",
		Short:   "End a session for good",
		Long:    "End a session. Its timeline and its changes stay. Without a terminal it needs --yes.\n\n" + agentSessionExitCodes,
		Example: "  nullify agent stop 01JFQ3Y0A1B2C3D4E5F6G7H8J9 --yes",
		Args:    cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			if err := confirmAgentAction(cmd, yes, fmt.Sprintf("Stop session %s?", chat.SafeLine(args[0]))); err != nil {
				return err
			}
			return runAgentCommand(cmd, args[0], agentwire.CommandCancel, "", reason, asJSON)
		},
	}
	cmd.Flags().StringVar(&reason, "reason", "", "why, for the timeline")
	cmd.Flags().BoolVar(&yes, "yes", false, "do not ask first")
	cmd.Flags().BoolVar(&asJSON, "json", false, "output JSON")
	return cmd
}

// agentCommandResult is the JSON output of the commands that a host acts on.
type agentCommandResult struct {
	SessionID string `json:"sessionId"`
	ControlID string `json:"controlId"`
	Kind      string `json:"kind"`
	// Acknowledged is false when the host has not acted on the command yet.
	Acknowledged bool `json:"acknowledged"`
}

func runAgentCommand(cmd *cobra.Command, id, kind, text, reason string, asJSON bool) error {
	ctx, stop := withStopSignals(cmd.Context())
	defer stop()
	client, _, err := agentAPI(ctx)
	if err != nil {
		return err
	}
	sent, err := agentsession.New(id, client, nil).Send(ctx, kind, text, reason)
	if err != nil {
		return agentError(err)
	}
	acted, err := sent.Wait(ctx)
	if err != nil {
		return agentError(err)
	}

	if format := resolvedOutputFormat(cmd, asJSON); format != "table" {
		return printStructuredData(cmd, format, agentCommandResult{SessionID: id, ControlID: sent.ID, Kind: kind, Acknowledged: acted})
	}
	line := "The session accepted it."
	if !acted {
		line = "Nullify accepted it, but the host of the session has not acted on it yet. It stays queued for a short time."
	}
	_, err = fmt.Fprintln(cmd.OutOrStdout(), line)
	return err
}

func newAgentAnswerCmd() *cobra.Command {
	var decision agentsession.Decision
	var asJSON bool
	cmd := &cobra.Command{
		Use:   "answer <session-id> [request-id]",
		Short: "Read and answer a request that a session waits on",
		Long: "Show a request in full, with the exact tool name and the whole tool call, and answer it. Nothing is ever answered for you.\n\n" +
			"On a terminal, the command shows the request and asks. In a script, name the request and pass one of --approve, --deny, --option and --text; " +
			"'nullify agent show' lists the open requests.\n\n" + agentSessionExitCodes,
		Example: "  nullify agent answer 01JFQ3Y0A1B2C3D4E5F6G7H8J9\n" +
			"  nullify agent answer 01JFQ3Y0A1B2C3D4E5F6G7H8J9 01JFQ3ZK5M6N7P8Q9R0S1T2V3W --deny --reason \"use the staging database\"",
		Args: cobra.RangeArgs(1, 2),
		RunE: func(cmd *cobra.Command, args []string) error {
			decisions := 0
			for _, flag := range []string{"approve", "deny", "option", "text"} {
				if cmd.Flags().Changed(flag) {
					decisions++
				}
			}
			if decisions > 1 {
				return usageError("pass only one of --approve, --deny, --option and --text")
			}
			decided := decision.Approve || decision.Deny || len(decision.Options) > 0 || decision.Text != ""
			interactive := stdinIsTTY()
			if !interactive && (!decided || len(args) < 2) {
				return usageError("without a terminal, name the request id and pass --approve, --deny, --option or --text")
			}
			client, _, err := agentAPI(cmd.Context())
			if err != nil {
				return err
			}
			opened := agentsession.New(args[0], client, nil)
			session, err := opened.Get(cmd.Context())
			if err != nil {
				return agentError(err)
			}
			requestID := ""
			if len(args) == 2 {
				requestID = args[1]
			}
			request, err := agentsession.PickRequest(session.OpenRequests, requestID)
			if err != nil {
				return agentError(err)
			}

			if err := agentsession.WriteRequest(cmd.ErrOrStderr(), request); err != nil {
				return err
			}
			in := bufio.NewReader(cmd.InOrStdin())
			if !decided {
				if decision, err = askDecision(in, cmd.ErrOrStderr(), request, decision.Reason); err != nil {
					return err
				}
			}
			if _, err := agentsession.Answer(request, decision); err != nil {
				return agentError(err)
			}
			if interactive && decided {
				ok, err := confirm(in, cmd.ErrOrStderr(), "Send this answer? [y/N] ")
				if err != nil {
					return err
				}
				if !ok {
					return errors.New("cancelled; the request still waits")
				}
			}
			if err := opened.Respond(cmd.Context(), request.ID, agentsession.Digest(request), decision); err != nil {
				return agentError(err)
			}
			if format := resolvedOutputFormat(cmd, asJSON); format != "table" {
				return printStructuredData(cmd, format, map[string]any{"sessionId": session.ID, "requestId": request.ID, "answered": true})
			}
			_, err = fmt.Fprintln(cmd.OutOrStdout(), "Answered.")
			return err
		},
	}
	cmd.Flags().BoolVar(&decision.Approve, "approve", false, "allow it once")
	cmd.Flags().BoolVar(&decision.Deny, "deny", false, "refuse it")
	cmd.Flags().StringSliceVar(&decision.Options, "option", nil, "choose this answer by its id; repeat it when the request takes several")
	cmd.Flags().StringVar(&decision.Text, "text", "", "answer with text")
	cmd.Flags().StringVar(&decision.Reason, "reason", "", "why, for the agent and the timeline")
	cmd.Flags().BoolVar(&asJSON, "json", false, "output JSON")
	return cmd
}

// askDecision asks the person for the answer to request. An empty line answers nothing.
func askDecision(in *bufio.Reader, out io.Writer, request models.EndpointsActionItem, reason string) (agentsession.Decision, error) {
	question := "Type the id of an answer, or press Enter to leave it: "
	if request.AnswerType == agentwire.AnswerFreeText {
		question = "Type your answer, or press Enter to leave it: "
	}
	if _, err := fmt.Fprint(out, question); err != nil {
		return agentsession.Decision{}, err
	}
	line, err := in.ReadString('\n')
	if err != nil && !errors.Is(err, io.EOF) {
		return agentsession.Decision{}, err
	}
	line = strings.TrimSpace(line)
	switch {
	case line == "":
		return agentsession.Decision{}, errors.New("not answered; the request still waits")
	case request.AnswerType == agentwire.AnswerFreeText:
		return agentsession.Decision{Text: line, Reason: reason}, nil
	}
	options := []string{}
	for option := range strings.SplitSeq(line, ",") {
		options = append(options, strings.TrimSpace(option))
	}
	return agentsession.Decision{Options: options, Reason: reason}, nil
}

func newAgentAttachCmd() *cobra.Command {
	var takeOver bool
	cmd := &cobra.Command{
		Use:   "attach <session-id>",
		Short: "Show the terminal of a session, and take it over",
		Long: "Show the live terminal of a session on this terminal. You only watch until you take over. Press Ctrl-] and then:\n\n" +
			"  t        take over: your keys go to the session\n" +
			"  r        give the control back to the agent\n" +
			"  d        leave; this also gives the control back\n" +
			"  Ctrl-]   send Ctrl-] to the session\n\n" +
			"The terminal of a session can only draw text here. The CLI drops the sequences that could change the settings of your terminal, " +
			"set its title or clipboard, or make it type.\n\n" + agentSessionExitCodes,
		Example: "  nullify agent attach 01JFQ3Y0A1B2C3D4E5F6G7H8J9 --take-over",
		Args:    cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			if !chatTerminal() {
				return usageError("attach needs a terminal; use 'nullify agent follow' in a script")
			}
			ctx, stop := withStopSignals(cmd.Context())
			defer stop()
			session, noLive, err := openAgentSession(ctx, args[0])
			if err := cmp.Or(err, noLive); err != nil {
				return err
			}
			err = attachTerminal(ctx, session, takeOver)
			if errors.Is(err, context.Canceled) {
				return nil
			}
			return agentError(err)
		},
	}
	cmd.Flags().BoolVar(&takeOver, "take-over", false, "take over at once")
	return cmd
}

// attachTerminal shows the session on the terminal of the process, and restores that terminal when it ends.
func attachTerminal(ctx context.Context, session *agentsession.Session, takeOver bool) error {
	stdin := int(os.Stdin.Fd())
	before, err := term.MakeRaw(stdin)
	if err != nil {
		return fmt.Errorf("prepare the terminal: %w", err)
	}
	defer func() { _ = term.Restore(stdin, before) }()

	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	return session.Attach(ctx, agentsession.Terminal{
		Out: os.Stdout, Keys: readKeys(ctx, os.Stdin), Sizes: watchSize(ctx), Size: terminalSize(),
	}, takeOver)
}

func readKeys(ctx context.Context, r io.Reader) <-chan []byte {
	keys := make(chan []byte)
	go func() {
		defer close(keys)
		buf := make([]byte, 4096)
		for {
			n, err := r.Read(buf)
			if n > 0 {
				select {
				case keys <- slices.Clone(buf[:n]):
				case <-ctx.Done():
					return
				}
			}
			if err != nil {
				return
			}
		}
	}()
	return keys
}

func terminalSize() agentsession.Size {
	cols, rows, err := term.GetSize(int(os.Stdout.Fd()))
	if err != nil {
		return agentsession.Size{}
	}
	return agentsession.Size{Cols: cols, Rows: rows}
}

// watchSize sends the size of the terminal when it changes. It polls, because Windows has no signal for it.
func watchSize(ctx context.Context) <-chan agentsession.Size {
	sizes := make(chan agentsession.Size)
	go func() {
		last := terminalSize()
		ticker := time.NewTicker(attachSizePoll)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
			}
			size := terminalSize()
			if size == last {
				continue
			}
			select {
			case sizes <- size:
				last = size
			case <-ctx.Done():
				return
			}
		}
	}()
	return sizes
}
