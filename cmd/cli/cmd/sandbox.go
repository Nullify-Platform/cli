package cmd

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"os/signal"
	"strings"
	"sync"
	"text/tabwriter"
	"time"

	"github.com/nullify-platform/cli/internal/lib"
	"github.com/nullify-platform/cli/internal/output"
	"github.com/nullify-platform/cli/internal/sandboxcli"
	"github.com/nullify-platform/cli/internal/termsafe"
	"github.com/spf13/cobra"
	"gopkg.in/yaml.v3"
)

func newSandboxCmd() *cobra.Command {
	root := &cobra.Command{
		Use:   "sandbox",
		Short: "Run and manage Nullify Cloud Agent Sandboxes",
		Long:  "Create, tail, steer, approve, diff, and publish pull requests from cloud-hosted microVM or Kubernetes agent sandboxes.",
	}

	getSandboxClient := func(ctx context.Context) (*sandboxcli.Client, *commandAuthContext, error) {
		authCtx, err := resolveCommandAuth(ctx)
		if err != nil {
			return nil, nil, err
		}
		return sandboxcli.NewClient(authCtx.Client(), authCtx.QueryParams), authCtx, nil
	}

	// create
	var (
		createTemplate   string
		createMode       string
		createAgent      string
		createModel      string
		createRepo       string
		createRepoID     string
		createBranch     string
		createRuntime    string
		createBudgetUSD  float64
		createTTLSeconds int64
		createPrompt     string
		createJSON       bool
	)
	createCmd := &cobra.Command{
		Use:   "create",
		Short: "Launch a new cloud agent sandbox",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			mode := createMode
			prompt := createPrompt
			var budgetCents int64
			if createBudgetUSD > 0 {
				budgetCents = int64(math.Round(createBudgetUSD * 100))
			}

			if strings.TrimSpace(createTemplate) != "" {
				tmpl, ok := sandboxcli.LookupTemplate(createTemplate)
				if !ok {
					return usageError("unknown --template %q: choose %s", createTemplate, strings.Join(sandboxcli.TemplateNames(), ", "))
				}
				if !cmd.Flags().Changed("mode") {
					mode = tmpl.Mode
				}
				if !cmd.Flags().Changed("budget-usd") && budgetCents == 0 {
					budgetCents = tmpl.DefaultBudgetCents
				}
				builtPrompt, err := tmpl.BuildPrompt(prompt)
				if err != nil {
					return usageError("%s", err.Error())
				}
				prompt = builtPrompt
			}

			if mode != sandboxcli.ModeCoding && mode != sandboxcli.ModeSecurity {
				return usageError("--mode must be coding or security")
			}
			if strings.TrimSpace(prompt) == "" {
				return usageError("--prompt is required")
			}
			if createAgent != "" {
				switch createAgent {
				case "nullify", "claude-code", "codex", "cursor-agent", "antigravity":
				default:
					return usageError("invalid --agent %q: choose nullify, claude-code, codex, cursor-agent, or antigravity", createAgent)
				}
			}
			if createRuntime != "" {
				switch createRuntime {
				case "k8s_pod", "microvm", "kubejob", "firecracker", "ecs_task", "local":
				default:
					return usageError("invalid --runtime %q: choose k8s_pod, microvm, kubejob, firecracker, ecs_task, or local", createRuntime)
				}
			}

			repo := strings.TrimSpace(createRepo)
			if repo == "" && strings.TrimSpace(createRepoID) == "" && !cmd.Flags().Changed("repo") {
				repo = lib.DetectRepoFullNameFromGit()
			}
			branch := strings.TrimSpace(createBranch)
			if branch == "" && !cmd.Flags().Changed("branch") {
				branch = detectCurrentGitBranch(cmd.Context())
			}

			sc, _, err := getSandboxClient(cmd.Context())
			if err != nil {
				return err
			}

			sb, err := sc.Create(cmd.Context(), sandboxcli.CreateRequest{
				Mode:             mode,
				AgentBackend:     createAgent,
				Model:            createModel,
				RepositoryID:     createRepoID,
				RepoName:         repo,
				Branch:           branch,
				Prompt:           prompt,
				RuntimeKind:      createRuntime,
				BudgetLimitCents: budgetCents,
				TTLSeconds:       createTTLSeconds,
			})
			if err != nil {
				return mapSandboxError(err)
			}
			if format := resolvedOutputFormat(cmd, createJSON); format != "table" {
				return printStructuredData(cmd, format, sb)
			}
			fmt.Fprintf(cmd.OutOrStdout(), "Created sandbox %s (mode=%s, agent=%s, status=%s)\n",
				sb.EffectiveID(), sb.Mode, sb.AgentBackend, sb.Status)
			return nil
		},
	}
	createCmd.Flags().StringVar(&createTemplate, "template", "", "sandbox preset template ("+strings.Join(sandboxcli.TemplateNames(), ", ")+")")
	createCmd.Flags().StringVar(&createMode, "mode", sandboxcli.ModeCoding, "sandbox mode (coding or security)")
	createCmd.Flags().StringVar(&createAgent, "agent", "nullify", "agent backend (nullify, claude-code, codex, cursor-agent, antigravity)")
	createCmd.Flags().StringVar(&createModel, "model", "", "LLM model override")
	createCmd.Flags().StringVar(&createRepo, "repo", "", "repository name (owner/repo; auto-detected from git origin when omitted)")
	createCmd.Flags().StringVar(&createRepoID, "repository-id", "", "Nullify repository ID")
	createCmd.Flags().StringVar(&createBranch, "branch", "", "git branch to check out (auto-detected from git HEAD when omitted)")
	createCmd.Flags().StringVar(&createRuntime, "runtime", "", "sandbox runtime (k8s_pod, microvm, kubejob, firecracker, ecs_task, local)")
	createCmd.Flags().Float64Var(&createBudgetUSD, "budget-usd", 0, "maximum AI spend in USD")
	createCmd.Flags().Int64Var(&createTTLSeconds, "ttl", 0, "sandbox time-to-live in seconds")
	createCmd.Flags().StringVar(&createPrompt, "prompt", "", "initial task prompt for the sandbox agent")
	createCmd.Flags().BoolVar(&createJSON, "json", false, "output JSON")

	// templates
	var templatesJSON bool
	templatesCmd := &cobra.Command{
		Use:   "templates",
		Short: "List built-in cloud agent sandbox templates",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			templates := sandboxcli.Templates()
			if format := resolvedOutputFormat(cmd, templatesJSON); format != "table" {
				return printStructuredData(cmd, format, templates)
			}
			tw := tabwriter.NewWriter(cmd.OutOrStdout(), 0, 0, 2, ' ', 0)
			fmt.Fprintln(tw, "NAME\tMODE\tDEFAULT BUDGET\tDESCRIPTION")
			for _, tmpl := range templates {
				fmt.Fprintf(tw, "%s\t%s\t$%.2f\t%s\n",
					tmpl.Name, tmpl.Mode, float64(tmpl.DefaultBudgetCents)/100.0, tmpl.Description)
			}
			return tw.Flush()
		},
	}
	templatesCmd.Flags().BoolVar(&templatesJSON, "json", false, "output JSON")

	// list
	var (
		listStatus string
		listMode   string
		listMine   bool
		listRepoID string
		listLimit  int
		listOffset int
		listJSON   bool
	)
	listCmd := &cobra.Command{
		Use:   "list",
		Short: "List cloud agent sandboxes",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			sc, _, err := getSandboxClient(cmd.Context())
			if err != nil {
				return err
			}
			params := sandboxcli.ListParams{
				Status:       listStatus,
				Mode:         listMode,
				RepositoryID: listRepoID,
				Limit:        listLimit,
				Offset:       listOffset,
			}
			if listMine {
				params.UserID = "me"
			}
			resp, err := sc.List(cmd.Context(), params)
			if err != nil {
				return mapSandboxError(err)
			}
			items := resp.All()
			if items == nil {
				items = []sandboxcli.Sandbox{}
			}
			if format := resolvedOutputFormat(cmd, listJSON); format != "table" {
				return printStructuredData(cmd, format, items)
			}
			if len(items) == 0 {
				fmt.Fprintln(cmd.OutOrStdout(), "No sandboxes found.")
				return nil
			}
			tw := tabwriter.NewWriter(cmd.OutOrStdout(), 0, 0, 2, ' ', 0)
			fmt.Fprintln(tw, "ID\tMODE\tAGENT\tSTATUS\tREPO\tBRANCH")
			for _, sb := range items {
				fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%s\t%s\n",
					sb.EffectiveID(), sb.Mode, sb.AgentBackend, sb.Status, sb.RepoName, sb.Branch)
			}
			return tw.Flush()
		},
	}
	listCmd.Flags().StringVar(&listStatus, "status", "", "filter by status")
	listCmd.Flags().StringVar(&listMode, "mode", "", "filter by mode (coding or security)")
	listCmd.Flags().BoolVar(&listMine, "mine", false, "only show sandboxes created by the authenticated user")
	listCmd.Flags().StringVar(&listRepoID, "repository-id", "", "filter by repository ID")
	listCmd.Flags().IntVar(&listLimit, "limit", 50, "maximum number of results")
	listCmd.Flags().IntVar(&listOffset, "offset", 0, "pagination offset")
	listCmd.Flags().BoolVar(&listJSON, "json", false, "output JSON")

	// get
	var getJSON bool
	getCmd := &cobra.Command{
		Use:   "get <id>",
		Short: "Show details for a cloud agent sandbox",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			sc, _, err := getSandboxClient(cmd.Context())
			if err != nil {
				return err
			}
			sb, err := sc.Get(cmd.Context(), args[0])
			if err != nil {
				return mapSandboxError(err)
			}
			if format := resolvedOutputFormat(cmd, getJSON); format != "table" {
				return printStructuredData(cmd, format, sb)
			}
			tw := tabwriter.NewWriter(cmd.OutOrStdout(), 0, 0, 2, ' ', 0)
			fmt.Fprintf(tw, "ID:\t%s\n", sb.EffectiveID())
			fmt.Fprintf(tw, "Mode:\t%s\n", sb.Mode)
			fmt.Fprintf(tw, "Agent:\t%s\n", sb.AgentBackend)
			fmt.Fprintf(tw, "Status:\t%s\n", sb.Status)
			if sb.Model != "" {
				fmt.Fprintf(tw, "Model:\t%s\n", sb.Model)
			}
			if sb.RepoName != "" {
				fmt.Fprintf(tw, "Repo:\t%s\n", sb.RepoName)
			}
			if sb.Branch != "" {
				fmt.Fprintf(tw, "Branch:\t%s\n", sb.Branch)
			}
			if sb.RuntimeKind != "" {
				fmt.Fprintf(tw, "Runtime:\t%s\n", sb.RuntimeKind)
			}
			if sb.PRURL != "" {
				fmt.Fprintf(tw, "PR URL:\t%s\n", sb.PRURL)
			}
			if sb.DiffSummary != "" {
				fmt.Fprintf(tw, "Diff Summary:\t%s\n", sb.DiffSummary)
			}
			if sb.StatusReason != "" {
				fmt.Fprintf(tw, "Status Reason:\t%s\n", sb.StatusReason)
			}
			if app := sb.ActivePendingApproval(); app != nil {
				fmt.Fprintf(tw, "Pending Approval:\t%s (%s)\n", app.ID, app.EffectiveSummary())
			}
			if sb.Error != "" {
				fmt.Fprintf(tw, "Error:\t%s\n", sb.Error)
			}
			return tw.Flush()
		},
	}
	getCmd.Flags().BoolVar(&getJSON, "json", false, "output JSON")

	// logs
	var (
		logsFollow   bool
		logsSinceSeq uint64
		logsLimit    int
		logsJSON     bool
	)
	logsCmd := &cobra.Command{
		Use:   "logs <id>",
		Short: "Fetch or follow events from a cloud agent sandbox",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			sc, _, err := getSandboxClient(cmd.Context())
			if err != nil {
				return err
			}
			ctx, cancel := signal.NotifyContext(cmd.Context(), os.Interrupt)
			defer cancel()

			format := resolvedOutputFormat(cmd, logsJSON)
			printEvent := func(ev sandboxcli.Event) error {
				if format == "json" {
					line, mErr := json.Marshal(ev)
					if mErr != nil {
						return mErr
					}
					fmt.Fprintln(cmd.OutOrStdout(), string(line))
					return nil
				}
				if format == "yaml" {
					fmt.Fprintln(cmd.OutOrStdout(), "---")
					return printStructuredData(cmd, "yaml", ev)
				}
				formatSandboxEvent(cmd.OutOrStdout(), ev)
				return nil
			}

			if logsFollow {
				return mapSandboxError(sc.Follow(ctx, args[0], logsSinceSeq, sandboxcli.FollowOptions{
					Limit:          logsLimit,
					StopOnTerminal: true,
					OnError: func(err error, retryIn time.Duration) {
						fmt.Fprintf(cmd.ErrOrStderr(), "event stream error (%v), retrying in %s...\n", err, retryIn)
					},
				}, printEvent))
			}

			resp, err := sc.Events(ctx, args[0], logsSinceSeq, logsLimit)
			if err != nil {
				return mapSandboxError(err)
			}
			for _, ev := range resp.Events {
				if err := printEvent(ev); err != nil {
					return err
				}
			}
			return nil
		},
	}
	logsCmd.Flags().BoolVarP(&logsFollow, "follow", "f", false, "follow new events until sandbox completes")
	logsCmd.Flags().Uint64Var(&logsSinceSeq, "since-seq", 0, "start after sequence number")
	logsCmd.Flags().IntVar(&logsLimit, "limit", 200, "maximum events per page")
	logsCmd.Flags().BoolVar(&logsJSON, "json", false, "output NDJSON events")

	// attach
	var attachSinceSeq uint64
	attachCmd := &cobra.Command{
		Use:   "attach <id>",
		Short: "Attach interactively to a running cloud sandbox for streaming, steering, and approvals",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			sc, _, err := getSandboxClient(cmd.Context())
			if err != nil {
				return err
			}
			ctx, cancel := signal.NotifyContext(cmd.Context(), os.Interrupt)
			defer cancel()

			sessionID := args[0]
			var ioMu sync.Mutex
			out := &syncWriter{mu: &ioMu, w: cmd.OutOrStdout()}
			errOut := &syncWriter{mu: &ioMu, w: cmd.ErrOrStderr()}
			fmt.Fprintf(errOut, "Attached to sandbox %s. Commands: /steer <msg>, /approve <id> [reason], /deny <id> [reason], /pause, /resume, /stop, /diff, /quit\n", sessionID)

			go func() {
				scanner := bufio.NewScanner(cmd.InOrStdin())
				for scanner.Scan() {
					if ctx.Err() != nil {
						return
					}
					line := strings.TrimSpace(scanner.Text())
					if line == "" {
						continue
					}
					switch {
					case line == "/quit" || line == "/detach":
						cancel()
						return
					case strings.HasPrefix(line, "/steer "):
						msg := strings.TrimSpace(strings.TrimPrefix(line, "/steer "))
						if err := sc.SendMessage(ctx, sessionID, sandboxcli.MessageRequest{Content: msg, Steer: true}); err != nil {
							fmt.Fprintf(errOut, "steer error: %v\n", err)
						}
					case strings.HasPrefix(line, "/approve "):
						rest := strings.TrimSpace(strings.TrimPrefix(line, "/approve "))
						appID, reason, _ := strings.Cut(rest, " ")
						if err := sc.RespondApproval(ctx, sessionID, appID, sandboxcli.ApprovalRequest{Decision: sandboxcli.DecisionApproved, Reason: strings.TrimSpace(reason)}); err != nil {
							fmt.Fprintf(errOut, "approve error: %v\n", err)
						}
					case strings.HasPrefix(line, "/deny "):
						rest := strings.TrimSpace(strings.TrimPrefix(line, "/deny "))
						appID, reason, _ := strings.Cut(rest, " ")
						if err := sc.RespondApproval(ctx, sessionID, appID, sandboxcli.ApprovalRequest{Decision: sandboxcli.DecisionDenied, Reason: strings.TrimSpace(reason)}); err != nil {
							fmt.Fprintf(errOut, "deny error: %v\n", err)
						}
					case line == "/pause":
						if err := sc.Control(ctx, sessionID, sandboxcli.ControlRequest{Action: sandboxcli.ActionPause}); err != nil {
							fmt.Fprintf(errOut, "pause error: %v\n", err)
						}
					case line == "/resume":
						if err := sc.Control(ctx, sessionID, sandboxcli.ControlRequest{Action: sandboxcli.ActionResume}); err != nil {
							fmt.Fprintf(errOut, "resume error: %v\n", err)
						}
					case line == "/stop":
						if err := sc.Control(ctx, sessionID, sandboxcli.ControlRequest{Action: sandboxcli.ActionStop}); err != nil {
							fmt.Fprintf(errOut, "stop error: %v\n", err)
						}
					case line == "/diff":
						diff, err := sc.Diff(ctx, sessionID)
						if err != nil {
							fmt.Fprintf(errOut, "diff error: %v\n", err)
						} else {
							fmt.Fprintln(out, diff.Text())
						}
					default:
						if err := sc.SendMessage(ctx, sessionID, sandboxcli.MessageRequest{Content: line}); err != nil {
							fmt.Fprintf(errOut, "send error: %v\n", err)
						}
					}
				}
			}()

			err = sc.Follow(ctx, sessionID, attachSinceSeq, sandboxcli.FollowOptions{
				StopOnTerminal: true,
				OnError: func(err error, retryIn time.Duration) {
					fmt.Fprintf(errOut, "stream error (%v), retrying in %s...\n", err, retryIn)
				},
			}, func(ev sandboxcli.Event) error {
				formatSandboxEvent(out, ev)
				return nil
			})
			if errors.Is(err, context.Canceled) {
				return nil
			}
			return mapSandboxError(err)
		},
	}
	attachCmd.Flags().Uint64Var(&attachSinceSeq, "since-seq", 0, "start after sequence number")

	// steer
	steerCmd := &cobra.Command{
		Use:   "steer <id> <message>",
		Short: "Send a steering instruction to a running sandbox",
		Args:  cobra.ExactArgs(2),
		RunE: func(cmd *cobra.Command, args []string) error {
			sc, _, err := getSandboxClient(cmd.Context())
			if err != nil {
				return err
			}
			if err := sc.SendMessage(cmd.Context(), args[0], sandboxcli.MessageRequest{
				Content: args[1],
				Steer:   true,
			}); err != nil {
				return mapSandboxError(err)
			}
			fmt.Fprintf(cmd.OutOrStdout(), "Steered sandbox %s.\n", args[0])
			return nil
		},
	}

	// diff
	var diffJSON bool
	diffCmd := &cobra.Command{
		Use:   "diff <id>",
		Short: "Show the git diff produced by a cloud sandbox",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			sc, _, err := getSandboxClient(cmd.Context())
			if err != nil {
				return err
			}
			diff, err := sc.Diff(cmd.Context(), args[0])
			if err != nil {
				return mapSandboxError(err)
			}
			if format := resolvedOutputFormat(cmd, diffJSON); format != "table" {
				return printStructuredData(cmd, format, diff)
			}
			fmt.Fprint(cmd.OutOrStdout(), diff.Text())
			return nil
		},
	}
	diffCmd.Flags().BoolVar(&diffJSON, "json", false, "output JSON")

	// pr
	var (
		prTitle string
		prBody  string
		prBase  string
		prDraft bool
		prJSON  bool
	)
	prCmd := &cobra.Command{
		Use:   "pr <id>",
		Short: "Publish the sandbox's changes as a pull request",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			if strings.TrimSpace(prTitle) == "" {
				return usageError("--title is required")
			}
			sc, _, err := getSandboxClient(cmd.Context())
			if err != nil {
				return err
			}
			resp, err := sc.PublishPR(cmd.Context(), args[0], sandboxcli.PublishPRRequest{
				Title:      prTitle,
				Body:       prBody,
				Draft:      prDraft,
				BaseBranch: prBase,
			})
			if err != nil {
				return mapSandboxError(err)
			}
			if format := resolvedOutputFormat(cmd, prJSON); format != "table" {
				return printStructuredData(cmd, format, resp)
			}
			if num := resp.EffectiveNumber(); num > 0 {
				fmt.Fprintf(cmd.OutOrStdout(), "Published PR #%d: %s\n", num, resp.EffectiveURL())
			} else {
				fmt.Fprintf(cmd.OutOrStdout(), "Published PR: %s\n", resp.EffectiveURL())
			}
			return nil
		},
	}
	prCmd.Flags().StringVar(&prTitle, "title", "", "pull request title")
	prCmd.Flags().StringVar(&prBody, "body", "", "pull request description")
	prCmd.Flags().StringVar(&prBase, "base", "", "target base branch")
	prCmd.Flags().BoolVar(&prDraft, "draft", false, "create as a draft pull request")
	prCmd.Flags().BoolVar(&prJSON, "json", false, "output JSON")

	// approve & deny
	var approveReason string
	approveCmd := &cobra.Command{
		Use:   "approve <id> <approval-id>",
		Short: "Approve a pending sandbox action",
		Args:  cobra.ExactArgs(2),
		RunE: func(cmd *cobra.Command, args []string) error {
			sc, _, err := getSandboxClient(cmd.Context())
			if err != nil {
				return err
			}
			if err := sc.RespondApproval(cmd.Context(), args[0], args[1], sandboxcli.ApprovalRequest{
				Decision: sandboxcli.DecisionApproved,
				Reason:   approveReason,
			}); err != nil {
				return mapSandboxError(err)
			}
			fmt.Fprintf(cmd.OutOrStdout(), "Approved %s on sandbox %s.\n", args[1], args[0])
			return nil
		},
	}
	approveCmd.Flags().StringVar(&approveReason, "reason", "", "optional approval note")

	var denyReason string
	denyCmd := &cobra.Command{
		Use:   "deny <id> <approval-id>",
		Short: "Deny a pending sandbox action",
		Args:  cobra.ExactArgs(2),
		RunE: func(cmd *cobra.Command, args []string) error {
			sc, _, err := getSandboxClient(cmd.Context())
			if err != nil {
				return err
			}
			if err := sc.RespondApproval(cmd.Context(), args[0], args[1], sandboxcli.ApprovalRequest{
				Decision: sandboxcli.DecisionDenied,
				Reason:   denyReason,
			}); err != nil {
				return mapSandboxError(err)
			}
			fmt.Fprintf(cmd.OutOrStdout(), "Denied %s on sandbox %s.\n", args[1], args[0])
			return nil
		},
	}
	denyCmd.Flags().StringVar(&denyReason, "reason", "", "optional denial reason")

	// pause, resume, stop
	var pauseReason string
	pauseCmd := &cobra.Command{
		Use:   "pause <id>",
		Short: "Pause a running cloud sandbox",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			sc, _, err := getSandboxClient(cmd.Context())
			if err != nil {
				return err
			}
			if err := sc.Control(cmd.Context(), args[0], sandboxcli.ControlRequest{Action: sandboxcli.ActionPause, Reason: pauseReason}); err != nil {
				return mapSandboxError(err)
			}
			fmt.Fprintf(cmd.OutOrStdout(), "Paused sandbox %s.\n", args[0])
			return nil
		},
	}
	pauseCmd.Flags().StringVar(&pauseReason, "reason", "", "optional reason")

	var resumeReason string
	resumeCmd := &cobra.Command{
		Use:   "resume <id>",
		Short: "Resume a paused cloud sandbox",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			sc, _, err := getSandboxClient(cmd.Context())
			if err != nil {
				return err
			}
			if err := sc.Control(cmd.Context(), args[0], sandboxcli.ControlRequest{Action: sandboxcli.ActionResume, Reason: resumeReason}); err != nil {
				return mapSandboxError(err)
			}
			fmt.Fprintf(cmd.OutOrStdout(), "Resumed sandbox %s.\n", args[0])
			return nil
		},
	}
	resumeCmd.Flags().StringVar(&resumeReason, "reason", "", "optional reason")

	var stopReason string
	var stopKill bool
	stopCmd := &cobra.Command{
		Use:   "stop <id>",
		Short: "Stop or kill a running cloud sandbox",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			sc, _, err := getSandboxClient(cmd.Context())
			if err != nil {
				return err
			}
			action := sandboxcli.ActionStop
			if stopKill {
				action = sandboxcli.ActionKill
			}
			if err := sc.Control(cmd.Context(), args[0], sandboxcli.ControlRequest{Action: action, Reason: stopReason}); err != nil {
				return mapSandboxError(err)
			}
			fmt.Fprintf(cmd.OutOrStdout(), "Sent %s to sandbox %s.\n", action, args[0])
			return nil
		},
	}
	stopCmd.Flags().StringVar(&stopReason, "reason", "", "optional reason")
	stopCmd.Flags().BoolVar(&stopKill, "kill", false, "force kill the sandbox immediately")

	root.AddCommand(createCmd, templatesCmd, listCmd, getCmd, logsCmd, attachCmd, steerCmd, diffCmd, prCmd, approveCmd, denyCmd, pauseCmd, resumeCmd, stopCmd)
	return root
}

func detectCurrentGitBranch(ctx context.Context) string {
	out, err := exec.CommandContext(ctx, "git", "rev-parse", "--abbrev-ref", "HEAD").Output()
	if err != nil {
		return ""
	}
	branch := strings.TrimSpace(string(out))
	if branch == "" || branch == "HEAD" {
		return ""
	}
	return branch
}

type syncWriter struct {
	mu *sync.Mutex
	w  io.Writer
}

func (w *syncWriter) Write(p []byte) (int, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.w.Write(p)
}

func formatSandboxEvent(w io.Writer, ev sandboxcli.Event) {
	evType := termsafe.Plain(ev.EffectiveType())
	text := termsafe.Sanitize(ev.Text())
	if ev.ApprovalID != "" {
		fmt.Fprintf(w, "[#%d] [approval:%s] %s\n", ev.Seq, termsafe.Plain(ev.ApprovalID), text)
		return
	}
	if evType != "" {
		fmt.Fprintf(w, "[#%d] [%s] %s\n", ev.Seq, evType, text)
		return
	}
	fmt.Fprintf(w, "[#%d] %s\n", ev.Seq, text)
}

func writeIndentedJSON(cmd *cobra.Command, v any) error {
	enc := json.NewEncoder(cmd.OutOrStdout())
	enc.SetIndent("", "  ")
	return enc.Encode(v)
}

func resolvedOutputFormat(cmd *cobra.Command, jsonAlias bool) string {
	if jsonAlias {
		return "json"
	}
	return output.Format(cmd)
}

func printStructuredData(cmd *cobra.Command, format string, v any) error {
	if format == "yaml" {
		raw, err := json.Marshal(v)
		if err != nil {
			return err
		}
		var doc any
		if err := json.Unmarshal(raw, &doc); err != nil {
			return err
		}
		out, err := yaml.Marshal(doc)
		if err != nil {
			return err
		}
		_, err = cmd.OutOrStdout().Write(out)
		return err
	}
	return writeIndentedJSON(cmd, v)
}

func mapSandboxError(err error) error {
	if err == nil {
		return nil
	}
	var apiErr *sandboxcli.APIError
	if errors.As(err, &apiErr) {
		switch {
		case apiErr.StatusCode == http.StatusUnauthorized || apiErr.StatusCode == http.StatusForbidden:
			return withExitCode(ExitAuthError, err)
		case apiErr.StatusCode >= 500:
			return withExitCode(ExitNetworkError, err)
		case apiErr.StatusCode == http.StatusBadRequest || apiErr.StatusCode == http.StatusUnprocessableEntity:
			return withExitCode(ExitUsageError, err)
		default:
			return err
		}
	}
	var netErr net.Error
	var urlErr *url.Error
	if errors.As(err, &netErr) || errors.As(err, &urlErr) {
		return withExitCode(ExitNetworkError, err)
	}
	if errors.Is(err, sandboxcli.ErrUnauthorized) {
		return withExitCode(ExitAuthError, err)
	}
	if errors.Is(err, sandboxcli.ErrInvalidRequest) {
		return withExitCode(ExitUsageError, err)
	}
	return err
}
