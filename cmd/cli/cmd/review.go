package cmd

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"runtime"
	"strings"
	"time"

	"github.com/nullify-platform/cli/internal/chat"
	"github.com/nullify-platform/cli/internal/ci"
	"github.com/nullify-platform/cli/internal/localtools"
	"github.com/nullify-platform/cli/internal/permissions"
	"github.com/nullify-platform/cli/internal/review"
	"github.com/nullify-platform/cli/internal/terminal"
	"github.com/oklog/ulid/v2"
	"github.com/spf13/cobra"
)

type reviewOptions struct {
	base      string
	head      string
	staged    bool
	failOn    string
	paths     []string
	noContext bool
	format    string
}

var reviewFlags reviewOptions

var reviewCmd = &cobra.Command{
	Use:   "review",
	Short: "Security review of a local change before you push or merge it",
	Long: `Reviews the security of the change in this git repository: by default the working tree against the merge
base with the default branch, in CI the pull request. Nullify reads the change with read-only tools on this
computer; it does not change files or run commands. Secret values found on added lines are never sent.

Exit codes: 0 nothing blocks, 1 a finding blocks (severity at or above --fail-on, confidence MEDIUM or HIGH, or a
secret on an added line), 2 sign-in or access, 3 network, server or an incomplete review, 4 usage.`,
	Example: `  nullify review
  nullify review --staged
  nullify review --base origin/main --head HEAD --fail-on medium -o sarif > review.sarif`,
	Args: cobra.NoArgs,
	RunE: func(cmd *cobra.Command, _ []string) error {
		opts := reviewFlags
		format, err := reviewFormat(cmd.Flags().Changed("output"), outputFmt, terminal.IsInteractive(os.Stdout))
		if err != nil {
			return err
		}
		opts.format = format

		ctx, stop := withStopSignals(cmd.Context())
		defer stop()
		cwd, err := os.Getwd()
		if err != nil {
			return usageError("find the current folder: %w", err)
		}
		return runReview(ctx, cmd.OutOrStdout(), cmd.ErrOrStderr(), cwd, opts)
	},
}

func init() {
	fs := reviewCmd.Flags()
	fs.StringVar(&reviewFlags.base, "base", "", "Branch or commit to compare with (default: the CI base, or origin/HEAD)")
	fs.StringVar(&reviewFlags.head, "head", "", "Commit to review (default: the working tree, or the CI head)")
	fs.BoolVar(&reviewFlags.staged, "staged", false, "Review only staged changes")
	fs.StringVar(&reviewFlags.failOn, "fail-on", review.FailOnHigh, "Lowest severity that fails the review: critical, high, medium, low or none")
	fs.StringSliceVar(&reviewFlags.paths, "paths", nil, "Review only these paths or globs, relative to the repository root")
	fs.BoolVar(&reviewFlags.noContext, "no-context", false, "Do not read existing Nullify findings for the changed files")
	reviewCmd.SetFlagErrorFunc(func(_ *cobra.Command, err error) error { return usageError("%w", err) })
	rootCmd.AddCommand(reviewCmd)
}

// reviewFormat returns the output format: the -o value when it is set, otherwise text on a terminal and json elsewhere.
func reviewFormat(set bool, value string, tty bool) (string, error) {
	switch {
	case !set && tty:
		return review.FormatText, nil
	case !set:
		return review.FormatJSON, nil
	}
	for _, f := range review.Formats {
		if value == f {
			return f, nil
		}
	}
	return "", usageError("nullify review cannot write %q: use %s", value, strings.Join(review.Formats, ", "))
}

// reviewBackend is the Nullify connection of a review.
type reviewBackend struct {
	rest    *chat.REST
	general chat.General
	config  func(chatID string) chat.Config
}

// reviewConnect signs in and finds the chat to review in. It runs only when there is a change to review.
var reviewConnect = func(ctx context.Context) (reviewBackend, error) {
	setup, err := prepareChat(ctx)
	if err != nil {
		return reviewBackend{}, err
	}
	return reviewBackend{rest: setup.rest, general: setup.general, config: setup.sessionConfig}, nil
}

const reviewPrompt = "Terminal session in the Nullify CLI: nullify review, a security review of a local change, in CI or " +
	"before a push. Nobody can answer questions or approve actions in this session. Local tools are read-only: read, " +
	"glob, grep and diff on this computer; report with review_finding and end with review_finish."

func runReview(ctx context.Context, out, errOut io.Writer, dir string, opts reviewOptions) error {
	failOn, err := review.ParseFailOn(opts.failOn)
	if err != nil {
		return usageError("--fail-on: %w", err)
	}
	policy := review.Policy{FailOn: failOn}

	provider, err := ci.Detect(ci.Default())
	if err != nil {
		return usageError("find the CI provider: %w", err)
	}
	scope, err := review.Resolve(ctx, dir, review.ScopeOptions{Base: opts.base, Head: opts.head, Staged: opts.staged, Paths: opts.paths}, provider)
	switch {
	case errors.Is(err, review.ErrNoChanges):
		fmt.Fprintln(errOut, "No changes to review.")
		return renderReview(out, opts.format, review.Result{Repo: scope.Repo, Branch: scope.Branch, Base: scope.Base, Head: scope.HeadLabel(),
			MergeBase: scope.MergeBase, Summary: "No changes to review.", Finished: true}, policy)
	case errors.Is(err, review.ErrNotRepository), errors.Is(err, review.ErrUnknownRef), errors.Is(err, review.ErrNoBase),
		errors.Is(err, review.ErrNoMergeBase), errors.Is(err, review.ErrInvalidScope):
		return usageError("%w", err)
	case err != nil:
		return networkError("read the change: %w", err)
	}

	backend, err := reviewConnect(ctx)
	if err != nil {
		return reviewExitError(err)
	}
	if !backend.general.LocalTools {
		return networkError("nullify review needs local tools, which this Nullify server does not offer yet")
	}
	chatID := backend.general.ChatID
	if backend.general.NewChats {
		if chatID, err = backend.rest.NewChat(ctx); err != nil {
			return reviewExitError(err)
		}
	}

	var src review.ContextSource
	if !opts.noContext {
		src = review.NewAPIContextSource(backend.rest.HTTPClient, backend.rest.BaseURL, backend.rest.Query)
	}
	message, err := review.Build(ctx, scope, src, backend.general.ReviewMode)
	if err != nil {
		return networkError("build the review: %w", err)
	}
	if message.ContextErr != nil {
		fmt.Fprintf(errOut, "Nullify context is unavailable, so the review runs without existing findings: %s\n", chat.SafeLine(message.ContextErr.Error()))
	}

	collector := review.NewCollector(scope, message)
	files := reviewFileTools(ctx, scope.Dir)
	if files.offReason != "" {
		fmt.Fprintf(errOut, "File tools are off: %s. Nullify reviews the diff only.\n", files.offReason)
	}
	turn := reviewTurn(chatID, scope, message, collector, files, backend.general.ReviewMode, errOut)

	session, err := chat.Open(ctx, backend.config(chatID))
	if err != nil {
		return reviewExitError(err)
	}
	defer session.Close()

	fmt.Fprintf(errOut, "Reviewing %d changed files against %s...\n", len(scope.Files), shortRef(scope.MergeBase))
	turnResult, runErr := chat.RunTurn(ctx, session, backend.rest, turn)
	switch {
	case runErr != nil:
		return reviewExitError(runErr)
	case turnResult.Status != chat.StatusFinished:
		return networkError("the review did not finish (%s): %s", strings.ToLower(chat.SafeLine(turnResult.Status)), chat.SafeLine(turnResult.Reply))
	}

	result, err := collector.Result()
	if errors.Is(err, review.ErrReviewIncomplete) {
		if renderErr := review.Render(out, opts.format, result); renderErr != nil {
			return networkError("write the review: %w", renderErr)
		}
		return networkError("%w: Nullify replied without finishing the review, so its findings may be partial", err)
	}
	return renderReview(out, opts.format, result, policy)
}

func renderReview(out io.Writer, format string, result review.Result, policy review.Policy) error {
	if err := review.Render(out, format, result); err != nil {
		return usageError("write the review: %w", err)
	}
	if review.ExitCode(result, policy) != 0 {
		return withExitCode(ExitFindings, errors.New("the review found changes that block at --fail-on "+policy.FailOn))
	}
	return nil
}

// reviewExitError gives review errors the exit codes of nullify review. A reply that fails or stops is exit 3, not
// exit 1, because exit 1 means a finding blocks.
func reviewExitError(err error) error {
	coded := chatExitError(err)
	if ExitCodeForError(coded) == ExitFindings {
		return withExitCode(ExitNetworkError, err)
	}
	return coded
}

// reviewFileTools returns the read-only file tools for the repository at root, or why they are off. They need no
// folder trust and run under an API token, because they cannot change anything.
func reviewFileTools(ctx context.Context, root string) localSetup {
	home, err := os.UserHomeDir()
	if err != nil {
		return localSetup{offReason: "your home folder is unknown: " + chat.SafeLine(err.Error())}
	}
	status, err := permissions.CheckTrust(home, root)
	if err != nil {
		return localSetup{offReason: "could not read folder trust: " + chat.SafeLine(err.Error())}
	}
	if status.Refused != "" {
		return localSetup{offReason: chat.SafeLine(status.Refused)}
	}
	engine, err := permissions.Load(ctx, permissions.Options{Root: status.Root, Cwd: root, Home: home, GOOS: runtime.GOOS, Mode: permissions.ModePlan})
	if err != nil {
		return localSetup{offReason: "your permission settings could not be read: " + chat.SafeLine(err.Error())}
	}

	env := localtools.Env{Root: status.Root, Cwd: root, Home: home, OS: runtime.GOOS, Arch: runtime.GOARCH, ReadOnly: true}
	setup := localSetup{executor: localtools.NewExecutor(engine, env), engine: engine}
	for _, d := range localtools.Definitions(env) {
		setup.declarations = append(setup.declarations, chat.LocalToolDeclaration{Name: d.Name, Description: d.Description, InputSchema: d.InputSchema})
	}
	return setup
}

func reviewTurn(chatID string, scope review.Scope, message review.Message, collector *review.Collector, files localSetup,
	reviewMode bool, errOut io.Writer) chat.Turn {
	turn := chat.Turn{
		ChatID: chatID,
		Message: chat.Message{
			RequestID:         ulid.Make().String(),
			Text:              message.Text,
			ExtraSystemPrompt: reviewPrompt,
			LocalTools:        append(collector.Declarations(), files.declarations...),
		},
		Progress:   func(line string) { fmt.Fprintln(errOut, "  "+chat.SafeLine(line)) },
		Now:        time.Now,
		CancelWait: 5 * time.Second,
		ProbeAfter: chat.ProbeAfter,
		StallLimit: chat.StallLimit,
		TurnLimit:  chat.TurnLimit,
	}
	if scope.Repo != "" {
		turn.Message.LocalRepository = &chat.LocalRepository{Remote: scope.Repo, Branch: scope.Branch}
	}
	if reviewMode {
		turn.Message.Mode = chat.ModeReview
	}
	if files.executor != nil {
		files.executor.BeginTurn(turn.Message.RequestID)
	}
	turn.Handle = func(ctx context.Context, call chat.LocalToolCallFrame) chat.LocalToolOutcome {
		if collector.Handles(call.ToolName) {
			return collector.Handle(ctx, call)
		}
		r := files.executor.Handle(ctx, localtools.Call{ID: call.CallID, Name: call.ToolName, Input: call.Input}, nil, nil)
		return chat.LocalToolOutcome{Outcome: string(r.Outcome), Output: r.Output, Summary: r.Summary, Ran: r.Ran}
	}
	return turn
}

func shortRef(ref string) string {
	if len(ref) > 12 {
		return ref[:12]
	}
	return ref
}
