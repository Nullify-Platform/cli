package cmd

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"

	"github.com/nullify-platform/cli/internal/chat"
	"github.com/nullify-platform/cli/internal/client"
	"github.com/nullify-platform/cli/internal/instance"
	"github.com/nullify-platform/cli/internal/logger"
	"github.com/nullify-platform/cli/internal/pkgpolicy"
	"github.com/spf13/cobra"
	"mvdan.cc/sh/v3/syntax"
)

// hookClaudeCode selects the Claude Code PreToolUse hook contract for 'nullify packages check --hook'.
const hookClaudeCode = "claude-code"

// hookBlockExit is the exit code that makes Claude Code block a tool call and show stderr to the model.
const hookBlockExit = 2

// maxHookInputBytes bounds the hook JSON read from stdin.
const maxHookInputBytes = 8 << 20

var packagesFlags struct {
	manifest string
	hook     string
}

var packagesCmd = &cobra.Command{
	Use:   "packages",
	Short: "Check packages against your organisation's package policy",
	Long: `Checks packages against your organisation's package firewall policy before you install them. Packages
without a version get the version that the package manager would install, from the public registry.`,
}

var packagesCheckCmd = &cobra.Command{
	Use:   "check [<ecosystem>:<name>[@version]...] [-- <install command>]",
	Short: "Check packages, an install command or a manifest change against your package policy",
	Long: `Checks packages against your organisation's package policy: packages given as <ecosystem>:<name>[@version],
the packages of an install command after --, or the dependencies that a manifest adds or changes compared with the
last commit (--manifest). Ecosystems: npm, pypi, conda and pytorch are covered by the policy; go, cargo and gem are
shown as not covered.

With --hook claude-code it reads a Claude Code PreToolUse hook call on stdin and answers in the Claude Code hook
contract: exit 2 with the reason on stderr blocks the call, and a package that could not be checked asks the user.

Exit codes: 0 allowed, 1 a package is blocked, 3 a package could not be checked, 4 usage.`,
	Example: `  nullify packages check npm:lodash@4.17.21 pypi:requests
  nullify packages check -- npm install left-pad
  nullify packages check --manifest package.json -o json
  nullify packages check --hook claude-code < hook-input.json`,
	RunE: func(cmd *cobra.Command, args []string) error {
		ctx, stop := withStopSignals(cmd.Context())
		defer stop()
		if packagesFlags.hook != "" {
			return runPackagesHook(ctx, cmd, packagesFlags.hook)
		}

		jsonOut := cmd.Flags().Changed("output") && outputFmt == "json"
		if cmd.Flags().Changed("output") && !jsonOut && outputFmt != "text" && outputFmt != "table" {
			return usageError("nullify packages check writes text or json, not %q", outputFmt)
		}
		rep, err := packagesReport(ctx, cmd, args)
		if err != nil {
			return err
		}
		if err := writePackagesReport(cmd.OutOrStdout(), rep, jsonOut); err != nil {
			return err
		}
		return packagesExit(rep)
	},
}

func init() {
	fs := packagesCheckCmd.Flags()
	fs.StringVar(&packagesFlags.manifest, "manifest", "", "Check the dependencies that this manifest adds or changes since the last commit")
	fs.StringVar(&packagesFlags.hook, "hook", "", "Read a hook call on stdin and answer in its contract: claude-code")
	packagesCheckCmd.SetFlagErrorFunc(func(_ *cobra.Command, err error) error { return usageError("%w", err) })
	packagesCmd.AddCommand(packagesCheckCmd)
	rootCmd.AddCommand(packagesCmd)
}

// packagesReport checks the packages named by args, the install command after --, or the --manifest change.
func packagesReport(ctx context.Context, cmd *cobra.Command, args []string) (pkgpolicy.Report, error) {
	dash := cmd.ArgsLenAtDash()
	switch {
	case packagesFlags.manifest != "" && len(args) > 0:
		return pkgpolicy.Report{}, usageError("give packages, an install command or --manifest, not more than one")
	case packagesFlags.manifest == "" && len(args) == 0:
		return pkgpolicy.Report{}, usageError("give packages (npm:lodash@4.17.21), an install command after --, or --manifest")
	}

	checker := newPackageChecker(ctx, cmd.ErrOrStderr())
	switch {
	case packagesFlags.manifest != "":
		before, after, err := manifestVersions(ctx, packagesFlags.manifest)
		if err != nil {
			return pkgpolicy.Report{}, usageError("%w", err)
		}
		rep, _ := checker.CheckManifest(ctx, packagesFlags.manifest, before, after)
		return rep, nil
	case dash >= 0:
		if dash > 0 {
			return pkgpolicy.Report{}, usageError("give packages or an install command after --, not both")
		}
		command, err := shellJoin(args)
		if err != nil {
			return pkgpolicy.Report{}, usageError("%w", err)
		}
		rep, ok := checker.CheckCommand(ctx, command)
		if !ok {
			return pkgpolicy.Report{}, usageError("%w: %s", pkgpolicy.ErrNotInstall, command)
		}
		return rep, nil
	}
	rep, err := checker.CheckSpecs(ctx, args)
	if err != nil {
		return pkgpolicy.Report{}, usageError("%w", err)
	}
	return rep, nil
}

// shellJoin quotes each argument for the shell, so that "django>=4,<5" stays one word and not redirections.
func shellJoin(args []string) (string, error) {
	quoted := make([]string, len(args))
	for i, a := range args {
		q, err := syntax.Quote(a, syntax.LangBash)
		if err != nil {
			return "", err
		}
		quoted[i] = q
	}
	return strings.Join(quoted, " "), nil
}

// newPackageChecker returns a checker that reads the policy of the signed-in organisation. When sign-in fails, it
// says so on errOut, and every covered package is "could not check".
func newPackageChecker(ctx context.Context, errOut io.Writer) *pkgpolicy.Checker {
	authCtx, err := resolveCommandAuth(ctx)
	if err != nil {
		fmt.Fprintf(errOut, "Packages cannot be checked against your policy: %s\n", chat.SafeLine(err.Error()))
		return pkgpolicy.NewChecker(pkgpolicy.Config{UserAgent: "Nullify-CLI/" + logger.Version})
	}
	getToken, refreshToken := mcpTokenProviders(authCtx.AuthHost)
	httpClient, err := client.NewRefreshingHTTPClientWithContext(ctx, authCtx.DataHost, getToken, refreshToken)
	if err != nil {
		fmt.Fprintf(errOut, "Packages cannot be checked against your policy: %s\n", chat.SafeLine(err.Error()))
		return pkgpolicy.NewChecker(pkgpolicy.Config{UserAgent: "Nullify-CLI/" + logger.Version})
	}
	ua := "Nullify-CLI/" + logger.Version
	return pkgpolicy.NewChecker(pkgpolicy.Config{UserAgent: ua, Explainer: pkgpolicy.HTTPExplainer{Client: httpClient,
		BaseURL: instance.BaseURL(authCtx.DataHost), Query: authCtx.QueryParams, UserAgent: ua}})
}

// manifestVersions returns the manifest at the last commit (nil when it is new) and on disk.
func manifestVersions(ctx context.Context, path string) (before, after []byte, err error) {
	if !pkgpolicy.IsManifest(path) {
		return nil, nil, fmt.Errorf("%s is not a manifest that the check reads (package.json, requirements*.txt, "+
			"pyproject.toml, Pipfile, environment.yml, go.mod, Cargo.toml, Gemfile)", path)
	}
	after, err = os.ReadFile(path)
	if err != nil {
		return nil, nil, err
	}
	abs, err := filepath.Abs(path)
	if err != nil {
		return nil, nil, err
	}
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	out, err := exec.CommandContext(ctx, "git", "-C", filepath.Dir(abs), "show", "HEAD:./"+filepath.Base(abs)).Output()
	if err != nil {
		return nil, after, nil
	}
	return out, after, nil
}

type packageJSON struct {
	Ecosystem   string                 `json:"ecosystem"`
	Name        string                 `json:"name"`
	Spec        string                 `json:"spec,omitempty"`
	Version     string                 `json:"version,omitempty"`
	Status      string                 `json:"status"`
	Resolved    string                 `json:"resolvedFrom,omitempty"`
	Action      string                 `json:"action,omitempty"`
	Rule        string                 `json:"rule,omitempty"`
	Reason      string                 `json:"reason,omitempty"`
	RetryAfter  *time.Time             `json:"retryAfter,omitempty"`
	Requestable bool                   `json:"requestable"`
	OpenRequest *pkgpolicy.OpenRequest `json:"openRequest,omitempty"`
	Problem     string                 `json:"problem,omitempty"`
	Message     string                 `json:"message"`
}

func writePackagesReport(out io.Writer, rep pkgpolicy.Report, jsonOut bool) error {
	if !jsonOut {
		_, err := io.WriteString(out, rep.Text())
		return err
	}
	doc := struct {
		Outcome  string        `json:"outcome"`
		NoPolicy bool          `json:"noPolicy"`
		Packages []packageJSON `json:"packages"`
	}{Outcome: rep.Outcome().String(), Packages: []packageJSON{}}
	for _, v := range rep.Verdicts {
		doc.NoPolicy = doc.NoPolicy || v.Status == pkgpolicy.StatusNoPolicy
		doc.Packages = append(doc.Packages, packageJSON{
			Ecosystem: string(v.Package.Ecosystem), Name: v.Package.Name, Spec: v.Package.Spec, Version: v.Package.Version,
			Status: v.Status.String(), Resolved: v.Resolved, Action: v.Action, Rule: v.Rule, Reason: v.Reason,
			RetryAfter: v.RetryAfter, Requestable: v.Requestable, OpenRequest: v.OpenRequest, Problem: v.Problem,
			Message: v.Line(),
		})
	}
	enc := json.NewEncoder(out)
	enc.SetIndent("", "  ")
	return enc.Encode(doc)
}

// packagesExit returns the exit code of a report: 0 allowed, 1 blocked, 3 could not check.
func packagesExit(rep pkgpolicy.Report) error {
	switch rep.Outcome() {
	case pkgpolicy.OutcomeBlocked:
		return withExitCode(ExitFindings, errors.New("your package policy blocks a package"))
	case pkgpolicy.OutcomeUnchecked:
		return withExitCode(ExitNetworkError, errors.New("a package could not be checked against your package policy"))
	}
	return nil
}

// claudeHookInput is the part of a Claude Code PreToolUse hook call that the check reads.
type claudeHookInput struct {
	Cwd       string `json:"cwd"`
	ToolName  string `json:"tool_name"`
	ToolInput struct {
		Command    string     `json:"command"`
		FilePath   string     `json:"file_path"`
		Content    string     `json:"content"`
		OldString  string     `json:"old_string"`
		NewString  string     `json:"new_string"`
		ReplaceAll bool       `json:"replace_all"`
		Edits      []hookEdit `json:"edits"`
	} `json:"tool_input"`
}

type hookEdit struct {
	OldString  string `json:"old_string"`
	NewString  string `json:"new_string"`
	ReplaceAll bool   `json:"replace_all"`
}

// runPackagesHook answers a Claude Code PreToolUse hook call: exit 2 with the reason on stderr blocks the call, a
// JSON "ask" decision asks the user when a package could not be checked, and exit 0 with no output lets Claude Code
// decide as usual.
func runPackagesHook(ctx context.Context, cmd *cobra.Command, kind string) error {
	if kind != hookClaudeCode {
		return usageError("--hook takes %s", hookClaudeCode)
	}
	cmd.SilenceErrors = true
	data, err := io.ReadAll(io.LimitReader(cmd.InOrStdin(), maxHookInputBytes))
	if err != nil {
		return usageError("read the hook call: %w", err)
	}
	var in claudeHookInput
	if err := json.Unmarshal(data, &in); err != nil {
		return usageError("read the hook call: %w", err)
	}

	rep, ok := hookReport(ctx, cmd, in)
	if !ok {
		return nil
	}
	switch rep.Outcome() {
	case pkgpolicy.OutcomeAllowed:
		return nil
	case pkgpolicy.OutcomeBlocked:
		fmt.Fprintln(cmd.ErrOrStderr(), rep.Denial())
		return withExitCode(hookBlockExit, errors.New("blocked by the package policy"))
	}
	answer := map[string]any{"hookSpecificOutput": map[string]any{
		"hookEventName":            "PreToolUse",
		"permissionDecision":       "ask",
		"permissionDecisionReason": rep.Summary(),
	}}
	return json.NewEncoder(cmd.OutOrStdout()).Encode(answer)
}

// hookReport checks the packages of a Bash call, or the manifest change of a Write, Edit or MultiEdit call.
func hookReport(ctx context.Context, cmd *cobra.Command, in claudeHookInput) (pkgpolicy.Report, bool) {
	switch in.ToolName {
	case "Bash":
		if _, ok := pkgpolicy.ParseCommand(in.ToolInput.Command); !ok {
			return pkgpolicy.Report{}, false
		}
		return newPackageChecker(ctx, cmd.ErrOrStderr()).CheckCommand(ctx, in.ToolInput.Command)
	case "Write", "Edit", "MultiEdit":
		path := in.ToolInput.FilePath
		if !pkgpolicy.IsManifest(path) {
			return pkgpolicy.Report{}, false
		}
		if !filepath.IsAbs(path) {
			path = filepath.Join(in.Cwd, path)
		}
		before, err := os.ReadFile(path)
		if err != nil && !errors.Is(err, fs.ErrNotExist) {
			return unreadableManifest(path, err), true
		}
		after := hookAfter(in, before)
		return newPackageChecker(ctx, cmd.ErrOrStderr()).CheckManifest(ctx, path, before, after)
	}
	return pkgpolicy.Report{}, false
}

func unreadableManifest(path string, err error) pkgpolicy.Report {
	return pkgpolicy.Report{Verdicts: []pkgpolicy.Verdict{{Package: pkgpolicy.Package{Name: path},
		Status: pkgpolicy.StatusUnchecked, Problem: "the manifest cannot be read: " + err.Error()}}}
}

// hookAfter returns the manifest after a Write, Edit or MultiEdit call.
func hookAfter(in claudeHookInput, before []byte) []byte {
	if in.ToolName == "Write" {
		return []byte(in.ToolInput.Content)
	}
	text := string(before)
	edits := in.ToolInput.Edits
	if in.ToolName == "Edit" {
		edits = []hookEdit{{OldString: in.ToolInput.OldString, NewString: in.ToolInput.NewString, ReplaceAll: in.ToolInput.ReplaceAll}}
	}
	for _, e := range edits {
		if e.ReplaceAll {
			text = strings.ReplaceAll(text, e.OldString, e.NewString)
		} else {
			text = strings.Replace(text, e.OldString, e.NewString, 1)
		}
	}
	return []byte(text)
}
