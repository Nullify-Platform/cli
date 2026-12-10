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
	"runtime"
	"strings"
	"time"

	"github.com/nullify-platform/cli/internal/api"
	"github.com/nullify-platform/cli/internal/chat"
	"github.com/nullify-platform/cli/internal/logger"
	"github.com/nullify-platform/cli/internal/managed"
	"github.com/nullify-platform/cli/internal/pkgpolicy"
	"github.com/spf13/cobra"
	"mvdan.cc/sh/v3/syntax"
)

// hookBlockExit is the exit code that makes Claude Code block a tool call and show stderr to the model.
const hookBlockExit = 2

// maxHookInputBytes bounds the hook JSON read from stdin.
const maxHookInputBytes = 8 << 20

var packagesFlags struct {
	manifest string
	hook     string
	json     bool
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
	Long: `Checks packages against your organisation's package policy: packages given as <ecosystem> <name>[@version]
or <ecosystem>:<name>[@version], the packages of an install command after --, or the dependencies that a manifest
adds or changes compared with the last commit (--manifest). Ecosystems: npm, pypi, conda and pytorch are covered by
the policy; go, cargo and gem are shown as not covered. Packages from a git host, a URL or an archive cannot be
verified.

--json (or -o json) writes one JSON document: schemaVersion 1, a verdict (allow, warn, unknown or deny), the
packages with their verdict, action, rule, reasons, exceptionUrl, requestable and source, and warnings.

With --hook claude-code, codex or cursor it reads that agent's hook call on stdin and answers in its hook contract.
Only a policy block, or your organisation's managed setting that refuses packages that cannot be checked, refuses
the call. When Nullify cannot check a package, the call runs with a visible warning.

Exit codes: 0 allowed or warned, 1 a package is blocked, 3 a package could not be checked, 4 usage.`,
	Example: `  nullify packages check npm lodash@4.17.21
  nullify packages check npm:lodash@4.17.21 pypi:requests --json
  nullify packages check -- npm install left-pad
  nullify packages check --manifest package.json -o json
  nullify packages check --hook claude-code < hook-input.json`,
	RunE: func(cmd *cobra.Command, args []string) error {
		ctx, stop := withStopSignals(cmd.Context())
		defer stop()
		if packagesFlags.hook != "" {
			return runPackagesHook(ctx, cmd, packagesFlags.hook)
		}

		jsonOut := packagesFlags.json || (cmd.Flags().Changed("output") && outputFmt == "json")
		if cmd.Flags().Changed("output") && outputFmt != "json" && outputFmt != "text" && outputFmt != "table" {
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
	fs.StringVar(&packagesFlags.hook, "hook", "", "Read an agent hook call on stdin and answer in its contract: claude-code, codex or cursor")
	fs.BoolVar(&packagesFlags.json, "json", false, "Write the result as JSON (the same as -o json)")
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
		rep, ok := checker.CheckCommand(ctx, command, "")
		if !ok {
			return pkgpolicy.Report{}, usageError("%w: %s", pkgpolicy.ErrNotInstall, command)
		}
		return rep, nil
	}
	rep, err := checker.CheckSpecs(ctx, packageSpecs(args))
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
	cfg := pkgpolicy.Config{UserAgent: "Nullify-CLI/" + logger.Version, DenyUnchecked: managedDenyUnchecked(managedSettings)}
	authCtx, err := resolveCommandAuth(ctx)
	if err != nil {
		fmt.Fprintf(errOut, "Packages cannot be checked against your policy: %s\n", chat.SafeLine(err.Error()))
		return pkgpolicy.NewChecker(cfg)
	}
	c, err := orgAPIClient(ctx, authCtx, authCtx.QueryParams)
	if err != nil {
		fmt.Fprintf(errOut, "Packages cannot be checked against your policy: %s\n", chat.SafeLine(err.Error()))
		return pkgpolicy.NewChecker(cfg)
	}
	cfg.Explainer = pkgpolicy.APIExplainer{Client: func(context.Context) (*api.Client, error) { return c, nil }}
	return pkgpolicy.NewChecker(cfg)
}

// managedDenyUnchecked reports whether the managed settings refuse a package that could not be checked.
func managedDenyUnchecked(settings *managed.Settings) bool {
	return settings.Present() && settings.RequiredGuardrails.PackagePolicyUnavailable == managed.UnavailableDeny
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

func writePackagesReport(out io.Writer, rep pkgpolicy.Report, jsonOut bool) error {
	if jsonOut {
		return rep.WriteJSON(out)
	}
	_, err := io.WriteString(out, rep.Text())
	return err
}

// packageSpecs turns the positional form <ecosystem> <name>[@version]... into <ecosystem>:<name>[@version]... specs.
// Other arguments stay as they are.
func packageSpecs(args []string) []string {
	if len(args) < 2 || strings.Contains(args[0], ":") {
		return args
	}
	if _, err := pkgpolicy.ParseEcosystem(args[0]); err != nil {
		return args
	}
	specs := make([]string, 0, len(args)-1)
	for _, name := range args[1:] {
		specs = append(specs, args[0]+":"+name)
	}
	return specs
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

// Agent hook contracts of 'nullify packages check --hook'.
const (
	hookClaudeCode = "claude-code"
	hookCodex      = "codex"
	hookCursor     = "cursor"
)

// hookInput is the part of an agent hook call that the check reads: a Claude Code or Codex PreToolUse call, or a
// Cursor beforeShellExecution call, whose command is a top-level field.
type hookInput struct {
	Cwd       string `json:"cwd"`
	ToolName  string `json:"tool_name"`
	Command   string `json:"command"`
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

// runPackagesHook answers an agent hook call. Only a policy verdict, or the organisation's managed setting
// requiredGuardrails.packagePolicyUnavailable "deny", refuses a call. Every failure on Nullify's side, such as a hook
// call that cannot be read or a policy that cannot be reached, lets the call run with a visible warning, so that the
// agent's shell keeps working. A command that installs nothing is answered at once, with no network call.
func runPackagesHook(ctx context.Context, cmd *cobra.Command, kind string) error {
	cmd.SilenceErrors = true
	answer := hookAnswer{kind: kind, out: cmd.OutOrStdout(), errOut: cmd.ErrOrStderr()}
	switch kind {
	case hookClaudeCode, hookCodex, hookCursor:
	default:
		answer.kind = hookClaudeCode
		return answer.write(pkgpolicy.GateWarn, fmt.Sprintf("Nullify did not check packages: --hook %q is not claude-code, codex or cursor.", kind))
	}

	data, err := io.ReadAll(io.LimitReader(cmd.InOrStdin(), maxHookInputBytes))
	if err != nil {
		return answer.write(pkgpolicy.GateWarn, "Nullify did not check packages: the hook call could not be read: "+chat.SafeLine(err.Error()))
	}
	var in hookInput
	if err := json.Unmarshal(data, &in); err != nil {
		return answer.write(pkgpolicy.GateWarn, "Nullify did not check packages: the hook call is not valid JSON: "+chat.SafeLine(err.Error()))
	}

	rep, ok := hookReport(ctx, cmd, kind, in, runtime.GOOS)
	if !ok {
		return answer.write(pkgpolicy.GateAllow, "")
	}
	gate := rep.HookGate(managedUnavailable(managedSettings))
	text := rep.Summary()
	switch gate {
	case pkgpolicy.GateDeny:
		text = rep.Denial()
	case pkgpolicy.GateWarn:
		text += " Nullify let the command run."
	}
	return answer.write(gate, text)
}

// hookAnswer writes the answer of an agent hook in the contract of its agent.
type hookAnswer struct {
	kind        string
	out, errOut io.Writer
}

// write answers with gate and text. Claude Code: exit 2 with the reason on stderr refuses, a permissionDecision "ask"
// asks, and a systemMessage warns. Codex: a permissionDecision "deny" refuses, and a systemMessage warns; Codex hooks
// cannot ask, so an ask warns. Cursor: every answer is a permission, because a hook with failClosed refuses a call
// that gets no answer.
func (a hookAnswer) write(gate pkgpolicy.Gate, text string) error {
	var answer map[string]any
	switch {
	case a.kind == hookCursor:
		permission := string(gate)
		if gate == pkgpolicy.GateWarn {
			permission = string(pkgpolicy.GateAllow)
		}
		answer = map[string]any{"permission": permission}
		if text != "" {
			answer["user_message"], answer["agent_message"] = text, text
		}
	case gate == pkgpolicy.GateAllow:
		return nil
	case gate == pkgpolicy.GateDeny && a.kind == hookClaudeCode:
		fmt.Fprintln(a.errOut, text)
		return withExitCode(hookBlockExit, errors.New("blocked by the package policy"))
	case gate == pkgpolicy.GateDeny, gate == pkgpolicy.GateAsk && a.kind == hookClaudeCode:
		answer = map[string]any{"hookSpecificOutput": map[string]any{
			"hookEventName":            "PreToolUse",
			"permissionDecision":       string(gate),
			"permissionDecisionReason": text,
		}}
	case gate == pkgpolicy.GateAsk:
		answer = map[string]any{"systemMessage": text + " Codex cannot ask you here, so Nullify let the command run; check the package before you use it."}
	default:
		answer = map[string]any{"systemMessage": text}
	}
	if err := json.NewEncoder(a.out).Encode(answer); err != nil {
		fmt.Fprintln(a.errOut, text)
	}
	return nil
}

// managedUnavailable returns the managed setting requiredGuardrails.packagePolicyUnavailable, or warn.
func managedUnavailable(settings *managed.Settings) pkgpolicy.Unavailable {
	if !settings.Present() {
		return pkgpolicy.UnavailableWarn
	}
	u, ok := pkgpolicy.ParseUnavailable(settings.RequiredGuardrails.PackagePolicyUnavailable)
	if !ok {
		return pkgpolicy.UnavailableWarn
	}
	return u
}

// hookReport checks the packages of a shell command, or the manifest or package manager configuration change of a
// Write, Edit or MultiEdit call. A shell command runs in the folder cwd of the call. ok is false when the call installs
// nothing.
func hookReport(ctx context.Context, cmd *cobra.Command, kind string, in hookInput, goos string) (pkgpolicy.Report, bool) {
	command, powerShell := in.ToolInput.Command, in.ToolName == "PowerShell"
	switch {
	case kind == hookCursor:
		command, powerShell = in.Command, goos == "windows"
	case in.ToolName == "Bash", in.ToolName == "PowerShell":
	case in.ToolName == "Write", in.ToolName == "Edit", in.ToolName == "MultiEdit":
		return hookManifestReport(ctx, cmd, in)
	default:
		return pkgpolicy.Report{}, false
	}

	parse := pkgpolicy.ParseCommandIn
	if powerShell {
		parse = pkgpolicy.ParsePowerShellIn
	}
	dir := in.Cwd
	if !filepath.IsAbs(dir) {
		dir = ""
	}
	pkgs, ok := parse(command, dir)
	if !ok {
		return pkgpolicy.Report{}, false
	}
	return newPackageChecker(ctx, cmd.ErrOrStderr()).Check(ctx, pkgs), true
}

// hookManifestReport checks the dependencies that a Write, Edit or MultiEdit call adds to a manifest, and a change to
// the registry, index or channel of a manifest or of a package manager configuration file, such as .npmrc.
func hookManifestReport(ctx context.Context, cmd *cobra.Command, in hookInput) (pkgpolicy.Report, bool) {
	path := in.ToolInput.FilePath
	if !pkgpolicy.IsManifest(path) && !pkgpolicy.IsPackageConfig(path) {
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

func unreadableManifest(path string, err error) pkgpolicy.Report {
	return pkgpolicy.Report{Verdicts: []pkgpolicy.Verdict{{Package: pkgpolicy.Package{Name: path},
		Status: pkgpolicy.StatusUnchecked, Problem: "the manifest cannot be read: " + err.Error()}}}
}

// hookAfter returns the manifest after a Write, Edit or MultiEdit call.
func hookAfter(in hookInput, before []byte) []byte {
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
