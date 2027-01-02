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
	"slices"
	"strings"
	"time"

	"github.com/nullify-platform/cli/internal/agenthook"
	"github.com/nullify-platform/cli/internal/api"
	"github.com/nullify-platform/cli/internal/chat"
	"github.com/nullify-platform/cli/internal/logger"
	"github.com/nullify-platform/cli/internal/managed"
	"github.com/nullify-platform/cli/internal/output"
	"github.com/nullify-platform/cli/internal/pkgpolicy"
	"github.com/spf13/cobra"
	"mvdan.cc/sh/v3/syntax"
)

// maxHookInputBytes bounds the hook JSON read from stdin.
const maxHookInputBytes = 8 << 20

// Time limits of an agent hook. The agents stop a hook after 30 seconds and then decide on their own, without
// Nullify's answer, so one deadline bounds the whole hook well inside that, and sign-in gets a short part of it.
const (
	hookDeadline  = 20 * time.Second
	hookAuthLimit = 8 * time.Second
)

var packagesFlags struct {
	manifest string
	hook     string
	json     bool
	noCache  bool
}

func packagesContext(cmd *cobra.Command) context.Context {
	ctx := cmd.Context()
	if ctx == nil {
		ctx = context.Background()
	}
	if packagesFlags.noCache {
		ctx = pkgpolicy.WithNoCache(ctx)
	}
	return ctx
}

func wantsPackagesJSON(cmd *cobra.Command, jsonFlag bool) (bool, error) {
	if cmd == nil {
		return jsonFlag, nil
	}
	fmtName := output.Format(cmd)
	if cmd.Flags().Lookup("output") != nil && cmd.Flags().Changed("output") && fmtName != "json" && fmtName != "table" {
		return false, usageError("this command writes table or json, not %q", fmtName)
	}
	return jsonFlag || fmtName == "json", nil
}

var packagesCmd = &cobra.Command{
	Use:   "packages",
	Short: "Check packages against your organisation's package policy",
	Long:  `The Developer firewall checks packages against your organisation's policy before installation. Review the policy at /developer-firewall?tab=policy. Pin exact versions for preflight checks. Managed gateways check resolved versions when downloaded.`,
}

var packagesCheckCmd = &cobra.Command{
	Use:   "check [<ecosystem>:<name>[@version]...] [-- <install command>]",
	Short: "Check packages, an install command or a manifest change against your package policy",
	Long: `Checks packages against your organisation's package policy: packages given as <ecosystem> <name>[@version]
or <ecosystem>:<name>[@version], the packages of an install command after --, or the dependencies that a manifest
adds or changes compared with the last commit (--manifest). The policy covers npm, pypi, conda, pytorch, go, cargo,
gem and brew. Use an exact module, crate or gem version. Packages from a git host, a URL or an archive cannot be
verified.

--json (or -o json) writes one JSON document: schemaVersion 1, a verdict (allow, warn, unknown or deny), the
packages with their verdict, action, rule, reasons, exceptionUrl, requestable and source, and warnings.

With --hook <agent> it reads that agent's hook call on stdin and answers in its hook contract.
Only a policy block, or your organisation's managed setting that refuses packages that cannot be checked, refuses
the call. When Nullify cannot check a package, the call runs with a visible warning.

Exit codes: 0 allowed or warned, 1 a package is blocked, 3 a package could not be checked, 4 usage.`,
	Example: `  nullify packages check npm lodash@4.17.21
  nullify packages check npm:lodash@4.17.21 pypi:requests --json
  nullify packages check go:golang.org/x/text@v0.20.0 cargo:serde@1.0.200 gem:rack@3.1.8
  nullify packages check -- npm install left-pad@1.3.0
  nullify packages check --manifest package.json -o json
  nullify packages check --manifest pnpm-lock.yaml
  nullify packages check --hook claude-code < hook-input.json`,
	RunE: func(cmd *cobra.Command, args []string) error {
		ctx, stop := withStopSignals(packagesContext(cmd))
		defer stop()
		if packagesFlags.hook != "" {
			return runPackagesHook(ctx, cmd, packagesFlags.hook)
		}

		jsonOut, err := wantsPackagesJSON(cmd, packagesFlags.json)
		if err != nil {
			return err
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
	fs.StringVar(&packagesFlags.manifest, "manifest", "", "Check dependencies added or changed in this manifest or lockfile since the last commit")
	fs.StringVar(&packagesFlags.hook, "hook", "", "Read an agent hook call on stdin and answer in its contract: "+agenthook.Names())
	fs.BoolVar(&packagesFlags.json, "json", false, "Write the result as JSON (the same as -o json)")
	packagesCmd.PersistentFlags().BoolVar(&packagesFlags.noCache, "no-cache", false, "Bypass the local 60s firewall policy cache")
	packagesCheckCmd.SetFlagErrorFunc(func(_ *cobra.Command, err error) error { return usageError("%w", err) })
	packagesAliasesCmd.Flags().Bool("powershell", false, "Print PowerShell functions")
	packagesRunCmd.Flags().Bool("managed", false, "Require machine settings, a pinned executable and a live gateway")
	packagesRunCmd.Flags().String("override-reason", "", "Break-glass justification (min 8 chars) for block_with_override policy tier")
	packagesCmd.AddCommand(
		packagesCheckCmd,
		packagesRunCmd,
		packagesAliasesCmd,
		packagesShimsCmd,
		newPackagesDockerCommand(),
		newPackagesExplainCommand(),
		newPackagesRequestCommand(),
		newPackagesOverridesCommand(),
		newPackagesAuditCommand(),
		newPackagesPolicyCommand(),
		newPackagesExceptionsCommand(),
		newPackagesRequestsCommand(),
	)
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

	checker := newPackageChecker(ctx, cmd.ErrOrStderr(), 0)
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
		dir, _ := os.Getwd()
		rep, ok := checker.CheckCommand(ctx, command, dir)
		if !ok {
			return pkgpolicy.Report{}, usageError("%w", pkgpolicy.ErrNotInstall)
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

func managedGateway() string {
	if managedSettings.Present() {
		return managedSettings.RequiredGuardrails.PackageGateway
	}
	return ""
}

// newPackageChecker returns a checker that reads the policy of the signed-in organisation. When sign-in fails, it
// says so on errOut, and every covered package is "could not check". A positive authLimit bounds the sign-in and the
// organisation lookup.
func newPackageChecker(ctx context.Context, errOut io.Writer, authLimit time.Duration) *pkgpolicy.Checker {
	cfg := packageCheckerConfig(ctx, authLimit)
	if cfg.Unavailable != nil {
		fmt.Fprintf(errOut, "Packages cannot be checked against your policy: %s\n", chat.SafeLine(cfg.Unavailable.Error()))
		cfg.Unavailable = nil
	}
	return pkgpolicy.NewChecker(cfg)
}

// packageCheckerConfig returns the settings of a checker for the signed-in organisation. Unavailable says why sign-in
// failed.
func packageCheckerConfig(ctx context.Context, authLimit time.Duration) pkgpolicy.Config {
	cfg := pkgpolicy.Config{Gateway: managedGateway(), UserAgent: "Nullify-CLI/" + logger.Version, DenyUnchecked: managedDenyUnchecked(managedSettings)}
	if cfg.Gateway != "" || managedHookState.loadErr != nil {
		return cfg
	}
	authCtx := ctx
	if authLimit > 0 {
		var cancel context.CancelFunc
		authCtx, cancel = context.WithTimeout(ctx, authLimit)
		defer cancel()
	}
	signedIn, err := resolveCommandAuth(authCtx)
	if err != nil {
		cfg.Unavailable = err
		return cfg
	}
	c, err := orgAPIClient(authCtx, signedIn, signedIn.QueryParams)
	if err != nil {
		cfg.Unavailable = err
		return cfg
	}
	cfg.Explainer = pkgpolicy.APIExplainer{Client: func(context.Context) (*api.Client, error) { return c, nil }}
	return cfg
}

// managedDenyUnchecked reports whether the managed settings refuse a package that could not be checked.
func managedDenyUnchecked(settings *managed.Settings) bool {
	return settings.Present() && settings.RequiredGuardrails.PackagePolicyUnavailable == managed.UnavailableDeny
}

// manifestVersions returns the manifest at the last commit (nil when it is new) and on disk.
func manifestVersions(ctx context.Context, path string) (before, after []byte, err error) {
	if !pkgpolicy.IsManifest(path) {
		return nil, nil, fmt.Errorf("%s is not a manifest that the check reads (package.json, requirements*.txt, "+
			"pyproject.toml, Pipfile, environment.yml, pixi.toml, go.mod, Cargo.toml, Gemfile, Brewfile or a supported lockfile)", path)
	}
	after, err = os.ReadFile(path)
	if err != nil {
		return nil, nil, err
	}
	return committedFile(ctx, path), after, nil
}

// committedFile returns the file at path at the last commit, nil when the commit does not have it.
func committedFile(ctx context.Context, path string) []byte {
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	gitBin, err := checkedGitBinary()
	if err != nil {
		gitBin = "git"
	}
	out, err := exec.CommandContext(ctx, gitBin, "-C", filepath.Dir(path), "show", "HEAD:./"+filepath.Base(path)).Output()
	if err != nil {
		return nil
	}
	return out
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

// hookInputQuiet is how long stdin must be quiet after a whole hook call before the call counts as complete.
const hookInputQuiet = 100 * time.Millisecond

// readHookCall reads the hook call of agent on stdin until ctx ends.
func readHookCall(ctx context.Context, cmd *cobra.Command, agent agenthook.Agent) (agenthook.Call, error) {
	data, err := readHookInput(ctx, cmd.InOrStdin())
	if err != nil {
		return agenthook.Call{}, err
	}
	if len(data) > maxHookInputBytes {
		return agenthook.Call{}, errHookTooLarge
	}
	return agenthook.Parse(agent, data, agenthook.Env{GOOS: runtime.GOOS, Getenv: os.Getenv})
}

// readHookInput reads in to its end. An agent can leave stdin open after the call, so a whole JSON value with nothing
// after it for hookInputQuiet is also the end.
func readHookInput(ctx context.Context, in io.Reader) ([]byte, error) {
	type part struct {
		data []byte
		err  error
	}
	parts := make(chan part)
	stop := make(chan struct{})
	defer close(stop)
	limited := io.LimitReader(in, maxHookInputBytes+1)
	go func() {
		for {
			chunk := make([]byte, 64<<10)
			n, err := limited.Read(chunk)
			select {
			case parts <- part{data: chunk[:n], err: err}:
			case <-stop:
				return
			}
			if err != nil {
				return
			}
		}
	}()

	var data []byte
	quiet := time.NewTimer(hookInputQuiet)
	defer quiet.Stop()
	for {
		select {
		case p := <-parts:
			data = append(data, p.data...)
			if errors.Is(p.err, io.EOF) {
				return data, nil
			}
			if p.err != nil {
				return nil, fmt.Errorf("the hook call could not be read: %w", p.err)
			}
			quiet.Reset(hookInputQuiet)
		case <-quiet.C:
			if json.Valid(data) {
				return data, nil
			}
		case <-ctx.Done():
			return nil, fmt.Errorf("the hook call did not arrive: %w", ctx.Err())
		}
	}
}

// errHookTooLarge is returned for a hook call over maxHookInputBytes.
var errHookTooLarge = fmt.Errorf("the hook call is over %d bytes", maxHookInputBytes)

// writeHookReply writes r in the contract of its agent. A reply that cannot be written blocks the call.
func writeHookReply(cmd *cobra.Command, r agenthook.Reply, blocked error) error {
	if err := r.Write(cmd.OutOrStdout(), cmd.ErrOrStderr()); err != nil {
		return withExitCode(agenthook.BlockExit, err)
	}
	if r.Exit != 0 {
		return withExitCode(r.Exit, blocked)
	}
	return nil
}

// runPackagesHook answers an agent hook call within hookDeadline. It applies the managed unavailable policy to a
// call it cannot read or check. A command that installs nothing is answered without a network call.
func runPackagesHook(ctx context.Context, cmd *cobra.Command, kind string) error {
	ctx, cancel := context.WithTimeout(ctx, hookDeadline)
	defer cancel()
	cmd.SilenceErrors = true
	answer := hookAnswer{cmd: cmd, agent: agenthook.Agent(kind)}
	if !answer.agent.Known() {
		answer.agent = agenthook.ClaudeCode
		return answer.write(pkgpolicy.GateWarn, fmt.Sprintf("Nullify did not check packages: --hook %q is not %s.", kind, agenthook.Names()))
	}

	in, err := readHookCall(ctx, cmd, answer.agent)
	if err != nil {
		return answer.unreadable(chat.SafeLine(err.Error()))
	}
	if in.ToolName == "" || in.IsShell() && strings.TrimSpace(in.ToolInput.Command) == "" {
		return answer.unreadable("missing tool or shell command")
	}
	rep, ok := hookReport(ctx, cmd, in)
	if !ok {
		return answer.write(pkgpolicy.GateAllow, "")
	}
	unavailable := managedUnavailable(managedSettings)
	rep.DenyUnchecked = unavailable == pkgpolicy.UnavailableDeny

	var settings pkgpolicy.PolicySettings
	if rep.Outcome() != pkgpolicy.OutcomeAllowed {
		settings, _ = resolvePackagePolicySettings(ctx)
	}
	gate, text := hookGateForReport(rep, unavailable, settings)
	finalGate, finalText := managedHookGate(gate, text)
	if gate == pkgpolicy.GateWarn && finalGate == pkgpolicy.GateWarn {
		finalText += " Nullify let the command run."
	}
	return answer.write(finalGate, finalText)
}

func hookGateForReport(rep pkgpolicy.Report, unavailable pkgpolicy.Unavailable, settings pkgpolicy.PolicySettings) (pkgpolicy.Gate, string) {
	if rep.Ruling() == pkgpolicy.RulingDeny || settings.EnforcementTier != "" {
		eval := rep.EvaluateTier(settings.EnforcementTier, settings.AllowLicenseOverride)
		if eval.Allow && eval.Silent {
			return pkgpolicy.GateAllow, ""
		}
		if eval.Allow && len(eval.Warned) > 0 && rep.Ruling() == pkgpolicy.RulingDeny {
			var lines []string
			for _, v := range eval.Warned {
				lines = append(lines, v.Line())
			}
			return pkgpolicy.GateWarn, "Package policy warning: " + strings.Join(lines, "; ")
		}
		if !eval.Allow {
			text := rep.Denial()
			if eval.Overridable {
				text += " This rule is in block_with_override tier; developers can override with --override-reason or request an exception."
			}
			return pkgpolicy.GateDeny, text
		}
	}
	gate := rep.HookGate(unavailable)
	text := rep.Summary()
	if gate == pkgpolicy.GateDeny {
		text = rep.Denial()
	}
	return gate, text
}

func managedHookGate(gate pkgpolicy.Gate, text string) (pkgpolicy.Gate, string) {
	notices := managedHookState.notices
	if managedHookState.loadErr != nil {
		return pkgpolicy.GateDeny, "Nullify could not read your organisation's managed settings. This install was refused. Ask IT to repair the settings."
	}
	if len(notices) == 0 {
		return gate, text
	}
	if gate == pkgpolicy.GateAllow {
		gate = pkgpolicy.GateWarn
	}
	return gate, strings.TrimSpace(strings.Join(notices, " ") + " " + text)
}

// hookAnswer writes the answer of a hook that runs before a tool.
type hookAnswer struct {
	cmd   *cobra.Command
	agent agenthook.Agent
}

func (a hookAnswer) unreadable(reason string) error {
	unavailable := managedUnavailable(managedSettings)
	text := "Nullify did not check packages: " + reason
	rep := pkgpolicy.Report{Verdicts: []pkgpolicy.Verdict{{Status: pkgpolicy.StatusUnchecked}}}
	gate := rep.HookGate(unavailable)
	if gate == pkgpolicy.GateDeny {
		text += ". Your organisation denies calls that cannot be checked."
	}
	return a.write(managedHookGate(gate, text))
}

// write answers with the gate in the contract of the agent.
func (a hookAnswer) write(gate pkgpolicy.Gate, text string) error {
	return writeHookReply(a.cmd, a.agent.BeforeTool(gate, text), errHookBlocked)
}

// errHookBlocked is the error of a call that a hook refused.
var errHookBlocked = errors.New("blocked by Nullify")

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
func hookReport(ctx context.Context, cmd *cobra.Command, in agenthook.Call) (pkgpolicy.Report, bool) {
	switch in.ToolName {
	case agenthook.ToolBash, agenthook.ToolPowerShell:
	case agenthook.ToolWrite, agenthook.ToolEdit, agenthook.ToolMultiEdit:
		return hookManifestReport(ctx, cmd, in)
	case agenthook.ToolPatch:
		return hookPatchReport(ctx, cmd, in)
	default:
		return pkgpolicy.Report{}, false
	}

	dir := in.Cwd
	if !filepath.IsAbs(dir) {
		dir = ""
	}
	pkgs, ok := pkgpolicy.InstallPackages(in.ToolInput.Command, dir, in.ToolName == agenthook.ToolPowerShell)
	if !ok {
		return pkgpolicy.Report{}, false
	}
	return newPackageChecker(ctx, cmd.ErrOrStderr(), hookAuthLimit).Check(ctx, pkgs), true
}

// hookManifestReport checks the dependencies that a Write, Edit or MultiEdit call adds to a manifest, and a change to
// the registry, index or channel of a manifest or of a package manager configuration file, such as .npmrc.
func hookManifestReport(ctx context.Context, cmd *cobra.Command, in agenthook.Call) (pkgpolicy.Report, bool) {
	path := in.ToolInput.FilePath
	if path == "" {
		return unreadableManifest("a file write", "the call of the agent names no file that Nullify can read"), true
	}
	if !pkgpolicy.IsManifest(path) && !pkgpolicy.IsPackageConfig(path) {
		return pkgpolicy.Report{}, false
	}
	if !filepath.IsAbs(path) {
		path = filepath.Join(in.Cwd, path)
	}
	if in.ToolInput.Unreadable {
		return unreadableManifest(path, "the call of the agent has no change that Nullify can read"), true
	}
	before, err := os.ReadFile(path)
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return unreadableManifest(path, "the manifest cannot be read: "+err.Error()), true
	}
	after, err := hookAfter(in, before)
	if err != nil {
		return unreadableManifest(path, err.Error()), true
	}
	return newPackageChecker(ctx, cmd.ErrOrStderr(), hookAuthLimit).CheckManifest(ctx, path, before, after)
}

func unreadableManifest(path, problem string) pkgpolicy.Report {
	return pkgpolicy.Report{Verdicts: []pkgpolicy.Verdict{{Package: pkgpolicy.Package{Name: path},
		Status: pkgpolicy.StatusUnchecked, Problem: problem}}}
}

// errEditNotFound is returned when the text that an edit replaces is not in the file as the hook reads it, for
// example after a change of line endings or quotes. The agent may still match it, so the change cannot be checked.
var errEditNotFound = errors.New("the text that the edit replaces is not in the manifest as Nullify reads it")

// hookAfter returns the manifest after a Write, Edit or MultiEdit call. It returns errEditNotFound when the text that
// an edit replaces is not in the file.
func hookAfter(in agenthook.Call, before []byte) ([]byte, error) {
	switch {
	case in.ToolInput.Append:
		return append(slices.Clone(before), in.ToolInput.Content...), nil
	case in.ToolName == agenthook.ToolWrite:
		return []byte(in.ToolInput.Content), nil
	}
	text := string(before)
	edits := in.ToolInput.Edits
	if in.ToolName == agenthook.ToolEdit {
		edits = []agenthook.Edit{{OldString: in.ToolInput.OldString, NewString: in.ToolInput.NewString, ReplaceAll: in.ToolInput.ReplaceAll}}
	}
	for _, e := range edits {
		switch {
		case !strings.Contains(text, e.OldString):
			return nil, errEditNotFound
		case e.ReplaceAll:
			text = strings.ReplaceAll(text, e.OldString, e.NewString)
		default:
			text = strings.Replace(text, e.OldString, e.NewString, 1)
		}
	}
	return []byte(text), nil
}

// hookPatchReport checks the manifests and package manager configuration files that a Codex apply_patch call adds or
// changes, as hookManifestReport does for one file. The patch is in tool_input.command.
func hookPatchReport(ctx context.Context, cmd *cobra.Command, in agenthook.Call) (pkgpolicy.Report, bool) {
	if in.ToolInput.Unreadable {
		return unreadableManifest("a file patch", "the call of the agent has no patch that Nullify can read"), true
	}
	var rep pkgpolicy.Report
	var checker *pkgpolicy.Checker
	found := false
	for _, f := range patchChanges(in.ToolInput.Command) {
		path := hookPath(in.Cwd, f.path)
		if !pkgpolicy.IsManifest(path) && !pkgpolicy.IsPackageConfig(path) {
			continue
		}
		var before []byte
		if f.from != "" {
			var err error
			before, err = os.ReadFile(hookPath(in.Cwd, f.from))
			if err != nil {
				rep.Verdicts, found = append(rep.Verdicts, unreadableManifest(path, "the manifest cannot be read: "+err.Error()).Verdicts...), true
				continue
			}
		}
		after, err := f.apply(before)
		if err != nil {
			rep.Verdicts, found = append(rep.Verdicts, unreadableManifest(path, err.Error()).Verdicts...), true
			continue
		}
		if checker == nil {
			checker = newPackageChecker(ctx, cmd.ErrOrStderr(), hookAuthLimit)
		}
		one, ok := checker.CheckManifest(ctx, path, before, after)
		if ok {
			rep.Verdicts, found = append(rep.Verdicts, one.Verdicts...), true
			rep.NoPolicyNote = rep.NoPolicyNote || one.NoPolicyNote
		}
	}
	rep.DenyUnchecked = managedDenyUnchecked(managedSettings)
	return rep, found
}

// patchChange is one file that an apply_patch patch adds or changes. from is the file it reads, empty for a new file;
// path is the file it writes, which differs from from after "*** Move to:".
type patchChange struct {
	from, path string
	add        []string
	// hunks are the lines of each change of an updated file, with their " ", "-" or "+" prefix.
	hunks [][]string
}

// errPatchNotFound is returned when the lines that a patch changes are not in the file as the hook reads it.
var errPatchNotFound = errors.New("the lines that the patch changes are not in the manifest as Nullify reads it")

// apply returns the file after the change.
func (c patchChange) apply(before []byte) ([]byte, error) {
	if c.from == "" {
		return []byte(strings.Join(c.add, "\n") + "\n"), nil
	}
	text := strings.ReplaceAll(string(before), "\r\n", "\n")
	at := 0
	for _, hunk := range c.hunks {
		var old, next []string
		for _, line := range hunk {
			if line == "" {
				line = " "
			}
			if line[0] != '+' {
				old = append(old, line[1:])
			}
			if line[0] != '-' {
				next = append(next, line[1:])
			}
		}
		if len(old) == 0 {
			text += strings.Join(next, "\n") + "\n"
			continue
		}
		oldText := strings.Join(old, "\n")
		i := strings.Index(text[at:], oldText)
		if i < 0 {
			return nil, errPatchNotFound
		}
		nextText := strings.Join(next, "\n")
		text = text[:at+i] + nextText + text[at+i+len(oldText):]
		at += i + len(nextText)
	}
	return []byte(text), nil
}

// patchChanges returns the files that an apply_patch patch adds or updates. A file that it deletes is left out.
func patchChanges(patch string) []patchChange {
	var changes []patchChange
	current := -1
	for _, line := range strings.Split(patch, "\n") {
		line = strings.TrimSuffix(line, "\r")
		switch {
		case strings.HasPrefix(line, "*** Add File: "):
			path := strings.TrimSpace(strings.TrimPrefix(line, "*** Add File: "))
			changes, current = append(changes, patchChange{path: path}), len(changes)
		case strings.HasPrefix(line, "*** Update File: "):
			path := strings.TrimSpace(strings.TrimPrefix(line, "*** Update File: "))
			changes, current = append(changes, patchChange{from: path, path: path}), len(changes)
		case strings.HasPrefix(line, "*** Move to: ") && current >= 0:
			changes[current].path = strings.TrimSpace(strings.TrimPrefix(line, "*** Move to: "))
		case line == "*** End of File":
		case strings.HasPrefix(line, "*** "):
			current = -1
		case current < 0:
		case changes[current].from == "":
			if text, ok := strings.CutPrefix(line, "+"); ok {
				changes[current].add = append(changes[current].add, text)
			}
		case strings.HasPrefix(line, "@@"):
			changes[current].hunks = append(changes[current].hunks, nil)
		case line == "" || strings.ContainsAny(line[:1], " +-"):
			c := &changes[current]
			if len(c.hunks) == 0 {
				c.hunks = append(c.hunks, nil)
			}
			c.hunks[len(c.hunks)-1] = append(c.hunks[len(c.hunks)-1], line)
		}
	}
	return changes
}
