package cmd

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"time"

	"github.com/nullify-platform/cli/internal/agenthook"
	"github.com/nullify-platform/cli/internal/chat"
	"github.com/nullify-platform/cli/internal/gitfirewall"
	"github.com/nullify-platform/cli/internal/pkgpolicy"
	"github.com/nullify-platform/cli/internal/review"
	"github.com/spf13/cobra"
	"mvdan.cc/sh/v3/shell"
)

func init() {
	git := &cobra.Command{
		Use:   "git <command> [arguments...]",
		Short: "Run native Git and check commits and outgoing pushes against your workspace policy",
		Long: `Run native Git with the Developer firewall. Review the Git policy at /developer-firewall?tab=git. Use 'nullify git commit' and 'nullify git push' for policy-checked commits and pushes. Sign in with 'nullify auth login' first.
Use 'nullify git policy' to inspect the active workspace Git policy.
Use 'nullify git events' to list recent Git events and break-glass overrides.
Use 'nullify git requests' to list Git approval requests.
Use 'nullify git check-commit' to check staged changes or a commit message file against your workspace policy.
Use 'nullify git check-push <destination>' to check pre-push records on standard input.
Use 'nullify git check-receive' in a bare server pre-receive hook with managed host and org,
and a server-owned nullify.repository URL set in the local Git configuration.`,
		RunE: runGitCommand,
	}
	git.Flags().SetInterspersed(false)
	git.Flags().StringArrayP("directory", "C", nil, "Run Git from this directory")
	git.Flags().Bool("version", false, "Print the native Git version")
	git.Flags().Bool("request-approval", false, "Request a Git approval for this push. Read a one-line reason from stdin")
	git.Flags().String("approval", "", "Consume an approved exception for this exact push")
	git.Flags().String("override-reason", "", "Supply a break-glass justification (min 8 chars) for block_with_override rules")
	git.Flags().Bool("no-cache", false, "Bypass the local 60s firewall policy cache")
	git.MarkFlagsMutuallyExclusive("request-approval", "approval", "override-reason")
	rootCmd.AddCommand(git)
}

func gitNoCache(cmd *cobra.Command) bool {
	if cmd != nil && cmd.Flags().Lookup("no-cache") != nil {
		if v, _ := cmd.Flags().GetBool("no-cache"); v {
			return true
		}
	}
	return os.Getenv("NULLIFY_FIREWALL_NO_CACHE") == "1"
}

func printGitOverrideRecorded(errOut io.Writer, notifySecurity bool) {
	if notifySecurity {
		fmt.Fprintln(errOut, "Developer firewall: break-glass override recorded. Security notifications are enabled.")
		return
	}
	fmt.Fprintln(errOut, "Developer firewall: break-glass override recorded.")
}

func printGitOverrideHint(errOut io.Writer, verb string, notifySecurity bool) {
	if notifySecurity {
		fmt.Fprintf(errOut, "Developer firewall: to override (notifies security team), run: nullify git --override-reason \"<reason>\" %s ...\n", verb)
		return
	}
	fmt.Fprintf(errOut, "Developer firewall: to override (recorded in audit log), run: nullify git --override-reason \"<reason>\" %s ...\n", verb)
}

func managedPush() bool {
	return managedSettings.Present() && slices.Contains(managedSettings.RequiredGuardrails.GitHooks, "pre-push")
}

func managedCommit() bool {
	return managedSettings.Present() && (slices.Contains(managedSettings.RequiredGuardrails.GitHooks, "pre-commit") ||
		slices.Contains(managedSettings.RequiredGuardrails.GitHooks, "commit-msg"))
}

func gitOverrideReason(cmd *cobra.Command) string {
	if cmd != nil && cmd.Flags().Lookup("override-reason") != nil {
		if reason, _ := cmd.Flags().GetString("override-reason"); reason != "" {
			return reason
		}
	}
	return os.Getenv("NULLIFY_GIT_OVERRIDE_REASON")
}

func runGitCommand(cmd *cobra.Command, args []string) error {
	ctx, stop := withStopSignals(cmd.Context())
	defer stop()
	dirs, _ := cmd.Flags().GetStringArray("directory")
	internal := ""
	if cmd.ArgsLenAtDash() != 0 && len(args) > 0 {
		internal = args[0]
	}
	if gitNoCache(cmd) {
		ctx = gitfirewall.WithNoCache(ctx)
		ctx = pkgpolicy.WithNoCache(ctx)
	}
	switch internal {
	case "policy":
		if len(dirs) > 0 {
			return usageError("use 'nullify git policy' without -C/--directory")
		}
		return runGitPolicyCommand(ctx, cmd, args[1:])
	case "events":
		if len(dirs) > 0 {
			return usageError("use 'nullify git events' without -C/--directory")
		}
		return runGitEventsCommand(ctx, cmd, args[1:])
	case "requests":
		if len(dirs) > 0 {
			return usageError("use 'nullify git requests' without -C/--directory")
		}
		return runGitRequestsCommand(ctx, cmd, args[1:])
	case "check-push", "check-commit", "check-destination", "check-receive", "check-hook":
		bin, err := checkedGitBinary()
		if err != nil {
			return err
		}
		ctx = gitfirewall.WithNativeGit(ctx, bin)
	}
	if internal == "check-hook" {
		if len(dirs) > 0 {
			return usageError("use nullify git check-hook --hook with %s", agenthook.Names())
		}
		return runGitPreToolHook(ctx, cmd, args[1:])
	}
	if internal == "check-commit" {
		if len(dirs) > 0 {
			return usageError("use nullify git check-commit from the target repository directory")
		}
		return checkGitCommit(ctx, cmd, args[1:])
	}
	if internal == "check-push" {
		if len(args) != 2 || len(dirs) > 0 {
			return usageError("use nullify git check-push <destination> with Git pre-push records on standard input")
		}
		return checkGitPush(ctx, cmd, args[1])
	}
	if (cmd.Flags().Changed("request-approval") || cmd.Flags().Changed("approval")) && (len(args) == 0 || args[0] != "push") {
		return usageError("Git approvals apply only to pushes")
	}
	if cmd.Flags().Changed("override-reason") && (len(args) == 0 || !overrideSupportedGitCommand(args[0])) {
		return usageError("Git --override-reason applies only to commit, merge, cherry-pick, rebase, am, or push")
	}
	if internal == "check-destination" {
		if len(dirs) != 0 || len(args) > 2 || (len(args) == 2 && args[1] != "--one") {
			return usageError("use nullify git check-destination with the remote name on standard input")
		}
		return checkGitDestination(ctx, cmd, len(args) == 2)
	}
	if internal == "check-receive" {
		if len(args) != 1 || len(dirs) != 0 {
			return usageError("use nullify git check-receive in a bare repository's pre-receive hook")
		}
		return checkGitReceive(ctx, cmd)
	}
	if version, _ := cmd.Flags().GetBool("version"); version {
		args = []string{"--version"}
	}
	for i := len(dirs) - 1; i >= 0; i-- {
		args = append([]string{"-C", dirs[i]}, args...)
	}
	return launchGit(ctx, cmd, args)
}

func checkGitPush(ctx context.Context, cmd *cobra.Command, destination string) error {
	const maxPushBytes = 1 << 20
	raw, err := io.ReadAll(io.LimitReader(cmd.InOrStdin(), maxPushBytes+1))
	if err != nil || len(raw) > maxPushBytes {
		return errors.New("cannot read Git pre-push records")
	}
	hook := destination == "--hook"
	if hook || destination == "--launcher" {
		remote, refs, ok := bytes.Cut(raw, []byte{0})
		if !ok || len(remote) == 0 {
			return errors.New("missing Git push destination")
		}
		if len(refs) == 0 || refs[len(refs)-1] != 0 {
			return errors.New("incomplete Git pre-push records")
		}
		destination, raw = string(remote), refs[:len(refs)-1]
	}
	submit, _ := cmd.Flags().GetBool("request-approval")
	id, _ := cmd.Flags().GetString("approval")
	approval := gitfirewall.Approval{ID: id}
	if submit {
		reason, refs, ok := bytes.Cut(raw, []byte{0})
		if !ok || len(reason) == 0 || len(reason) > 512 {
			return usageError("a Git approval needs a one-line reason")
		}
		approval.Reason, raw = string(reason), refs
	}
	updates, err := gitfirewall.ParseUpdates(raw)
	if err != nil {
		return err
	}
	if len(updates) == 0 {
		return nil
	}
	folder := gitfirewall.LocalPath(destination)
	ctx = gitfirewall.WithDestination(ctx, destination)
	if hook && !managedPush() {
		handled, err := tryPersonalGitPushPolicy(ctx, cmd, gitfirewall.Repository(destination), updates)
		if handled {
			return err
		}
		return reviewGitUpdates(ctx, cmd, updates)
	}
	if (!managedSettings.Present() || folder && !managedPush()) && approval == (gitfirewall.Approval{}) {
		_, _, err := gitPolicyWithin(ctx, personalPushTimeout(folder))
		switch {
		case err != nil && folder:
			return localSecretsError(cmd, gitfirewall.CheckLocalSecrets(ctx, ".", updates), "push")
		case err != nil:
			return checkPushOffline(ctx, cmd, updates, err)
		}
	}
	return enforceGitUpdates(ctx, cmd, gitfirewall.Repository(destination), updates, approval, false)
}

func overrideSupportedGitCommand(name string) bool {
	switch name {
	case "push", "commit", "merge", "cherry-pick", "rebase", "am", "lfs", "subtree", "check-destination", "check-commit", "check-push":
		return true
	default:
		return false
	}
}

func tryPersonalGitPushPolicy(ctx context.Context, cmd *cobra.Command, repo string, updates []gitfirewall.Update) (bool, error) {
	checkCtx, cancel := context.WithTimeout(ctx, 2*time.Minute)
	defer cancel()
	authCtx, err := resolveCommandAuth(checkCtx)
	if err != nil {
		return false, nil
	}
	client := authCtx.APIClient()
	p, err := gitfirewall.FetchPolicyCached(checkCtx, client)
	if errors.Is(err, gitfirewall.ErrUnavailable) {
		return false, nil
	}
	if err != nil && managedSettings.Present() {
		return true, networkError("%w", err)
	}
	if err != nil {
		return true, checkPushOffline(ctx, cmd, updates, err)
	}
	if !p.HasActiveRules() {
		return false, nil
	}
	if !managedSettings.Present() {
		p = p.ForPersonalDevice()
	}
	return true, enforceGitUpdatesWithPolicy(checkCtx, cmd, authCtx, p, repo, updates, gitfirewall.Approval{}, false)
}

func checkGitReceive(ctx context.Context, cmd *cobra.Command) error {
	const limit = 1 << 20
	data, err := io.ReadAll(io.LimitReader(cmd.InOrStdin(), limit+1))
	if err != nil || len(data) > limit {
		return errors.New("cannot read Git pre-receive records")
	}
	updates, err := gitfirewall.ParseReceive(data)
	if err != nil {
		return errors.New("invalid Git pre-receive records")
	}
	repo, err := gitfirewall.ReceiverRepository(ctx, ".")
	if err != nil {
		return err
	}
	return enforceGitUpdates(ctx, cmd, repo, updates, gitfirewall.Approval{}, true)
}

func enforceGitUpdates(ctx context.Context, cmd *cobra.Command, repo string, updates []gitfirewall.Update, approval gitfirewall.Approval, receive bool) error {
	if (managedPush() || receive) && (!managedSettings.Present() || managedSettings.Org == "" || managedSettings.Host == "") {
		return errors.New("the managed Developer firewall requires a workspace host and organisation. Ask IT to set host and org")
	}

	ctx, cancel := context.WithTimeout(ctx, 2*time.Minute)
	defer cancel()
	authCtx, err := resolveCommandAuth(ctx)
	if err != nil {
		return authError("cannot authenticate the Developer firewall. Check your workspace and run 'nullify auth login'")
	}
	client := authCtx.APIClient()
	var p gitfirewall.Policy
	if receive {
		p, err = gitfirewall.FetchPolicy(ctx, client)
	} else {
		p, err = gitfirewall.FetchPolicyCached(ctx, client)
	}
	if err != nil {
		return networkError("%w", err)
	}
	if !managedSettings.Present() && !receive {
		p = p.ForPersonalDevice()
	}
	return enforceGitUpdatesWithPolicy(ctx, cmd, authCtx, p, repo, updates, approval, receive)
}

type gitFindingDisplay struct {
	limit      int
	total      int
	incomplete []string
	other      []string
}

func (d *gitFindingDisplay) add(findings []gitfirewall.Finding) {
	d.total += len(findings)
	for _, f := range findings {
		if len(d.incomplete) == d.limit {
			break
		}
		if f.Rule != "incomplete" && len(d.incomplete)+len(d.other) >= d.limit {
			continue
		}
		line := chat.SafeLine(fmt.Sprintf("[%s] %s", f.Rule, f.Message))
		if len(line) > 512 {
			line = chat.SafeLine(truncateBytes(line, 512))
		}
		if f.Rule == "incomplete" {
			if !slices.Contains(d.incomplete, line) {
				d.incomplete = append(d.incomplete, line)
			}
		} else {
			d.other = append(d.other, line)
		}
	}
}

func (d gitFindingDisplay) lines() []string {
	lines := slices.Concat(d.incomplete, d.other[:min(len(d.other), d.limit-len(d.incomplete))])
	if omitted := d.total - len(lines); omitted > 0 {
		lines = append(lines, fmt.Sprintf("... and %d more", omitted))
	}
	return lines
}

func printGitFindings(out io.Writer, findings []gitfirewall.Finding) {
	display := gitFindingDisplay{limit: 50}
	display.add(findings)
	for _, line := range display.lines() {
		fmt.Fprintln(out, "Developer firewall", line)
	}
}

func enforceGitUpdatesWithPolicy(ctx context.Context, cmd *cobra.Command, authCtx *commandAuthContext, p gitfirewall.Policy, repo string, updates []gitfirewall.Update, approval gitfirewall.Approval, receive bool) error {
	client := authCtx.APIClient()
	submit, id := approval.Reason != "", approval.ID
	evaluate := p.Evaluate
	if receive {
		evaluate = p.EvaluateReceive
	} else if submit || id != "" {
		evaluate = p.EvaluateForApproval
	}
	result := evaluate(ctx, ".", repo, updates, gitSecretCheck(authCtx, repo, p), gitfirewall.DependencyCheck(client, p, managedGateway()))
	printGitFindings(cmd.ErrOrStderr(), result.Findings)
	if !receive && (submit || id != "") {
		requestID, err := approval.Resolve(ctx, client, repo, p.Revision, updates, result)
		if err != nil {
			return withExitCode(ExitFindings, err)
		}
		if submit {
			return withExitCode(ExitFindings, fmt.Errorf("approval request %s is on file. This push was stopped. After approval, retry with 'nullify git --approval %s push' and the same arguments", requestID, requestID))
		}
		return nil
	}
	phase := "push"
	overrideReason := ""
	if receive {
		phase = "receive"
	} else {
		overrideReason = gitOverrideReason(cmd)
	}
	overridden, evErr := gitfirewall.ReportDecisionEvents(ctx, client, p, phase, repo, updates, result, overrideReason)
	if evErr != nil {
		return withExitCode(ExitFindings, evErr)
	}
	if overridden {
		printGitOverrideRecorded(cmd.ErrOrStderr(), p.OverrideNotifySecurity)
		return nil
	}
	if result.Blocked {
		if !receive && result.OverridableOnly {
			printGitOverrideHint(cmd.ErrOrStderr(), "push", p.OverrideNotifySecurity)
		}
		return withExitCode(ExitFindings, errors.New("the Developer firewall blocked this push"))
	}
	return nil
}

// pushPolicyTimeout bounds the policy lookup of a push that cannot continue without it.
const pushPolicyTimeout = 30 * time.Second

// personalPolicyTimeout bounds the policy lookup of a commit, and of a push to a folder on this computer, when IT does
// not manage the computer. It is short because a push to a server checks the same commits again.
const personalPolicyTimeout = 5 * time.Second

// personalPushTimeout bounds the policy lookup of a push from a computer that IT does not manage.
func personalPushTimeout(folder bool) time.Duration {
	if folder {
		return personalPolicyTimeout
	}
	return 15 * time.Second
}

const maxCommitMsgBytes = 1 << 20

// localSecretsError reports the result of a secrets check that used no policy. Only a secret is an error.
func localSecretsError(cmd *cobra.Command, result gitfirewall.Decision, what string) error {
	printGitFindings(cmd.ErrOrStderr(), result.Findings)
	found := slices.ContainsFunc(result.BlockedFindings, func(f gitfirewall.Finding) bool { return f.Rule == "secrets" })
	if found {
		return withExitCode(ExitFindings, fmt.Errorf("the Developer firewall found a secret in this %s", what))
	}
	return nil
}

// checkPushOffline is the push check when there is no Git policy to read: it scans the outgoing commits for secrets on
// this computer, and says why it checked nothing else. Only a secret stops the push.
func checkPushOffline(ctx context.Context, cmd *cobra.Command, updates []gitfirewall.Update, reason error) error {
	result := gitfirewall.CheckLocalSecrets(ctx, ".", updates)
	err := localSecretsError(cmd, result, "push")
	fmt.Fprintf(cmd.ErrOrStderr(), "%s: %s.\n", secretsOnlyNote("push", result), chat.SafeLine(strings.TrimSuffix(reason.Error(), ".")))
	return err
}

// secretsOnlyNote says what a check without a policy covered. what is "commit" or "push".
func secretsOnlyNote(what string, result gitfirewall.Decision) string {
	if slices.ContainsFunc(result.Findings, func(f gitfirewall.Finding) bool { return f.Rule == "incomplete" }) {
		return "Nullify did not finish the check of this " + what
	}
	return "Nullify checked this " + what + " for secrets only"
}

// checkCommitOffline is the commit check when there is no Git policy to read: it scans the staged changes for secrets on
// this computer, and says what it did not check and why. Only a secret stops the commit.
func checkCommitOffline(cmd *cobra.Command, commitMsgFile, reason string) error {
	reason = chat.SafeLine(strings.TrimSuffix(reason, "."))
	if commitMsgFile != "" {
		message, err := readBoundedFile(commitMsgFile, maxCommitMsgBytes)
		if err != nil {
			fmt.Fprintln(cmd.ErrOrStderr(), "Nullify did not check the commit message: the file cannot be read.")
			return nil
		}
		return localSecretsError(cmd, gitfirewall.CheckLocalMessage(cmd.Context(), message), "commit message")
	}
	result := gitfirewall.CheckLocalStaged(cmd.Context(), ".")
	err := localSecretsError(cmd, result, "commit")
	fmt.Fprintf(cmd.ErrOrStderr(), "%s: %s.\n", secretsOnlyNote("commit", result), reason)
	return err
}

// gitPolicyWithin signs in and reads the Git policy, and stops at the timeout.
func gitPolicyWithin(ctx context.Context, timeout time.Duration) (*commandAuthContext, gitfirewall.Policy, error) {
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	authCtx, err := resolveCommandAuth(ctx)
	if errors.Is(ctx.Err(), context.DeadlineExceeded) {
		return nil, gitfirewall.Policy{}, networkError("Nullify did not answer in time")
	}
	if err != nil {
		return nil, gitfirewall.Policy{}, authError("cannot authenticate the Developer firewall (%w). Check your connection and workspace, or run 'nullify auth login'", err)
	}
	p, err := gitfirewall.FetchPolicyCached(ctx, authCtx.APIClient())
	if err != nil {
		return nil, gitfirewall.Policy{}, networkError("%w", err)
	}
	if !managedSettings.Present() {
		p = p.ForPersonalDevice()
	}
	return authCtx, p, nil
}

func checkGitCommit(ctx context.Context, cmd *cobra.Command, args []string) error {
	commitMsgFile := ""
	for i := 0; i < len(args); i++ {
		switch args[i] {
		case "--launcher", "--hook":
		case "--commit-msg":
			if i+1 >= len(args) {
				return usageError("git check-commit --commit-msg requires a file path")
			}
			i++
			commitMsgFile = args[i]
		default:
			if v, ok := strings.CutPrefix(args[i], "--commit-msg="); ok {
				commitMsgFile = v
			} else {
				return usageError("unsupported git check-commit argument %q", args[i])
			}
		}
	}
	if managedCommit() && (!managedSettings.Present() || managedSettings.Org == "" || managedSettings.Host == "") {
		return errors.New("the managed Developer firewall requires a workspace host and organisation. Ask IT to set host and org")
	}

	const checkTimeout = 2 * time.Minute
	ctx, cancel := context.WithTimeout(ctx, checkTimeout)
	defer cancel()
	policyTimeout := personalPolicyTimeout
	if managedCommit() {
		policyTimeout = checkTimeout
	}
	authCtx, p, err := gitPolicyWithin(ctx, policyTimeout)
	if err != nil {
		if managedCommit() {
			return err
		}
		return checkCommitOffline(cmd, commitMsgFile, err.Error())
	}
	client := authCtx.APIClient()

	repo := currentGitRepoCanonical(ctx)
	var result gitfirewall.Decision
	if commitMsgFile != "" {
		data, readErr := readBoundedFile(commitMsgFile, maxCommitMsgBytes)
		if readErr != nil {
			return errors.New("cannot read Git commit message file")
		}
		result = p.EvaluateCommitMessage(ctx, data, gitSecretCheck(authCtx, repo, p))
	} else {
		result = p.EvaluateStaged(ctx, ".", gitSecretCheck(authCtx, repo, p), gitfirewall.DependencyCheck(client, p, managedGateway()))
	}

	printGitFindings(cmd.ErrOrStderr(), result.Findings)

	overrideReason := gitOverrideReason(cmd)
	headUpdates := currentGitHeadUpdates(ctx)
	overridden, evErr := gitfirewall.ReportDecisionEvents(ctx, client, p, "commit", repo, headUpdates, result, overrideReason)
	if evErr != nil {
		return withExitCode(ExitFindings, evErr)
	}
	if overridden {
		printGitOverrideRecorded(cmd.ErrOrStderr(), p.OverrideNotifySecurity)
		return nil
	}
	if result.Blocked {
		if result.OverridableOnly {
			printGitOverrideHint(cmd.ErrOrStderr(), "commit", p.OverrideNotifySecurity)
		}
		return withExitCode(ExitFindings, errors.New("the Developer firewall blocked this commit"))
	}
	return nil
}

func currentGitHeadUpdates(ctx context.Context) []gitfirewall.Update {
	bin, err := checkedGitBinary()
	if err != nil {
		return nil
	}
	refName := ""
	if out, err := exec.CommandContext(ctx, bin, "symbolic-ref", "--quiet", "HEAD").Output(); err == nil {
		refName = strings.TrimSpace(string(out))
	}
	commitSHA := ""
	if out, err := exec.CommandContext(ctx, bin, "rev-parse", "--verify", "--quiet", "HEAD").Output(); err == nil {
		commitSHA = strings.TrimSpace(string(out))
	}
	if refName == "" && commitSHA != "" {
		refName = "HEAD"
	}
	if refName == "" && commitSHA == "" {
		return nil
	}
	return []gitfirewall.Update{{Ref: refName, New: commitSHA}}
}

func currentGitRepoCanonical(ctx context.Context) string {
	bin, err := checkedGitBinary()
	if err != nil {
		return ""
	}
	return gitRepoCanonical(ctx, bin, ".")
}

func gitRepoCanonical(ctx context.Context, bin, dir string) string {
	if out, err := exec.CommandContext(ctx, bin, "-C", dir, "remote", "get-url", "origin").Output(); err == nil {
		if canonical := gitfirewall.Repository(strings.TrimSpace(string(out))); canonical != "" {
			return canonical
		}
	}
	if out, err := exec.CommandContext(ctx, bin, "-C", dir, "rev-parse", "--show-toplevel").Output(); err == nil {
		top := strings.TrimSpace(string(out))
		if base := filepath.Base(top); base != "" && base != "." && base != string(filepath.Separator) {
			return base
		}
	}
	return ""
}

func reviewGitUpdates(ctx context.Context, cmd *cobra.Command, updates []gitfirewall.Update) error {
	if err := localSecretsError(cmd, gitfirewall.CheckLocalSecrets(ctx, ".", updates), "push"); err != nil {
		return err
	}
	self, err := canonicalGitLauncher()
	if err != nil {
		return err
	}
	for _, u := range updates {
		if u.Delete() {
			continue
		}
		args := []string{"review", "--head", u.New, "-o", review.FormatText}
		if !u.Create() {
			args = append(args, "--base", u.Old)
		}
		run := exec.CommandContext(ctx, self, args...)
		run.Stdout, run.Stderr = cmd.OutOrStdout(), cmd.ErrOrStderr()
		if err := run.Run(); err != nil {
			var exit *exec.ExitError
			if !errors.As(err, &exit) || exit.ExitCode() == 1 || ctx.Err() != nil {
				return errors.New("security review blocked this push")
			}
			fmt.Fprintf(cmd.ErrOrStderr(), "Security review did not complete (exit %d).\n", exit.ExitCode())
		}
	}
	return nil
}

func canonicalGitLauncher() (string, error) {
	self, err := os.Executable()
	if err != nil {
		return "", err
	}
	return filepath.EvalSymlinks(self)
}

func launchGit(ctx context.Context, cmd *cobra.Command, args []string) error {
	self, err := canonicalGitLauncher()
	if err != nil {
		return err
	}
	return launchNativeGit(ctx, cmd, args, self)
}

func checkedGitBinary() (string, error) {
	bin, err := nativeFirewallPath("git")
	if err != nil {
		return "", errors.New("install native Git to use nullify git")
	}
	self, err := os.Executable()
	if err != nil {
		return "", err
	}
	cliInfo, err := os.Stat(self)
	if err != nil {
		return "", err
	}
	gitInfo, err := os.Stat(bin)
	if err != nil || !gitInfo.Mode().IsRegular() || !filepath.IsAbs(bin) || os.SameFile(cliInfo, gitInfo) {
		return "", errors.New("native Git must be a separate executable on an absolute PATH")
	}
	return bin, nil
}

func launchNativeGit(ctx context.Context, cmd *cobra.Command, args []string, self string) error {
	bin, err := checkedGitBinary()
	if err != nil {
		return err
	}
	personal := !managedSettings.Present()
	if personal {
		args = expandGitAlias(ctx, bin, args)
	}
	call, err := parseGitInvocation(args)
	overridden := personal && call.overridden
	if overridden {
		call, err = call.withOverrides(), nil
	}
	if err != nil && personal {
		return runUncheckedGit(ctx, cmd, bin, args, err)
	}
	if err != nil {
		return err
	}
	rest, skipRepoHooks := withoutNoVerify(call.command, call.args)
	if skipRepoHooks && personal {
		call.args = rest
	}

	overrideReason := gitOverrideReason(cmd)
	if overrideReason != "" {
		clean, err := gitfirewall.ValidateOverrideReason(overrideReason)
		if err != nil {
			return usageError("%w", err)
		}
		overrideReason = clean
	}

	dir := ""
	switch call.command {
	case "commit":
		dir = call.pushDir
		if err := parseCommitOptions(call.args); err != nil {
			return err
		}
		hooks, err := prepareCommitHooks(ctx, bin, self, dir, call.commitFlags, overrideReason, skipRepoHooks)
		if err != nil {
			return err
		}
		defer func() { _ = os.RemoveAll(hooks) }()
		args = append(call.commitFlags, "-c", "core.hooksPath="+filepath.ToSlash(hooks), "-c", "hook.pre-commit.enabled=true", "-c", "hook.commit-msg.enabled=true", "commit")
		args = append(args, call.args...)
	case "merge", "cherry-pick", "rebase", "am":
		dir = call.pushDir
		if err := parseNoVerifyOnly(call.command, call.args); err != nil {
			return err
		}
		hooks, err := prepareCommitHooks(ctx, bin, self, dir, call.commitFlags, overrideReason, skipRepoHooks)
		if err != nil {
			return err
		}
		defer func() { _ = os.RemoveAll(hooks) }()
		args = append(call.commitFlags,
			"-c", "core.hooksPath="+filepath.ToSlash(hooks),
			"-c", "hook.pre-commit.enabled=true",
			"-c", "hook.commit-msg.enabled=true",
			"-c", "hook.pre-merge-commit.enabled=true",
			"-c", "hook.pre-applypatch.enabled=true",
			"-c", "hook.applypatch-msg.enabled=true",
			call.command,
		)
		args = append(args, call.args...)
	case "push":
		dir = call.pushDir
		options, err := parsePushOptions(call.args)
		overridden = overridden || personal && err != nil
		if err != nil && !personal {
			return err
		}
		if cmd.Flags().Changed("approval") && options.dryRun {
			return usageError("a dry run cannot consume a Git approval")
		}
		if !personal && usesMachineToken() {
			return authError("checked pushes require 'nullify auth login'. Remove any API token from the environment")
		}
		approval, err := gitApprovalOptions(cmd)
		if err != nil {
			return err
		}
		if !overridden {
			if err := preflightGitPush(ctx, cmd, self, dir, options.target, approval.ID != "" || approval.Reason != "", overrideReason); err != nil {
				return err
			}
		}
		hooks, err := preparePushHooksWithOverride(ctx, bin, self, dir, call.pushFlags, approval, overrideReason, skipRepoHooks)
		if err != nil {
			return err
		}
		defer func() { _ = os.RemoveAll(hooks) }()
		args = append(call.pushFlags, "-c", "core.hooksPath="+filepath.ToSlash(hooks), "-c", "hook.pre-push.enabled=true", "-c", "http.followRedirects=false", "-c", "push.recurseSubmodules=no", "-c", "submodule.recurse=false", "push")
		args = append(args, call.args...)
	case "lfs", "subtree":
		if gitSubcommand(call.args) == "push" {
			dir = call.pushDir
			if overridden && call.command == "lfs" {
				return runUncheckedGit(ctx, cmd, bin, args, errors.New("git LFS runs no hook, and an option can change its destination"))
			}
			if !personal && usesMachineToken() {
				return authError("checked pushes require 'nullify auth login'. Remove any API token from the environment")
			}
			target := extractSubcommandPushTarget(call.command, call.args)
			if !overridden {
				if err := preflightGitPush(ctx, cmd, self, dir, target, false, overrideReason); err != nil {
					return err
				}
			}
			hooks, err := preparePushHooksWithOverride(ctx, bin, self, dir, call.pushFlags, gitfirewall.Approval{}, overrideReason, false)
			if err != nil {
				return err
			}
			defer func() { _ = os.RemoveAll(hooks) }()
			args = append(call.pushFlags, "-c", "core.hooksPath="+filepath.ToSlash(hooks), "-c", "hook.pre-push.enabled=true", "-c", "http.followRedirects=false", call.command)
			args = append(args, call.args...)
		}
	case "send-pack", "http-push", "remote-ext":
		err := usageError("use nullify git push for checked writes")
		if personal {
			return runUncheckedGit(ctx, cmd, bin, args, err)
		}
		return err
	case "":
	default:
		if builtinGitCommands[call.command] {
			break
		}
		if personal {
			value, _ := gitAliasValue(ctx, bin, call.prefix, call.command)
			script, isShell := strings.CutPrefix(value, "!")
			if !isShell || !strings.Contains(script, "git") {
				break
			}
			if isGitShim("git") && len(call.commitFlags) == 0 && !overridden && runtime.GOOS != "windows" {
				return runShellAlias(ctx, cmd, bin, call.pushDir, script, call.args)
			}
			return runUncheckedGit(ctx, cmd, bin, args, errors.New("the alias runs a shell command"))
		}
		if strings.HasPrefix(call.command, "remote-") || gitAlias(ctx, bin, call.prefix, call.command) {
			return usageError("use the native Git command name. Aliases and remote helpers cannot run through this launcher")
		}
	}
	return runNativeGit(ctx, cmd, bin, dir, args, gitChildEnv())
}

// runShellAlias runs the shell command of an alias from the top folder of the repository, as Git does. Git puts its own
// programs first on PATH, so only here do the Git commands of the script go through the launcher.
func runShellAlias(ctx context.Context, cmd *cobra.Command, bin, dir, script string, args []string) error {
	env := gitChildEnv()
	query := exec.CommandContext(ctx, bin, "rev-parse", "--show-toplevel", "--show-prefix")
	query.Dir, query.Env = dir, env
	if out, err := query.Output(); err == nil {
		top, prefix, _ := strings.Cut(strings.TrimSuffix(string(out), "\n"), "\n")
		dir, env = top, append(env, "GIT_PREFIX="+prefix)
	}
	if len(args) > 0 {
		script += ` "$@"`
	}
	return runNativeGit(ctx, cmd, "sh", dir, slices.Concat([]string{"-c", script, script}, args), env)
}

// runUncheckedGit runs a command that the launcher cannot check, and says so. Only a managed computer refuses it.
func runUncheckedGit(ctx context.Context, cmd *cobra.Command, bin string, args []string, reason error) error {
	fmt.Fprintf(cmd.ErrOrStderr(), "Nullify did not check this Git command: %s.\n", chat.SafeLine(strings.TrimSuffix(reason.Error(), ".")))
	env := slices.DeleteFunc(os.Environ(), func(v string) bool { return strings.HasPrefix(strings.ToUpper(v), "NULLIFY_") })
	return runNativeGit(ctx, cmd, bin, "", args, env)
}

func runNativeGit(ctx context.Context, cmd *cobra.Command, bin, dir string, args, env []string) error {
	git := exec.CommandContext(ctx, bin, args...)
	git.Dir = dir
	git.Stdin, git.Stdout, git.Stderr = cmd.InOrStdin(), cmd.OutOrStdout(), cmd.ErrOrStderr()
	git.Env = env
	err := git.Run()
	var exit *exec.ExitError
	if errors.As(err, &exit) {
		cmd.SilenceErrors = true
		return withExitCode(max(1, exit.ExitCode()), err)
	}
	return err
}

// builtinGitCommands lists standard Git commands that Git itself never overrides with aliases.
// Skipping gitAlias() for these avoids spawning an extra `git config --get` subprocess per call.
var builtinGitCommands = map[string]bool{
	"add": true, "apply": true, "archive": true, "bisect": true, "blame": true, "branch": true,
	"cat-file": true, "check-attr": true, "check-ignore": true, "checkout": true, "clean": true,
	"clone": true, "config": true, "count-objects": true, "describe": true, "diff": true,
	"diff-files": true, "diff-index": true, "diff-tree": true, "fetch": true, "for-each-ref": true,
	"format-patch": true, "fsck": true, "gc": true, "grep": true, "hash-object": true, "help": true,
	"init": true, "log": true, "ls-files": true, "ls-remote": true, "ls-tree": true,
	"merge-base": true, "mv": true, "notes": true, "pack-objects": true, "prune": true, "pull": true,
	"reflog": true, "remote": true, "reset": true, "restore": true, "rev-list": true,
	"rev-parse": true, "revert": true, "rm": true, "shortlog": true, "show": true, "show-ref": true,
	"stash": true, "status": true, "submodule": true, "switch": true, "symbolic-ref": true,
	"tag": true, "version": true, "worktree": true,
}

// maxGitAliases bounds the aliases that name other aliases.
const maxGitAliases = 10

// expandGitAlias replaces an alias with its Git command, so that an alias of commit or push gets the same checks. An
// alias that runs a shell command stays as it is.
func expandGitAlias(ctx context.Context, bin string, args []string) []string {
	for range maxGitAliases {
		call, err := parseGitInvocation(args)
		if err != nil && !call.overridden || call.command == "" || checkedGitCommands[call.command] || builtinGitCommands[call.command] {
			return args
		}
		value, _ := gitAliasValue(ctx, bin, call.prefix, call.command)
		words, err := shell.Fields(value, func(name string) string { return "$" + name })
		if err != nil || len(words) == 0 || strings.HasPrefix(value, "!") {
			return args
		}
		args = slices.Concat(call.prefix, words, call.args)
	}
	return args
}

var checkedGitCommands = map[string]bool{"commit": true, "merge": true, "cherry-pick": true, "rebase": true, "am": true,
	"push": true, "send-pack": true, "http-push": true, "remote-ext": true}

func gitAlias(ctx context.Context, bin string, prefix []string, name string) bool {
	_, err := gitAliasValue(ctx, bin, prefix, name)
	var exit *exec.ExitError
	return !errors.As(err, &exit) || exit.ExitCode() != 1
}

func gitAliasValue(ctx context.Context, bin string, prefix []string, name string) (string, error) {
	args := append(slices.Clone(prefix), "--no-pager", "config", "--get", "alias."+name)
	query := exec.CommandContext(ctx, bin, args...)
	query.Env = slices.DeleteFunc(os.Environ(), func(v string) bool {
		upper := strings.ToUpper(v)
		return strings.HasPrefix(upper, "NULLIFY_") || strings.HasPrefix(upper, "GIT_CONFIG=")
	})
	out, err := query.Output()
	return strings.TrimSpace(string(out)), err
}

func gitChildEnv() []string {
	return slices.DeleteFunc(os.Environ(), func(v string) bool {
		key, _, _ := strings.Cut(v, "=")
		upper := strings.ToUpper(key)
		return strings.HasPrefix(upper, "NULLIFY_") ||
			upper == "GIT_CONFIG_PARAMETERS" ||
			upper == "GIT_CONFIG_COUNT" ||
			strings.HasPrefix(upper, "GIT_CONFIG_KEY_") ||
			strings.HasPrefix(upper, "GIT_CONFIG_VALUE_") ||
			upper == "GIT_EXEC_PATH"
	})
}

func shellPath(s string) string {
	return "'" + strings.ReplaceAll(s, "'", "'\\''") + "'"
}

func gitApprovalOptions(cmd *cobra.Command) (gitfirewall.Approval, error) {
	var approval gitfirewall.Approval
	if submit, _ := cmd.Flags().GetBool("request-approval"); submit {
		fmt.Fprint(cmd.ErrOrStderr(), "Reason for the Git approval request (one line, no credentials): ")
		reason, err := bufio.NewReader(io.LimitReader(cmd.InOrStdin(), 514)).ReadString('\n')
		approval.Reason = strings.TrimSpace(reason)
		if (err != nil && !errors.Is(err, io.EOF)) || len(reason) > 513 || len(approval.Reason) == 0 || len(approval.Reason) > 512 || strings.ContainsRune(reason, 0) {
			return approval, usageError("supply a one-line reason of up to 512 bytes")
		}
	}
	approval.ID, _ = cmd.Flags().GetString("approval")
	if cmd.Flags().Changed("approval") && len(approval.ID) != 26 {
		return approval, usageError("provide a Git approval ID")
	}
	return approval, nil
}

func readBoundedFile(path string, maxBytes int64) ([]byte, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }()

	data, err := io.ReadAll(io.LimitReader(f, maxBytes+1))
	if err != nil {
		return nil, err
	}
	if int64(len(data)) > maxBytes {
		return nil, errors.New("file exceeds size limit")
	}
	return data, nil
}

func resolveOriginalHooksDir(ctx context.Context, bin, dir string, extraFlags ...string) (string, error) {
	args := append(slices.Clone(extraFlags), "rev-parse", "--path-format=absolute", "--git-path", "hooks")
	query := exec.CommandContext(ctx, bin, args...)
	query.Dir = dir
	query.Env = gitChildEnv()
	out, err := query.Output()
	if err != nil {
		return "", errors.New("cannot locate this repository's Git hooks")
	}
	original := strings.TrimSuffix(string(out), "\n")
	if !filepath.IsAbs(original) || strings.ContainsAny(original, "\r\n") {
		return "", errors.New("invalid Git hooks directory")
	}
	return original, nil
}

func preparePushHooksWithOverride(ctx context.Context, bin, self, dir string, pushFlags []string, approval gitfirewall.Approval, overrideReason string, skipRepoHooks bool) (string, error) {
	original, err := resolveOriginalHooksDir(ctx, bin, dir, pushFlags...)
	if err != nil {
		return "", err
	}
	tmp, err := filepath.Abs(os.TempDir())
	if err != nil {
		return "", err
	}
	hooks, err := os.MkdirTemp(tmp, "nullify-git-*")
	if err != nil {
		return "", err
	}
	if err := writePushHooksWithOverride(hooks, original, self, approval, overrideReason, skipRepoHooks); err != nil {
		_ = os.RemoveAll(hooks)
		return "", err
	}
	if runtime.GOOS != "windows" {
		if _, err := exec.LookPath(filepath.Join(hooks, "pre-push")); err != nil {
			_ = os.RemoveAll(hooks)
			return "", errors.New("the temporary directory does not permit Git hook execution")
		}
	}
	return hooks, nil
}

func writePushHooks(hooks, original, self string, approval gitfirewall.Approval) error {
	return writePushHooksWithOverride(hooks, original, self, approval, "", false)
}

func writePushHooksWithOverride(hooks, original, self string, approval gitfirewall.Approval, overrideReason string, skipRepoHooks bool) error {
	scope, err := gitScopeArgs()
	if err != nil {
		return err
	}
	command := shellPath(filepath.ToSlash(self))
	for _, arg := range scope {
		command += " " + shellPath(arg)
	}
	command += " git"
	destination := `"$2" && cat`
	if approval.Reason != "" {
		command += " --request-approval"
		destination = `"$2" ` + shellPath(approval.Reason) + " && cat"
	} else if approval.ID != "" {
		command += " --approval=" + shellPath(approval.ID)
	} else if overrideReason != "" {
		command += " --override-reason=" + shellPath(overrideReason)
	}
	block := strings.NewReplacer(`"$2" && cat`, destination, "nullify git check-push --hook", command+" check-push --launcher").Replace(prePushCoreScript)
	script := "#!/bin/sh\n" + block + "\n"
	oldPath := filepath.Join(original, "pre-push")
	old := shellPath(filepath.ToSlash(oldPath))
	if !skipRepoHooks {
		script += "if test -x " + old + "; then exec " + old + " \"$@\"; fi\n"
	}
	if info, err := os.Stat(oldPath); err == nil && !skipRepoHooks && info.Mode().IsRegular() && info.Size() < 1<<20 && info.Mode().Perm()&0111 != 0 {
		content, err := os.ReadFile(oldPath)
		if err != nil {
			return errors.New("cannot read the existing pre-push hook")
		}
		if start, end, ok := findBlock(string(content), prePushHook); ok {
			stripped := string(content)[:start] + string(content)[end:]
			if first, rest, hasNL := strings.Cut(stripped, "\n"); hasNL && (first == "#!/bin/sh" || first == "#!/bin/bash") {
				script = first + "\n" + block + "\n" + rest
			}
		}
	}
	if err := os.WriteFile(filepath.Join(hooks, "pre-push"), []byte(script), 0700); err != nil {
		return err
	}
	for _, name := range []string{"reference-transaction", "post-index-change", "post-rewrite", "pre-auto-gc"} {
		target := shellPath(filepath.ToSlash(filepath.Join(original, name)))
		relay := "#!/bin/sh\nif test -x " + target + "; then exec " + target + " \"$@\"; fi\n"
		if err := os.WriteFile(filepath.Join(hooks, name), []byte(relay), 0700); err != nil {
			return err
		}
	}
	return nil
}

func prepareCommitHooks(ctx context.Context, bin, self, dir string, commitFlags []string, overrideReason string, skipRepoHooks bool) (string, error) {
	original, err := resolveOriginalHooksDir(ctx, bin, dir, commitFlags...)
	if err != nil {
		return "", err
	}
	tmp, err := filepath.Abs(os.TempDir())
	if err != nil {
		return "", err
	}
	hooks, err := os.MkdirTemp(tmp, "nullify-git-commit-*")
	if err != nil {
		return "", err
	}
	if err := writeCommitHooks(hooks, original, self, overrideReason, skipRepoHooks); err != nil {
		_ = os.RemoveAll(hooks)
		return "", err
	}
	if runtime.GOOS != "windows" {
		if _, err := exec.LookPath(filepath.Join(hooks, "pre-commit")); err != nil {
			_ = os.RemoveAll(hooks)
			return "", errors.New("the temporary directory does not permit Git hook execution")
		}
	}
	return hooks, nil
}

// writeCommitHooks writes the hooks that check a commit and then run the hooks of the repository. skipRepoHooks leaves
// out the repository hooks that git commit --no-verify skips.
func writeCommitHooks(hooks, original, self, overrideReason string, skipRepoHooks bool) error {
	scope, err := gitScopeArgs()
	if err != nil {
		return err
	}
	command := shellPath(filepath.ToSlash(self))
	for _, arg := range scope {
		command += " " + shellPath(arg)
	}
	command += " git"
	if overrideReason != "" {
		command += " --override-reason=" + shellPath(overrideReason)
	}

	writeChained := func(hookName, checkCmd string, managedHook gitHook) error {
		script := "#!/bin/sh\n" + checkCmd + " || exit $?\n"
		if skipRepoHooks {
			return os.WriteFile(filepath.Join(hooks, hookName), []byte(script), 0700)
		}
		oldPath := filepath.Join(original, hookName)
		old := shellPath(filepath.ToSlash(oldPath))
		script += "if test -x " + old + "; then exec " + old + " \"$@\"; fi\n"
		if info, err := os.Stat(oldPath); err == nil && info.Mode().IsRegular() && info.Size() < 1<<20 && info.Mode().Perm()&0111 != 0 {
			content, err := os.ReadFile(oldPath)
			if err != nil {
				return fmt.Errorf("cannot read the existing %s hook", hookName)
			}
			if start, end, ok := findBlock(string(content), managedHook); ok {
				stripped := string(content)[:start] + string(content)[end:]
				if first, rest, hasNL := strings.Cut(stripped, "\n"); hasNL && (first == "#!/bin/sh" || first == "#!/bin/bash") {
					script = first + "\n" + checkCmd + " || exit $?\n" + rest
				}
			}
		}
		return os.WriteFile(filepath.Join(hooks, hookName), []byte(script), 0700)
	}

	if err := writeChained("pre-commit", command+" check-commit --launcher", preCommitHook); err != nil {
		return err
	}
	if err := writeChained("pre-merge-commit", command+" check-commit --launcher", preCommitHook); err != nil {
		return err
	}
	if err := writeChained("pre-applypatch", command+" check-commit --launcher", preCommitHook); err != nil {
		return err
	}
	if err := writeChained("commit-msg", command+` check-commit --launcher --commit-msg "$1"`, commitMsgHook); err != nil {
		return err
	}
	if err := writeChained("applypatch-msg", command+` check-commit --launcher --commit-msg "$1"`, commitMsgHook); err != nil {
		return err
	}
	for _, name := range []string{"prepare-commit-msg", "post-commit", "post-rewrite", "reference-transaction", "post-index-change"} {
		target := shellPath(filepath.ToSlash(filepath.Join(original, name)))
		relay := "#!/bin/sh\nif test -x " + target + "; then exec " + target + " \"$@\"; fi\n"
		if err := os.WriteFile(filepath.Join(hooks, name), []byte(relay), 0700); err != nil {
			return err
		}
	}
	return nil
}
