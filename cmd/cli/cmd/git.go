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

	"github.com/nullify-platform/cli/internal/chat"
	"github.com/nullify-platform/cli/internal/gitfirewall"
	"github.com/spf13/cobra"
)

func init() {
	git := &cobra.Command{
		Use:   "git <command> [arguments...]",
		Short: "Run native Git and check commits and outgoing pushes against your workspace policy",
		Long: `Run native Git. Use 'nullify git commit' and 'nullify git push' for policy-checked commits and pushes. Sign in with 'nullify auth login' first.
Use 'nullify git check-commit' to check staged changes or a commit message file against your workspace policy.
Use 'nullify git check-push <destination>' to check pre-push records on standard input.
Use 'nullify git check-receive' in a bare server pre-receive hook with managed host and org,
and a server-owned nullify.repository URL set in the local Git configuration.`,
		RunE: runGitCommand,
	}
	git.Flags().SetInterspersed(false)
	git.Flags().StringArrayP("directory", "C", nil, "Run Git from this directory")
	git.Flags().Bool("version", false, "Print the native Git version")
	git.Flags().Bool("request-approval", false, "Request a Git firewall approval for this push. Read a one-line reason from stdin")
	git.Flags().String("approval", "", "Consume an approved exception for this exact push")
	git.Flags().String("override-reason", "", "Supply a break-glass justification (min 8 chars) for block_with_override rules; notifies security team")
	git.MarkFlagsMutuallyExclusive("request-approval", "approval", "override-reason")
	rootCmd.AddCommand(git)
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
	switch internal {
	case "check-push", "check-commit", "check-destination", "check-receive":
		bin, err := checkedGitBinary()
		if err != nil {
			return err
		}
		ctx = gitfirewall.WithNativeGit(ctx, bin)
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
	if cmd.Flags().Changed("override-reason") && (len(args) == 0 || (args[0] != "push" && args[0] != "commit")) {
		return usageError("Git --override-reason applies only to commit or push")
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
	if hook && !managedPush() {
		return reviewGitUpdates(ctx, cmd, updates)
	}
	if len(updates) == 0 {
		return nil
	}
	return enforceGitUpdates(ctx, cmd, gitfirewall.Repository(destination), updates, approval, false)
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
		return errors.New("the managed Git firewall requires a workspace host and organisation. Ask IT to set host and org")
	}

	ctx, cancel := context.WithTimeout(ctx, 2*time.Minute)
	defer cancel()
	authCtx, err := resolveCommandAuth(ctx)
	if err != nil {
		return authError("cannot authenticate the Git firewall. Check your workspace and run 'nullify auth login'")
	}
	client := authCtx.APIClient()
	p, err := gitfirewall.FetchPolicy(ctx, client)
	if err != nil {
		return networkError("%w", err)
	}
	submit, id := approval.Reason != "", approval.ID
	evaluate := p.Evaluate
	if receive {
		evaluate = p.EvaluateReceive
	} else if submit || id != "" {
		evaluate = p.EvaluateForApproval
	}
	result := evaluate(ctx, ".", repo, updates, gitSecretCheck(authCtx, repo, p), gitfirewall.DependencyCheck(client, p, managedGateway()))
	for _, f := range result.Findings[:min(len(result.Findings), 50)] {
		fmt.Fprintf(cmd.ErrOrStderr(), "Git firewall [%s] %s\n", f.Rule, chat.SafeLine(f.Message))
	}
	if len(result.Findings) > 50 {
		fmt.Fprintf(cmd.ErrOrStderr(), "Git firewall found %d additional issues.\n", len(result.Findings)-50)
	}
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
		fmt.Fprintln(cmd.ErrOrStderr(), "Git firewall: break-glass override recorded and security team notified.")
		return nil
	}
	if result.Blocked {
		if !receive && result.OverridableOnly {
			fmt.Fprintln(cmd.ErrOrStderr(), `Git firewall: to override (notifies security team), run: nullify git --override-reason "<reason>" push ...`)
		}
		return withExitCode(ExitFindings, errors.New("the Git firewall blocked this push"))
	}
	return nil
}

func checkGitCommit(ctx context.Context, cmd *cobra.Command, args []string) error {
	commitMsgFile := ""
	hook := false
	for i := 0; i < len(args); i++ {
		switch args[i] {
		case "--launcher":
		case "--hook":
			hook = true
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
		return errors.New("the managed Git firewall requires a workspace host and organisation. Ask IT to set host and org")
	}

	ctx, cancel := context.WithTimeout(ctx, 2*time.Minute)
	defer cancel()
	authCtx, err := resolveCommandAuth(ctx)
	if err != nil {
		if hook && !managedCommit() {
			return nil
		}
		return authError("cannot authenticate the Git firewall. Check your workspace and run 'nullify auth login'")
	}
	client := authCtx.APIClient()
	p, err := gitfirewall.FetchPolicy(ctx, client)
	if err != nil {
		if hook && !managedCommit() && errors.Is(err, gitfirewall.ErrUnavailable) {
			return nil
		}
		return networkError("%w", err)
	}

	repo := currentGitRepoCanonical(ctx)
	var result gitfirewall.Decision
	if commitMsgFile != "" {
		const maxCommitMsgBytes = 1 << 20
		data, readErr := readBoundedFile(commitMsgFile, maxCommitMsgBytes)
		if readErr != nil {
			return errors.New("cannot read Git commit message file")
		}
		result = p.EvaluateCommitMessage(ctx, data, gitSecretCheck(authCtx, repo, p))
	} else {
		result = p.EvaluateStaged(ctx, ".", gitSecretCheck(authCtx, repo, p), gitfirewall.DependencyCheck(client, p, managedGateway()))
	}

	for _, f := range result.Findings[:min(len(result.Findings), 50)] {
		fmt.Fprintf(cmd.ErrOrStderr(), "Git firewall [%s] %s\n", f.Rule, chat.SafeLine(f.Message))
	}
	if len(result.Findings) > 50 {
		fmt.Fprintf(cmd.ErrOrStderr(), "Git firewall found %d additional issues.\n", len(result.Findings)-50)
	}

	overrideReason := gitOverrideReason(cmd)
	overridden, evErr := gitfirewall.ReportDecisionEvents(ctx, client, p, "commit", repo, nil, result, overrideReason)
	if evErr != nil {
		return withExitCode(ExitFindings, evErr)
	}
	if overridden {
		fmt.Fprintln(cmd.ErrOrStderr(), "Git firewall: break-glass override recorded and security team notified.")
		return nil
	}
	if result.Blocked {
		if result.OverridableOnly {
			fmt.Fprintln(cmd.ErrOrStderr(), `Git firewall: to override (notifies security team), run: nullify git --override-reason "<reason>" commit ...`)
		}
		return withExitCode(ExitFindings, errors.New("the Git firewall blocked this commit"))
	}
	return nil
}

func currentGitRepoCanonical(ctx context.Context) string {
	bin, err := checkedGitBinary()
	if err != nil {
		return ""
	}
	if out, err := exec.CommandContext(ctx, bin, "remote", "get-url", "origin").Output(); err == nil {
		if canonical := gitfirewall.Repository(strings.TrimSpace(string(out))); canonical != "" {
			return canonical
		}
	}
	if out, err := exec.CommandContext(ctx, bin, "rev-parse", "--show-toplevel").Output(); err == nil {
		top := strings.TrimSpace(string(out))
		if base := filepath.Base(top); base != "" && base != "." && base != string(filepath.Separator) {
			return base
		}
	}
	return ""
}

func reviewGitUpdates(ctx context.Context, cmd *cobra.Command, updates []gitfirewall.Update) error {
	self, err := canonicalGitLauncher()
	if err != nil {
		return err
	}
	for _, u := range updates {
		if u.Delete() {
			continue
		}
		args := []string{"review", "--head", u.New, "-o", "text"}
		if !u.Create() {
			args = append(args, "--base", u.Old)
		}
		review := exec.CommandContext(ctx, self, args...)
		review.Stdout, review.Stderr = cmd.OutOrStdout(), cmd.ErrOrStderr()
		if err := review.Run(); err != nil {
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
	call, err := parseGitInvocation(args)
	if err != nil {
		return err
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
		hooks, err := prepareCommitHooks(ctx, bin, self, dir, call.commitFlags, overrideReason)
		if err != nil {
			return err
		}
		defer func() { _ = os.RemoveAll(hooks) }()
		args = append(call.commitFlags, "-c", "core.hooksPath="+filepath.ToSlash(hooks), "-c", "hook.pre-commit.enabled=true", "-c", "hook.commit-msg.enabled=true", "commit")
		args = append(args, call.args...)
	case "push":
		dir = call.pushDir
		options, err := parsePushOptions(call.args)
		if err != nil {
			return err
		}
		if cmd.Flags().Changed("approval") && options.dryRun {
			return usageError("a dry run cannot consume a Git approval")
		}
		if usesMachineToken() {
			return authError("checked pushes require 'nullify auth login'. Remove any API token from the environment")
		}
		approval, err := gitApprovalOptions(cmd)
		if err != nil {
			return err
		}
		if err := preflightGitPush(ctx, cmd, self, dir, options.target, approval.ID != "" || approval.Reason != ""); err != nil {
			return err
		}
		hooks, err := preparePushHooksWithOverride(ctx, bin, self, dir, approval, overrideReason)
		if err != nil {
			return err
		}
		defer func() { _ = os.RemoveAll(hooks) }()
		args = append(call.pushFlags, "-c", "core.hooksPath="+filepath.ToSlash(hooks), "-c", "hook.pre-push.enabled=true", "-c", "http.followRedirects=false", "-c", "push.recurseSubmodules=no", "-c", "submodule.recurse=false", "push")
		args = append(args, call.args...)
	case "send-pack", "http-push", "remote-ext":
		return usageError("use nullify git push for checked writes")
	case "":
	default:
		if strings.HasPrefix(call.command, "remote-") || gitAlias(ctx, bin, call.prefix, call.command) {
			return usageError("use the native Git command name. Aliases and remote helpers cannot run through this launcher")
		}
	}
	git := exec.CommandContext(ctx, bin, args...)
	git.Dir = dir
	git.Stdin, git.Stdout, git.Stderr = cmd.InOrStdin(), cmd.OutOrStdout(), cmd.ErrOrStderr()
	git.Env = gitChildEnv()
	err = git.Run()
	var exit *exec.ExitError
	if errors.As(err, &exit) {
		cmd.SilenceErrors = true
		return withExitCode(max(1, exit.ExitCode()), err)
	}
	return err
}

func gitAlias(ctx context.Context, bin string, prefix []string, name string) bool {
	args := append(slices.Clone(prefix), "--no-pager", "config", "--get", "alias."+name)
	query := exec.CommandContext(ctx, bin, args...)
	query.Env = slices.DeleteFunc(gitChildEnv(), func(v string) bool { return strings.HasPrefix(strings.ToUpper(v), "GIT_CONFIG=") })
	err := query.Run()
	var exit *exec.ExitError
	return !errors.As(err, &exit) || exit.ExitCode() != 1
}

func gitChildEnv() []string {
	return slices.DeleteFunc(os.Environ(), func(v string) bool { return strings.HasPrefix(strings.ToUpper(v), "NULLIFY_") })
}

func shellPath(s string) string {
	return "'" + strings.ReplaceAll(s, "'", "'\\''") + "'"
}

func gitApprovalOptions(cmd *cobra.Command) (gitfirewall.Approval, error) {
	var approval gitfirewall.Approval
	if submit, _ := cmd.Flags().GetBool("request-approval"); submit {
		fmt.Fprint(cmd.ErrOrStderr(), "Reason for the Git firewall approval request (one line, no credentials): ")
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

func extractGitDirFlags(flags []string) []string {
	var out []string
	for i := 0; i < len(flags); i++ {
		if flags[i] == "--git-dir" && i+1 < len(flags) {
			out = append(out, "--git-dir", flags[i+1])
			i++
		} else if strings.HasPrefix(flags[i], "--git-dir=") {
			out = append(out, flags[i])
		}
	}
	return out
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

func preparePushHooksWithOverride(ctx context.Context, bin, self, dir string, approval gitfirewall.Approval, overrideReason string) (string, error) {
	original, err := resolveOriginalHooksDir(ctx, bin, dir)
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
	if err := writePushHooksWithOverride(hooks, original, self, approval, overrideReason); err != nil {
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
	return writePushHooksWithOverride(hooks, original, self, approval, "")
}

func writePushHooksWithOverride(hooks, original, self string, approval gitfirewall.Approval, overrideReason string) error {
	command := shellPath(filepath.ToSlash(self))
	for _, arg := range gitScopeArgs() {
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
	block := strings.NewReplacer(`"$2" && cat`, destination, "nullify git check-push --hook", command+" check-push --launcher").Replace(prePushScript)
	script := "#!/bin/sh\n" + block + "\n"
	oldPath := filepath.Join(original, "pre-push")
	old := shellPath(filepath.ToSlash(oldPath))
	script += "if test -x " + old + "; then exec " + old + " \"$@\"; fi\n"
	if managedPush() {
		if info, err := os.Stat(oldPath); err == nil && info.Mode().IsRegular() && info.Size() < 1<<20 && info.Mode().Perm()&0111 != 0 {
			content, err := os.ReadFile(oldPath)
			if err != nil {
				return errors.New("cannot read the existing pre-push hook")
			}
			if first, rest, ok := strings.Cut(string(content), "\n"); ok && (first == "#!/bin/sh" || first == "#!/bin/bash") && strings.HasPrefix(rest, prePushHook.block()) {
				script = first + "\n" + block + "\n" + strings.TrimPrefix(rest, prePushHook.block())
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

func prepareCommitHooks(ctx context.Context, bin, self, dir string, commitFlags []string, overrideReason string) (string, error) {
	original, err := resolveOriginalHooksDir(ctx, bin, dir, extractGitDirFlags(commitFlags)...)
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
	if err := writeCommitHooks(hooks, original, self, overrideReason); err != nil {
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

func writeCommitHooks(hooks, original, self, overrideReason string) error {
	command := shellPath(filepath.ToSlash(self))
	for _, arg := range gitScopeArgs() {
		command += " " + shellPath(arg)
	}
	command += " git"
	if overrideReason != "" {
		command += " --override-reason=" + shellPath(overrideReason)
	}

	writeChained := func(hookName, checkCmd string, managedHook gitHook) error {
		script := "#!/bin/sh\n" + checkCmd + " || exit $?\n"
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
	if err := writeChained("commit-msg", command+` check-commit --launcher --commit-msg "$1"`, commitMsgHook); err != nil {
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
