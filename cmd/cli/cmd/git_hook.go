package cmd

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"github.com/nullify-platform/cli/internal/agenthook"
	"github.com/nullify-platform/cli/internal/chat"
	"github.com/nullify-platform/cli/internal/gitfirewall"
	"github.com/nullify-platform/cli/internal/localfirewall"
	"github.com/nullify-platform/cli/internal/pkgpolicy"
	"github.com/spf13/cobra"
	"mvdan.cc/sh/v3/syntax"
)

func runGitPreToolHook(ctx context.Context, cmd *cobra.Command, args []string) error {
	ctx, cancel := context.WithTimeout(ctx, hookDeadline)
	defer cancel()
	cmd.SilenceErrors = true

	kind := ""
	for i := 0; i < len(args); i++ {
		if args[i] == "--hook" && i+1 < len(args) {
			i++
			kind = args[i]
		} else if v, ok := strings.CutPrefix(args[i], "--hook="); ok {
			kind = v
		}
	}
	answer := hookAnswer{cmd: cmd, agent: agenthook.Agent(kind)}
	if !answer.agent.Known() {
		answer.agent = agenthook.ClaudeCode
		return answer.write(pkgpolicy.GateWarn, fmt.Sprintf("Nullify did not check Git command: --hook %q is not %s.", kind, agenthook.Names()))
	}

	in, err := readHookCall(ctx, cmd, answer.agent)
	if err != nil || in.ToolName == "" {
		return answer.write(pkgpolicy.GateDeny, "Developer firewall received invalid hook input")
	}
	if !in.IsShell() {
		return answer.write(pkgpolicy.GateAllow, "")
	}
	command := in.ToolInput.Command
	if strings.TrimSpace(command) == "" {
		return answer.write(pkgpolicy.GateDeny, "Developer firewall did not receive a shell command")
	}
	if !strings.Contains(strings.ToLower(command), "git") {
		return answer.write(pkgpolicy.GateAllow, "")
	}

	gate, msg := evaluateGitHookCommand(ctx, command, in.Cwd)
	return answer.write(gate, msg)
}

func evaluateGitHookCommand(ctx context.Context, command, cwd string) (pkgpolicy.Gate, string) {
	file, err := syntax.NewParser().Parse(strings.NewReader(command), "")
	personal := !managedSettings.Present()
	if err != nil && !strings.Contains(strings.ToLower(command), "git") {
		return pkgpolicy.GateAllow, ""
	}
	if err != nil && personal {
		return pkgpolicy.GateWarn, "Nullify did not check this command: the shell syntax cannot be read."
	}
	if err != nil {
		return pkgpolicy.GateDeny, "Developer firewall could not parse this command. Run the Git operation separately"
	}
	var gitCalls [][]string
	var envBypass bool
	syntax.Walk(file, func(n syntax.Node) bool {
		call, ok := n.(*syntax.CallExpr)
		if !ok {
			return true
		}
		for _, assign := range call.Assigns {
			if assign.Name != nil {
				upper := strings.ToUpper(assign.Name.Value)
				if upper == "GIT_CONFIG_PARAMETERS" || upper == "GIT_CONFIG_COUNT" ||
					strings.HasPrefix(upper, "GIT_CONFIG_KEY_") || strings.HasPrefix(upper, "GIT_CONFIG_VALUE_") ||
					upper == "GIT_EXEC_PATH" {
					envBypass = true
				}
			}
		}
		if len(call.Args) == 0 {
			return true
		}
		words := make([]string, 0, len(call.Args))
		for _, w := range call.Args {
			words = append(words, hookWordValue(w))
		}
		if name := filepath.Base(words[0]); strings.EqualFold(name, "git") || strings.EqualFold(name, "git.exe") {
			gitCalls = append(gitCalls, words)
		}
		return true
	})

	if len(gitCalls) == 0 {
		return pkgpolicy.GateAllow, ""
	}
	const envDenial = "Developer firewall blocked this command: GIT_CONFIG_* / GIT_EXEC_PATH environment overrides are prohibited."
	if envBypass && !personal {
		return pkgpolicy.GateDeny, envDenial
	}
	type operation struct {
		dir, target, executable string
		// skipsHooks is set when the command skips the installed hooks and no launcher puts the check back.
		skipsHooks bool
	}
	var commits, pushes []operation
	staged, unknown := false, false
	if cwd == "" || !filepath.IsAbs(cwd) {
		cwd = "."
	}
	for _, gitArgs := range gitCalls {
		call, err := parseGitInvocation(gitArgs[1:])
		shim := personal && isGitShim(gitArgs[0])
		overridden := personal && call.overridden && (shim || call.command == "commit" || call.command == "push")
		if overridden {
			call, err = call.withOverrides(), nil
		}
		if err != nil {
			return pkgpolicy.GateDeny, "Developer firewall blocked this command: " + chat.SafeLine(err.Error())
		}
		op := operation{dir: call.pushDir, executable: gitArgs[0], skipsHooks: overridden && !shim}
		if rest, skipped := withoutNoVerify(call.command, call.args); skipped && personal {
			call.args, op.skipsHooks = rest, !shim
		}
		if !filepath.IsAbs(op.dir) {
			op.dir = filepath.Join(cwd, op.dir)
		}
		switch call.command {
		case "send-pack", "http-push", "remote-ext":
			return pkgpolicy.GateDeny, "Developer firewall blocked low-level Git transport command. Use 'git push'."
		case "commit":
			if err := parseCommitOptions(call.args); err != nil {
				return pkgpolicy.GateDeny, "Developer firewall blocked this command: " + chat.SafeLine(err.Error())
			}
			if op.skipsHooks && (staged || commitStages(call.args)) {
				return pkgpolicy.GateDeny, "The Developer firewall cannot check files that this command stages and commits at once without hooks. Stage them first, or remove the option that skips the hooks"
			}
			commits = append(commits, op)
		case "merge", "cherry-pick", "rebase", "am":
			if op.skipsHooks && call.command == "am" {
				return pkgpolicy.GateDeny, "The Developer firewall cannot check the patches that this command commits without hooks. Remove --no-verify"
			}
			if err := parseNoVerifyOnly(call.command, call.args); err != nil {
				return pkgpolicy.GateDeny, "Developer firewall blocked this command: " + chat.SafeLine(err.Error())
			}
			commits = append(commits, op)
		case "push":
			opts, err := parsePushOptions(call.args)
			if err != nil {
				return pkgpolicy.GateDeny, "Developer firewall blocked this command: " + chat.SafeLine(err.Error())
			}
			op.target = opts.target
			pushes = append(pushes, op)
		case "lfs", "subtree":
			if gitSubcommand(call.args) == "push" {
				op.target = extractSubcommandPushTarget(call.command, call.args)
				pushes = append(pushes, op)
			}
		case "add", "rm", "mv", "apply", "restore":
			staged = true
		case "checkout":
			newBranch := slices.ContainsFunc(call.args, func(a string) bool { return slices.Contains([]string{"-b", "-B", "--orphan"}, a) })
			staged = staged || !newBranch
		case "stash":
			staged = staged || slices.Contains([]string{"pop", "apply", "branch"}, gitSubcommand(call.args))
		case "reset":
		default:
			unknown = unknown || !builtinGitCommands[call.command]
		}
	}
	if envBypass && (unknown || len(commits)+len(pushes) > 0) {
		return pkgpolicy.GateDeny, envDenial
	}

	if len(commits) == 0 && len(pushes) == 0 {
		return pkgpolicy.GateAllow, ""
	}
	ctx, cancel := context.WithTimeout(ctx, hookDeadline)
	defer cancel()
	bin, err := checkedGitBinary()
	if err != nil {
		return pkgpolicy.GateDeny, chat.SafeLine(err.Error())
	}
	for _, op := range pushes {
		if op.skipsHooks && gitPushRouted(ctx, bin, op.dir, op.executable) {
			return pkgpolicy.GateDeny, "The Nullify hook checks the outgoing commits of this repository, and this command can skip it. Remove --no-verify and the options that change the Git configuration or the repository"
		}
	}
	policyTimeout := hookDeadline
	if personal {
		policyTimeout = personalPolicyTimeout
	}
	authCtx, p, err := gitPolicyWithin(ctx, policyTimeout)
	if err != nil && personal {
		dirs := make([]string, 0, len(commits))
		for _, op := range commits {
			dirs = append(dirs, op.dir)
		}
		return offlineGitGate(ctx, dirs, err)
	}
	if err != nil {
		return pkgpolicy.GateDeny, "Developer firewall could not check this command: " + chat.SafeLine(err.Error())
	}
	client := authCtx.APIClient()

	ctx = gitfirewall.WithNativeGit(ctx, bin)
	var warnings []string
	for _, op := range pushes {
		d := p.CheckDestinations(ctx, op.dir, op.target, false)
		if d.Blocked {
			return pkgpolicy.GateDeny, formatGitHookDecision("push", d)
		}
		routed := gitPushRouted(ctx, bin, op.dir, op.executable)
		if !routed && personal {
			warnings = append(warnings, "Nullify did not check the outgoing commits. Run 'nullify firewall setup' to check each push")
		}
		if !routed && !personal {
			return pkgpolicy.GateDeny, "The outgoing commits could not be verified. Use 'nullify git push' or install the Developer firewall with 'nullify firewall setup'"
		}
		for _, f := range d.WarnFindings {
			warnings = append(warnings, fmt.Sprintf("[%s] %s", f.Rule, chat.SafeLine(f.Message)))
		}
	}
	for _, op := range commits {
		repo := gitRepoCanonical(ctx, bin, op.dir)
		d := p.EvaluateStaged(ctx, op.dir, gitSecretCheck(authCtx, repo, p), gitfirewall.DependencyCheck(client, p, managedGateway()))
		if d.Blocked {
			return pkgpolicy.GateDeny, formatGitHookDecision("commit", d)
		}
		for _, f := range d.WarnFindings {
			warnings = append(warnings, fmt.Sprintf("[%s] %s", f.Rule, chat.SafeLine(f.Message)))
		}
	}
	if len(warnings) > 0 {
		return pkgpolicy.GateWarn, "Developer firewall warning: " + strings.Join(warnings, "; ")
	}
	return pkgpolicy.GateAllow, ""
}

// offlineGitGate is the answer when there is no Git policy to read. It checks the staged changes of each commit for
// secrets on this computer, and only a secret stops the command. The Git launcher checks a push.
func offlineGitGate(ctx context.Context, dirs []string, reason error) (pkgpolicy.Gate, string) {
	why := chat.SafeLine(strings.TrimSuffix(reason.Error(), "."))
	if len(dirs) == 0 {
		return pkgpolicy.GateWarn, fmt.Sprintf("Nullify did not check the Git policy for this command: %s.", why)
	}
	var notes []string
	for _, dir := range dirs {
		d := gitfirewall.CheckLocalStaged(ctx, dir)
		if d.Blocked {
			return pkgpolicy.GateDeny, formatGitHookDecision("commit", d)
		}
		for _, f := range d.WarnFindings[:min(len(d.WarnFindings), 5)] {
			notes = append(notes, chat.SafeLine(strings.TrimSuffix(f.Message, ".")))
		}
	}
	msg := fmt.Sprintf("Nullify checked this commit for secrets only: %s.", why)
	if len(notes) > 0 {
		msg += " " + strings.Join(notes, "; ") + "."
	}
	return pkgpolicy.GateWarn, msg
}

func formatGitHookDecision(phase string, d gitfirewall.Decision) string {
	var parts []string
	for _, f := range d.BlockedFindings[:min(len(d.BlockedFindings), 5)] {
		parts = append(parts, fmt.Sprintf("[%s] %s", f.Rule, chat.SafeLine(f.Message)))
	}
	if len(parts) == 0 {
		for _, f := range d.Findings[:min(len(d.Findings), 5)] {
			parts = append(parts, fmt.Sprintf("[%s] %s", f.Rule, chat.SafeLine(f.Message)))
		}
	}
	return fmt.Sprintf("Developer firewall blocked this %s: %s", phase, strings.Join(parts, "; "))
}

func hookWordValue(w *syntax.Word) string {
	var b strings.Builder
	for _, part := range w.Parts {
		switch p := part.(type) {
		case *syntax.Lit:
			b.WriteString(p.Value)
		case *syntax.SglQuoted:
			b.WriteString(p.Value)
		case *syntax.DblQuoted:
			for _, inner := range p.Parts {
				if lit, ok := inner.(*syntax.Lit); ok {
					b.WriteString(lit.Value)
				}
			}
		}
	}
	return b.String()
}

// isGitShim reports whether the executable that a command names is the Nullify launcher.
func isGitShim(executable string) bool {
	home, homeErr := os.UserHomeDir()
	self, selfErr := os.Executable()
	return homeErr == nil && selfErr == nil && localfirewall.IsShim(localfirewall.BinDir(home), self, executable)
}

func gitPushRouted(ctx context.Context, bin, dir, executable string) bool {
	if isGitShim(executable) {
		return true
	}
	hooks, err := resolveOriginalHooksDir(ctx, bin, dir)
	if err != nil {
		return false
	}
	path := filepath.Join(hooks, "pre-push")
	info, err := os.Stat(path)
	return err == nil && info.Mode().IsRegular() && info.Mode()&0111 != 0 && hookStatus(path, prePushHook) == "installed"
}
