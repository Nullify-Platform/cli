package cmd

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/nullify-platform/cli/internal/agenthook"
	"github.com/nullify-platform/cli/internal/chat"
	"github.com/nullify-platform/cli/internal/gitfirewall"
	"github.com/nullify-platform/cli/internal/localfirewall"
	"github.com/nullify-platform/cli/internal/pkgpolicy"
	"github.com/nullify-platform/cli/internal/scanfile"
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
	if envBypass {
		return pkgpolicy.GateDeny, "Developer firewall blocked this command: GIT_CONFIG_* / GIT_EXEC_PATH environment overrides are prohibited."
	}

	type operation struct {
		dir, target, executable string
	}
	var commits, pushes []operation
	if cwd == "" || !filepath.IsAbs(cwd) {
		cwd = "."
	}
	for _, gitArgs := range gitCalls {
		call, err := parseGitInvocation(gitArgs[1:])
		if err != nil {
			return pkgpolicy.GateDeny, "Developer firewall blocked this command: " + chat.SafeLine(err.Error())
		}
		op := operation{dir: call.pushDir, executable: gitArgs[0]}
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
			commits = append(commits, op)
		case "merge", "cherry-pick", "rebase", "am":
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
		}
	}

	if len(commits) == 0 && len(pushes) == 0 {
		return pkgpolicy.GateAllow, ""
	}

	ctx, cancel := context.WithTimeout(ctx, hookDeadline)
	defer cancel()
	commitOnly := len(pushes) == 0 && !managedSettings.Present()
	policyTimeout := hookDeadline
	if commitOnly {
		policyTimeout = personalPolicyTimeout
	}
	authCtx, p, err := gitPolicyWithin(ctx, policyTimeout)
	if err != nil && commitOnly {
		dirs := make([]string, 0, len(commits))
		for _, op := range commits {
			dirs = append(dirs, op.dir)
		}
		return offlineCommitGate(ctx, dirs, err)
	}
	if err != nil {
		return pkgpolicy.GateDeny, "Developer firewall could not check this command: " + chat.SafeLine(err.Error())
	}
	client := authCtx.APIClient()

	bin, err := checkedGitBinary()
	if err != nil {
		return pkgpolicy.GateDeny, chat.SafeLine(err.Error())
	}
	ctx = gitfirewall.WithNativeGit(ctx, bin)
	warnings := gitFindingDisplay{limit: gitHookFindingLimit}
	for _, op := range pushes {
		d := p.CheckDestinations(ctx, op.dir, op.target, false)
		if d.Blocked {
			return pkgpolicy.GateDeny, formatGitHookDecision("push", d)
		}
		if !gitPushRouted(ctx, bin, op.dir, op.executable) {
			return pkgpolicy.GateDeny, "The outgoing commits could not be verified. Use 'nullify git push' or install the Developer firewall with 'nullify firewall setup'"
		}
		warnings.add(d.WarnFindings)
	}
	for _, op := range commits {
		repo := gitRepoCanonical(ctx, bin, op.dir)
		d := p.EvaluateStaged(ctx, op.dir, gitSecretCheck(authCtx, repo, p), gitfirewall.DependencyCheck(client, p, managedGateway()))
		if d.Blocked {
			return pkgpolicy.GateDeny, formatGitHookDecision("commit", d)
		}
		warnings.add(d.WarnFindings)
	}
	if warnings.total > 0 {
		return pkgpolicy.GateWarn, "Developer firewall warning: " + strings.Join(warnings.lines(), "; ")
	}
	return pkgpolicy.GateAllow, ""
}

// offlineCommitGate is the answer for commits when there is no Git policy to read. It scans the staged changes for
// secrets on this computer, and only a secret stops the commit.
func offlineCommitGate(ctx context.Context, dirs []string, reason error) (pkgpolicy.Gate, string) {
	var failed, files, unread int
	for _, dir := range dirs {
		scan, err := scanfile.ScanStaged(ctx, dir)
		if err != nil {
			failed++
			continue
		}
		if len(scan.Findings) > 0 {
			return pkgpolicy.GateDeny, offlineDenial(scan)
		}
		files += scan.Files
		unread += len(scan.Unread())
	}

	if failed > 0 || unread > 0 || ctx.Err() != nil {
		msg := "Nullify could not complete the local secrets check."
		switch ctx.Err() {
		case context.Canceled:
			msg = "The local secrets check was canceled."
		case context.DeadlineExceeded:
			msg = "The local secrets check timed out."
		}
		return pkgpolicy.GateWarn, fmt.Sprintf("%s Files checked: %d. Unread entries: %d. Repository checks that failed: %d.", msg, files, unread, failed)
	}
	return pkgpolicy.GateWarn, fmt.Sprintf("Nullify checked this commit for secrets only: %s.", chat.SafeLine(strings.TrimSuffix(reason.Error(), ".")))
}

func offlineDenial(scan scanfile.ChangeScan) string {
	display := gitFindingDisplay{limit: gitHookFindingLimit}
	for _, f := range scan.Findings[:min(len(scan.Findings), gitHookFindingLimit)] {
		display.add([]gitfirewall.Finding{{Rule: "secrets", Message: fmt.Sprintf("%s:%d: %s", f.File, f.StartLine, scanfile.RuleName(f))}})
	}
	display.total = len(scan.Findings)
	return "Developer firewall blocked this commit: " + strings.Join(display.lines(), "; ") + ". Remove the reported secrets and rotate any that were shared."
}

const gitHookFindingLimit = 5

func formatGitHookDecision(phase string, d gitfirewall.Decision) string {
	findings := d.BlockedFindings
	if len(findings) == 0 {
		findings = d.Findings
	}
	display := gitFindingDisplay{limit: gitHookFindingLimit}
	display.add(findings)
	return fmt.Sprintf("Developer firewall blocked this %s: %s", phase, strings.Join(display.lines(), "; "))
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

func gitPushRouted(ctx context.Context, bin, dir, executable string) bool {
	home, homeErr := os.UserHomeDir()
	self, selfErr := os.Executable()
	if homeErr == nil && selfErr == nil {
		shims := localfirewall.BinDir(home)
		if localfirewall.IsShim(shims, self, executable) {
			return true
		}
	}
	hooks, err := resolveOriginalHooksDir(ctx, bin, dir)
	if err != nil {
		return false
	}
	path := filepath.Join(hooks, "pre-push")
	info, err := os.Stat(path)
	return err == nil && info.Mode().IsRegular() && info.Mode()&0111 != 0 && hookStatus(path, prePushHook) == "installed"
}
