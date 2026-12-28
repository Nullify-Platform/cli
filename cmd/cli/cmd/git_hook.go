package cmd

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"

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
	answer := hookAnswer{kind: kind, out: cmd.OutOrStdout(), errOut: cmd.ErrOrStderr()}
	switch kind {
	case hookClaudeCode, hookCodex, hookCursor:
	default:
		answer.kind = hookClaudeCode
		return answer.write(pkgpolicy.GateWarn, fmt.Sprintf("Nullify did not check Git command: --hook %q is not claude-code, codex or cursor.", kind))
	}

	data, err := io.ReadAll(io.LimitReader(cmd.InOrStdin(), maxHookInputBytes+1))
	if err != nil || len(data) > maxHookInputBytes {
		return answer.write(pkgpolicy.GateDeny, "Developer firewall could not read the hook input")
	}
	var in hookInput
	if err := json.Unmarshal(data, &in); err != nil || (kind != hookCursor && in.ToolName == "") {
		return answer.write(pkgpolicy.GateDeny, "Developer firewall received invalid hook input")
	}

	command := in.ToolInput.Command
	if kind == hookCursor {
		command = in.Command
	} else if in.ToolName != "Bash" && in.ToolName != "PowerShell" {
		return answer.write(pkgpolicy.GateAllow, "")
	}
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
	authCtx, err := resolveCommandAuth(ctx)
	if err != nil {
		return pkgpolicy.GateDeny, "Developer firewall requires workspace access. Run 'nullify auth login' and 'nullify firewall doctor'"
	}
	client := authCtx.APIClient()
	p, err := gitfirewall.FetchPolicyCached(ctx, client)
	if err != nil {
		return pkgpolicy.GateDeny, chat.SafeLine(err.Error())
	}

	bin, err := checkedGitBinary()
	if err != nil {
		return pkgpolicy.GateDeny, chat.SafeLine(err.Error())
	}
	ctx = gitfirewall.WithNativeGit(ctx, bin)
	var warnings []string
	for _, op := range pushes {
		d := p.CheckDestinations(ctx, op.dir, op.target, false)
		if d.Blocked {
			return pkgpolicy.GateDeny, formatGitHookDecision("push", d)
		}
		if !gitPushRouted(ctx, bin, op.dir, op.executable) {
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
