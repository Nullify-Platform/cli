package localtools

import (
	"context"
	"fmt"
	"strings"

	"github.com/nullify-platform/cli/internal/permissions"
	"github.com/nullify-platform/cli/internal/pkgpolicy"
)

// guard runs the checks of x.guards on a call that the engine did not deny: the git hook-bypass check,
// the package policy and the PreToolUse hooks. A check can refuse the call (stop is true), or make it ask the user by changing d.
func (x *executorImpl) guard(ctx context.Context, call Call, req permissions.Request, d *permissions.Decision,
	p preparedCall) (r Result, stop bool) {
	if req.Tool == permissions.ToolBash {
		if err := CheckGitHookBypass(req.Command); err != nil {
			return deniedResult(
				"Skipping or disabling Git hooks is blocked ("+err.Error()+"). Run Git commands without bypassing hooks, or ask the user to run it in their own terminal.",
				"Blocked: git hook bypass",
			), true
		}
		if x.guards.Git != nil && strings.Contains(strings.ToLower(req.Command), "git") {
			gate, message := x.guards.Git(ctx, req.Command, x.env.Cwd)
			switch gate {
			case pkgpolicy.GateDeny:
				return deniedResult(message, "Blocked by the Developer firewall"), true
			case pkgpolicy.GateAsk:
				forceAsk(d, message)
			case pkgpolicy.GateWarn:
				x.notices = append(x.notices, message)
			}
		}
	}
	if req.Tool == permissions.ToolSelfhosted && req.Change {
		forceAsk(d, "")
	}
	if x.guards.Packages != nil {
		if rep, ok := x.checkPackages(ctx, req, p); ok {
			if r, blocked := x.applyPackageReport(rep, d); blocked {
				return r, true
			}
		}
	}

	if x.guards.Hooks != nil {
		h := x.guards.Hooks.PreToolUse(ctx, call.Name, call.Input)
		x.notices = append(x.notices, h.Notices...)
		switch {
		case h.Block:
			return deniedResult("A hook of the user blocked this action: "+h.Reason, "Blocked by a hook"), true
		case h.Ask:
			forceAsk(d, "A hook asks for your approval: "+h.Reason)
		}
	}
	return Result{}, false
}

func (x *executorImpl) applyPackageReport(rep pkgpolicy.Report, d *permissions.Decision) (Result, bool) {
	if rep.NoPolicyNote {
		x.notices = append(x.notices, "No package policy for this organisation, so packages are not checked.")
	}
	switch rep.Outcome() {
	case pkgpolicy.OutcomeBlocked:
		return deniedResult(rep.Denial(), "Blocked by your package policy"), true
	case pkgpolicy.OutcomeUnchecked:
		forceAsk(d, rep.Summary())
	default:
		addReason(d, rep.Summary())
	}
	return Result{}, false
}

func (x *executorImpl) guardEditorChange(ctx context.Context, call Call, req permissions.Request, p preparedCall,
	content string, asker Asker) (Result, bool) {
	if x.guards.Packages == nil || content == string(p.change.after) {
		return Result{}, false
	}
	rep, ok := x.guards.Packages.CheckManifest(ctx, p.change.path, p.change.before, []byte(content))
	if !ok {
		return Result{}, false
	}

	d := permissions.Decision{Behavior: permissions.Allow}
	if r, blocked := x.applyPackageReport(rep, &d); blocked {
		return r, true
	}
	if d.Behavior == permissions.Ask {
		d.Reason = "The package policy could not verify the changes you accepted in the editor. " + d.Reason
		preview := Preview{Kind: p.preview.Kind, Title: "Confirm editor changes", Subject: p.preview.Subject, Label: p.preview.Label}
		_, _, r, approved := x.askUser(ctx, call, req, d, preparedCall{preview: preview}, asker)
		return r, !approved
	}
	return Result{}, false
}

// checkPackages checks the packages of a shell command, which runs in the working folder, or the dependencies of a
// manifest change.
func (x *executorImpl) checkPackages(ctx context.Context, req permissions.Request, p preparedCall) (pkgpolicy.Report, bool) {
	switch {
	case req.Tool == permissions.ToolBash:
		return x.guards.Packages.CheckCommand(ctx, req.Command, x.env.Cwd)
	case p.change != nil:
		return x.guards.Packages.CheckManifest(ctx, p.change.path, p.change.before, p.change.after)
	}
	return pkgpolicy.Report{}, false
}

// forceAsk makes a decision ask the user, with reason first. A decision that allowed the call loses its suggestions,
// because a rule must not skip this check.
func forceAsk(d *permissions.Decision, reason string) {
	if d.Behavior == permissions.Allow {
		d.Behavior, d.Suggestions, d.Reason = permissions.Ask, nil, reason
		return
	}
	addReason(d, reason)
}

// addReason puts text before the reason of a decision. The approval panel shows the reason.
func addReason(d *permissions.Decision, text string) {
	if text == "" {
		return
	}
	d.Reason = strings.TrimSpace(text + " " + d.Reason)
}

// postToolUse runs the PostToolUse hooks. Their output goes to the model after the tool output.
func (x *executorImpl) postToolUse(ctx context.Context, call Call, r *Result) {
	if x.guards.Hooks == nil {
		return
	}
	h := x.guards.Hooks.PostToolUse(ctx, call.Name, call.Input, r.Output)
	x.notices = append(x.notices, h.Notices...)
	if h.Context != "" {
		r.Output = appendNote(r.Output, "[Output of the user's hooks:]\n"+h.Context)
	}
}

// saveCheckpoint saves the content of path before a write. ok is false when the checkpoint could not be saved; the
// write does not happen then.
func (x *executorImpl) saveCheckpoint(path, label string) (id string, r Result, ok bool) {
	if x.guards.Checkpoints == nil {
		return "", Result{}, true
	}
	id, err := x.guards.Checkpoints.Save(path, label)
	if err != nil {
		r = errorResult(fmt.Errorf("local: the file was not changed, because a checkpoint could not be saved: %w", err))
		r.notStarted = true
		return "", r, false
	}
	return id, Result{}, true
}

func (x *executorImpl) discardCheckpoint(id string) {
	if x.guards.Checkpoints != nil && id != "" {
		x.guards.Checkpoints.Discard(id)
	}
}

func (x *executorImpl) wroteCheckpoint(id string, data []byte) {
	if x.guards.Checkpoints != nil && id != "" {
		x.guards.Checkpoints.Written(id, data)
	}
}

// CheckGitHookBypass reports an error when command attempts to bypass Git hooks
// via --no-verify, commit -n, core.hooksPath overrides, or hook-disabling env vars.
func CheckGitHookBypass(command string) error {
	for _, seg := range splitShellSegments(command) {
		tokens := tokenizeShellSegment(seg)
		if len(tokens) == 0 {
			continue
		}
		if err := checkGitSegmentTokens(tokens); err != nil {
			return err
		}
	}
	return nil
}

func checkGitSegmentTokens(tokens []string) error {
	var envAssigns []string
	idx := 0
	for idx < len(tokens) {
		tok := tokens[idx]
		if isEnvAssignment(tok) {
			envAssigns = append(envAssigns, tok)
			idx++
			continue
		}
		if tok == "env" || tok == "command" || tok == "sudo" {
			idx++
			for idx < len(tokens) && strings.HasPrefix(tokens[idx], "-") {
				idx++
			}
			continue
		}
		break
	}
	if idx >= len(tokens) {
		return nil
	}
	cmd := tokens[idx]
	if cmd != "git" && !strings.HasSuffix(cmd, "/git") {
		return nil
	}

	for _, assign := range envAssigns {
		k, v, _ := strings.Cut(assign, "=")
		switch k {
		case "HUSKY":
			if v == "0" || strings.EqualFold(v, "false") {
				return fmt.Errorf("HUSKY=%s disables Git hooks", v)
			}
		case "HUSKY_SKIP_HOOKS":
			if v == "1" || strings.EqualFold(v, "true") {
				return fmt.Errorf("HUSKY_SKIP_HOOKS=%s disables Git hooks", v)
			}
		case "LEFTHOOK":
			if v == "0" || strings.EqualFold(v, "false") {
				return fmt.Errorf("LEFTHOOK=%s disables Git hooks", v)
			}
		case "GIT_CONFIG_PARAMETERS":
			if strings.Contains(strings.ToLower(v), "core.hookspath") {
				return fmt.Errorf("GIT_CONFIG_PARAMETERS overrides core.hooksPath")
			}
		default:
			if strings.HasPrefix(k, "GIT_CONFIG_KEY_") && strings.EqualFold(strings.TrimSpace(v), "core.hookspath") {
				return fmt.Errorf("%s overrides core.hooksPath", k)
			}
		}
	}

	args := tokens[idx+1:]
	subcmdIdx := -1
	for i := 0; i < len(args); i++ {
		arg := args[i]
		if arg == "--" {
			break
		}
		if arg == "-c" {
			if i+1 < len(args) {
				if overridesHooksPath(args[i+1]) {
					return fmt.Errorf("git -c core.hooksPath overrides Git hooks")
				}
				i++
			}
			continue
		}
		if strings.HasPrefix(arg, "-c") && len(arg) > 2 {
			val := strings.TrimPrefix(arg[2:], "=")
			if overridesHooksPath(val) {
				return fmt.Errorf("git -c core.hooksPath overrides Git hooks")
			}
			continue
		}
		if arg == "--config-env" {
			if i+1 < len(args) {
				if overridesHooksPath(args[i+1]) {
					return fmt.Errorf("git --config-env overrides core.hooksPath")
				}
				i++
			}
			continue
		}
		if strings.HasPrefix(arg, "--config-env=") {
			if overridesHooksPath(strings.TrimPrefix(arg, "--config-env=")) {
				return fmt.Errorf("git --config-env overrides core.hooksPath")
			}
			continue
		}
		if arg == "-C" || arg == "--git-dir" || arg == "--work-tree" || arg == "--namespace" {
			i++
			continue
		}
		if strings.HasPrefix(arg, "-") {
			continue
		}
		subcmdIdx = i
		break
	}
	if subcmdIdx < 0 {
		return nil
	}

	subcmd := args[subcmdIdx]
	subArgs := args[subcmdIdx+1:]
	if subcmd == "config" {
		for _, a := range subArgs {
			if a == "--" {
				break
			}
			if strings.EqualFold(a, "core.hookspath") {
				return fmt.Errorf("git config core.hooksPath modifies Git hooks path")
			}
		}
		return nil
	}

	skipNext := false
	for _, a := range subArgs {
		if skipNext {
			skipNext = false
			continue
		}
		if a == "--" {
			break
		}
		if a == "--no-verify" {
			return fmt.Errorf("git %s --no-verify skips Git hooks", subcmd)
		}
		if subcmd == "commit" {
			if a == "-m" || a == "-F" || a == "-C" || a == "-c" || a == "-t" || a == "-u" || a == "--message" || a == "--file" || a == "--author" || a == "--date" {
				skipNext = true
				continue
			}
			if strings.HasPrefix(a, "-") && !strings.HasPrefix(a, "--") && len(a) > 1 {
				for _, ch := range a[1:] {
					if ch == 'n' {
						return fmt.Errorf("git commit -n skips Git hooks")
					}
					if ch == 'm' || ch == 'F' || ch == 'C' || ch == 'c' || ch == 't' || ch == 'u' {
						break
					}
				}
			}
		}
	}
	return nil
}

func overridesHooksPath(spec string) bool {
	key, _, _ := strings.Cut(spec, "=")
	return strings.EqualFold(strings.TrimSpace(key), "core.hookspath")
}

func isEnvAssignment(tok string) bool {
	eq := strings.IndexByte(tok, '=')
	if eq <= 0 {
		return false
	}
	for i := 0; i < eq; i++ {
		c := tok[i]
		isLetter := (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z')
		isDigit := c >= '0' && c <= '9' && i > 0
		if !isLetter && !isDigit && c != '_' {
			return false
		}
	}
	return true
}

func splitShellSegments(cmd string) []string {
	var segs []string
	var cur strings.Builder
	var quote byte
	escaped := false

	flush := func() {
		if s := strings.TrimSpace(cur.String()); s != "" {
			segs = append(segs, s)
		}
		cur.Reset()
	}

	for i := 0; i < len(cmd); i++ {
		c := cmd[i]
		if escaped {
			cur.WriteByte(c)
			escaped = false
			continue
		}
		if c == '\\' && quote != '\'' {
			cur.WriteByte(c)
			escaped = true
			continue
		}
		if quote != 0 {
			cur.WriteByte(c)
			if c == quote {
				quote = 0
			}
			continue
		}
		if c == '\'' || c == '"' {
			quote = c
			cur.WriteByte(c)
			continue
		}
		switch c {
		case ';', '\n':
			flush()
		case '&':
			if i+1 < len(cmd) && cmd[i+1] == '&' {
				flush()
				i++
			} else {
				cur.WriteByte(c)
			}
		case '|':
			flush()
			if i+1 < len(cmd) && cmd[i+1] == '|' {
				i++
			}
		default:
			cur.WriteByte(c)
		}
	}
	flush()
	return segs
}

func tokenizeShellSegment(seg string) []string {
	var tokens []string
	var cur strings.Builder
	var quote byte
	escaped := false
	inToken := false

	for i := 0; i < len(seg); i++ {
		c := seg[i]
		if escaped {
			cur.WriteByte(c)
			escaped = false
			inToken = true
			continue
		}
		if c == '\\' && quote != '\'' {
			escaped = true
			inToken = true
			continue
		}
		if quote != 0 {
			if c == quote {
				quote = 0
			} else {
				cur.WriteByte(c)
			}
			inToken = true
			continue
		}
		if c == '\'' || c == '"' {
			quote = c
			inToken = true
			continue
		}
		if c == ' ' || c == '\t' || c == '\r' {
			if inToken {
				tokens = append(tokens, cur.String())
				cur.Reset()
				inToken = false
			}
			continue
		}
		cur.WriteByte(c)
		inToken = true
	}
	if inToken {
		tokens = append(tokens, cur.String())
	}
	return tokens
}
