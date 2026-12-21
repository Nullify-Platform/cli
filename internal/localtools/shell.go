package localtools

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"time"

	"github.com/nullify-platform/cli/internal/permissions"
	"github.com/nullify-platform/cli/internal/pkgpolicy"
)

type shellTool struct {
	in      shellInput
	timeout time.Duration
}

func (t *shellTool) request(_ *executorImpl, raw json.RawMessage) (permissions.Request, error) {
	if err := decodeInput(raw, []string{"command"}, &t.in); err != nil {
		return permissions.Request{}, err
	}
	if strings.TrimSpace(t.in.Command) == "" {
		return permissions.Request{}, fmt.Errorf("%w: command must not be empty", ErrInvalidInput)
	}
	if strings.ContainsRune(t.in.Command, 0) {
		return permissions.Request{}, fmt.Errorf("%w: command must not contain a NUL byte", ErrInvalidInput)
	}
	if lines := strings.Count(t.in.Command, "\n") + 1; lines > maxShellLines || len(t.in.Command) > maxShellCommand {
		return permissions.Request{}, fmt.Errorf("%w: it has %s and %d bytes, and the limits are %d lines and %d bytes, "+
			"so that the user sees all of it before approving; split it into shorter commands", ErrCommandTooLong,
			plural(lines, "line", "lines"), len(t.in.Command), maxShellLines, maxShellCommand)
	}
	if err := checkSize("description", t.in.Description, maxDescription); err != nil {
		return permissions.Request{}, err
	}
	if err := checkRange("timeout", t.in.Timeout, int(shellMinTimeout/time.Millisecond),
		int(shellMaxTimeout/time.Millisecond)); err != nil {
		return permissions.Request{}, err
	}
	t.timeout = shellDefaultTimeout
	if t.in.Timeout != nil {
		t.timeout = time.Duration(*t.in.Timeout) * time.Millisecond
	}
	return permissions.Request{Tool: permissions.ToolBash, Command: t.in.Command}, nil
}

func (t *shellTool) prepare(_ context.Context, x *executorImpl, _ permissions.Decision) (preparedCall, error) {
	oneLine := displaySafe(strings.TrimSpace(t.in.Command), false)
	return preparedCall{
		preview: Preview{
			Kind:        PreviewShell,
			Title:       "Bash command",
			Subject:     visibleCommand(t.in.Command),
			Description: displaySafe(t.in.Description, false),
			Label:       "Bash(" + cutRunes(oneLine, labelMaxRunes) + ")",
		},
		run: func(ctx context.Context, progress func(string)) Result {
			return x.runShell(ctx, t.in.Command, t.timeout, progress)
		},
	}, nil
}

// runUserCommand runs a command that the user typed. It does not take the lock of model calls, so a new turn never
// waits for it.
func (x *executorImpl) runUserCommand(ctx context.Context, command string) Result {
	if r, ok := checkTimeLeft(ctx); !ok {
		return r
	}
	if x.env.ReadOnly {
		return deniedResult("Commands do not run in a read-only session.", "Read-only")
	}
	if err := x.checkTrust(); err != nil {
		return deniedResult("This folder is not trusted, so commands cannot run here.", "Not trusted")
	}
	if !hasShell(x.env.OS) {
		return errorResult(ErrShellUnsupported)
	}
	if strings.TrimSpace(command) == "" {
		return errorResult(fmt.Errorf("%w: the command is empty", ErrInvalidInput))
	}
	decision, _ := x.engine.Decide(ctx, "user-command", permissions.Request{Tool: permissions.ToolBash, Command: command})
	if decision.Behavior == permissions.Deny || decision.Behavior == permissions.Ask && decision.Source == permissions.SourceManaged {
		return deniedResult(denialText(decision), "Denied: "+decision.Reason)
	}
	if checker := x.guards.Packages; checker != nil {
		if report, ok := checker.CheckCommand(ctx, command, x.env.Cwd); ok {
			switch report.Outcome() {
			case pkgpolicy.OutcomeBlocked:
				return deniedResult(report.Denial(), "Blocked by your package policy")
			case pkgpolicy.OutcomeUnchecked:
				return deniedResult(report.Text(), "Package check incomplete")
			}
		}
	}
	r := x.runShell(ctx, command, shellDefaultTimeout, nil)
	r.notStarted = false
	return r
}

// runShell runs a command in the working directory and waits for it. The timeout is cut so that the command ends
// minTimeLeft before the server stops waiting. When it ends, the processes left in its process group are stopped. A
// process that moves to a different group or session is not stopped.
func (x *executorImpl) runShell(ctx context.Context, command string, timeout time.Duration, progress func(string)) Result {
	if deadline, ok := ctx.Deadline(); ok {
		timeout = min(timeout, time.Until(deadline)-minTimeLeft)
	}
	runCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	cmd, err := shellCommand(runCtx, command)
	if err != nil {
		return errorResult(err)
	}
	out := &capture{}
	cmd.Dir = x.env.Cwd
	cmd.Env = childEnv(os.Environ())
	if launch := x.guards.ShellLaunch; launch != nil {
		path, args, err := launch(runCtx, command)
		if err != nil {
			return deniedResult(err.Error(), "Blocked by managed tool policy")
		}
		if path != "" {
			cmd.Path = path
			cmd.Args = append([]string{path}, args...)
		}
	}
	if host := x.env.ProcessHost; host != nil {
		path, args, err := host(cmd.Path, cmd.Args)
		if err != nil {
			r := errorResult(fmt.Errorf("start the command: %w", err))
			r.notStarted = true
			return r
		}
		cmd.Path, cmd.Args = path, args
	}
	cmd.Stdout = out
	cmd.Stderr = out
	if err := cmd.Start(); err != nil {
		r := errorResult(fmt.Errorf("start the command: %w", err))
		if ctx.Err() != nil {
			r = Result{Output: "[Interrupted by the user.]", Outcome: OutcomeError, Summary: "Interrupted"}
		}
		r.notStarted = true
		return r
	}

	done := make(chan error, 1)
	go func() { done <- cmd.Wait() }()
	waitErr := waitWithProgress(done, out, progress)
	stopProcessGroup(cmd)

	text, total := out.output()
	lines := countLines(text)
	if total > int64(shellHeadBytes+shellTailBytes) {
		text += fmt.Sprintf("\n[%d bytes of output in total.]", total)
	}
	switch {
	case ctx.Err() != nil:
		return Result{Output: appendNote(text, "[Interrupted by the user.]"), Outcome: OutcomeError, Summary: "Interrupted"}
	case runCtx.Err() != nil:
		note := fmt.Sprintf("[The command timed out after %s and was stopped.]", timeout.Round(time.Second))
		return Result{Output: appendNote(text, note), Outcome: OutcomeError,
			Summary: "Timed out after " + timeout.Round(time.Second).String()}
	}
	code := 0
	var exitErr *exec.ExitError
	if errors.As(waitErr, &exitErr) {
		code = exitErr.ExitCode()
	} else if waitErr != nil && !errors.Is(waitErr, exec.ErrWaitDelay) {
		return errorResult(fmt.Errorf("run the command: %w", waitErr))
	}
	status := fmt.Sprintf("Exit %d", code)
	if sig, ok := exitSignal(exitErr); ok {
		status = "Killed by " + sig
		text = appendNote(text, "[killed by "+sig+"]")
	} else if code != 0 {
		text = appendNote(text, fmt.Sprintf("[exit code %d]", code))
	}
	if strings.TrimSpace(text) == "" {
		text = "(no output)"
	}
	return okResult(text, status+" · "+plural(lines, "line", "lines"))
}

// visibleCommand returns a command for the approval panel. Newlines stay. A tab shows as ‹tab› and every other rune
// outside printable ASCII shows as ‹U+XXXX›, so that each character on the screen takes one cell and nothing is
// hidden. The marks are outside ASCII, so text that the command holds cannot look like them.
func visibleCommand(command string) string {
	var b strings.Builder
	for _, r := range command {
		switch {
		case r == '\n' || (r >= 0x20 && r < 0x7f):
			b.WriteRune(r)
		case r == '\t':
			b.WriteString("‹tab›")
		default:
			fmt.Fprintf(&b, "‹U+%04X›", r)
		}
	}
	return b.String()
}

// waitWithProgress waits for the command and passes its current output line to progress from this goroutine.
func waitWithProgress(done <-chan error, out *capture, progress func(string)) error {
	if progress == nil {
		return <-done
	}
	ticker := time.NewTicker(shellProgressEvery)
	defer ticker.Stop()
	last := ""
	for {
		select {
		case err := <-done:
			return err
		case <-ticker.C:
			if line := out.progressLine(); line != last {
				last = line
				progress(line)
			}
		}
	}
}

func appendNote(text, note string) string {
	if text == "" {
		return note
	}
	return strings.TrimRight(text, "\n") + "\n" + note
}

// secretEnvSuffixes are the ends of environment variable names that hold secrets, such as GITHUB_TOKEN,
// OPENAI_API_KEY and AWS_SECRET_ACCESS_KEY. A name that is one of them without the leading underscore, such as
// API_KEY, also holds a secret.
var secretEnvSuffixes = []string{
	"TOKEN", "_API_KEY", "_APIKEY", "SECRET", "_SECRET_KEY", "_ACCESS_KEY", "_ACCESS_KEY_ID", "_PRIVATE_KEY", "PASSWORD",
	"_PASSWD", "_CREDENTIALS_JSON", "_DSN", "_CONNECTION_STRING", "DATABASE_URL",
}

// secretEnvNameEnds are more ends of names that hold secrets, such as STRIPE_KEY, MYSQL_PWD, NPM_CONFIG__AUTH and
// SLACK_WEBHOOK_URL. They apply only as ends of a longer name, so PWD and KEY are kept.
var secretEnvNameEnds = []string{"_KEY", "_PASS", "_PWD", "_AUTH", "_COOKIE", "_SESSION", "WEBHOOK", "WEBHOOK_URL"}

// secretEnv reports whether the environment variable likely holds a secret: its name, in upper case, ends with one
// of secretEnvSuffixes or secretEnvNameEnds, or is one of secretEnvSuffixes without the leading underscore (API_KEY,
// SECRET_KEY, DSN), or its value holds a URL with credentials (see urlHasCredentials). Commands send their output to
// Nullify, so these never reach them.
func secretEnv(name, value string) bool {
	upper := strings.ToUpper(name)
	for _, suffix := range secretEnvSuffixes {
		if strings.HasSuffix(upper, suffix) || upper == strings.TrimPrefix(suffix, "_") {
			return true
		}
	}
	for _, end := range secretEnvNameEnds {
		if strings.HasSuffix(upper, end) && upper != end {
			return true
		}
	}
	return urlHasCredentials(value)
}

// urlHasCredentials reports whether value is a URL with a password, such as postgres://user:pass@host/db, or with a
// user name that can be a token, such as https://ghp_x@github.com/. A user name alone in an ssh URL, such as
// ssh://me@build, is not a secret.
func urlHasCredentials(value string) bool {
	scheme, rest, ok := strings.Cut(strings.TrimSpace(value), "://")
	if !ok {
		return false
	}
	authority, _, _ := strings.Cut(rest, "/")
	userinfo, _, ok := strings.Cut(authority, "@")
	if !ok {
		return false
	}
	scheme = strings.ToLower(scheme)
	ssh := scheme == "ssh" || strings.HasSuffix(scheme, "+ssh") || strings.HasPrefix(scheme, "ssh+")
	return strings.Contains(userinfo, ":") || !ssh
}

// childEnv removes the Nullify token and other secrets (see secretEnv) and variables that make a shell run startup
// files, and turns off pagers and prompts. It also sets the git option safe.bareRepository=explicit, so git does not
// use a bare repository that it finds in the folder. Files in a bare repository can make git run commands, and the
// model can write those files.
//
// Git options given by GIT_CONFIG_COUNT with GIT_CONFIG_KEY_n and GIT_CONFIG_VALUE_n are kept as pairs: a pair whose
// key or value holds a secret is removed whole, and the others are numbered again, because git refuses to run when
// a pair is not complete. safe.bareRepository is added after them. When GIT_CONFIG_COUNT is not a valid count, or a
// pair is missing, the git variables are not changed, and git refuses to run.
func childEnv(environ []string) []string {
	drop := map[string]bool{
		"NULLIFY_TOKEN": true, "CDPATH": true, "BASH_ENV": true, "ENV": true, "PROMPT_COMMAND": true,
		"GIT_PAGER": true, "PAGER": true, "GIT_TERMINAL_PROMPT": true, "TERM": true,
	}
	vars := map[string]string{}
	for _, kv := range environ {
		name, value, _ := strings.Cut(kv, "=")
		vars[name] = value
	}
	gitCount, gitPairs := gitConfigCount(vars)

	out := make([]string, 0, len(environ)+7)
	for _, kv := range environ {
		name, value, _ := strings.Cut(kv, "=")
		if drop[name] || secretEnv(name, value) {
			continue
		}
		if gitPairs && (name == "GIT_CONFIG_COUNT" || strings.HasPrefix(name, "GIT_CONFIG_KEY_") ||
			strings.HasPrefix(name, "GIT_CONFIG_VALUE_")) {
			continue
		}
		out = append(out, kv)
	}
	out = append(out, "GIT_PAGER=cat", "PAGER=cat", "GIT_TERMINAL_PROMPT=0", "TERM=dumb")
	if !gitPairs {
		return out
	}

	kept := 0
	for i := range gitCount {
		key, value := vars[fmt.Sprintf("GIT_CONFIG_KEY_%d", i)], vars[fmt.Sprintf("GIT_CONFIG_VALUE_%d", i)]
		if urlHasCredentials(key) || urlHasCredentials(value) {
			continue
		}
		out = append(out, fmt.Sprintf("GIT_CONFIG_KEY_%d=%s", kept, key), fmt.Sprintf("GIT_CONFIG_VALUE_%d=%s", kept, value))
		kept++
	}
	return append(out, fmt.Sprintf("GIT_CONFIG_COUNT=%d", kept+1),
		fmt.Sprintf("GIT_CONFIG_KEY_%d=safe.bareRepository", kept),
		fmt.Sprintf("GIT_CONFIG_VALUE_%d=explicit", kept))
}

// gitConfigCount reads GIT_CONFIG_COUNT as git does: no value or an empty value is 0, and white space before the
// number is allowed. ok is false when git refuses the count: it is not a number, it is negative, or a key or a value
// of a pair below it is not set. The check stops at the first missing pair, so a large count is not read in full.
func gitConfigCount(vars map[string]string) (n int, ok bool) {
	v := vars["GIT_CONFIG_COUNT"]
	if v == "" {
		return 0, true
	}
	n, err := strconv.Atoi(strings.TrimLeft(v, " \t\n\v\f\r"))
	if err != nil || n < 0 {
		return 0, false
	}
	for i := range n {
		_, keySet := vars[fmt.Sprintf("GIT_CONFIG_KEY_%d", i)]
		_, valueSet := vars[fmt.Sprintf("GIT_CONFIG_VALUE_%d", i)]
		if !keySet || !valueSet {
			return 0, false
		}
	}
	return n, true
}
