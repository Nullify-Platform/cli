package hooks

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"runtime"
	"strings"
	"time"
)

// maxOutputBytes bounds the stdout and the stderr of a hook.
const maxOutputBytes = 64 << 10

// exec runs one hook with input on stdin, in the project folder.
func (r *Runner) exec(ctx context.Context, h Hook, input []byte) Result {
	runCtx, cancel := context.WithTimeout(ctx, h.Timeout)
	defer cancel()

	var cmd *exec.Cmd
	if runtime.GOOS == "windows" {
		cmd = exec.CommandContext(runCtx, "cmd", "/C", h.Command)
	} else {
		cmd = exec.CommandContext(runCtx, "/bin/sh", "-c", h.Command)
	}
	cmd.Dir = r.cfg.Root
	cmd.Env = hookEnv(os.Environ(), r.cfg.Root)
	cmd.Stdin = bytes.NewReader(input)
	stdout, stderr := &boundedBuffer{limit: maxOutputBytes}, &boundedBuffer{limit: maxOutputBytes}
	cmd.Stdout, cmd.Stderr = stdout, stderr
	cmd.WaitDelay = 2 * time.Second

	err := cmd.Run()
	name := oneLine(h.Command)
	var exitErr *exec.ExitError
	switch {
	case ctx.Err() != nil:
		return Result{Notices: []string{fmt.Sprintf("The %s hook %s was stopped: %s", h.Event, name, ctx.Err())}}
	case runCtx.Err() != nil:
		return Result{Notices: []string{fmt.Sprintf("The %s hook %s timed out after %s and was stopped", h.Event, name, h.Timeout)}}
	case errors.As(err, &exitErr):
		return interpret(h, exitErr.ExitCode(), stdout.String(), stderr.String())
	case err != nil:
		return Result{Notices: []string{fmt.Sprintf("The %s hook %s could not run: %s", h.Event, name, err)}}
	}
	return interpret(h, 0, stdout.String(), stderr.String())
}

// hookEnv is the environment of a hook: the user's, without the Nullify token, with the project folder.
func hookEnv(environ []string, root string) []string {
	out := make([]string, 0, len(environ)+2)
	for _, kv := range environ {
		if strings.HasPrefix(kv, "NULLIFY_TOKEN=") {
			continue
		}
		out = append(out, kv)
	}
	return append(out, "NULLIFY_PROJECT_DIR="+root, "CLAUDE_PROJECT_DIR="+root)
}
