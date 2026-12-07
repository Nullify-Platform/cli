package main

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net/http"
	"os/exec"
	"strings"
	"sync"
	"time"

	"github.com/nullify-platform/cli/internal/commands"
)

// runFunc runs the CLI with args and returns what it wrote to stderr.
type runFunc func(ctx context.Context, args []string) (stderr string, err error)

// execRunner runs bin as a child process. The child gets this process's
// environment, so the host and token never appear in its arguments.
func execRunner(bin string) runFunc {
	return func(ctx context.Context, args []string) (string, error) {
		var stderr bytes.Buffer
		cmd := exec.CommandContext(ctx, bin, args...)
		cmd.Stdout = io.Discard
		cmd.Stderr = &stderr
		err := cmd.Run()
		return stderr.String(), err
	}
}

// stateChangingGETs lists GET routes that change stored state. They are never
// sent, like any other write.
var stateChangingGETs = map[string]string{
	"/manager/campaigns/metrics/refresh": "recomputes and stores campaign metrics",
	"/admin/integrations/jira/install":   "stores an OAuth state",
	"/admin/integrations/linear/install": "stores an OAuth state",
	"/admin/integrations/slack/install":  "stores an OAuth state",
	"/admin/access/me":                   "can create the caller's user record and record a first-login admin grant",
	"/admin/teams/appzip":                "uploads the Teams app package to storage",
	"/dast/bughunt/config":               "creates a default config when none exists",
}

// commandSkipReason returns why an API command is not run, "" when it is run.
func commandSkipReason(e commands.SurfaceEntry) string {
	method, path, _ := strings.Cut(e.Route, " ")
	writes, changesState := stateChangingGETs[path]
	switch {
	case method != http.MethodGet:
		return "not a GET request: never sent"
	case changesState:
		return "GET that " + writes + ": never sent"
	case e.Args != "" || strings.Contains(path, "{"):
		return "needs a path parameter"
	}
	return ""
}

// checkCommands runs every API command in surface that commandSkipReason
// allows. Commands with no route are not API commands and are left out.
func checkCommands(ctx context.Context, surface []commands.SurfaceEntry, run runFunc, token string, timeout time.Duration, parallel int) []Result {
	var entries []commands.SurfaceEntry
	for _, e := range surface {
		if e.Route != "" {
			entries = append(entries, e)
		}
	}

	results := make([]Result, len(entries))
	sem := make(chan struct{}, parallel)
	var wg sync.WaitGroup
	for i, e := range entries {
		if reason := commandSkipReason(e); reason != "" {
			results[i] = Result{Name: e.Command, Kind: kindCommand, Status: statusSkip, Error: reason}
			continue
		}

		wg.Add(1)
		sem <- struct{}{}
		go func() {
			defer wg.Done()
			defer func() { <-sem }()
			results[i] = checkCommand(ctx, e.Command, run, token, timeout)
		}()
	}
	wg.Wait()
	return results
}

func checkCommand(ctx context.Context, command string, run runFunc, token string, timeout time.Duration) Result {
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	start := time.Now()
	stderr, err := run(ctx, strings.Fields(command)[1:])
	result := Result{Name: command, Kind: kindCommand, DurationMS: time.Since(start).Milliseconds()}

	switch {
	case err == nil:
		result.Status = statusPass
	case errors.Is(ctx.Err(), context.DeadlineExceeded):
		result.Status = statusFail
		result.Error = "timed out after " + timeout.String()
	case strings.Contains(stderr, "required flag(s)"):
		result.Status = statusSkip
		result.Error = "needs a required flag"
	default:
		result.Status = statusFail
		result.HTTPStatus = httpStatusOf(stderr)
		result.Error = sanitize(stderr, token)
		if result.Error == "" {
			result.Error = err.Error()
		}
	}
	return result
}
