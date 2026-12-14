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
		return runProcess(ctx, bin, args, nil)
	}
}

// runProcess runs bin with args and env, or this process's environment when
// env is nil, and returns what it wrote to stderr.
func runProcess(ctx context.Context, bin string, args, env []string) (string, error) {
	var stderr bytes.Buffer
	cmd := exec.CommandContext(ctx, bin, args...)
	cmd.Env = env
	cmd.Stdout = io.Discard
	cmd.Stderr = &stderr
	err := cmd.Run()
	return stderr.String(), err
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

// writeReason returns why an API command changes state, "" when it only reads.
func writeReason(e commands.SurfaceEntry) string {
	method, path, _ := strings.Cut(e.Route, " ")
	if method != http.MethodGet {
		return "not a GET request"
	}
	if writes, ok := stateChangingGETs[path]; ok {
		return "GET that " + writes
	}
	return ""
}

// commandSkipReason returns why an API command is not run against the
// instance, "" when it is run.
func commandSkipReason(e commands.SurfaceEntry) string {
	if reason := writeReason(e); reason != "" {
		return reason + ": never sent"
	}
	_, path, _ := strings.Cut(e.Route, " ")
	if e.Args != "" || strings.Contains(path, "{") {
		return "needs a path parameter"
	}
	return ""
}

// checkCommands runs every API command in surface that commandSkipReason
// allows. With a shape checker, each command that changes state is checked
// against the capture server instead of being skipped. Commands with no
// route are not API commands and are left out.
func checkCommands(ctx context.Context, surface []commands.SurfaceEntry, run runFunc, shape *shapeChecker, token string, timeout time.Duration, parallel int, fixtureSets ...readFixtures) []Result {
	var fixtures readFixtures
	if len(fixtureSets) > 0 {
		fixtures = fixtureSets[0]
	}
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
		var check func() Result
		switch reason := commandSkipReason(e); {
		case shape != nil && writeReason(e) != "":
			check = func() Result { return shape.check(ctx, e, timeout) }
		case fixtures != nil && writeReason(e) == "" && hasFixture(fixtures, e.Command):
			check = func() Result { return checkFixtureCommand(ctx, e.Command, fixtures[e.Command], run, token, timeout) }
		case reason != "":
			results[i] = Result{Name: e.Command, Kind: kindCommand, Status: statusSkip, Error: reason}
			continue
		default:
			check = func() Result { return checkCommand(ctx, e.Command, run, token, timeout) }
		}

		wg.Add(1)
		sem <- struct{}{}
		go func() {
			defer wg.Done()
			defer func() { <-sem }()
			results[i] = check()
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
