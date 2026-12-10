package cmd

import (
	"context"
	"errors"
	"fmt"
	"os"
	"runtime"
	"strings"
	"time"

	"github.com/nullify-platform/cli/internal/logger"
	"github.com/nullify-platform/cli/internal/selfupdate"
	"github.com/nullify-platform/cli/internal/terminal"
	"github.com/spf13/cobra"
)

// autoUpdateInterval is how often the CLI looks for a new release. The
// GitHub API allows 60 requests an hour without a token.
const autoUpdateInterval = 6 * time.Hour

// commandsWithoutAutoUpdate are top-level commands that never start an
// update: update itself, version output and shell completion, which runs on
// every Tab press.
var commandsWithoutAutoUpdate = map[string]bool{
	"update":                        true,
	"version":                       true,
	"completion":                    true,
	"help":                          true,
	cobra.ShellCompRequestCmd:       true,
	cobra.ShellCompNoDescRequestCmd: true,
}

// autoUpdate shows the notice the last background update left, and starts a
// new background update when the last one is older than autoUpdateInterval.
// It never fails the command: a problem goes to the debug log, and the
// background update reports its own failures as a notice.
func autoUpdate(cmd *cobra.Command) {
	if !autoUpdateApplies(topLevelName(cmd), isReleaseBuild(), os.Getenv) {
		return
	}
	ctx := cmd.Context()

	store, err := selfupdate.DefaultStore()
	if err != nil {
		logger.L(ctx).Debug("automatic update skipped", logger.Err(err))
		return
	}
	lock, locked, err := store.TryLock()
	if err != nil || !locked {
		logger.L(ctx).Debug("automatic update skipped", logger.Err(err))
		return
	}
	defer func() { _ = lock.Unlock() }()

	state, err := store.Load()
	if err != nil {
		logger.L(ctx).Debug("automatic update state unreadable, starting over", logger.Err(err))
	}
	showNotice := state.Notice != "" && !quiet && terminal.IsInteractive(os.Stderr)
	if showNotice {
		fmt.Fprintln(os.Stderr, state.Notice)
		state.Notice = ""
	}
	startUpdate := time.Since(state.CheckedAt) >= autoUpdateInterval
	if startUpdate {
		state.CheckedAt = time.Now()
	}
	if !showNotice && !startUpdate {
		return
	}

	if err := store.Save(state); err != nil {
		logger.L(ctx).Debug("automatic update skipped", logger.Err(err))
		return
	}
	if startUpdate {
		startBackgroundUpdate(ctx)
	}
}

func startBackgroundUpdate(ctx context.Context) {
	exe, err := selfupdate.Executable()
	if err != nil {
		logger.L(ctx).Debug("automatic update not started", logger.Err(err))
		return
	}
	if err := selfupdate.StartBackground(exe, "update", "--background"); err != nil {
		logger.L(ctx).Debug("automatic update not started", logger.Err(err))
	}
}

// autoUpdateApplies reports whether command may update the CLI. Automatic
// updates are off in CI, where runs pin their version, when DisableEnv is
// set, and for builds that did not come from a release archive.
func autoUpdateApplies(command string, releaseBuild bool, getenv func(string) string) bool {
	return releaseBuild &&
		!commandsWithoutAutoUpdate[command] &&
		getenv(selfupdate.DisableEnv) == "" &&
		getenv("CI") == ""
}

// topLevelName returns the name of the child of the root command that cmd
// is, or is under. It is empty for the root command.
func topLevelName(cmd *cobra.Command) string {
	for cmd.HasParent() && cmd.Parent().HasParent() {
		cmd = cmd.Parent()
	}
	if !cmd.HasParent() {
		return ""
	}
	return cmd.Name()
}

// runBackgroundUpdate installs the latest release over this binary when it
// is newer, and leaves a notice of what happened for the next interactive
// run. Only one runs at a time.
func runBackgroundUpdate(ctx context.Context) {
	ctx, cancel := context.WithTimeout(ctx, backgroundBudget)
	defer cancel()

	store, err := selfupdate.DefaultStore()
	if err != nil {
		return
	}
	lock, locked, err := store.TryLock()
	if err != nil || !locked {
		return
	}
	defer func() { _ = lock.Unlock() }()

	notice := backgroundUpdateNotice(ctx, selfupdate.GitHub(), logger.Version, runtime.GOOS, runtime.GOARCH)
	if notice == "" {
		return
	}
	state, err := store.Load()
	if err != nil {
		state = selfupdate.State{CheckedAt: time.Now()}
	}
	state.Notice = notice
	_ = store.Save(state)
}

// backgroundUpdateNotice updates the binary when a newer release exists and
// returns what to tell the user, or "" when there is nothing to say.
func backgroundUpdateNotice(ctx context.Context, source selfupdate.Source, current, goos, goarch string) string {
	const disableHint = "Run 'nullify update' to try again, or set " + selfupdate.DisableEnv + "=1 to turn automatic updates off."

	tag, err := source.LatestTag(ctx)
	if err != nil {
		return fmt.Sprintf("Nullify CLI could not check for updates: %v. %s", err, disableHint)
	}
	if !upgradeApplies(current, tag) {
		return ""
	}
	latest := strings.TrimPrefix(tag, "v")

	exe, err := selfupdate.Executable()
	if err != nil {
		return fmt.Sprintf("Nullify CLI could not update to %s: find the nullify binary: %v. %s", latest, err, disableHint)
	}
	err = source.Install(ctx, tag, goos, goarch, exe)
	switch {
	case err == nil:
		return fmt.Sprintf("Nullify CLI updated from %s to %s.", current, latest)
	case errors.Is(err, selfupdate.ErrNotWritable), errors.Is(err, selfupdate.ErrNoBuild):
		var steps strings.Builder
		writeUpgradeSteps(&steps, tag, goos, goarch)
		return fmt.Sprintf("Nullify CLI %s is available (you have %s), but it cannot update itself: %v.\n%s",
			latest, current, err, strings.TrimRight(steps.String(), "\n"))
	}
	return fmt.Sprintf("Nullify CLI could not update to %s: %v. %s", latest, err, disableHint)
}
