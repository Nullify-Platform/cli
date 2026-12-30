package cmd

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"runtime"
	"strings"
	"time"

	"github.com/nullify-platform/cli/internal/logger"
	"github.com/nullify-platform/cli/internal/selfupdate"
	"github.com/nullify-platform/cli/internal/terminal"
	"github.com/nullify-platform/cli/selfhosted/profile"
	"github.com/spf13/cobra"
)

const (
	// autoUpdateInterval is how often the CLI looks for a new release. The
	// GitHub API allows 60 requests an hour without a token.
	autoUpdateInterval = 6 * time.Hour
	// backgroundLockWait is how long the background update waits for the
	// command that started it to release the update lock.
	backgroundLockWait = 10 * time.Second
)

var commandsWithoutAutoUpdate = map[string]bool{
	"git":                           true,
	"lsp":                           true,
	"packages":                      true,
	"update":                        true,
	"selfhosted":                    true,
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
	interactive := terminal.IsInteractive(os.Stderr)
	if !autoUpdateApplies(topLevelName(cmd), isReleaseBuild(), interactive, os.LookupEnv) || profile.SelectedAirgapped(installFlag(cmd)) {
		return
	}
	ctx := cmd.Context()

	start, err := claimAutoUpdate(os.Stderr, time.Now(), quiet)
	if err != nil {
		logger.L(ctx).Debug("automatic update skipped", logger.Err(err))
		return
	}
	if start {
		startBackgroundUpdate(ctx)
	}
}

// installFlag returns the --install flag of cmd, or an empty string when cmd
// has no such flag.
func installFlag(cmd *cobra.Command) string {
	flag := cmd.Flags().Lookup("install")
	if flag == nil {
		return ""
	}
	return flag.Value.String()
}

// claimAutoUpdate prints and clears the pending notice, and reports whether
// this run must start a background update, which it records. It holds the
// update lock only while it reads and writes the state, so the background
// update it starts can take the lock.
func claimAutoUpdate(w io.Writer, now time.Time, quiet bool) (bool, error) {
	store, err := selfupdate.DefaultStore()
	if err != nil {
		return false, err
	}
	lock, locked, err := store.TryLock()
	if err != nil || !locked {
		return false, err
	}
	defer func() { _ = lock.Unlock() }()

	state, err := store.Load()
	if errors.Is(err, selfupdate.ErrInvalidState) {
		state = selfupdate.State{}
	} else if err != nil {
		return false, err
	}
	notice, start, next := planAutoUpdate(state, now, quiet)
	if notice == "" && !start {
		return false, nil
	}
	if err := store.Save(next); err != nil {
		return false, err
	}
	if notice != "" {
		fmt.Fprintln(w, notice)
	}
	return start, nil
}

// planAutoUpdate returns the notice to print, whether to start a background
// update, and the state to save. --quiet keeps the notice for a later run.
func planAutoUpdate(state selfupdate.State, now time.Time, quiet bool) (string, bool, selfupdate.State) {
	var notice string
	if !quiet {
		notice, state.Notice = state.Notice, ""
	}
	start := now.Sub(state.CheckedAt) >= autoUpdateInterval
	if start {
		state.CheckedAt = now
	}
	return notice, start, state
}

func startBackgroundUpdate(ctx context.Context) {
	bundle, err := configuredCABundle(ctx)
	if err != nil {
		logger.L(ctx).Debug("automatic update not started", logger.Err(err))
		return
	}
	selectedHost, err := updateHost(ctx)
	if err != nil {
		logger.L(ctx).Debug("automatic update not started", logger.Err(err))
		return
	}

	var env []string
	if bundle != "" {
		env = append(env, "NULLIFY_CA_BUNDLE="+bundle)
	}
	if selectedHost != "" {
		env = append(env, "NULLIFY_HOST="+selectedHost)
	}
	if err := selfupdate.StartBackground(logger.Version, env); err != nil {
		logger.L(ctx).Debug("automatic update not started", logger.Err(err))
	}
}

// autoUpdateApplies reports whether command may update the CLI. Automatic
// updates run only when stderr is a terminal and not in CI, as the chat
// does, so build agents, scripts and editors that start the MCP server keep
// the version they installed. A daemon that runs is the exception: it updates
// itself without a terminal (keepDaemonUpdated). They are also off when DisableEnv is set and
// for builds that did not come from a release archive.
func autoUpdateApplies(command string, releaseBuild, interactive bool, lookupEnv func(string) (string, bool)) bool {
	return !commandsWithoutAutoUpdate[command] &&
		backgroundUpdateAllowed(releaseBuild, interactive, lookupEnv)
}

func backgroundUpdateAllowed(releaseBuild, interactive bool, lookupEnv func(string) (string, bool)) bool {
	ci, _ := lookupEnv("CI")
	_, disabled := lookupEnv(selfupdate.DisableEnv)
	return releaseBuild && !disabled && rootOpensChat(interactive, ci)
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

// runBackgroundUpdate installs the release of the selected host over this
// binary when it is newer, and leaves a notice of what happened for the next interactive
// run. Only one runs at a time.
func runBackgroundUpdate(ctx context.Context) {
	ctx, cancel := context.WithTimeout(ctx, backgroundBudget)
	defer cancel()

	store, err := selfupdate.DefaultStore()
	if err != nil {
		return
	}
	selectedHost, err := updateHost(ctx)
	if err != nil {
		logger.L(ctx).Debug("automatic update stopped", logger.Err(err))
		return
	}
	exe, exeErr := selfupdate.Executable()
	var original os.FileInfo
	if exeErr == nil {
		if selfupdate.Managed(exe, logger.Version, os.Args[0]) {
			return
		}
		original, exeErr = selfupdate.InspectExecutable(exe)
	}
	lockCtx, cancelLock := context.WithTimeout(ctx, backgroundLockWait)
	defer cancelLock()
	lock, err := store.Lock(lockCtx)
	if err != nil {
		return
	}
	defer func() { _ = lock.Unlock() }()

	if original != nil {
		current, err := selfupdate.InspectExecutable(exe)
		if err != nil || !os.SameFile(original, current) || original.Mode() != current.Mode() {
			return
		}
	}
	source := selfupdate.GitHub()
	target := hostUpdateTarget(source, selectedHost)
	key, notice := backgroundUpdateNotice(ctx, source, target, exe, original, exeErr, logger.Version, runtime.GOOS, runtime.GOARCH)

	state, err := store.Load()
	if err != nil {
		state = selfupdate.State{CheckedAt: time.Now()}
	}
	_ = store.Save(recordNotice(state, key, notice))
}

// recordNotice keeps a notice for the next interactive run unless the user
// was already told the same thing. An empty key means all is well, which
// lets the next failure be told again.
func recordNotice(state selfupdate.State, key, notice string) selfupdate.State {
	switch key {
	case "":
		state.NoticeKey = ""
	case state.NoticeKey:
	default:
		state.NoticeKey = key
		state.Notice = notice
	}
	return state
}

// backgroundUpdateNotice installs the target release over exe when it is
// newer than current. It returns a key that names the outcome and what to
// tell the user, both empty when there is nothing to say. exeErr is the
// error of finding exe. An installation that names no CLI version, or cannot be
// reached, gets no update and no notice.
func backgroundUpdateNotice(ctx context.Context, source selfupdate.Source, target updateTarget, exe string, original os.FileInfo, exeErr error, current, goos, goarch string) (string, string) {
	const retryHint = "Run 'nullify update' to try again, or set " + selfupdate.DisableEnv + "=1 to turn automatic updates off."

	tag, err := target.tag(ctx)
	if err != nil && target.installation {
		logger.L(ctx).Debug("no CLI version from the installation", logger.Err(err))
		return "", ""
	}
	if err != nil {
		return "check-failed", fmt.Sprintf("Nullify CLI could not check for updates: %v. %s", err, retryHint)
	}
	if !target.applies(current, tag) {
		return "", ""
	}
	latest := strings.TrimPrefix(tag, "v")

	if exeErr != nil {
		return "install-failed:" + tag, fmt.Sprintf("Nullify CLI could not update to %s: find the nullify binary: %v. %s", latest, exeErr, retryHint)
	}
	err = source.Install(ctx, tag, goos, goarch, exe, original)
	switch {
	case errors.Is(err, selfupdate.ErrSignature):
		return "signature-invalid:" + tag, fmt.Sprintf("Nullify CLI did not update to %s: %v. Report this to Nullify. %s", latest, err, retryHint)
	case err == nil:
		return "updated:" + tag, fmt.Sprintf("Nullify CLI updated from %s to %s.", current, latest)
	case errors.Is(err, selfupdate.ErrNotWritable), errors.Is(err, selfupdate.ErrNoBuild):
		var steps strings.Builder
		writeUpgradeSteps(&steps, tag, goos, goarch)
		return "cannot-install:" + tag, fmt.Sprintf("Nullify CLI %s is available (you have %s), but it cannot update itself: %v.\n%s",
			latest, current, err, strings.TrimRight(steps.String(), "\n"))
	}
	return "install-failed:" + tag, fmt.Sprintf("Nullify CLI could not update to %s: %v. %s", latest, err, retryHint)
}
