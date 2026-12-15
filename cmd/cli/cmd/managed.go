package cmd

import (
	"context"
	"errors"
	"fmt"
	"os"
	"runtime"
	"strings"

	"github.com/spf13/cobra"

	"github.com/nullify-platform/cli/internal/chat"
	"github.com/nullify-platform/cli/internal/logger"
	"github.com/nullify-platform/cli/internal/managed"
	"github.com/nullify-platform/cli/internal/permissions"
)

// managedSettings are the organisation's managed settings of this device, read by prepareCommand. They are nil before
// prepareCommand runs, and when the settings could not be read for a command that runs without them.
var managedSettings *managed.Settings

// managedHookState is what an agent hook learnt about the managed settings. The agents do not show a hook's stderr
// when it exits 0, so the hook puts these problems in its answer.
var managedHookState struct {
	// loadErr is why the managed settings could not be read, or nil.
	loadErr error
	// notices are problems with the managed settings that were read, such as a CLI older than minimumVersion.
	notices []string
}

// errBelowMinimumVersion is returned when the CLI is older than the minimumVersion of the managed settings.
var errBelowMinimumVersion = errors.New("CLI version too old")

// managedExempt reports whether cmd runs when the managed settings do not parse or ask for a newer CLI: version,
// update and doctor, which say what is wrong and how to fix it. Help and shell completion only print text, so they
// run too.
func managedExempt(cmd *cobra.Command) bool {
	top := cmd
	for top.HasParent() && top.Parent() != top.Root() {
		top = top.Parent()
	}
	if !top.HasParent() {
		return false
	}
	switch top.Name() {
	case "version", "update", "doctor", "help", cobra.ShellCompRequestCmd, cobra.ShellCompNoDescRequestCmd:
		return true
	}
	return false
}

// loadManagedSettings reads the managed settings of this device from the paths of docs/managed-settings.md.
func loadManagedSettings(ctx context.Context) (*managed.Settings, error) {
	paths, err := managed.DefaultPaths(runtime.GOOS)
	if err != nil {
		return nil, err
	}
	return managed.Load(ctx, paths)
}

// applyManagedSettings reads the managed settings and enforces them on cmd. A file that does not parse stops every
// command except the exempt ones, which run without the settings. An agent hook (a command run with --hook) never
// stops: a failure there would stop the agent's shell, so the hook records the problem in managedHookState, says it
// on stderr and in its answer, uses the managed host and organisation, and runs.
func applyManagedSettings(ctx context.Context, cmd *cobra.Command) error {
	exempt, hook := managedExempt(cmd), hookMode(cmd)
	settings, err := loadManagedSettings(ctx)
	switch {
	case err != nil && hook:
		managedHookState.loadErr = err
		fmt.Fprintf(cmd.ErrOrStderr(), "Nullify could not read your organisation's managed settings: %s\n", err)
		return nil
	case err != nil && exempt:
		logger.L(ctx).Warn("managed settings not read", logger.Err(err))
		return nil
	case err != nil:
		return withExitCode(ExitUsageError, err)
	}
	managedSettings = settings
	if !settings.Present() {
		return nil
	}

	if hook {
		return pinHookScope(cmd, settings)
	}
	if !exempt {
		if err := checkMinimumVersion(settings, logger.Version); err != nil {
			return withExitCode(ExitUsageError, err)
		}
	}
	return pinManagedScope(settings, os.Getenv("NULLIFY_HOST"))
}

// hookMode reports whether cmd runs as an agent hook.
func hookMode(cmd *cobra.Command) bool {
	f := cmd.Flags().Lookup("hook")
	return f != nil && f.Changed
}

// pinHookScope uses the managed host and organisation for an agent hook, whatever --host, NULLIFY_HOST and --org
// say, and warns on stderr and in managedHookState when they say something else or the CLI is older than the minimum
// version.
func pinHookScope(cmd *cobra.Command, settings *managed.Settings) error {
	warn := func(err error) {
		fmt.Fprintf(cmd.ErrOrStderr(), "%s\n", err)
		notice := chat.Sentence(chat.SafeLine(err.Error()))
		if !strings.HasSuffix(notice, ".") {
			notice += "."
		}
		managedHookState.notices = append(managedHookState.notices, notice)
	}
	if err := checkMinimumVersion(settings, logger.Version); err != nil {
		warn(err)
	}
	err := pinManagedScope(settings, os.Getenv("NULLIFY_HOST"))
	if err == nil {
		return nil
	}
	warn(err)
	pinnedHost, err := settings.PinHost()
	if err != nil {
		warn(err)
	}
	if pinnedHost != "" {
		host = pinnedHost
	}
	if settings.Org != "" {
		orgFlag = settings.Org
	}
	return nil
}

// checkMinimumVersion refuses a version of the CLI below the minimumVersion of settings. A build without a release
// version cannot be compared, so it is refused too.
func checkMinimumVersion(settings *managed.Settings, version string) error {
	if settings.MinimumVersion == "" {
		return nil
	}
	minimum, ok := parseSemver(settings.MinimumVersion)
	if !ok {
		return &managed.FileError{Path: settings.Origin("minimumVersion"),
			Err: fmt.Errorf("%w: minimumVersion %q is not a version such as 0.34.0", managed.ErrInvalid, settings.MinimumVersion)}
	}
	current, ok := parseSemver(version)
	if !ok {
		return fmt.Errorf("%w: your organisation requires Nullify CLI %s or later on this device (%s), and this build "+
			"(%q) has no release version. Run 'nullify update'", errBelowMinimumVersion, settings.MinimumVersion,
			settings.Origin("minimumVersion"), version)
	}
	if compareSemver(current, minimum) < 0 {
		return fmt.Errorf("%w: your organisation requires Nullify CLI %s or later on this device (%s), and this is %s. "+
			"Run 'nullify update'", errBelowMinimumVersion, settings.MinimumVersion, settings.Origin("minimumVersion"), version)
	}
	return nil
}

// pinManagedScope enforces the managed host and organisation. --host, NULLIFY_HOST and --org with another value are
// refused. Without them, the command uses the managed values, so the configured host and organisation do not apply.
func pinManagedScope(settings *managed.Settings, envHost string) error {
	pinnedHost, err := settings.PinHost(host, envHost)
	if err != nil {
		return withExitCode(ExitUsageError, err)
	}
	if pinnedHost != "" {
		host = pinnedHost
	}
	pinnedOrg, err := settings.PinOrg(orgFlag)
	if err != nil {
		return withExitCode(ExitUsageError, err)
	}
	if pinnedOrg != "" {
		orgFlag = pinnedOrg
	}
	return nil
}

// managedPermissions returns the permission settings of the managed settings for the permission engine.
func managedPermissions(settings *managed.Settings) permissions.Managed {
	if !settings.Present() {
		return permissions.Managed{}
	}
	p := settings.Permissions
	return permissions.Managed{
		File:            settings.Origin("permissions"),
		Allow:           p.Allow,
		Ask:             p.Ask,
		Deny:            p.Deny,
		DefaultMode:     permissions.Mode(p.DefaultMode),
		RecommendedMode: permissions.Mode(settings.Defaults.PermissionMode),
		RulesOnly:       settings.AllowManagedPermissionRulesOnly,
		NoBypass:        settings.NoBypass(),
		Locked:          settings.Locked,
	}
}

// checkManagedMode refuses a --permission-mode that the managed settings do not allow.
func checkManagedMode(settings *managed.Settings, mode permissions.Mode) error {
	if err := settings.CheckMode(string(mode)); err != nil {
		return usageError("%w", err)
	}
	return nil
}
