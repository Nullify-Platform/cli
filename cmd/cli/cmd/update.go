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

	"github.com/nullify-platform/cli/internal/auth"
	"github.com/nullify-platform/cli/internal/instance"
	"github.com/nullify-platform/cli/internal/logger"
	"github.com/nullify-platform/cli/internal/selfupdate"
	"github.com/spf13/cobra"
)

const (
	releasesURL      = "https://github.com/Nullify-Platform/cli/releases"
	installScriptURL = "https://raw.githubusercontent.com/Nullify-Platform/cli/main/install.sh"

	updateLockWait   = 2 * time.Minute
	backgroundBudget = 10 * time.Minute
)

var (
	updateCheckOnly  bool
	updateBackground bool
	updateVersion    string
)

var updateCmd = &cobra.Command{
	Use:   "update",
	Short: "Update the CLI to the latest release, or to the release of your installation",
	Long: "Install a Nullify CLI release from GitHub in place of this binary, " +
		"after verifying the signed release manifest and archive checksum. On Nullify Cloud this is the latest " +
		"release. With a self-hosted host, it is the release that the installation ships. With --version, it is " +
		"that release, also when it is older. With --check, only report whether a newer release exists and how " +
		"to install it.\n\n" +
		"The CLI also updates itself in the background, to a newer release only. Set " + selfupdate.DisableEnv +
		"=1 to turn that off.",
	Args: cobra.NoArgs,
	RunE: func(cmd *cobra.Command, args []string) error {
		if updateBackground {
			if !updateCheckOnly && backgroundUpdateAllowed(isReleaseBuild(), true, os.LookupEnv) {
				runBackgroundUpdate(cmd.Context())
			}
			return nil
		}
		return runUpdate(cmd.Context(), cmd.OutOrStdout())
	},
}

func runUpdate(ctx context.Context, w io.Writer) error {
	source := selfupdate.GitHub()
	target, err := requestedUpdateTarget(ctx, source, updateVersion)
	if err != nil {
		return err
	}
	return runManualUpdate(ctx, w, source, target, selfupdate.Executable,
		logger.Version, !updateCheckOnly && isReleaseBuild())
}

// updateTarget is the release that an update installs.
type updateTarget struct {
	// name says which release it is, for messages.
	name string
	tag  func(context.Context) (string, error)
	// exact installs the release also when it is older than the running one.
	exact bool
	// installation says that a self-hosted installation names the release.
	installation bool
}

func (t updateTarget) applies(current, tag string) bool {
	if t.exact {
		return strings.TrimPrefix(tag, "v") != strings.TrimPrefix(current, "v")
	}
	return upgradeApplies(current, tag)
}

// requestedUpdateTarget returns the release version, or that of the selected host when version is empty.
func requestedUpdateTarget(ctx context.Context, source selfupdate.Source, version string) (updateTarget, error) {
	if version != "" {
		tag, err := selfupdate.Tag(version)
		if err != nil {
			return updateTarget{}, usageError("--version: %w", err)
		}
		return updateTarget{
			name: "the requested release", exact: true,
			tag: func(context.Context) (string, error) { return tag, nil },
		}, nil
	}

	selectedHost, err := updateHost(ctx)
	if err != nil {
		return updateTarget{}, err
	}
	return hostUpdateTarget(source, selectedHost), nil
}

// hostUpdateTarget returns the CLI release that a self-hosted installation ships, so that the CLI does not call
// routes that the installation does not have, and the latest release for every other host.
func hostUpdateTarget(source selfupdate.Source, selectedHost string) updateTarget {
	if !instance.IsSelfHosted(selectedHost) {
		return updateTarget{name: "the latest release", tag: source.LatestTag}
	}
	return updateTarget{
		name: "the release of your installation", installation: true,
		tag: func(ctx context.Context) (string, error) { return installationCLITag(ctx, selectedHost) },
	}
}

func installationCLITag(ctx context.Context, selectedHost string) (string, error) {
	info, err := auth.FetchServerInfo(ctx, selectedHost)
	if err != nil {
		return "", fmt.Errorf("read the CLI version of %s: %w", instance.BaseURL(selectedHost), err)
	}
	tag, err := selfupdate.Tag(info.CLIVersion)
	if err != nil {
		return "", fmt.Errorf("read the CLI version of %s: %w", instance.BaseURL(selectedHost), err)
	}
	return tag, nil
}

// updateHost returns the selected host, or an empty string when none is configured.
func updateHost(ctx context.Context) (string, error) {
	selectedHost, err := resolveHostE(ctx)
	if errors.Is(err, errNoHost) {
		return "", nil
	}
	return selectedHost, err
}

func runManualUpdate(ctx context.Context, w io.Writer, source selfupdate.Source, target updateTarget,
	executable func() (string, error), version string, canInstall bool,
) error {
	var exe string
	var original os.FileInfo
	var targetErr error
	if canInstall {
		exe, targetErr = executable()
		if targetErr != nil {
			targetErr = fmt.Errorf("find the nullify binary: %w", targetErr)
		} else if selfupdate.NativePackage(exe) {
			targetErr = errors.New("cannot replace this installation in place, update it through your native package manager or installer")
		} else {
			original, targetErr = selfupdate.InspectExecutable(exe)
			if targetErr != nil {
				targetErr = fmt.Errorf("inspect the nullify binary: %w", targetErr)
			}
		}
	}
	tag, err := target.tag(ctx)
	if err != nil {
		return updateCheckError(target, err)
	}
	if target.installation {
		writeNewerRelease(ctx, w, source, tag)
	}
	if !canInstall || !target.applies(version, tag) {
		return writeUpdateAdvice(w, target, version, tag, runtime.GOOS, runtime.GOARCH)
	}
	if targetErr != nil {
		return targetErr
	}

	store, err := selfupdate.DefaultStore()
	if err != nil {
		return err
	}
	lockCtx, cancel := context.WithTimeout(ctx, updateLockWait)
	defer cancel()
	lock, err := store.Lock(lockCtx)
	if err != nil {
		return err
	}
	defer func() { _ = lock.Unlock() }()

	current, err := selfupdate.InspectExecutable(exe)
	if err != nil {
		return fmt.Errorf("inspect the nullify binary: %w", err)
	}
	if !os.SameFile(original, current) || original.Mode() != current.Mode() {
		return errors.New("the nullify binary changed during the update, rerun nullify update using the installed binary")
	}
	tag, err = target.tag(ctx)
	if err != nil {
		return updateCheckError(target, err)
	}
	if !target.applies(version, tag) {
		return writeUpdateAdvice(w, target, version, tag, runtime.GOOS, runtime.GOARCH)
	}
	latest := strings.TrimPrefix(tag, "v")
	fmt.Fprintf(w, "Updating Nullify CLI from %s to %s...\n", version, latest)
	if err := source.Install(ctx, tag, runtime.GOOS, runtime.GOARCH, exe, original); err != nil {
		if errors.Is(err, selfupdate.ErrNotWritable) || errors.Is(err, selfupdate.ErrNoBuild) {
			fmt.Fprintln(w)
			writeUpgradeSteps(w, tag, runtime.GOOS, runtime.GOARCH)
		}
		return fmt.Errorf("updating to %s: %w", latest, err)
	}
	fmt.Fprintf(w, "Updated %s to %s.\n", exe, latest)

	if err := store.Save(selfupdate.State{CheckedAt: time.Now(), NoticeKey: "updated:" + tag}); err != nil {
		logger.L(ctx).Debug("could not record the update", logger.Err(err))
	}
	return nil
}

func updateCheckError(target updateTarget, err error) error {
	if target.installation {
		return fmt.Errorf("checking for updates: %w. To choose the release yourself, run: nullify update --version v1.2.3", err)
	}
	return fmt.Errorf("checking for updates: %w", err)
}

// writeNewerRelease says that a public release newer than the one of the installation exists. The computer may have
// no route to GitHub, so a failed check is not an error.
func writeNewerRelease(ctx context.Context, w io.Writer, source selfupdate.Source, shippedTag string) {
	latestTag, err := source.LatestTag(ctx)
	if err != nil {
		logger.L(ctx).Debug("could not read the latest release", logger.Err(err))
		return
	}
	shipped := strings.TrimPrefix(shippedTag, "v")
	if upgradeApplies(shipped, latestTag) {
		fmt.Fprintf(w, "This installation ships CLI %s. The newest release is %s. To install the newest release, run: nullify update --version %s\n",
			shipped, strings.TrimPrefix(latestTag, "v"), latestTag)
	}
}

// upgradeApplies reports whether latestTag is a newer release than current.
// A development build has no release to compare.
func upgradeApplies(current, latestTag string) bool {
	running, ok := parseSemver(current)
	if !ok {
		return false
	}
	latest, ok := parseSemver(latestTag)
	return ok && len(latest.prerelease) == 0 && compareSemver(running, latest) < 0
}

// isReleaseBuild reports whether the binary came from a release archive.
// Release builds carry a version and a commit. A `go install` build has a
// version and no commit: Go, not this command, manages its updates.
func isReleaseBuild() bool {
	if embedding != nil {
		return false
	}
	_, ok := parseSemver(logger.Version)
	return ok && buildCommit != "" && buildCommit != "unknown"
}

// writeUpdateAdvice compares the running version with the tag of the target
// release and, when an update applies, prints how to install that release on
// goos/goarch. A version that is not a release, such as "dev" or a commit,
// is a development build.
func writeUpdateAdvice(w io.Writer, target updateTarget, current, tag, goos, goarch string) error {
	wanted, ok := parseSemver(tag)
	if !ok {
		return fmt.Errorf("%s has an unexpected tag %q", target.name, tag)
	}
	version := strings.TrimPrefix(tag, "v")

	running, ok := parseSemver(current)
	switch {
	case !ok:
		fmt.Fprintf(w, "You are running a development build (%s), and %s is %s.\n\n",
			displayVersion(current), target.name, version)
	case compareSemver(running, wanted) == 0:
		fmt.Fprintf(w, "You are running %s (%s)\n", target.name, current)
		return nil
	case target.exact:
	case compareSemver(running, wanted) > 0:
		fmt.Fprintf(w, "You are running %s, which is newer than %s (%s).\n",
			current, target.name, version)
		return nil
	default:
		fmt.Fprintf(w, "A new version is available: %s (current: %s)\n\n", version, current)
	}

	writeUpgradeSteps(w, tag, goos, goarch)
	return nil
}

func displayVersion(v string) string {
	if v == "" {
		return "unknown"
	}
	return v
}

// writeUpgradeSteps prints how to install the release tagged tag.
func writeUpgradeSteps(w io.Writer, tag, goos, goarch string) {
	installer := fmt.Sprintf("curl -sSfL %s | sh -s -- --version %s", installScriptURL, tag)
	asset, err := selfupdate.AssetName(goos, goarch)

	switch {
	case err == nil && goos != "windows":
		fmt.Fprintf(w, "Install it with the installer:\n\n  %s\n\n", installer)
		fmt.Fprintln(w, "It replaces nullify in /usr/local/bin when that is writable, otherwise in ~/.local/bin.")
	case err == nil:
		writeWindowsUpgradeSteps(w, tag, asset, installer)
	default:
		fmt.Fprintf(w, "There is no release build for %s/%s. See %s/tag/%s.\n",
			goos, goarch, releasesURL, tag)
	}
}

func writeWindowsUpgradeSteps(w io.Writer, tag, asset, installer string) {
	download := fmt.Sprintf("%s/download/%s", releasesURL, tag)
	dir := "nullify-" + tag

	fmt.Fprintf(w, "Install it in PowerShell:\n\n")
	fmt.Fprintf(w, "  Invoke-WebRequest %s/%s -OutFile nullify.zip\n", download, asset)
	fmt.Fprintf(w, "  Expand-Archive nullify.zip -DestinationPath %s\n\n", dir)
	fmt.Fprintf(w, "Check that (Get-FileHash nullify.zip).Hash matches, ignoring case, the\n")
	fmt.Fprintf(w, "%s line of %s/checksums.txt.\n", asset, download)
	fmt.Fprintf(w, "Then replace the nullify.exe on your PATH with %s\\nullify.exe.\n\n", dir)
	fmt.Fprintf(w, "Or install it in Git Bash:\n\n  %s\n", installer)
}

func init() {
	updateCmd.Flags().BoolVar(&updateCheckOnly, "check", false, "Only report whether a newer release exists and how to install it")
	updateCmd.Flags().BoolVar(&updateBackground, "background", false, "Run the automatic background update")
	_ = updateCmd.Flags().MarkHidden("background")
	updateCmd.Flags().StringVar(&updateVersion, "version", "", "Install this release, for example v1.2.3, also when it is older")
	updateCmd.MarkFlagsMutuallyExclusive("check", "version")
	rootCmd.AddCommand(updateCmd)
}
