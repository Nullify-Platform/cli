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
)

var updateCmd = &cobra.Command{
	Use:   "update",
	Short: "Update the CLI to the latest release",
	Long: "Install the latest Nullify CLI release from GitHub in place of this binary, " +
		"after verifying the signed release manifest and archive checksum. With --check, only report " +
		"whether a newer release exists and how to install it.\n\n" +
		"The CLI also updates itself in the background. Set " + selfupdate.DisableEnv +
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
	return runManualUpdate(ctx, w, selfupdate.GitHub(), selfupdate.Executable,
		logger.Version, !updateCheckOnly && isReleaseBuild())
}

func runManualUpdate(ctx context.Context, w io.Writer, source selfupdate.Source,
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
	tag, err := source.LatestTag(ctx)
	if err != nil {
		return fmt.Errorf("checking for updates: %w", err)
	}
	if !canInstall || !upgradeApplies(version, tag) {
		return writeUpdateAdvice(w, version, tag, runtime.GOOS, runtime.GOARCH)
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
	tag, err = source.LatestTag(ctx)
	if err != nil {
		return fmt.Errorf("checking for updates: %w", err)
	}
	if !upgradeApplies(version, tag) {
		return writeUpdateAdvice(w, version, tag, runtime.GOOS, runtime.GOARCH)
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

// writeUpdateAdvice compares the running version with the latest release tag
// and, when an upgrade applies, prints how to install that release on
// goos/goarch. A version that is not a release, such as "dev" or a commit,
// is a development build.
func writeUpdateAdvice(w io.Writer, current, latestTag, goos, goarch string) error {
	latest, ok := parseSemver(latestTag)
	if !ok {
		return fmt.Errorf("the latest release has an unexpected tag %q", latestTag)
	}
	latestVersion := strings.TrimPrefix(latestTag, "v")

	running, ok := parseSemver(current)
	switch {
	case !ok:
		fmt.Fprintf(w, "You are running a development build (%s). The latest release is %s.\n\n",
			displayVersion(current), latestVersion)
	case compareSemver(running, latest) == 0:
		fmt.Fprintf(w, "You are running the latest version (%s)\n", current)
		return nil
	case compareSemver(running, latest) > 0:
		fmt.Fprintf(w, "You are running %s, which is newer than the latest release (%s).\n",
			current, latestVersion)
		return nil
	default:
		fmt.Fprintf(w, "A new version is available: %s (current: %s)\n\n", latestVersion, current)
	}

	writeUpgradeSteps(w, latestTag, goos, goarch)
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
	rootCmd.AddCommand(updateCmd)
}
