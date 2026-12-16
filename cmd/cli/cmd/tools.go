package cmd

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"

	"github.com/nullify-platform/cli/internal/managed"
	"github.com/nullify-platform/cli/internal/pkgpolicy"
	"github.com/nullify-platform/cli/internal/toolchain"
	"github.com/spf13/cobra"
)

func init() {
	rootCmd.AddCommand(newToolsCommand())
}

func additionalTool(name string) bool {
	_, manager := packageManagers[name]
	return !manager && slices.Contains(toolchain.Names(), name)
}

func launchEcosystem(name string) pkgpolicy.Ecosystem {
	switch name {
	case "node":
		return pkgpolicy.EcosystemNPM
	case "python":
		return pkgpolicy.EcosystemPyPI
	default:
		return packageManagers[name]
	}
}

func managedToolManager() (*toolchain.Manager, error) {
	if !managedSettings.Present() || !managedSettings.RequiredGuardrails.ManagedTools {
		return nil, errors.New("this device has no managed tool policy. Ask IT to enable managedTools")
	}
	return toolchain.New(managedSettings.RequiredGuardrails)
}

func newToolsCommand() *cobra.Command {
	group := &cobra.Command{Use: "tools", Short: "Install and run tools approved for this managed device"}
	group.AddCommand(
		&cobra.Command{Use: "install <tool>@<version>", Short: "Install an exact version or the newest approved version in a major line", Args: cobra.ExactArgs(1), RunE: runTools},
		&cobra.Command{Use: "list", Short: "List approved tool versions and project selections", Args: cobra.NoArgs, RunE: runTools},
		&cobra.Command{Use: "sync", Short: "Install the tool versions selected for this project", Args: cobra.NoArgs, RunE: runTools},
		&cobra.Command{Use: "doctor", Short: "Verify policy, project pins and installed tools", Args: cobra.NoArgs, RunE: runTools},
		&cobra.Command{Use: "run -- <tool> [arguments...]", Short: "Run a verified tool under machine policy", Args: cobra.MinimumNArgs(1), RunE: runManagedTool},
	)
	return group
}

func runTools(cmd *cobra.Command, args []string) error {
	m, err := managedToolManager()
	if err != nil {
		return err
	}
	ctx, cancel := withStopSignals(cmd.Context())
	defer cancel()
	var rows []toolchain.Status
	switch cmd.Name() {
	case "install":
		name, version, ok := strings.Cut(args[0], "@")
		if !ok || name == "" || version == "" {
			return usageError("use tools install <tool>@<version>")
		}
		status, err := m.Install(ctx, name, version)
		if err != nil {
			return err
		}
		rows = []toolchain.Status{status}
	case "sync":
		rows, err = m.Sync(ctx, ".")
	default:
		rows, err = m.List(ctx, ".")
	}
	if err != nil {
		return err
	}
	missing := false
	for _, row := range rows {
		state := "available"
		if row.Installed {
			state = "verified"
		}
		if row.Selected {
			state += " selected"
			missing = missing || !row.Installed
		}
		fmt.Fprintf(cmd.OutOrStdout(), "%s@%s\t%s\t%s\n", row.Name, row.Version, state, row.Path)
	}
	if len(rows) == 0 {
		fmt.Fprintln(cmd.OutOrStdout(), "No tools configured for this device.")
	}
	if missing && (cmd.Name() == "doctor" || cmd.Name() == "sync") {
		return errors.New("selected tools are missing. Ask IT to run nullify tools sync")
	}
	return nil
}

func runManagedTool(cmd *cobra.Command, args []string) error {
	if cmd.ArgsLenAtDash() != 0 {
		return usageError("use tools run -- followed by a tool and its arguments")
	}
	if _, err := managedToolManager(); err != nil {
		return err
	}
	name := args[0]
	if launchEcosystem(name) != "" {
		return runCheckedPackage(cmd, args, true)
	}
	if !additionalTool(name) {
		return usageError("unsupported managed tool")
	}
	for _, entry := range os.Environ() {
		key, _, _ := strings.Cut(entry, "=")
		if managerOverride(name, strings.ToUpper(key)) {
			return errManagedSource
		}
	}
	return runNativeManager(cmd.Context(), args)
}

func lockedToolEnv(env []string, self os.FileInfo, name string) ([]string, error) {
	for _, dir := range filepath.SplitList(os.Getenv("PATH")) {
		if !filepath.IsAbs(dir) || strings.ContainsRune(dir, os.PathListSeparator) || managed.VerifyPackageDirectory(dir) != nil {
			continue
		}
		if !isToolShimDirectory(dir, self, name) {
			continue
		}
		env = slices.DeleteFunc(env, func(entry string) bool {
			key, _, _ := strings.Cut(entry, "=")
			switch strings.ToUpper(key) {
			case "PATH", "NODE", "NODE_PATH", "NODE_OPTIONS", "NPM_NODE_EXECPATH", "NPM_EXECPATH", "NPM_CONFIG_SCRIPT_SHELL", "PYTHONHOME", "PYTHONPATH", "RUBYOPT", "RUBYLIB", "LD_PRELOAD", "LD_LIBRARY_PATH", "BASH_ENV", "ENV":
				return true
			}
			return strings.HasPrefix(strings.ToUpper(key), "DYLD_")
		})
		return append(env, "PATH="+dir), nil
	}
	return nil, errors.New("locked tools require a protected Nullify launcher directory on PATH. Ask IT to run nullify packages shims")
}

func isToolShimDirectory(dir string, self os.FileInfo, name string) bool {
	f, err := os.Open(dir)
	if err != nil {
		return false
	}
	defer f.Close()
	maxEntries := len(toolchain.Names())
	entries, err := f.ReadDir(maxEntries + 1)
	if err != nil || len(entries) == 0 || len(entries) > maxEntries {
		return false
	}
	found := name == ""
	for _, entry := range entries {
		tool := firewallToolName(entry.Name())
		if _, ok := packageManagers[tool]; !ok && !additionalTool(tool) {
			return false
		}
		path := filepath.Join(dir, entry.Name())
		if runtime.GOOS != "windows" {
			path, err = os.Readlink(path)
			if err != nil {
				return false
			}
		}
		if managed.VerifyPackageExecutable(path) != nil {
			return false
		}
		info, err := os.Stat(path)
		if err != nil || !os.SameFile(self, info) {
			return false
		}
		found = found || tool == name
	}
	return found
}
