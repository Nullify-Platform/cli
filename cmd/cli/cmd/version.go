package cmd

import (
	"encoding/json"
	"fmt"
	"runtime"
	"slices"
	"strings"

	"github.com/nullify-platform/cli/internal/logger"
	"github.com/nullify-platform/cli/internal/output"
	"github.com/spf13/cobra"
)

// These are set at build time via ldflags.
var (
	buildCommit = "unknown"
	buildDate   = "unknown"
)

var versionCmd = &cobra.Command{
	Use:   "version",
	Short: "Show detailed version information",
	Long: `Shows the version of the CLI. With -o json it also lists the capabilities of this build: stable names that
editor extensions and scripts can check before they use a feature.`,
	RunE: func(cmd *cobra.Command, _ []string) error {
		if output.Format(cmd) == "json" {
			data, err := json.Marshal(map[string]any{
				"version": logger.Version, "commit": buildCommit, "built": buildDate, "goVersion": runtime.Version(),
				"os": runtime.GOOS, "arch": runtime.GOARCH, "capabilities": capabilities(cmd.Root()),
			})
			if err != nil {
				return err
			}
			return output.Print(cmd, data)
		}
		out := cmd.OutOrStdout()
		fmt.Fprintf(out, "Nullify CLI\n")
		fmt.Fprintf(out, "  Version:    %s\n", logger.Version)
		fmt.Fprintf(out, "  Commit:     %s\n", buildCommit)
		fmt.Fprintf(out, "  Built:      %s\n", buildDate)
		fmt.Fprintf(out, "  Go version: %s\n", runtime.Version())
		fmt.Fprintf(out, "  OS/Arch:    %s/%s\n", runtime.GOOS, runtime.GOARCH)
		return nil
	},
}

func init() {
	rootCmd.AddCommand(versionCmd)
}

// hookAgents are the agents whose hook contracts the --hook flags answer.
var hookAgents = []string{hookClaudeCode, hookCodex, hookCursor}

// capabilities returns the sorted capabilities of the command tree under root. A capability is listed only when its
// command and flag are in this build.
func capabilities(root *cobra.Command) []string {
	has := func(path, flag string) bool {
		c, _, err := root.Find(strings.Fields(path))
		return err == nil && c != root && c.Flags().Lookup(flag) != nil
	}
	var out []string
	if has("chat", "ide") {
		out = append(out, "chat.ide.v1")
	}
	if has("packages check", "json") {
		out = append(out, "packages.check.json.v1")
	}
	if has("doctor", "managed") {
		out = append(out, "doctor.managed")
	}
	if has("doctor", "report") && deviceReportSupported {
		out = append(out, "doctor.managed.report")
	}
	for _, sub := range []string{"packages check", "secrets scan-file"} {
		if has(sub, "hook") {
			for _, agent := range hookAgents {
				out = append(out, strings.ReplaceAll(sub, " ", ".")+".hook."+agent)
			}
		}
	}
	slices.Sort(out)
	return out
}
