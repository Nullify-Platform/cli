package cmd

import (
	"encoding/json"
	"errors"
	"fmt"

	"github.com/nullify-platform/cli/internal/output"
	"github.com/nullify-platform/cli/internal/seccmd"
	"github.com/spf13/cobra"
)

var vulnCmd = &cobra.Command{
	Use:     "vuln <CVE or GHSA id>",
	Aliases: []string{"cve"},
	Short:   "Look up a vulnerability and where it affects your organisation",
	Long: `Show the advisory of a vulnerability: CVSS, EPSS, whether it is known to be exploited, the affected
packages with their fixed versions, and the open findings in your organisation's repositories.`,
	Example: `  nullify vuln CVE-2025-22869
  nullify vuln CVE-2022-0155 -o json`,
	Args: cobra.ExactArgs(1),
	RunE: func(cmd *cobra.Command, args []string) error {
		authCtx, err := resolveCommandAuth(cmd.Context())
		if err != nil {
			return err
		}
		report, err := seccmd.LookupVulnerability(cmd.Context(), authCtx.APIClient(), args[0])
		if err != nil {
			return securityError(err)
		}
		data, err := json.Marshal(report)
		if err != nil {
			return err
		}
		return printView(cmd, data, report.Text)
	},
}

func init() {
	rootCmd.AddCommand(vulnCmd)
}

// printView writes the text of a view on a terminal, and data as JSON or YAML when --output asks for it or stdout is
// not a terminal.
func printView(cmd *cobra.Command, data []byte, text func() (string, error)) error {
	if output.Format(cmd) != "table" {
		return output.Print(cmd, data)
	}
	t, err := text()
	if err != nil {
		return err
	}
	_, err = fmt.Fprintln(cmd.OutOrStdout(), t)
	return err
}

// securityError sets the exit code of a failed security command: 1 for invalid input and 3 for an API failure.
func securityError(err error) error {
	if errors.Is(err, seccmd.ErrUsage) {
		return usageError("%w", err)
	}
	return networkError("%w", err)
}
