package cmd

import (
	"errors"
	"fmt"
	"os"

	"github.com/nullify-platform/cli/internal/scanfile"
	"github.com/spf13/cobra"
)

var secretsScanStagedCmd = &cobra.Command{
	Use:   "scan-staged",
	Short: "Scan the staged changes for secrets, as a pre-commit check",
	Long: `Scans the staged content of the files that the next commit adds or changes, on this computer. It reports
each secret on an added or changed line as file:line and rule, and never shows the secret value. Use this command for
standalone offline secret scanning; 'nullify hooks install' runs 'nullify git check-commit --hook' to enforce your
workspace Git policy.

Exit codes: 0 no secrets, 1 a secret is staged, 3 the scan could not run, 4 not in a git repository.`,
	Args: cobra.NoArgs,
	RunE: func(cmd *cobra.Command, _ []string) error { return scanStagedSecrets(cmd) },
}

// scanStagedSecrets scans the staged changes of the current repository for secrets on this computer.
func scanStagedSecrets(cmd *cobra.Command) error {
	cwd, err := os.Getwd()
	if err != nil {
		return usageError("find the current folder: %w", err)
	}
	scan, err := scanfile.ScanStaged(cmd.Context(), cwd)
	switch {
	case errors.Is(err, scanfile.ErrNotRepository):
		return usageError("%w", err)
	case err != nil:
		return networkError("scan the staged changes: %w", err)
	}
	fmt.Fprint(cmd.ErrOrStderr(), scan.Text("staged changes"))
	if len(scan.Findings) > 0 {
		return withExitCode(ExitFindings, errors.New("secrets are staged for commit"))
	}
	return nil
}

func init() {
	secretsCmd.AddCommand(secretsScanStagedCmd)
}
