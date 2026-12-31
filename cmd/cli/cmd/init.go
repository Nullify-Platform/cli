package cmd

import (
	"errors"
	"fmt"

	"github.com/nullify-platform/cli/internal/auth"
	"github.com/nullify-platform/cli/internal/wizard"
	"github.com/spf13/cobra"
)

var initCmd = &cobra.Command{
	Use:   "init",
	Short: "Set up Nullify CLI for the first time",
	Long:  "Sign in, detect this repository and optionally connect AI tools. Press Enter for app.nullify.ai, enter a dedicated dashboard address or supply your self-hosted API URL. A saved host is reused unless you set --host or NULLIFY_HOST.",
	Example: `  nullify init
  nullify init --host nullify.ai
  nullify init --host https://nullify.example.com/api`,
	Args: cobra.NoArgs,
	RunE: func(cmd *cobra.Command, args []string) error {
		ctx := cmd.Context()
		target, err := resolveHostE(ctx)
		if err != nil && !errors.Is(err, errNoHost) {
			return err
		}
		opts := loginOptions(cmd)
		if opts.In != nil {
			opts.In = auth.NewLoginInput(opts.In)
		}

		fmt.Println("Welcome to Nullify CLI setup!")
		steps := []wizard.Step{
			wizard.DomainStep(&target, opts.In),
			wizard.AuthStep(&target, installationPicker(orgFlag), opts),
			wizard.RepoStep(),
			wizard.MCPConfigStep(hostedMCP, opts.In),
			wizard.SummaryStep(),
		}

		if err := wizard.Run(ctx, steps); err != nil {
			return fmt.Errorf("setup wizard failed: %w", err)
		}
		if err := rememberCABundle(target); err != nil {
			return err
		}
		ensureUserTypeInteractive(ctx, cmd.InOrStdin(), cmd.OutOrStdout())
		return nil
	},
}

func init() {
	rootCmd.AddCommand(initCmd)
}
