package cmd

import (
	"context"

	"github.com/nullify-platform/cli/internal/api"
	"github.com/nullify-platform/cli/internal/seccmd"
	"github.com/spf13/cobra"
)

var integrationsCmd = &cobra.Command{
	Use:   "integrations",
	Short: "Show the integrations of your organisation",
}

var integrationsListCmd = &cobra.Command{
	Use:     "list",
	Short:   "List integrations, such as Jira, Linear, Slack and cloud accounts, and whether each is connected",
	Long:    "List the integrations that Nullify supports and whether your organisation has connected each one. No credentials are shown.",
	Example: "  nullify integrations list\n  nullify integrations list -o json",
	Args:    cobra.NoArgs,
	RunE: func(cmd *cobra.Command, _ []string) error {
		return runView(cmd, seccmd.Integrations)
	},
}

func init() {
	rootCmd.AddCommand(integrationsCmd)
	slack := &cobra.Command{Use: "slack", Short: "List Slack channels visible to Nullify", Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			cursor, err := cmd.Flags().GetString("cursor")
			if err != nil {
				return err
			}
			return runView(cmd, func(ctx context.Context, c *api.Client) (seccmd.View, error) {
				return seccmd.SlackChannels(ctx, c, cursor)
			})
		},
	}
	slack.Flags().String("cursor", "", "Next page cursor from a previous JSON response")
	linear := &cobra.Command{Use: "linear", Short: "List Linear teams visible to Nullify", Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error { return runView(cmd, seccmd.LinearTeams) },
	}
	integrationsCmd.AddCommand(integrationsListCmd, slack, linear)
}
