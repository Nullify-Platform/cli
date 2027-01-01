package cmd

import (
	"context"

	"github.com/nullify-platform/cli/internal/api"
	"github.com/nullify-platform/cli/internal/seccmd"
	"github.com/spf13/cobra"
)

var integrationsCmd = &cobra.Command{
	Use:   "integrations",
	Short: "Show and configure the integrations of your organisation",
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
	integrationsCmd.AddCommand(
		integrationsListCmd,
		slack,
		linear,
		integrationSetupCommand(),
		integrationTestCommand(),
		integrationDisconnectCommand(),
	)
}

func integrationTestCommand() *cobra.Command {
	return &cobra.Command{
		Use:     "test <connection-id>",
		Short:   "Test an existing integration connection",
		Long:    "Run a live health check against an existing integration connection by its connection ID.",
		Example: "  nullify integrations test conn-123\n  nullify integrations test conn-123 -o json",
		Args:    cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			return runView(cmd, func(ctx context.Context, c *api.Client) (seccmd.View, error) {
				return seccmd.IntegrationsTest(ctx, c, args[0])
			})
		},
	}
}

func integrationDisconnectCommand() *cobra.Command {
	return &cobra.Command{
		Use:     "disconnect <connection-id>",
		Short:   "Disconnect an existing integration connection",
		Long:    "Disconnect an existing integration connection by its connection ID, deleting stored credentials and blocking new leases.",
		Example: "  nullify integrations disconnect conn-123\n  nullify integrations disconnect conn-123 -o json",
		Args:    cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			return runView(cmd, func(ctx context.Context, c *api.Client) (seccmd.View, error) {
				return seccmd.IntegrationsDisconnect(ctx, c, args[0])
			})
		},
	}
}

func integrationSetupCommand() *cobra.Command {
	var create, update bool
	setup := &cobra.Command{
		Use:     "setup [provider capability]",
		Short:   "Show connector fields or read credentials from standard input",
		Long:    "List provider and capability pairs, or show the fields for one pair. With --create or --update, pipe a JSON object of field names and string values. Each create on a multi-instance connector adds a new connection. Use Settings → Connectors to rotate an existing instance or grant browser consent.",
		Example: "  nullify integrations setup\n  nullify integrations setup Grafana observability -o json\n  nullify integrations setup Grafana observability --create < fields.json",
		Args: cobra.MatchAll(cobra.MaximumNArgs(2), func(cmd *cobra.Command, args []string) error {
			if len(args) == 0 && !create && !update {
				return nil
			}
			return cobra.ExactArgs(2)(cmd, args)
		}),
		RunE: func(cmd *cobra.Command, args []string) error {
			return runView(cmd, func(ctx context.Context, c *api.Client) (seccmd.View, error) {
				opts := seccmd.IntegrationSetupOptions{Update: update}
				if len(args) == 2 {
					opts.Provider, opts.Capability = args[0], args[1]
				}
				if create || update {
					opts.Fields = cmd.InOrStdin()
				}
				return seccmd.IntegrationSetup(ctx, c, opts)
			})
		},
	}
	setup.Flags().BoolVar(&create, "create", false, "Create a connection from JSON on stdin")
	setup.Flags().BoolVar(&update, "update", false, "Update a single-instance connection from JSON on stdin")
	setup.MarkFlagsMutuallyExclusive("create", "update")
	return setup
}
