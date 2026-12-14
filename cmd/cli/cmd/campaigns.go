package cmd

import (
	"context"

	"github.com/nullify-platform/cli/internal/api"
	"github.com/nullify-platform/cli/internal/seccmd"
	"github.com/spf13/cobra"
)

var campaignsCmd = &cobra.Command{
	Use:   "campaigns",
	Short: "List and show remediation campaigns",
}

var campaignsListCmd = &cobra.Command{
	Use:     "list",
	Short:   "List the remediation campaigns of your organisation",
	Example: "  nullify campaigns list\n  nullify campaigns list -o json",
	Args:    cobra.NoArgs,
	RunE: func(cmd *cobra.Command, _ []string) error {
		all, _ := cmd.Flags().GetBool("all")
		return runPage(cmd, func(ctx context.Context, c *api.Client, p seccmd.Page) (seccmd.View, error) {
			return seccmd.CampaignPage(ctx, c, p, all)
		})
	},
}

var campaignsGetCmd = &cobra.Command{
	Use:     "get <campaign-id>",
	Short:   "Show one remediation campaign",
	Example: "  nullify campaigns get 01KABC...",
	Args:    cobra.ExactArgs(1),
	RunE: func(cmd *cobra.Command, args []string) error {
		return runView(cmd, func(ctx context.Context, c *api.Client) (seccmd.View, error) {
			return seccmd.GetCampaign(ctx, c, args[0])
		})
	},
}

func init() {
	pageFlags(campaignsListCmd)
	campaignsListCmd.Flags().Bool("all", false, "Read all campaign pages")
	campaignsListCmd.MarkFlagsMutuallyExclusive("all", "page")
	rootCmd.AddCommand(campaignsCmd)
	campaignsCmd.AddCommand(campaignsListCmd, campaignsGetCmd)
}

// runView signs in, reads a view and prints it.
func runView(cmd *cobra.Command, view func(context.Context, *api.Client) (seccmd.View, error)) error {
	authCtx, err := resolveCommandAuth(cmd.Context())
	if err != nil {
		return err
	}
	v, err := view(cmd.Context(), authCtx.APIClient())
	if err != nil {
		return securityError(err)
	}
	return printView(cmd, v.Data, func() (string, error) { return v.Text, nil })
}
