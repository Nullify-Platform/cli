package cmd

import (
	"context"

	"github.com/nullify-platform/cli/internal/api"
	"github.com/nullify-platform/cli/internal/seccmd"
	"github.com/spf13/cobra"
)

func pageFlags(cmd *cobra.Command) {
	cmd.Flags().Int("page", 1, "Page number, starting at 1")
	cmd.Flags().Int("limit", 10, "Items per page (1 to 100)")
}

func runPage(cmd *cobra.Command, read func(context.Context, *api.Client, seccmd.Page) (seccmd.View, error)) error {
	page, _ := cmd.Flags().GetInt("page")
	limit, _ := cmd.Flags().GetInt("limit")
	p := seccmd.Page{Number: page, Limit: limit}
	if err := p.Validate(); err != nil {
		return usageError("%w", err)
	}
	return runView(cmd, func(ctx context.Context, c *api.Client) (seccmd.View, error) { return read(ctx, c, p) })
}

func init() {
	actions := &cobra.Command{Use: "actions", Short: "Read and answer action items"}
	list := &cobra.Command{Use: "list", Short: "List open action items by priority across visible teams", Args: cobra.NoArgs, RunE: func(cmd *cobra.Command, _ []string) error {
		team, _ := cmd.Flags().GetString("team")
		state, _ := cmd.Flags().GetString("state")
		return runPage(cmd, func(ctx context.Context, c *api.Client, p seccmd.Page) (seccmd.View, error) {
			return seccmd.ListActions(ctx, c, p, team, state)
		})
	}}
	pageFlags(list)
	list.Flags().String("team", "", "Team ID")
	list.Flags().String("state", "waiting", "Queue state (waiting, active or snoozed)")
	get := &cobra.Command{Use: "get <id>", Short: "Show an action item and your decision permission", Args: cobra.ExactArgs(1), RunE: func(cmd *cobra.Command, args []string) error {
		return runView(cmd, func(ctx context.Context, c *api.Client) (seccmd.View, error) {
			return seccmd.GetAction(ctx, c, args[0])
		})
	}}
	reviews := &cobra.Command{Use: "reviews", Short: "List open PRs requesting your review across GitHub repositories (requires gh)", Args: cobra.NoArgs, RunE: func(cmd *cobra.Command, _ []string) error {
		page, _ := cmd.Flags().GetInt("page")
		limit, _ := cmd.Flags().GetInt("limit")
		v, err := seccmd.ListReviews(cmd.Context(), seccmd.Page{Number: page, Limit: limit})
		if err != nil {
			return securityError(err)
		}
		return printView(cmd, v.Data, func() (string, error) { return v.Text, nil })
	}}
	pageFlags(reviews)
	actions.AddCommand(list, get, reviews)
	addActionWriteCommands(actions)
	activity := &cobra.Command{Use: "activity", Short: "Show recent organisation events", Args: cobra.NoArgs, RunE: func(cmd *cobra.Command, _ []string) error { return runPage(cmd, seccmd.Activity) }}
	pageFlags(activity)
	rootCmd.AddCommand(actions, activity)
}
