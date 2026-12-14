package cmd

import (
	"context"

	"github.com/nullify-platform/cli/internal/api"
	"github.com/nullify-platform/cli/internal/lib"
	"github.com/nullify-platform/cli/internal/seccmd"
	"github.com/spf13/cobra"
)

func init() {
	reposCmd.AddCommand(&cobra.Command{
		Use:   "context [owner/name]",
		Short: "Summarize projects and linked cloud accounts for a monitored repository",
		Args:  cobra.MaximumNArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			var repo string
			if len(args) == 0 {
				repo = lib.DetectRepoFullNameFromGit()
			} else {
				repo = args[0]
			}
			return runView(cmd, func(ctx context.Context, c *api.Client) (seccmd.View, error) {
				return seccmd.RepositoryContext(ctx, c, repo)
			})
		},
	})
	rootCmd.AddCommand(&cobra.Command{
		Use:   "network <account-id>",
		Short: "Show stored cloud network exposure counts and coverage for one account",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			return runView(cmd, func(ctx context.Context, c *api.Client) (seccmd.View, error) {
				return seccmd.CloudNetwork(ctx, c, args[0])
			})
		},
	})
}
