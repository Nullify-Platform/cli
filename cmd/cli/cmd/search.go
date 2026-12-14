package cmd

import (
	"context"
	"strings"

	"github.com/nullify-platform/cli/internal/api"
	"github.com/nullify-platform/cli/internal/seccmd"
	"github.com/spf13/cobra"
)

func init() {
	rootCmd.AddCommand(&cobra.Command{
		Use:     "search <query>",
		Short:   "Search memories, assets, findings and vault documents",
		Example: "  nullify search payments service\n  nullify search \"customer data\" -o json",
		Args:    cobra.MinimumNArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			return runView(cmd, func(ctx context.Context, c *api.Client) (seccmd.View, error) {
				return seccmd.Search(ctx, c, strings.Join(args, " "))
			})
		},
	})
}
