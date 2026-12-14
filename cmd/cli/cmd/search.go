package cmd

import (
	"context"
	"strings"

	"github.com/nullify-platform/cli/internal/api"
	"github.com/nullify-platform/cli/internal/seccmd"
	"github.com/spf13/cobra"
)

func init() {
	cmd := &cobra.Command{
		Use:     "search <query>",
		Short:   "Search Nullify indexes or look up linked tickets",
		Example: "  nullify search payments service\n  nullify search \"customer data\" -o json",
		Args:    cobra.MinimumNArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			return runView(cmd, func(ctx context.Context, c *api.Client) (seccmd.View, error) {
				source, err := cmd.Flags().GetString("source")
				if err != nil {
					return seccmd.View{}, err
				}
				return seccmd.SearchSource(ctx, c, strings.Join(args, " "), source)
			})
		},
	}
	cmd.Flags().String("source", "all", "Choose all (four default indexes), memories, assets, findings, documents or tickets")
	rootCmd.AddCommand(cmd)
}
