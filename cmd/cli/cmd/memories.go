package cmd

import (
	"context"
	"strings"

	"github.com/nullify-platform/cli/internal/api"
	"github.com/nullify-platform/cli/internal/seccmd"
	"github.com/spf13/cobra"
)

var memoriesCmd = &cobra.Command{
	Use:   "memories",
	Short: "List and search your organisation's memories",
	Long:  "Memories are facts about your organisation, such as how a repository is deployed, that Nullify uses when it assesses findings.",
}

var memoriesListCmd = &cobra.Command{
	Use:     "list",
	Short:   "List the latest memories",
	Example: "  nullify memories list",
	Args:    cobra.NoArgs,
	RunE: func(cmd *cobra.Command, _ []string) error {
		return runView(cmd, func(ctx context.Context, c *api.Client) (seccmd.View, error) {
			return seccmd.ReadMemories(ctx, c, "")
		})
	},
}

var memoriesSearchCmd = &cobra.Command{
	Use:     "search <query>",
	Short:   "Search the memories",
	Example: "  nullify memories search VPN\n  nullify memories search \"data classification\" -o json",
	Args:    cobra.MinimumNArgs(1),
	RunE: func(cmd *cobra.Command, args []string) error {
		return runView(cmd, func(ctx context.Context, c *api.Client) (seccmd.View, error) {
			return seccmd.ReadMemories(ctx, c, strings.Join(args, " "))
		})
	},
}

func init() {
	rootCmd.AddCommand(memoriesCmd)
	memoriesCmd.AddCommand(memoriesListCmd, memoriesSearchCmd)
}
