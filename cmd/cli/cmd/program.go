package cmd

import (
	"context"
	"errors"
	"fmt"
	"slices"

	"github.com/nullify-platform/cli/internal/api"
	"github.com/nullify-platform/cli/internal/api/models"
	"github.com/nullify-platform/cli/internal/output"
	"github.com/spf13/cobra"
)

var errQuarterNotFound = errors.New("quarter not found")

var proposalsCmd = &cobra.Command{
	Use:   "proposals",
	Short: "Review the campaigns that Nullify proposes",
}

var proposalsListCmd = &cobra.Command{
	Use:     "list",
	Short:   "List the proposals that wait for a decision",
	Example: "  nullify proposals list",
	Args:    cobra.NoArgs,
	RunE: func(cmd *cobra.Command, _ []string) error {
		return runRead(cmd, proposalsTable, func(ctx context.Context, c *api.Client) (*models.EndpointsGetProposalsOutput, error) {
			return c.ListManagerProposals(ctx, api.ListManagerProposalsInput{})
		})
	},
}

var proposalsTable = output.Table{Rows: "proposals", Columns: []output.Column{
	{Header: "id", Fields: []string{"id"}},
	{Header: "status", Fields: []string{"status"}},
	{Header: "title", Fields: []string{"title"}, Width: 60},
	{Header: "reason", Fields: []string{"reasoning"}, Width: 80},
}}

func proposalDecisionCmd(use, short, decision, done string) *cobra.Command {
	cmd := &cobra.Command{
		Use:     use + " <proposal-id>",
		Short:   short,
		Example: "  nullify proposals " + use + " 01KPROP...",
		Args:    cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			return runWrite(cmd, func(ctx context.Context, c *api.Client) (*models.EndpointsPostProposalDecisionOutput, error) {
				return c.CreateManagerProposalsDecision(ctx, api.CreateManagerProposalsDecisionInput{Decision: decision, ProposalID: args[0]})
			}, func(*models.EndpointsPostProposalDecisionOutput) string {
				return fmt.Sprintf("%s proposal %s.", done, output.Cell(args[0], 0))
			})
		},
	}
	addDryRunFlag(cmd)
	return cmd
}

var strategyCmd = &cobra.Command{
	Use:   "strategy",
	Short: "Read, review and change your security strategy",
	Long:  "Read, review and change the quarterly goals that Nullify plans campaigns for. The limits of the program are in 'nullify settings get program'.",
}

var strategyTable = output.Table{Rows: "quarters", Columns: []output.Column{
	{Header: "quarter", Fields: []string{"label"}},
	{Header: "goals", Fields: []string{"goals"}, Width: 160},
}}

var strategyShowCmd = &cobra.Command{
	Use:     "show",
	Short:   "Show the strategy in force",
	Example: "  nullify strategy show -o json",
	Args:    cobra.NoArgs,
	RunE: func(cmd *cobra.Command, _ []string) error {
		return runRead(cmd, strategyTable, func(ctx context.Context, c *api.Client) (*models.EndpointsGetStrategyOutput, error) {
			return c.ListManagerStrategy(ctx, api.ListManagerStrategyInput{})
		})
	},
}

var strategyProposalCmd = &cobra.Command{
	Use:     "proposal",
	Short:   "Show the strategy that Nullify proposes",
	Example: "  nullify strategy proposal",
	Args:    cobra.NoArgs,
	RunE: func(cmd *cobra.Command, _ []string) error {
		return runRead(cmd, output.Table{}, func(ctx context.Context, c *api.Client) (*models.EndpointsGetStrategyProposalOutput, error) {
			return c.ListManagerStrategyProposal(ctx, api.ListManagerStrategyProposalInput{})
		})
	},
}

var strategyVersionsCmd = &cobra.Command{
	Use:     "versions",
	Short:   "List the versions of your strategy",
	Example: "  nullify strategy versions",
	Args:    cobra.NoArgs,
	RunE: func(cmd *cobra.Command, _ []string) error {
		return runRead(cmd, output.Table{}, func(ctx context.Context, c *api.Client) (*models.EndpointsListStrategyVersionsOutput, error) {
			return c.ListManagerStrategyVersions(ctx, api.ListManagerStrategyVersionsInput{})
		})
	},
}

func strategyDecisionCmd(use, short, decision, done string) *cobra.Command {
	cmd := &cobra.Command{
		Use:     use + " <strategy-id>",
		Short:   short,
		Example: "  nullify strategy " + use + " 01KSTRAT...",
		Args:    cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			return runWrite(cmd, func(ctx context.Context, c *api.Client) (*models.EndpointsPostStrategyProposalDecisionOutput, error) {
				return c.CreateManagerStrategyProposalDecision(ctx, api.CreateManagerStrategyProposalDecisionInput{Decision: decision, StrategyID: args[0]})
			}, func(*models.EndpointsPostStrategyProposalDecisionOutput) string {
				return fmt.Sprintf("%s strategy %s.", done, output.Cell(args[0], 0))
			})
		},
	}
	addDryRunFlag(cmd)
	return cmd
}

var strategyGenerateCmd = &cobra.Command{
	Use:     "generate",
	Short:   "Ask Nullify to propose a new strategy",
	Example: "  nullify strategy generate",
	Args:    cobra.NoArgs,
	RunE: func(cmd *cobra.Command, _ []string) error {
		return runWrite(cmd, func(ctx context.Context, c *api.Client) (*models.EndpointsTriggerStrategyOutput, error) {
			return c.CreateManagerStrategyTrigger(ctx, api.CreateManagerStrategyTriggerInput{})
		}, func(*models.EndpointsTriggerStrategyOutput) string {
			return "Started. Read the result with 'nullify strategy proposal'."
		})
	},
}

var strategyEditCmd = &cobra.Command{
	Use:     "edit <quarter>",
	Short:   "Change the goals of one quarter",
	Long:    "Change the goals of one quarter of the strategy in force. The other quarters keep their goals. Name the quarter as 'nullify strategy show' does.",
	Example: `  nullify strategy edit "Q1 2027" --goals "Remove every internet-facing critical dependency"`,
	Args:    cobra.ExactArgs(1),
	RunE: func(cmd *cobra.Command, args []string) error {
		goals, _ := cmd.Flags().GetString("goals")
		return runWrite(cmd, func(ctx context.Context, c *api.Client) (*models.EndpointsPatchStrategyOutput, error) {
			return editStrategy(ctx, c, args[0], goals)
		}, func(*models.EndpointsPatchStrategyOutput) string {
			return "Changed the goals of " + output.Cell(args[0], 0) + "."
		})
	},
}

func editStrategy(ctx context.Context, c *api.Client, quarter, goals string) (*models.EndpointsPatchStrategyOutput, error) {
	stored, err := c.ListManagerStrategy(ctx, api.ListManagerStrategyInput{})
	if err != nil {
		return nil, err
	}
	i := slices.IndexFunc(stored.Quarters, func(q models.ModelsStrategyQuarterGoal) bool { return q.Label != nil && *q.Label == quarter })
	if i < 0 {
		return nil, usageError("%w: %s", errQuarterNotFound, quarter)
	}
	stored.Quarters[i].Goals = &goals
	return c.PatchManagerStrategy(ctx, api.PatchManagerStrategyInput{Quarters: stored.Quarters})
}

func init() {
	proposalsCmd.AddCommand(
		proposalsListCmd,
		proposalDecisionCmd("accept", "Accept a proposed campaign", "accept", "Accepted"),
		proposalDecisionCmd("reject", "Reject a proposed campaign", "reject", "Rejected"),
	)

	strategyEditCmd.Flags().String("goals", "", "New goals of the quarter")
	_ = strategyEditCmd.MarkFlagRequired("goals")
	addDryRunFlag(strategyEditCmd, strategyGenerateCmd)
	strategyCmd.AddCommand(
		strategyShowCmd,
		strategyProposalCmd,
		strategyVersionsCmd,
		strategyDecisionCmd("accept", "Accept the proposed strategy", "accept", "Accepted"),
		strategyDecisionCmd("reject", "Reject the proposed strategy", "reject", "Rejected"),
		strategyGenerateCmd,
		strategyEditCmd,
	)
	rootCmd.AddCommand(proposalsCmd, strategyCmd)
}
