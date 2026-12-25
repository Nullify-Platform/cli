package cmd

import (
	"context"
	"fmt"

	"github.com/nullify-platform/cli/internal/api"
	"github.com/nullify-platform/cli/internal/api/models"
	"github.com/nullify-platform/cli/internal/output"
	"github.com/spf13/cobra"
)

var autofixCmd = &cobra.Command{
	Use:   "autofix",
	Short: "See and control the batches of fixes that Nullify makes",
	Long:  "See and control the batches of fixes that Nullify makes. To fix one finding, or to choose the findings of a batch, use 'nullify fix'.",
}

var autofixTable = output.Table{Rows: "executions", Columns: []output.Column{
	{Header: "id", Fields: []string{"execution_id"}, Width: 60},
	{Header: "status", Fields: []string{"status"}},
	{Header: "fixed", Fields: []string{"succeeded_count"}},
	{Header: "failed", Fields: []string{"failed_count"}},
	{Header: "running", Fields: []string{"in_progress_count"}},
	{Header: "total", Fields: []string{"total_count"}},
	{Header: "created", Fields: []string{"created_at"}},
}}

var autofixListCmd = &cobra.Command{
	Use:     "list",
	Short:   "List the batches of fixes",
	Example: "  nullify autofix list --limit 10",
	Args:    cobra.NoArgs,
	RunE: func(cmd *cobra.Command, _ []string) error {
		limit, _ := cmd.Flags().GetInt("limit")
		return runRead(cmd, autofixTable, func(ctx context.Context, c *api.Client) (*models.EndpointsListBatchAutofixOutput, error) {
			return c.ListOrchestratorAutofixBatch(ctx, api.ListOrchestratorAutofixBatchInput{Limit: &limit})
		})
	},
}

var autofixStatusCmd = &cobra.Command{
	Use:     "status <batch-id>",
	Short:   "Show the fixes of one batch",
	Example: "  nullify autofix status 01KBATCH...",
	Args:    cobra.ExactArgs(1),
	RunE: func(cmd *cobra.Command, args []string) error {
		return runRead(cmd, output.Table{}, func(ctx context.Context, c *api.Client) (*models.EndpointsGetBatchAutofixStatusOutput, error) {
			return c.GetOrchestratorAutofixBatchExecutionId(ctx, api.GetOrchestratorAutofixBatchExecutionIdInput{ExecutionID: args[0]})
		})
	},
}

var autofixRetryCmd = &cobra.Command{
	Use:     "retry <batch-id>",
	Short:   "Try the failed fixes of a batch again",
	Example: "  nullify autofix retry 01KBATCH...",
	Args:    cobra.ExactArgs(1),
	RunE: func(cmd *cobra.Command, args []string) error {
		mode := "failed_only"
		if all, _ := cmd.Flags().GetBool("all"); all {
			mode = "all"
		}
		return runWrite(cmd, func(ctx context.Context, c *api.Client) (*models.EndpointsPostRetryBatchAutofixOutput, error) {
			return c.CreateOrchestratorAutofixBatchExecutionIdRetry(ctx, api.CreateOrchestratorAutofixBatchExecutionIdRetryInput{ExecutionID: args[0], Mode: &mode})
		}, func(out *models.EndpointsPostRetryBatchAutofixOutput) string {
			return fmt.Sprintf("Started batch %s.", output.Cell(out.ExecutionID, 0))
		})
	},
}

var autofixStopCmd = &cobra.Command{
	Use:     "stop <batch-id>",
	Short:   "Stop a batch of fixes",
	Example: `  nullify autofix stop 01KBATCH... --reason "Release freeze"`,
	Args:    cobra.ExactArgs(1),
	RunE: func(cmd *cobra.Command, args []string) error {
		return runWrite(cmd, func(ctx context.Context, c *api.Client) (*models.EndpointsPostStopBatchAutofixOutput, error) {
			return c.CreateOrchestratorAutofixBatchExecutionIdStop(ctx, api.CreateOrchestratorAutofixBatchExecutionIdStopInput{ExecutionID: args[0], Reason: changedString(cmd.Flags(), "reason")})
		}, func(out *models.EndpointsPostStopBatchAutofixOutput) string {
			return fmt.Sprintf("Batch %s is now %s.", output.Cell(out.ExecutionID, 0), output.Cell(out.Status, 0))
		})
	},
}

func init() {
	autofixListCmd.Flags().Int("limit", 20, "Most batches to list")
	autofixRetryCmd.Flags().Bool("all", false, "Try every fix again, also the ones that worked")
	autofixStopCmd.Flags().String("reason", "", "Reason")
	addDryRunFlag(autofixRetryCmd, autofixStopCmd)
	autofixCmd.AddCommand(autofixListCmd, autofixStatusCmd, autofixRetryCmd, autofixStopCmd)
	rootCmd.AddCommand(autofixCmd)
}
