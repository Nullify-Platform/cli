package cmd

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strconv"
	"strings"

	"github.com/nullify-platform/cli/internal/api"
	"github.com/nullify-platform/cli/internal/api/models"
	"github.com/nullify-platform/cli/internal/lib"
	"github.com/nullify-platform/cli/internal/output"
	"github.com/spf13/cobra"
)

var (
	errInvalidPullRequest = errors.New("invalid pull request number")
	errNoExemption        = errors.New("no active exemption")
	errRescanFailed       = errors.New("some repositories were not scanned again")
)

var prReviewsCmd = &cobra.Command{
	Use:   "pr-reviews",
	Short: "See and start the reviews of pull requests and default branches",
	Long: `See the reviews that Nullify did on pull requests and default branches, start one,
and exempt a pull request that must merge. To turn reviews on or off and to
choose what blocks, use 'nullify settings get pull-requests'.

To review a change on this machine before you push it, use 'nullify review'.`,
}

var prReviewsTable = output.Table{Rows: "reviews", Columns: []output.Column{
	{Header: "id", Fields: []string{"id"}},
	{Header: "status", Fields: []string{"status"}},
	{Header: "result", Fields: []string{"scanConclusion"}},
	{Header: "repository", Fields: []string{"repositoryId"}},
	{Header: "branch", Fields: []string{"branch"}, Width: 40},
	{Header: "blocking", Fields: []string{"blockingFindings"}},
	{Header: "findings", Fields: []string{"totalFindings"}},
	{Header: "started", Fields: []string{"startedAt"}},
}}

var prReviewsListCmd = &cobra.Command{
	Use:   "list",
	Short: "List the newest reviews",
	Example: `  nullify pr-reviews list
  nullify pr-reviews list --repository-id acme/payments-api --pr 42
  nullify pr-reviews list --blocked`,
	Args: cobra.NoArgs,
	RunE: func(cmd *cobra.Command, _ []string) error {
		limit, _ := cmd.Flags().GetInt("limit")
		in := api.ListOrchestratorCodereviewsInput{
			Limit:             &limit,
			PullRequestNumber: changedInt(cmd.Flags(), "pr"),
			Branch:            changedString(cmd.Flags(), "branch"),
			Blocked:           changedBool(cmd.Flags(), "blocked"),
		}
		return runRead(cmd, prReviewsTable, func(ctx context.Context, c *api.Client) (*models.EndpointsGetCodeReviewsOutput, error) {
			ids, err := resolveRepositoryIDs(ctx, c, changedList(cmd.Flags(), "repository-id"))
			if err != nil {
				return nil, err
			}
			if len(ids) > 0 {
				in.RepositoryID = &ids[0]
			}
			return c.ListOrchestratorCodereviews(ctx, in)
		})
	},
}

var prReviewsStartCmd = &cobra.Command{
	Use:     "start <pull-request-number>",
	Short:   "Review the newest commit of an open pull request",
	Example: "  nullify pr-reviews start 42 --repository-id acme/payments-api",
	Args:    cobra.ExactArgs(1),
	RunE: func(cmd *cobra.Command, args []string) error {
		number, ref, err := pullRequestArgs(cmd, args[0])
		if err != nil {
			return err
		}
		return runWrite(cmd, func(ctx context.Context, c *api.Client) (*models.EndpointsStartPullRequestReviewOutput, error) {
			repositoryID, err := resolveRepositoryID(ctx, c, ref)
			if err != nil {
				return nil, err
			}
			return c.CreateOrchestratorRepositoriesRepositoryIdPullRequestsNumberReviews(ctx, api.CreateOrchestratorRepositoriesRepositoryIdPullRequestsNumberReviewsInput{RepositoryID: repositoryID, Number: number})
		}, func(out *models.EndpointsStartPullRequestReviewOutput) string {
			return fmt.Sprintf("Started the review of pull request %d at %s, run %s.", out.PullRequestNumber, output.Cell(out.CommitSha, 0), output.Cell(out.RunID, 0))
		})
	},
}

var prReviewsExemptCmd = &cobra.Command{
	Use:   "exempt <pull-request-number>",
	Short: "Let a pull request merge although Nullify blocks it (administrators)",
	Long: "Let one open pull request merge although Nullify blocks it. The exemption is for the commit in --head-sha only: " +
		"a new push is checked again. Nullify comments on the pull request to say who exempted it.",
	Example: `  nullify pr-reviews exempt 42 --repository-id acme/payments-api --head-sha 4f2c... --reason "Hotfix for the outage"`,
	Args:    cobra.ExactArgs(1),
	RunE: func(cmd *cobra.Command, args []string) error {
		number, ref, err := pullRequestArgs(cmd, args[0])
		if err != nil {
			return err
		}
		headSHA, _ := cmd.Flags().GetString("head-sha")
		reason, _ := cmd.Flags().GetString("reason")
		return runWrite(cmd, func(ctx context.Context, c *api.Client) (*models.EndpointsExemptPullRequestOutput, error) {
			repositoryID, err := resolveRepositoryID(ctx, c, ref)
			if err != nil {
				return nil, err
			}
			return c.CreateOrchestratorRepositoriesRepositoryIdPullRequestsNumberExempt(ctx, api.CreateOrchestratorRepositoriesRepositoryIdPullRequestsNumberExemptInput{RepositoryID: repositoryID, Number: number, HeadSha: headSHA, Reason: reason})
		}, func(out *models.EndpointsExemptPullRequestOutput) string {
			return partialResult(fmt.Sprintf("Exempted pull request %d.", number), out.Partial, out.Message)
		})
	},
}

var prReviewsUnexemptCmd = &cobra.Command{
	Use:     "remove-exemption <pull-request-number>",
	Short:   "End the exemption of a pull request, so Nullify can block it again (administrators)",
	Example: `  nullify pr-reviews remove-exemption 42 --repository-id acme/payments-api --reason "The hotfix is not needed"`,
	Args:    cobra.ExactArgs(1),
	RunE: func(cmd *cobra.Command, args []string) error {
		number, ref, err := pullRequestArgs(cmd, args[0])
		if err != nil {
			return err
		}
		reason, _ := cmd.Flags().GetString("reason")
		return runWrite(cmd, func(ctx context.Context, c *api.Client) (*models.EndpointsRemovePullRequestExemptionOutput, error) {
			repositoryID, err := resolveRepositoryID(ctx, c, ref)
			if err != nil {
				return nil, err
			}
			return removeExemption(ctx, c, repositoryID, number, reason)
		}, func(out *models.EndpointsRemovePullRequestExemptionOutput) string {
			return partialResult(fmt.Sprintf("Ended the exemption of pull request %d.", number), out.Partial, out.Message)
		})
	},
}

func removeExemption(ctx context.Context, c *api.Client, repositoryID string, number int, reason string) (*models.EndpointsRemovePullRequestExemptionOutput, error) {
	active, err := c.ListOrchestratorPullRequestExemptions(ctx, api.ListOrchestratorPullRequestExemptionsInput{RepositoryID: &repositoryID})
	if err != nil {
		return nil, err
	}
	i := slices.IndexFunc(active.Exemptions, func(e models.EndpointsPullRequestExemption) bool {
		return e.PullRequestNumber == number && e.RemovedAt == nil
	})
	if i < 0 {
		return nil, usageError("%w on pull request %d", errNoExemption, number)
	}
	return c.CreateOrchestratorRepositoriesRepositoryIdPullRequestsNumberRemoveExemption(ctx, api.CreateOrchestratorRepositoriesRepositoryIdPullRequestsNumberRemoveExemptionInput{
		RepositoryID: repositoryID, Number: number, ExemptionID: active.Exemptions[i].ID, Reason: reason,
	})
}

// partialResult adds what is not complete to the result of an exemption change.
func partialResult(done string, partial bool, message *string) string {
	if !partial {
		return done
	}
	detail := "Something is not complete, see -o json."
	if message != nil {
		detail = output.Cell(*message, 500)
	}
	return done + "\nNot complete: " + detail
}

var prReviewsExemptionsCmd = &cobra.Command{
	Use:     "exemptions",
	Short:   "List the pull requests that are exempt",
	Example: "  nullify pr-reviews exemptions",
	Args:    cobra.NoArgs,
	RunE: func(cmd *cobra.Command, _ []string) error {
		return runRead(cmd, output.Table{}, func(ctx context.Context, c *api.Client) (*models.EndpointsListPullRequestExemptionsOutput, error) {
			return c.ListOrchestratorPullRequestExemptions(ctx, api.ListOrchestratorPullRequestExemptionsInput{})
		})
	},
}

func pullRequestArgs(cmd *cobra.Command, arg string) (int, repositoryRef, error) {
	number, err := strconv.Atoi(strings.TrimPrefix(arg, "#"))
	if err != nil || number <= 0 {
		return 0, repositoryRef{}, usageError("%w: %q", errInvalidPullRequest, arg)
	}
	ref, err := repositoryRefFromFlag(cmd, lib.DetectRepoFullNameFromGit)
	return number, ref, err
}

var scanServices = []string{"sast", "sca", "secrets", "scpm"}

var scanRepositoryCmd = &cobra.Command{
	Use:   "repository",
	Args:  noScanArgs,
	Short: "Scan the default branch of a repository",
	Long:  "Scan the newest commit of the default branch of a repository. Without --repository-id, it scans the repository of the current folder.",
	Example: `  nullify scan repository --repository-id acme/payments-api
  nullify scan repository --type sast,secrets`,
	RunE: func(cmd *cobra.Command, _ []string) error {
		services, err := changedChoices(cmd.Flags(), "type", scanServices)
		if err != nil {
			return usageError("%w", err)
		}
		if len(services) == 0 {
			services = scanServices
		}
		ref, err := repositoryRefFromFlag(cmd, lib.DetectRepoFullNameFromGit)
		if err != nil {
			return err
		}

		in := api.CreateOrchestratorRepositoriesRepositoryIdScansInput{}
		for _, service := range services {
			in.Services = append(in.Services, models.EndpointsRepositoryScanService(service))
		}
		return runWrite(cmd, func(ctx context.Context, c *api.Client) (*models.EndpointsStartRepositoryScanOutput, error) {
			in.RepositoryID, err = resolveRepositoryID(ctx, c, ref)
			if err != nil {
				return nil, err
			}
			return c.CreateOrchestratorRepositoriesRepositoryIdScans(ctx, in)
		}, func(out *models.EndpointsStartRepositoryScanOutput) string {
			if value(out.WaitsForSetup) {
				return "The scan of " + output.Cell(out.Branch, 0) + " starts by itself when setup of the organization ends."
			}
			if value(out.Queued) {
				return "The scan of " + output.Cell(out.Branch, 0) + " is queued."
			}
			return fmt.Sprintf("Scanning %s at %s, run %s.", output.Cell(out.Branch, 0), output.Cell(out.CommitSha, 0), output.Cell(out.RunID, 0))
		})
	},
}

var scanRescanFailedCmd = &cobra.Command{
	Use:   "rescan-failed",
	Args:  noScanArgs,
	Short: "Scan the repositories again whose last scan failed or did not finish",
	Long: "Scan the default branch again of each repository whose last scan failed, was held or is not complete. " +
		"The command exits with code 1 when a scan could not start.",
	Example: `  nullify scan rescan-failed
  nullify scan rescan-failed --service sca --limit 50`,
	RunE: func(cmd *cobra.Command, _ []string) error {
		services, err := changedChoices(cmd.Flags(), "service", scanServices)
		if err != nil {
			return usageError("%w", err)
		}
		in := api.CreateOrchestratorScansRescanFailedInput{Limit: changedInt(cmd.Flags(), "limit")}
		for _, service := range services {
			in.Services = append(in.Services, models.EndpointsRepositoryScanService(service))
		}

		failed := 0
		err = runWrite(cmd, func(ctx context.Context, c *api.Client) (*models.EndpointsPostRescanFailedScansOutput, error) {
			out, err := c.CreateOrchestratorScansRescanFailed(ctx, in)
			if err != nil {
				return nil, err
			}
			failed = value(out.ErrorCount)
			return out, nil
		}, rescanResult)
		if err != nil {
			return err
		}
		if failed > 0 {
			return withExitCode(ExitFindings, errRescanFailed)
		}
		return nil
	},
}

func rescanResult(out *models.EndpointsPostRescanFailedScansOutput) string {
	if value(out.TotalCandidates) == 0 {
		return "No repository needs another scan."
	}

	var text strings.Builder
	fmt.Fprintf(&text, "Repositories that need another scan: %d. Selected: %d. Started: %d. Already running: %d. Skipped: %d. Failed: %d.",
		value(out.TotalCandidates), value(out.SelectedCount), value(out.DispatchedCount),
		value(out.AlreadyRunningCount), value(out.SkippedCount), value(out.ErrorCount))
	for _, candidate := range out.Candidates {
		if candidate.Error != nil {
			fmt.Fprintf(&text, "\n%s: %s", output.Cell(candidate.RepositoryID, 0), output.Cell(*candidate.Error, 500))
		}
	}
	return text.String()
}

func init() {
	prReviewsListCmd.Flags().Int("limit", 20, "Most reviews to list")
	prReviewsListCmd.Flags().Int("pr", 0, "Pull request number")
	prReviewsListCmd.Flags().String("branch", "", "Branch")
	prReviewsListCmd.Flags().Bool("blocked", false, "Only reviews that block")
	prReviewsListCmd.Flags().StringSlice("repository-id", nil, "Repository, as owner/name or ID")

	for _, cmd := range []*cobra.Command{prReviewsStartCmd, prReviewsExemptCmd, prReviewsUnexemptCmd, scanRepositoryCmd} {
		cmd.Flags().String("repository-id", "", "Repository, as owner/name or ID (default: the repository of the current folder)")
	}
	for _, cmd := range []*cobra.Command{prReviewsExemptCmd, prReviewsUnexemptCmd} {
		cmd.Flags().String("reason", "", "Reason")
		_ = cmd.MarkFlagRequired("reason")
	}
	prReviewsExemptCmd.Flags().String("head-sha", "", "Newest commit of the pull request, as you checked it")
	_ = prReviewsExemptCmd.MarkFlagRequired("head-sha")
	scanRepositoryCmd.Flags().StringSlice("type", nil, "Scanners to run: "+strings.Join(scanServices, ", ")+" (default all)")
	scanRescanFailedCmd.Flags().StringSlice("service", nil, "Scanners to run: "+strings.Join(scanServices, ", ")+" (default: the scanners that failed)")
	scanRescanFailedCmd.Flags().Int("limit", 0, "Most repositories to scan again, at most 100 (default 20)")

	addDryRunFlag(prReviewsStartCmd, prReviewsExemptCmd, prReviewsUnexemptCmd, scanRepositoryCmd, scanRescanFailedCmd)
	prReviewsCmd.AddCommand(prReviewsListCmd, prReviewsStartCmd, prReviewsExemptCmd, prReviewsUnexemptCmd, prReviewsExemptionsCmd)
	scanCmd.AddCommand(scanRepositoryCmd, scanRescanFailedCmd)
	rootCmd.AddCommand(prReviewsCmd)
}
