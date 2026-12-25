package cmd

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/nullify-platform/cli/internal/api"
	"github.com/nullify-platform/cli/internal/api/models"
	"github.com/nullify-platform/cli/internal/output"
	"github.com/spf13/cobra"
	"github.com/spf13/pflag"
)

var (
	errInvalidDate      = errors.New("invalid date")
	errInvalidChoice    = errors.New("invalid value")
	errNothingToChange  = errors.New("nothing to change")
	errNoCampaignScope  = errors.New("no findings selected")
	errNeedConfirmation = errors.New("confirmation needed")
)

const defaultCampaignLength = 90 * 24 * time.Hour

// campaignTypes are the finding types that a campaign can hold.
var campaignTypes = []string{
	"Code", "Dependencies", "Containers", "SecretsCredentials", "SecretsSensitiveData", "Pentest", "Cloud", "SupplyChain",
}

var campaignPriorities = []string{"URGENT", "IMPORTANT", "MEDIUM", "LOW", "INFORMATIONAL", "NEGLIGIBLE"}

var campaignConfidences = []string{"HIGH", "MEDIUM", "LOW"}

var campaignScopeFlags = []string{"type", "priority", "severity-confidence", "repository-id", "team", "user", "finding", "cve", "cwe", "exploit-validated"}

var campaignCreateCmd = &cobra.Command{
	Use:   "create",
	Short: "Create a remediation campaign",
	Long: "Create a remediation campaign for the findings that match every filter. Without --end or --no-end-date, " +
		"the campaign ends after 90 days. It starts at once unless --paused or a later --start is set.",
	Example: `  nullify campaigns create --title "Fix urgent dependencies" --type Dependencies --priority URGENT
  nullify campaigns create --title "Payments hardening" --repository-id acme/payments-api --end 2027-03-31 --dry-run`,
	Args: cobra.NoArgs,
	RunE: func(cmd *cobra.Command, _ []string) error {
		in, err := campaignInput(cmd.Flags(), time.Now())
		if err != nil {
			return usageError("%w", err)
		}
		return runWrite(cmd, func(ctx context.Context, c *api.Client) (*models.EndpointsPostCampaignOutput, error) {
			in.RepositoryIds, err = resolveRepositoryIDs(ctx, c, in.RepositoryIds)
			if err != nil {
				return nil, err
			}
			return c.CreateManagerCampaigns(ctx, in)
		}, func(out *models.EndpointsPostCampaignOutput) string {
			return fmt.Sprintf("Created campaign %s with %d findings.", output.Cell(out.CampaignID, 0), out.MappedFindingCount)
		})
	},
}

var campaignEditCmd = &cobra.Command{
	Use:   "edit <campaign-id>",
	Short: "Change the text, filters, dates or limits of a campaign",
	Long: "Change only the parts of a campaign that you name. A list flag replaces the stored list, and an empty value, " +
		"such as --team \"\", removes that filter.",
	Example: `  nullify campaigns edit 01KABC... --title "Fix urgent dependencies" --end 2027-03-31
  nullify campaigns edit 01KABC... --priority URGENT,IMPORTANT --pr-budget 5`,
	Args: cobra.ExactArgs(1),
	RunE: func(cmd *cobra.Command, args []string) error {
		in, err := campaignPatch(cmd.Flags(), args[0])
		if err != nil {
			return usageError("%w", err)
		}
		return patchCampaign(cmd, in, "Changed")
	},
}

func campaignStateCmd(use, short, done string, patch func(now time.Time) api.PatchManagerCampaignsCampaignIdInput) *cobra.Command {
	cmd := &cobra.Command{
		Use:     use + " <campaign-id>",
		Short:   short,
		Example: "  nullify campaigns " + use + " 01KABC...",
		Args:    cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			in := patch(time.Now())
			in.CampaignID = args[0]
			return patchCampaign(cmd, in, done)
		},
	}
	addDryRunFlag(cmd)
	return cmd
}

func pausedCampaign(time.Time) api.PatchManagerCampaignsCampaignIdInput {
	return api.PatchManagerCampaignsCampaignIdInput{IsActive: new(false)}
}

func resumedCampaign(time.Time) api.PatchManagerCampaignsCampaignIdInput {
	return api.PatchManagerCampaignsCampaignIdInput{IsActive: new(true)}
}

func closedCampaign(now time.Time) api.PatchManagerCampaignsCampaignIdInput {
	return api.PatchManagerCampaignsCampaignIdInput{EndDate: new(now.UTC().Format(time.RFC3339)), NoEndDate: new(false)}
}

func patchCampaign(cmd *cobra.Command, in api.PatchManagerCampaignsCampaignIdInput, done string) error {
	return runWrite(cmd, func(ctx context.Context, c *api.Client) (*models.EndpointsPatchCampaignOutput, error) {
		ids, err := resolveRepositoryIDs(ctx, c, in.RepositoryIds)
		if err != nil {
			return nil, err
		}
		in.RepositoryIds = ids
		return c.PatchManagerCampaignsCampaignId(ctx, in)
	}, func(*models.EndpointsPatchCampaignOutput) string {
		return fmt.Sprintf("%s campaign %s.", done, output.Cell(in.CampaignID, 0))
	})
}

var campaignDeleteCmd = &cobra.Command{
	Use:     "delete <campaign-id>",
	Short:   "Delete a campaign. Its findings stay",
	Long:    "Delete a campaign and its history. This cannot be undone, so --yes is required. To stop a campaign and keep its history, use close.",
	Example: "  nullify campaigns delete 01KABC... --yes",
	Args:    cobra.ExactArgs(1),
	RunE: func(cmd *cobra.Command, args []string) error {
		if err := confirmed(cmd, "delete campaign "+args[0]); err != nil {
			return err
		}
		return runWrite(cmd, func(ctx context.Context, c *api.Client) (deletedView, error) {
			_, err := c.DeleteManagerCampaignsCampaignId(ctx, api.DeleteManagerCampaignsCampaignIdInput{CampaignID: args[0]})
			return deletedView{ID: args[0], Deleted: true}, err
		}, func(out deletedView) string { return "Deleted campaign " + output.Cell(out.ID, 0) + "." })
	},
}

var campaignFindingsCmd = &cobra.Command{
	Use:     "findings <campaign-id>",
	Short:   "List the findings of a campaign",
	Example: "  nullify campaigns findings 01KABC... -o json",
	Args:    cobra.ExactArgs(1),
	RunE: func(cmd *cobra.Command, args []string) error {
		return runRead(cmd, output.Table{}, func(ctx context.Context, c *api.Client) (*models.EndpointsGetCampaignFindingsOutput, error) {
			return c.ListManagerCampaignsCampaignIdFindings(ctx, api.ListManagerCampaignsCampaignIdFindingsInput{CampaignID: args[0]})
		})
	},
}

var campaignRunsCmd = &cobra.Command{
	Use:     "runs <campaign-id>",
	Short:   "List the runs of a campaign",
	Example: "  nullify campaigns runs 01KABC... --limit 5",
	Args:    cobra.ExactArgs(1),
	RunE: func(cmd *cobra.Command, args []string) error {
		limit, _ := cmd.Flags().GetInt32("limit")
		return runRead(cmd, output.Table{}, func(ctx context.Context, c *api.Client) (*models.EndpointsGetCampaignRunsOutput, error) {
			return c.ListManagerCampaignsCampaignIdRuns(ctx, api.ListManagerCampaignsCampaignIdRunsInput{CampaignID: args[0], Limit: &limit})
		})
	},
}

var campaignRetryCmd = &cobra.Command{
	Use:     "retry <campaign-id> <run-id>",
	Short:   "Retry a failed run of a campaign",
	Example: "  nullify campaigns retry 01KABC... 01KDEF...",
	Args:    cobra.ExactArgs(2),
	RunE: func(cmd *cobra.Command, args []string) error {
		return runWrite(cmd, func(ctx context.Context, c *api.Client) (*models.EndpointsRetryCampaignRunOutput, error) {
			return c.CreateManagerCampaignsCampaignIdRunsRunIdRetry(ctx, api.CreateManagerCampaignsCampaignIdRunsRunIdRetryInput{CampaignID: args[0], RunID: args[1]})
		}, func(*models.EndpointsRetryCampaignRunOutput) string {
			return "Started run " + output.Cell(args[1], 0) + " again."
		})
	},
}

type deletedView struct {
	ID      string `json:"id"`
	Deleted bool   `json:"deleted"`
}

// confirmed refuses an action that cannot be undone without --yes or --dry-run.
func confirmed(cmd *cobra.Command, action string) error {
	yes, _ := cmd.Flags().GetBool("yes")
	dryRun, _ := cmd.Flags().GetBool("dry-run")
	if yes || dryRun {
		return nil
	}
	return usageError("%w: add --yes to %s", errNeedConfirmation, action)
}

func addCampaignFlags(flags *pflag.FlagSet) {
	flags.String("title", "", "Title")
	flags.String("description", "", "Description")
	flags.String("owner", "", "User ID of the owner")
	flags.StringSlice("type", nil, "Finding types: "+strings.Join(campaignTypes, ", "))
	flags.StringSlice("priority", nil, "Finding priorities: "+strings.ToLower(strings.Join(campaignPriorities, ", ")))
	flags.StringSlice("severity-confidence", nil, "Severity confidences: "+strings.ToLower(strings.Join(campaignConfidences, ", ")))
	flags.StringSlice("repository-id", nil, "Repositories, as owner/name or ID")
	flags.StringSlice("team", nil, "Team IDs")
	flags.StringSlice("user", nil, "User names of the finding owners")
	flags.StringSlice("finding", nil, "Finding IDs")
	flags.StringSlice("cve", nil, "CVE IDs")
	flags.StringSlice("cwe", nil, "CWE IDs")
	flags.Bool("exploit-validated", false, "Only findings with a validated exploit")
	flags.String("start", "", "Start date, as YYYY-MM-DD or RFC 3339 (default now)")
	flags.String("end", "", "End date, as YYYY-MM-DD (the end of that day, UTC) or RFC 3339")
	flags.Bool("no-end-date", false, "Run until you close the campaign")
	flags.Int("max-story-points", 0, "Most story points in the campaign (0 for no limit)")
	flags.Int("pr-budget", 0, "Most pull requests to open in a week (0 for no limit)")
}

func campaignInput(flags *pflag.FlagSet, now time.Time) (api.CreateManagerCampaignsInput, error) {
	patch, err := campaignFields(flags)
	if err != nil {
		return api.CreateManagerCampaignsInput{}, err
	}
	if !slices.ContainsFunc(campaignScopeFlags, flags.Changed) {
		return api.CreateManagerCampaignsInput{}, fmt.Errorf("%w: use at least one of --%s", errNoCampaignScope, strings.Join(campaignScopeFlags, ", --"))
	}

	paused, _ := flags.GetBool("paused")
	start := now
	if patch.StartDate != nil {
		start, err = time.Parse(time.RFC3339, *patch.StartDate)
		if err != nil {
			return api.CreateManagerCampaignsInput{}, err
		}
	}
	patch.StartDate = new(start.UTC().Format(time.RFC3339))
	if patch.EndDate == nil && patch.NoEndDate == nil {
		patch.EndDate = new(start.Add(defaultCampaignLength).UTC().Format(time.RFC3339))
	}

	return api.CreateManagerCampaignsInput{
		Title:               patch.Title,
		Description:         patch.Description,
		Owner:               patch.Owner,
		Types:               patch.Types,
		PriorityLabels:      patch.PriorityLabels,
		SeverityConfidence:  patch.SeverityConfidence,
		RepositoryIds:       patch.RepositoryIds,
		TeamIDs:             patch.TeamIDs,
		UserNames:           patch.UserNames,
		FindingIds:          patch.FindingIds,
		VulnerabilityCVEIds: patch.VulnerabilityCVEIds,
		VulnerabilityCWEIds: patch.VulnerabilityCWEIds,
		ExploitValidated:    patch.ExploitValidated,
		StartDate:           patch.StartDate,
		EndDate:             patch.EndDate,
		NoEndDate:           patch.NoEndDate,
		MaxStoryPoints:      patch.MaxStoryPoints,
		PrBudgetPerWeek:     patch.PrBudgetPerWeek,
		IsActive:            new(!paused),
	}, nil
}

func campaignPatch(flags *pflag.FlagSet, id string) (api.PatchManagerCampaignsCampaignIdInput, error) {
	changed := false
	flags.Visit(func(f *pflag.Flag) { changed = changed || f.Changed && slices.Contains(campaignEditFlags, f.Name) })
	if !changed {
		return api.PatchManagerCampaignsCampaignIdInput{}, fmt.Errorf("%w: name at least one part of the campaign, see --help", errNothingToChange)
	}

	in, err := campaignFields(flags)
	if err != nil {
		return in, err
	}
	in.CampaignID = id
	if in.EndDate != nil && in.NoEndDate == nil {
		in.NoEndDate = new(false)
	}
	if in.ExploitValidated != nil && !*in.ExploitValidated {
		in.ExploitValidated = nil
		in.ClearExploitValidated = new(true)
	}
	if whole, _ := flags.GetBool("confirm-whole-backlog"); whole {
		in.ConfirmWholeBacklog = new(true)
	}
	return in, nil
}

var campaignEditFlags = append([]string{
	"title", "description", "owner", "start", "end", "no-end-date", "max-story-points", "pr-budget",
}, campaignScopeFlags...)

// campaignFields returns the campaign parts that the flags name.
func campaignFields(flags *pflag.FlagSet) (api.PatchManagerCampaignsCampaignIdInput, error) {
	in := api.PatchManagerCampaignsCampaignIdInput{
		Title:               changedString(flags, "title"),
		Description:         changedString(flags, "description"),
		Owner:               changedString(flags, "owner"),
		RepositoryIds:       changedList(flags, "repository-id"),
		TeamIDs:             changedList(flags, "team"),
		UserNames:           changedList(flags, "user"),
		FindingIds:          changedList(flags, "finding"),
		VulnerabilityCVEIds: changedList(flags, "cve"),
		VulnerabilityCWEIds: changedList(flags, "cwe"),
		ExploitValidated:    changedBool(flags, "exploit-validated"),
		NoEndDate:           changedBool(flags, "no-end-date"),
		MaxStoryPoints:      changedInt(flags, "max-story-points"),
		PrBudgetPerWeek:     changedInt(flags, "pr-budget"),
	}

	var err error
	if in.Types, err = changedChoices(flags, "type", campaignTypes); err != nil {
		return in, err
	}
	if in.PriorityLabels, err = changedChoices(flags, "priority", campaignPriorities); err != nil {
		return in, err
	}
	if in.SeverityConfidence, err = changedChoices(flags, "severity-confidence", campaignConfidences); err != nil {
		return in, err
	}
	if in.StartDate, err = changedDate(flags, "start", 0); err != nil {
		return in, err
	}
	in.EndDate, err = changedDate(flags, "end", 24*time.Hour-time.Second)
	return in, err
}

func changedString(flags *pflag.FlagSet, name string) *string {
	if !flags.Changed(name) {
		return nil
	}
	value, _ := flags.GetString(name)
	return &value
}

func changedBool(flags *pflag.FlagSet, name string) *bool {
	if !flags.Changed(name) {
		return nil
	}
	value, _ := flags.GetBool(name)
	return &value
}

func changedInt(flags *pflag.FlagSet, name string) *int {
	if !flags.Changed(name) {
		return nil
	}
	value, _ := flags.GetInt(name)
	return &value
}

// changedList returns the values of a list flag, an empty list when the flag
// is empty, and nil when it is not set.
func changedList(flags *pflag.FlagSet, name string) []string {
	if !flags.Changed(name) {
		return nil
	}
	raw, _ := flags.GetStringSlice(name)
	values := []string{}
	for _, value := range raw {
		if value = strings.TrimSpace(value); value != "" {
			values = append(values, value)
		}
	}
	return values
}

func changedChoices(flags *pflag.FlagSet, name string, choices []string) ([]string, error) {
	values := changedList(flags, name)
	for i, value := range values {
		match := slices.IndexFunc(choices, func(c string) bool { return strings.EqualFold(c, value) })
		if match < 0 {
			return nil, fmt.Errorf("%w for --%s: %q, expected %s", errInvalidChoice, name, value, strings.Join(choices, ", "))
		}
		values[i] = choices[match]
	}
	return values, nil
}

// changedDate reads a date flag. A date without a time gets the time dayOffset after midnight, UTC.
func changedDate(flags *pflag.FlagSet, name string, dayOffset time.Duration) (*string, error) {
	if !flags.Changed(name) {
		return nil, nil
	}
	value, _ := flags.GetString(name)
	if day, err := time.Parse(time.DateOnly, value); err == nil {
		return new(day.Add(dayOffset).Format(time.RFC3339)), nil
	}
	if _, err := time.Parse(time.RFC3339, value); err != nil {
		return nil, fmt.Errorf("%w for --%s: %q, expected YYYY-MM-DD or RFC 3339", errInvalidDate, name, value)
	}
	return &value, nil
}

// resolveRepositoryIDs returns the ID of each repository, and keeps nil as nil.
func resolveRepositoryIDs(ctx context.Context, c *api.Client, refs []string) ([]string, error) {
	if refs == nil {
		return nil, nil
	}
	ids := make([]string, len(refs))
	for i, ref := range refs {
		id, err := resolveRepositoryID(ctx, c, repositoryRef{value: normalizeRepositoryID(ref), source: "--repository-id"})
		if err != nil {
			return nil, err
		}
		ids[i] = id
	}
	return ids, nil
}

func init() {
	addCampaignFlags(campaignCreateCmd.Flags())
	campaignCreateCmd.Flags().Bool("paused", false, "Create the campaign and do not start it")
	_ = campaignCreateCmd.MarkFlagRequired("title")
	campaignCreateCmd.MarkFlagsMutuallyExclusive("end", "no-end-date")

	addCampaignFlags(campaignEditCmd.Flags())
	campaignEditCmd.Flags().Bool("confirm-whole-backlog", false, "Allow a campaign that no filter limits")
	campaignEditCmd.MarkFlagsMutuallyExclusive("end", "no-end-date")

	campaignDeleteCmd.Flags().Bool("yes", false, "Confirm the deletion")
	campaignRunsCmd.Flags().Int32("limit", 20, "Most runs to list")

	addDryRunFlag(campaignCreateCmd, campaignEditCmd, campaignDeleteCmd, campaignRetryCmd)
	campaignsCmd.AddCommand(
		campaignCreateCmd,
		campaignEditCmd,
		campaignStateCmd("pause", "Pause a campaign", "Paused", pausedCampaign),
		campaignStateCmd("resume", "Resume a paused campaign", "Resumed", resumedCampaign),
		campaignStateCmd("close", "End a campaign now and keep its history", "Closed", closedCampaign),
		campaignDeleteCmd,
		campaignFindingsCmd,
		campaignRunsCmd,
		campaignRetryCmd,
	)
}
