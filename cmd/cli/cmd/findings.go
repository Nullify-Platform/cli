package cmd

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"strings"

	"github.com/nullify-platform/cli/internal/api"
	"github.com/nullify-platform/cli/internal/findings"
	"github.com/nullify-platform/cli/internal/lib"
	"github.com/nullify-platform/cli/internal/output"
	"github.com/spf13/cobra"
)

const findingsListLong = `Query and display security findings from all Nullify scanners.
Supports SAST, SCA (dependencies and containers), Secrets, Pentest, BugHunt, CSPM and SCPM.
Auto-detects the current repository from git if --repo is not specified, except for --type cspm and --type bughunt, because these findings have no repository.
Use --all to include every visible repository and organisation-wide findings.
With no --type inside a repository, the repository filter therefore excludes cloud and bug hunt findings.
Results are paginated automatically up to --limit total findings.

The search also lists findings whose triage has not finished or has failed. Such a finding has the severity that the scanner reported.
By default it excludes findings from pull request scans while keeping default-branch, cloud, secrets and DAST findings; pass --include-pr-branches to include pull request scans.
A repository filter matches the exact stored name, so a wrong name returns nothing. Pass owner/name: a bare name misses pentest findings that hold the full name.

The output reports total, returned and truncated. An empty result has total 0.
A truncated result has truncated true. A failure to read, such as no access,
exits with code 3 and is never an empty result.`

var findingsCmd = &cobra.Command{
	Use:   "findings",
	Short: "List and act on security findings across all scanner types",
	Long:  findingsListLong,
	Example: `  # List all findings
  nullify findings

  # Filter by severity and type
  nullify findings --severity critical --type sast

  # Output as table
  nullify findings -o table --repo my-repo

  # Fetch up to 500 findings
  nullify findings --limit 500

  # Allowlist a CSPM finding that triage got wrong
  nullify findings mark-false-positive abc123 --type cspm --reason "Bucket is public by design"
  nullify findings allowlist abc123 --type sast --allowlist-type UserFalsePositive --reason "Test fixture"`,
	Args: cobra.NoArgs,
	RunE: runFindingsList,
}

var findingsListCmd = &cobra.Command{
	Use:   "list",
	Short: "List security findings across all scanner types",
	Long:  findingsListLong,
	Example: `  # List CSPM findings from one UTC window
  nullify findings list --type cspm --from 2026-11-01T00:00:00Z --to 2026-11-02T00:00:00Z

  # List SCPM findings
  nullify findings list --type scpm --limit 500`,
	Args: cobra.NoArgs,
	RunE: runFindingsList,
}

func runFindingsList(cmd *cobra.Command, _ []string) error {
	ctx := cmd.Context()

	severity, _ := cmd.Flags().GetString("severity")
	priority, _ := cmd.Flags().GetString("priority")
	status, _ := cmd.Flags().GetString("status")
	findingType, _ := cmd.Flags().GetString("type")
	repo, _ := cmd.Flags().GetString("repo")
	from, _ := cmd.Flags().GetString("from")
	to, _ := cmd.Flags().GetString("to")
	limit, _ := cmd.Flags().GetInt("limit")
	includePRBranches, _ := cmd.Flags().GetBool("include-pr-branches")
	debug, _ := cmd.Flags().GetBool("debug")

	opts := findings.SearchOptions{
		Severity:          severity,
		Priority:          priority,
		Status:            status,
		From:              from,
		To:                to,
		Limit:             limit,
		IncludePRBranches: includePRBranches,
	}

	if findingType != "" {
		apiTypes, err := parseFindingsTypes(findingType)
		if err != nil {
			return err
		}
		opts.APITypes = apiTypes
	}
	if all, _ := cmd.Flags().GetBool("all"); !all {
		opts.Repository = findingsRepository(repo, opts.APITypes, lib.DetectRepoFullNameFromGit)
	}
	if debug {
		opts.Debug = os.Stderr
	}

	authCtx, err := resolveCommandAuth(ctx)
	if err != nil {
		return err
	}

	result, err := findings.Search(ctx, authCtx.APIClient(), opts)
	if err != nil {
		return findingsError(err)
	}

	if result.Truncated && !quiet && output.Format(cmd) != "table" {
		fmt.Fprintf(os.Stderr, "Showing %d of %d findings; raise --limit to read more\n", result.Returned, result.Total)
	}
	if repo == "" && opts.Repository != "" && result.Total == 0 {
		if err := noteUnmonitoredRepository(cmd, authCtx.APIClient(), opts.Repository); err != nil {
			output.Msg(cmd, "Could not check whether %s is a monitored repository: %v", opts.Repository, err)
		}
	}

	out, err := json.MarshalIndent(result, "", "  ")
	if err != nil {
		return err
	}
	if err := output.PrintTable(cmd, out, findingsTable); err != nil {
		fmt.Fprintln(os.Stderr, string(out))
	}
	return nil
}

// noteUnmonitoredRepository says when the repository detected from the git remote is not monitored, so that an
// empty result is not read as a clean repository.
func noteUnmonitoredRepository(cmd *cobra.Command, c *api.Client, repo string) error {
	repos, err := listAdminRepositories(cmd.Context(), c, repo[strings.LastIndex(repo, "/")+1:])
	if err != nil {
		return err
	}
	if _, ok := monitoredRepository(repos, repo); !ok {
		output.Msg(cmd, "%s (from the git remote) is not a monitored repository in this organization, so it has no findings. Pass --repo to choose another; 'nullify repos' lists them.", output.Cell(repo, 0))
	}
	return nil
}

// findingsTable shows one finding a row in the table format.
var findingsTable = output.Table{
	Rows: "findings",
	Columns: []output.Column{
		{Header: "id", Fields: []string{"id"}, Width: 26},
		{Header: "priority", Fields: []string{"effectivePriority", "priorityLabel"}},
		{Header: "severity", Fields: []string{"severityOverride", "effectiveSeverity", "severityLabel", "severity", "vulnerabilitiesMaxSeverity"}},
		{Header: "type", Fields: []string{"type"}},
		{Header: "title", Fields: []string{"aiTitle", "title"}, Width: 70},
		{Header: "repository", Fields: []string{"repository", "repositoryName"}, Width: 40},
		{Header: "location", Fields: []string{"filePath", "packageFilePath", "endpointPath", "targetUrl", "host"}, Line: "startLine", Width: 50},
	},
	Summary: func(doc map[string]any) string {
		return fmt.Sprintf("%v of %v findings", doc["returned"], doc["total"])
	},
}

// findingRecord shows the main fields of one finding in the table format.
var findingRecord = output.Table{
	Object: "finding",
	Record: []output.Column{
		{Header: "ID", Fields: []string{"id"}},
		{Header: "Title", Fields: []string{"aiTitle", "title"}, Width: 120},
		{Header: "Priority", Fields: []string{"priorityOverride", "effectivePriority", "priorityLabel"}},
		{Header: "Severity", Fields: []string{"severityOverride", "effectiveSeverity", "severityLabel", "severity", "vulnerabilitiesMaxSeverity"}},
		{Header: "Type", Fields: []string{"type", "category"}},
		{Header: "Status", Fields: []string{"metricState", "status"}},
		{Header: "Repository", Fields: []string{"repository", "repositoryName"}},
		{Header: "Branch", Fields: []string{"branch"}},
		{Header: "Location", Fields: []string{"filePath", "packageFilePath", "endpointPath", "targetUrl", "host"}, Line: "startLine", Width: 120},
		{Header: "Package", Fields: []string{"package"}},
		{Header: "Rule", Fields: []string{"ruleId"}},
		{Header: "CWE", Fields: []string{"cwe"}},
		{Header: "Autofix", Fields: []string{"autoFixState"}},
		{Header: "Created", Fields: []string{"createdAt"}},
		{Header: "Summary", Fields: []string{"description", "summary", "message"}, Width: 300},
	},
}

// findingsRepository returns the repository filter: the flag if set, otherwise the
// repository of the working directory for types that can belong to a repository.
func findingsRepository(flag string, apiTypes []string, detect func() string) string {
	if flag != "" || !findings.HasRepository(apiTypes) {
		return flag
	}
	return detect()
}

func parseFindingsTypes(raw string) ([]string, error) {
	parts := strings.Split(raw, ",")
	seen := make(map[string]bool)
	var out []string
	for _, part := range parts {
		name := strings.TrimSpace(part)
		if name == "" {
			continue
		}
		types, err := findings.APITypesFor(name)
		if err != nil {
			return nil, err
		}
		for _, t := range types {
			if !seen[t] {
				seen[t] = true
				out = append(out, t)
			}
		}
	}
	if len(out) == 0 {
		return findings.APITypesFor(raw)
	}
	return out, nil
}

// findingsError sets the exit code for a failed finding operation: 1 for invalid
// input and 3 for an API failure, access failures included.
func findingsError(err error) error {
	for _, invalid := range []error{
		findings.ErrUnknownType, findings.ErrUnsupported, findings.ErrFindingIDRequired,
		findings.ErrReasonRequired, findings.ErrInvalidAllowlistType, findings.ErrInvalidVerdict,
		findings.ErrInvalidLimit, findings.ErrInvalidStatus, findings.ErrInvalidSeverity,
		findings.ErrInvalidPriority, findings.ErrInvalidTime, findings.ErrInvalidTimeout,
	} {
		if errors.Is(err, invalid) {
			return err
		}
	}
	return networkError("%w", err)
}

func addFindingsListFlags(cmd *cobra.Command) {
	cmd.Flags().String("severity", "", "Filter by severity ("+strings.Join(findings.Severities, ", ")+")")
	cmd.Flags().String("priority", "", "Filter by priority ("+strings.Join(findings.Priorities, ", ")+")")
	cmd.Flags().String("status", "", "Filter by status ("+strings.Join(findings.Statuses, ", ")+")")
	cmd.Flags().String("type", "", "Filter by type, comma-separated for multiple ("+strings.Join(findings.Names(), ", ")+")")
	cmd.Flags().String("repo", "", "Exact repository name, owner/name preferred (auto-detected from git if not set, except for cspm and bughunt)")
	cmd.Flags().Bool("all", false, "Search the organisation without the git repository filter")
	cmd.MarkFlagsMutuallyExclusive("repo", "all")
	cmd.Flags().String("from", "", "Only findings at or after this RFC 3339 time, such as 2026-11-01T00:00:00Z")
	cmd.Flags().String("to", "", "Only findings at or before this RFC 3339 time, such as 2026-11-01T00:00:00Z")
	cmd.Flags().Int("limit", 100, "Maximum total findings to return (fetches multiple pages as needed)")
	cmd.Flags().Bool("include-pr-branches", false, "Include findings from pull request scans")
	cmd.Flags().Bool("debug", false, "Print one line per page to stderr")
}

func init() {
	rootCmd.AddCommand(findingsCmd)
	addFindingsListFlags(findingsCmd)
	addFindingsListFlags(findingsListCmd)
	findingsCmd.AddCommand(findingsListCmd)
	addFindingVerbCommands(findingsCmd)
}

func addFindingVerbCommands(parent *cobra.Command) {
	for _, verb := range findings.Verbs {
		parent.AddCommand(newFindingVerbCommand(verb))
	}
	parent.AddCommand(newFindingFeedbackCommand(), newFindingGetFeedbackCommand())
}

func newFindingVerbCommand(verb findings.Verb) *cobra.Command {
	cmd := &cobra.Command{
		Use:   verb.Name + " <finding-id>",
		Short: verb.Description,
		Long:  verb.Description + "\n\nSupported types: " + strings.Join(verb.Types(), ", "),
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			findingType, _ := cmd.Flags().GetString("type")
			reason, _ := cmd.Flags().GetString("reason")
			allowlistType, _ := cmd.Flags().GetString("allowlist-type")

			authCtx, err := resolveCommandAuth(cmd.Context())
			if err != nil {
				return err
			}

			data, err := verb.Run(cmd.Context(), authCtx.APIClient(), findingType, args[0], findings.Params{Reason: reason, AllowlistType: allowlistType})
			if err != nil {
				return findingsError(err)
			}
			if verb.Name == "get" {
				return output.PrintTable(cmd, data, findingRecord)
			}
			return output.Print(cmd, data)
		},
	}

	cmd.Flags().String("type", "", "Finding type ("+strings.Join(verb.Types(), ", ")+")")
	_ = cmd.MarkFlagRequired("type")
	if verb.NeedsAllowlistType {
		cmd.Flags().String("allowlist-type", "", "Why the finding is allowlisted ("+strings.Join(findings.AllowlistTypes, ", ")+")")
		_ = cmd.MarkFlagRequired("allowlist-type")
	}
	if verb.NeedsReason {
		cmd.Flags().String("reason", "", "Human-readable reason")
		_ = cmd.MarkFlagRequired("reason")
	}
	return cmd
}

func newFindingFeedbackCommand() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "feedback <finding-id>",
		Short: "Record feedback on a finding of any type. This never changes the finding.",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			verdict, _ := cmd.Flags().GetString("verdict")
			comment, _ := cmd.Flags().GetString("comment")

			authCtx, err := resolveCommandAuth(cmd.Context())
			if err != nil {
				return err
			}

			data, err := findings.SubmitFeedback(cmd.Context(), authCtx.APIClient(), args[0], verdict, comment)
			if err != nil {
				return findingsError(err)
			}
			return output.Print(cmd, data)
		},
	}
	cmd.Flags().String("verdict", "", "Feedback verdict ("+strings.Join(findings.FeedbackVerdicts, ", ")+")")
	_ = cmd.MarkFlagRequired("verdict")
	cmd.Flags().String("comment", "", "Optional comment")
	return cmd
}

func newFindingGetFeedbackCommand() *cobra.Command {
	return &cobra.Command{
		Use:   "get-feedback <finding-id>",
		Short: "List the feedback recorded on a finding of any type",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			authCtx, err := resolveCommandAuth(cmd.Context())
			if err != nil {
				return err
			}

			data, err := findings.ListFeedback(cmd.Context(), authCtx.APIClient(), args[0])
			if err != nil {
				return findingsError(err)
			}
			return output.Print(cmd, data)
		},
	}
}
