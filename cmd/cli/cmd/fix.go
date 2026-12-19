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

type batchFixItem struct {
	FindingID string `json:"finding_id"`
	Type      string `json:"type"`
	Title     string `json:"title,omitempty"`
	Severity  string `json:"severity,omitempty"`
	State     string `json:"state,omitempty"`
	RunID     string `json:"run_id,omitempty"`
	Error     string `json:"error,omitempty"`
}

var fixCmd = &cobra.Command{
	Use:   "fix <finding-id>",
	Short: "Generate an autofix for a finding",
	Long: `Generate an automated fix for a security finding and wait for it to finish.

The fix run opens any pull request itself. --create-pr waits for a pull request
that this run opened and reports it.

The command exits non-zero when the fix failed, when it is still running at
--timeout, or when --create-pr finds no new pull request. A run that is still
running continues on the server. --no-wait starts the run, prints its state and
exits 0. Check a run with nullify findings fix-status.

Use --batch to fix multiple findings by ID or filter (--severity, --priority,
--repo, --limit). Preview the plan with --dry-run, or execute with --confirm.`,
	Example: `  # Fix a SAST finding
  nullify fix abc123 --type sast

  # Fix and report the pull request
  nullify fix abc123 --type sast --create-pr

  # Fix an SCA dependency finding
  nullify fix def456 --type sca

  # Start the run and continue at once
  nullify fix abc123 --type sast --no-wait
  nullify findings fix-status abc123 --type sast

  # Preview and execute a batch fix for critical SAST findings
  nullify fix --batch --type sast --severity critical --dry-run
  nullify fix --batch --type sast --severity critical --confirm`,
	Args: func(cmd *cobra.Command, args []string) error {
		batch, _ := cmd.Flags().GetBool("batch")
		if batch {
			return nil
		}
		return cobra.ExactArgs(1)(cmd, args)
	},
	RunE: func(cmd *cobra.Command, args []string) error {
		findingType, _ := cmd.Flags().GetString("type")
		createPR, _ := cmd.Flags().GetBool("create-pr")
		wait, _ := cmd.Flags().GetBool("wait-for-pr")
		noWait, _ := cmd.Flags().GetBool("no-wait")
		timeout, _ := cmd.Flags().GetDuration("timeout")
		batch, _ := cmd.Flags().GetBool("batch")
		dryRun, _ := cmd.Flags().GetBool("dry-run")
		confirm, _ := cmd.Flags().GetBool("confirm")

		if !batch && (dryRun || confirm) {
			return usageError("--dry-run and --confirm require --batch")
		}

		authCtx, err := resolveCommandAuth(cmd.Context())
		if err != nil {
			return err
		}

		apiClient, err := newRefreshingAPIClient(cmd.Context(), authCtx, authCtx.QueryParams)
		if err != nil {
			return fmt.Errorf("failed to create client: %w", err)
		}

		if batch {
			severity, _ := cmd.Flags().GetString("severity")
			priority, _ := cmd.Flags().GetString("priority")
			repo, _ := cmd.Flags().GetString("repo")
			limit, _ := cmd.Flags().GetInt("limit")
			return runBatchFix(cmd, apiClient, args, batchFixOptions{
				FindingType: findingType,
				Severity:    severity,
				Priority:    priority,
				Repo:        repo,
				Limit:       limit,
				DryRun:      dryRun,
				Confirm:     confirm,
				NoWait:      noWait,
				FixOpts:     findings.FixOptions{WaitForPR: createPR || wait, Timeout: timeout},
			})
		}

		findingID := args[0]
		if !quiet {
			fmt.Fprintf(os.Stderr, "Generating fix for %s finding %s...\n", findingType, findingID)
		}
		return runFix(cmd, apiClient, findingID, findingType, noWait, findings.FixOptions{WaitForPR: createPR || wait, Timeout: timeout})
	},
}

type batchFixOptions struct {
	FindingType string
	Severity    string
	Priority    string
	Repo        string
	Limit       int
	DryRun      bool
	Confirm     bool
	NoWait      bool
	FixOpts     findings.FixOptions
}

func runBatchFix(cmd *cobra.Command, c *api.Client, explicitIDs []string, opts batchFixOptions) error {
	if !opts.DryRun && !opts.Confirm {
		return usageError("batch fix requires --confirm to execute (or pass --dry-run to preview)")
	}
	if opts.Limit <= 0 {
		opts.Limit = 10
	}

	var items []batchFixItem
	if len(explicitIDs) > 0 {
		for _, id := range explicitIDs {
			id = strings.TrimSpace(id)
			if id == "" {
				continue
			}
			items = append(items, batchFixItem{FindingID: id, Type: opts.FindingType})
		}
	} else {
		apiTypes, err := parseFindingsTypes(opts.FindingType)
		if err != nil {
			return findingsError(err)
		}
		searchOpts := findings.SearchOptions{
			APITypes:   apiTypes,
			Severity:   opts.Severity,
			Priority:   opts.Priority,
			Status:     "open",
			Repository: findingsRepository(opts.Repo, apiTypes, lib.DetectRepoFullNameFromGit),
			Limit:      opts.Limit,
		}
		res, err := findings.Search(cmd.Context(), c, searchOpts)
		if err != nil {
			return findingsError(err)
		}
		for _, raw := range res.Findings {
			var f struct {
				ID       string `json:"id"`
				Title    string `json:"title"`
				AITitle  string `json:"aiTitle"`
				Severity string `json:"severity"`
			}
			if json.Unmarshal(raw, &f) != nil || strings.TrimSpace(f.ID) == "" {
				continue
			}
			title := f.AITitle
			if title == "" {
				title = f.Title
			}
			items = append(items, batchFixItem{
				FindingID: f.ID,
				Type:      opts.FindingType,
				Title:     title,
				Severity:  f.Severity,
			})
		}
	}

	if opts.DryRun {
		plan := map[string]any{
			"dry_run": true,
			"total":   len(items),
			"items":   items,
		}
		out, err := json.MarshalIndent(plan, "", "  ")
		if err != nil {
			return err
		}
		if err := output.Print(cmd, out); err != nil {
			fmt.Fprintln(os.Stderr, string(out))
		}
		return nil
	}

	succeeded := 0
	failed := 0
	for i := range items {
		item := &items[i]
		if !quiet {
			fmt.Fprintf(os.Stderr, "[%d/%d] Generating fix for %s finding %s...\n", i+1, len(items), item.Type, item.FindingID)
		}
		if opts.NoWait {
			start, err := findings.StartFix(cmd.Context(), c, item.Type, item.FindingID)
			if err != nil {
				item.State = "failed"
				item.Error = err.Error()
				failed++
				continue
			}
			item.State = start.State
			item.RunID = start.RunID
			succeeded++
			continue
		}
		res, err := findings.Fix(cmd.Context(), c, item.Type, item.FindingID, opts.FixOpts)
		item.State = res.State
		item.RunID = res.RunID
		if err != nil {
			item.Error = err.Error()
			failed++
		} else if res.Failure != nil {
			item.Error = res.Failure.Error()
			failed++
		} else {
			succeeded++
		}
	}

	summary := map[string]any{
		"batch":     true,
		"total":     len(items),
		"succeeded": succeeded,
		"failed":    failed,
		"results":   items,
	}
	out, err := json.MarshalIndent(summary, "", "  ")
	if err != nil {
		return err
	}
	if err := output.Print(cmd, out); err != nil {
		fmt.Fprintln(os.Stderr, string(out))
	}
	if failed > 0 {
		return fmt.Errorf("batch fix completed with %d/%d failures", failed, len(items))
	}
	return nil
}

func runFix(cmd *cobra.Command, c *api.Client, findingID, findingType string, noWait bool, opts findings.FixOptions) error {
	if noWait {
		start, err := findings.StartFix(cmd.Context(), c, findingType, findingID)
		if err != nil {
			return findingsError(err)
		}
		return reportFix(cmd, findingID, findingType, findings.FixResult{State: start.State, RunID: start.RunID})
	}

	fixResult, err := findings.Fix(cmd.Context(), c, findingType, findingID, opts)
	if err != nil {
		if fixResult.CheckWith != "" {
			_ = reportFix(cmd, findingID, findingType, fixResult)
		}
		return findingsError(err)
	}
	return reportFix(cmd, findingID, findingType, fixResult)
}

// reportFix prints the outcome and returns the failure of the run, so that a fix
// that did not deliver its result exits non-zero after it prints what it has.
func reportFix(cmd *cobra.Command, findingID, findingType string, fixResult findings.FixResult) error {
	result := map[string]any{
		"finding_id": findingID,
		"type":       findingType,
		"state":      fixResult.State,
	}
	if fixResult.RunID != "" {
		result["run_id"] = fixResult.RunID
	}
	if fixResult.CheckWith != "" {
		result["check_with"] = fixResult.CheckWith
	}
	if errors.Is(fixResult.Failure, findings.ErrAutofixStillRunning) {
		result["still_running"] = true
	}
	if len(fixResult.Diff) > 0 {
		result["diff"] = fixResult.Diff
	}
	if fixResult.PullRequest != nil {
		result["pr"] = fixResult.PullRequest
	}

	out, err := json.MarshalIndent(result, "", "  ")
	if err != nil {
		return err
	}
	if err := output.Print(cmd, out); err != nil {
		fmt.Fprintln(os.Stderr, string(out))
	}
	return fixResult.Failure
}

func init() {
	rootCmd.AddCommand(fixCmd)

	autofixTypes := findings.NamesWith(func(t findings.Type) bool { return t.AutofixFix != nil })
	fixCmd.Flags().String("type", "", "Finding type (sca, "+strings.Join(autofixTypes, ", ")+")")
	_ = fixCmd.MarkFlagRequired("type")
	fixCmd.Flags().Bool("wait-for-pr", false, "Wait for and report a pull request that this run opens")
	fixCmd.Flags().Bool("create-pr", false, "Wait for and report a pull request that this run opens")
	fixCmd.Flags().Bool("no-wait", false, "Start the run, print its state and exit 0")
	fixCmd.Flags().Duration("timeout", findings.DefaultFixTimeout, "How long to wait for the run")
	fixCmd.Flags().Bool("batch", false, "Fix multiple findings by IDs or search filters (requires --dry-run or --confirm)")
	fixCmd.Flags().Bool("dry-run", false, "Preview planned batch fixes without executing them (requires --batch)")
	fixCmd.Flags().Bool("confirm", false, "Confirm execution of batch fixes (requires --batch)")
	fixCmd.Flags().String("severity", "", "Filter batch findings by severity ("+strings.Join(findings.Severities, ", ")+")")
	fixCmd.Flags().String("priority", "", "Filter batch findings by priority ("+strings.Join(findings.Priorities, ", ")+")")
	fixCmd.Flags().String("repo", "", "Filter batch findings by repository")
	fixCmd.Flags().Int("limit", 10, "Maximum findings to include in a batch query")
	fixCmd.MarkFlagsMutuallyExclusive("no-wait", "create-pr", "wait-for-pr")
	fixCmd.MarkFlagsMutuallyExclusive("no-wait", "timeout")
	fixCmd.MarkFlagsMutuallyExclusive("dry-run", "confirm")
}
