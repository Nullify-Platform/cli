package cmd

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"maps"
	"slices"
	"strconv"
	"strings"
	"text/tabwriter"

	"github.com/nullify-platform/cli/internal/findings"
	"github.com/nullify-platform/cli/internal/lib"
	"github.com/nullify-platform/cli/internal/output"
	"github.com/spf13/cobra"
	"golang.org/x/sync/errgroup"
)

var securityStatusCmd = &cobra.Command{
	Use:   "status",
	Short: "Show security posture overview",
	Long:  "Display a summary of your security posture across all scanner types. Quick morning check-in command. " + findings.PushScopeDescription,
	Example: `  nullify status
  nullify status -o table`,
	RunE: func(cmd *cobra.Command, args []string) error {
		ctx := cmd.Context()

		authCtx, err := resolveCommandAuth(ctx)
		if err != nil {
			return err
		}
		nullifyClient := authCtx.Client()
		queryParams := authCtx.QueryParams

		// Fetch metrics overview
		qs := lib.BuildQueryString(queryParams)
		overviewBody, err := fetchStatusOverview(ctx, nullifyClient.HttpClient, nullifyClient.BaseURL, qs)

		if err != nil {
			return reportError(
				cmd,
				networkError("fetching metrics: %w", err),
				"Error fetching metrics: %v\n",
				err,
			)
		}

		var overview any
		if err := json.Unmarshal([]byte(overviewBody), &overview); err != nil {
			overview = map[string]any{"raw": overviewBody}
		}

		scanners := allScannerEndpoints()

		type scannerResult struct {
			name    string
			summary string
			err     string
		}
		results := make([]scannerResult, len(scanners))
		g, gctx := errgroup.WithContext(ctx)

		for i, scanner := range scanners {
			i, scanner := i, scanner
			g.Go(func() error {
				scannerQS := lib.BuildQueryString(queryParams, "limit", "1")
				body, err := lib.DoGet(gctx, nullifyClient.HttpClient, nullifyClient.BaseURL, scanner.path+scannerQS)
				if err != nil {
					results[i] = scannerResult{name: scanner.name, err: err.Error()}
				} else {
					results[i] = scannerResult{name: scanner.name, summary: summarizeFindingsResponse(body)}
				}
				return nil
			})
		}

		_ = g.Wait()

		statusOutput := securityStatusOutput{
			Overview: overview,
			Scanners: make([]scannerStatusOutput, 0, len(results)),
		}
		for _, result := range results {
			statusOutput.Scanners = append(statusOutput.Scanners, scannerStatusOutput{
				Name:    result.name,
				Summary: result.summary,
				Error:   result.err,
			})
		}

		if output.Format(cmd) == "table" {
			return printStatusTable(cmd.OutOrStdout(), statusOutput)
		}

		out, err := json.Marshal(statusOutput)
		if err != nil {
			return fmt.Errorf("failed to encode status output: %w", err)
		}
		if err := output.Print(cmd, out); err != nil {
			fmt.Fprintln(cmd.ErrOrStderr(), string(out))
		}
		return nil
	},
}

func init() {
	rootCmd.AddCommand(securityStatusCmd)
}

// fetchStatusOverview reads the metrics overview with the scope of the dashboard Overview.
func fetchStatusOverview(ctx context.Context, httpClient lib.Doer, baseURL, queryString string) (string, error) {
	return lib.DoPostJSON(ctx, httpClient, baseURL, "/admin/metrics/overview"+queryString, strings.NewReader(`{"query":{"isPushWorkflow":true}}`))
}

// summarizeFindingsResponse extracts a human-readable summary from a findings
// API response. The count is not reported: status requests limit=1, so
// a page holds at most one finding and any number printed here would
// understate a tenant's real backlog by orders of magnitude.
func summarizeFindingsResponse(body string) string {
	page, err := decodeFindingsPage(body)
	if err != nil {
		return "unreadable response"
	}
	if len(page.findings) > 0 {
		return "findings present"
	}
	return "no findings"
}

type securityStatusOutput struct {
	Overview any                   `json:"overview"`
	Scanners []scannerStatusOutput `json:"scanners"`
}

type scannerStatusOutput struct {
	Name    string `json:"name"`
	Summary string `json:"summary,omitempty"`
	Error   string `json:"error,omitempty"`
}

// postureOverview holds the parts of the metrics overview that the status table shows.
type postureOverview struct {
	OverviewType        map[string]priorityCounts `json:"overviewType"`
	OverviewRepos       []priorityCounts          `json:"overviewRepos"`
	TriageableFindings  monthCount                `json:"triageableFindings"`
	TriagedFindings     monthCount                `json:"triagedFindings"`
	FalsePositives      monthCount                `json:"falsePositives"`
	OpenPastSLAFindings monthCount                `json:"openPastSLAFindings"`
	OpenWithSLAFindings monthCount                `json:"openWithSLAFindings"`
	AutofixMerged       monthCount                `json:"autofixMerged"`
}

// priorityCounts are the findings of one group, such as a finding type or a repository, by priority.
type priorityCounts struct {
	Value         string `json:"value"`
	Urgent        int    `json:"urgent"`
	Important     int    `json:"important"`
	Negligible    int    `json:"negligible"`
	Unprioritised int    `json:"unprioritised"`
	ThisMonth     int    `json:"thisMonth"`
}

type monthCount struct {
	ThisMonth float64 `json:"thisMonth"`
}

// topRepositories is the most repositories that the status table lists.
const topRepositories = 10

// printStatusTable writes the posture overview for a person to read: findings by type and priority, triage and SLA
// counts, the repositories with the most urgent findings in the order the server gives, and the state of each scanner.
func printStatusTable(w io.Writer, statusOutput securityStatusOutput) error {
	var overview postureOverview
	data, err := json.Marshal(statusOutput.Overview)
	if err != nil {
		return err
	}
	if err := json.Unmarshal(data, &overview); err != nil {
		return fmt.Errorf("read the metrics overview: %w", err)
	}

	fmt.Fprintln(w, "Findings this month by type")
	types := slices.Collect(maps.Values(overview.OverviewType))
	types = slices.DeleteFunc(types, func(c priorityCounts) bool { return c.Value == "" })
	slices.SortFunc(types, func(a, b priorityCounts) int { return b.ThisMonth - a.ThisMonth })
	if err := writePriorityTable(w, "TYPE", types); err != nil {
		return err
	}

	fmt.Fprintln(w)
	fmt.Fprintf(w, "Triaged: %s of %s findings\n", count(overview.TriagedFindings), count(overview.TriageableFindings))
	fmt.Fprintf(w, "False positives: %s\n", count(overview.FalsePositives))
	fmt.Fprintf(w, "Open past SLA: %s of %s findings with an SLA\n", count(overview.OpenPastSLAFindings), count(overview.OpenWithSLAFindings))
	fmt.Fprintf(w, "Autofix pull requests merged: %s\n", count(overview.AutofixMerged))

	fmt.Fprintln(w)
	fmt.Fprintln(w, "Repositories with the most urgent findings")
	repos := overview.OverviewRepos[:min(len(overview.OverviewRepos), topRepositories)]
	if err := writePriorityTable(w, "REPOSITORY", repos); err != nil {
		return err
	}

	fmt.Fprintln(w)
	fmt.Fprintln(w, "Scanners")
	scannerWriter := tabwriter.NewWriter(w, 0, 0, 2, ' ', 0)
	fmt.Fprintln(scannerWriter, "SCANNER\tSTATUS")
	for _, scanner := range statusOutput.Scanners {
		status := scanner.Summary
		if scanner.Error != "" {
			status = "error: " + scanner.Error
		}
		fmt.Fprintf(scannerWriter, "%s\t%s\n", output.Cell(scanner.Name, 0), output.Cell(status, 120))
	}
	return scannerWriter.Flush()
}

func writePriorityTable(w io.Writer, header string, rows []priorityCounts) error {
	if len(rows) == 0 {
		fmt.Fprintln(w, "No findings")
		return nil
	}
	tw := tabwriter.NewWriter(w, 0, 0, 2, ' ', 0)
	fmt.Fprintf(tw, "%s\tURGENT\tIMPORTANT\tNEGLIGIBLE\tUNPRIORITISED\tTOTAL\n", header)
	for _, row := range rows {
		fmt.Fprintf(tw, "%s\t%d\t%d\t%d\t%d\t%d\n",
			output.Cell(row.Value, 0), row.Urgent, row.Important, row.Negligible, row.Unprioritised, row.ThisMonth)
	}
	return tw.Flush()
}

func count(c monthCount) string {
	return strconv.FormatFloat(c.ThisMonth, 'f', -1, 64)
}
