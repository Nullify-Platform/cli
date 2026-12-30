package findings

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"slices"
	"strings"
	"time"

	"github.com/nullify-platform/cli/internal/api"
	"github.com/nullify-platform/cli/internal/api/models"
)

// Errors that Search returns before it calls the API.
var (
	ErrInvalidLimit    = errors.New("limit must be greater than zero")
	ErrInvalidStatus   = errors.New("invalid status")
	ErrInvalidSeverity = errors.New("invalid severity")
	ErrInvalidTime     = errors.New("invalid time")
	ErrInvalidPriority = errors.New("invalid priority")
	ErrInvalidPage     = errors.New("page and page size must be greater than zero")
)

// Severities are the values that SearchOptions.Severity accepts.
var Severities = []string{"critical", "high", "medium", "low", "informational"}

// Priorities are the values that SearchOptions.Priority accepts, from the most
// urgent to the least.
var Priorities = []string{"urgent", "important", "medium", "informational", "low", "negligible"}

// Statuses are the values that SearchOptions.Status accepts.
var Statuses = []string{"open", "fixed", "false_positive", "accepted_risk"}

// OpenMetricStates are the metric states that the dashboard counts as open. A
// finding whose fix waits for a scan to confirm it is still open.
var OpenMetricStates = []string{
	string(models.MetricdefsStateOpen),
	string(models.MetricdefsStateFixPendingVerification),
}

// PushScopeDescription says which findings a count of push scans leaves out.
const PushScopeDescription = "Code, dependency, container and supply-chain findings that only a pull request scan found are not counted."

// SearchOptions are the filters of the unified /admin/findings search.
type SearchOptions struct {
	// APITypes are FindingType values. Empty means all types.
	APITypes []string
	// Severity is a lower-case value, which is sent upper-case.
	Severity string
	// Priority is a lower-case priority label, which is sent upper-case.
	Priority   string
	Repository string
	Status     string
	// MetricStates are the metric states to match, such as OpenMetricStates. Empty means all states.
	MetricStates []string
	// From and To are RFC 3339 bounds on the finding date.
	From string
	To   string
	// Limit is the most findings to collect across pages.
	Limit int
	// IncludePRBranches includes pull-request workflow findings. By default
	// only push-workflow findings (and non-workflow types such as cloud,
	// secrets, pentest and bughunt) are returned.
	IncludePRBranches bool
	// Debug receives one line per page when it is not nil.
	Debug io.Writer
}

// SearchResult holds the collected findings and their completeness signals. An
// empty result has Total 0 and Truncated false. A failure to read is an error
// and never an empty result.
type SearchResult struct {
	Findings []json.RawMessage `json:"findings"`
	// Total is the count that the server reports for the filters.
	Total int `json:"total"`
	// Returned is the number of entries in Findings.
	Returned int `json:"returned"`
	// Truncated is true when the server holds more findings than Findings has.
	Truncated bool `json:"truncated"`
}

// searchPage holds the parts of a response that Search reads. Each finding stays as
// the server sent it.
type searchPage struct {
	Findings    []json.RawMessage `json:"findings"`
	Total       *int              `json:"total"`
	HasMoreData bool              `json:"hasMoreData"`
}

// Search collects findings from POST /admin/findings up to opts.Limit. The page
// size stays constant across pages, because the server computes its offset from
// page and pageSize. The number of pages is bounded because every page must add
// a finding.
func Search(ctx context.Context, c *api.Client, opts SearchOptions) (SearchResult, error) {
	if opts.Limit <= 0 {
		return SearchResult{}, fmt.Errorf("%w: %d", ErrInvalidLimit, opts.Limit)
	}

	query, err := opts.query()
	if err != nil {
		return SearchResult{}, err
	}

	pageSize := min(max(opts.Limit, 1), 100)
	result := SearchResult{Findings: make([]json.RawMessage, 0)}
	hasMore := true

	for page := 1; hasMore && len(result.Findings) < opts.Limit; page++ {
		query.Page, query.PageSize = &page, &pageSize

		body, err := c.CreateAdminFindingsRaw(ctx, query)
		if err != nil {
			return SearchResult{}, err
		}

		out, err := decodeSearchPage(body)
		if err != nil {
			return SearchResult{}, err
		}

		if opts.Debug != nil {
			fmt.Fprintf(opts.Debug, "[debug] POST /admin/findings page %d: %d findings, hasMoreData=%v, total=%d\n", page, len(out.Findings), out.HasMoreData, *out.Total)
		}

		result.Findings = append(result.Findings, out.Findings...)
		result.Total = *out.Total
		hasMore = out.HasMoreData
		if len(out.Findings) == 0 {
			break
		}
	}

	if len(result.Findings) > opts.Limit {
		result.Findings = result.Findings[:opts.Limit]
	}
	result.Returned = len(result.Findings)
	result.Truncated = hasMore || result.Total > result.Returned
	return result, nil
}

// SearchPage reads one page of findings from POST /admin/findings. Page counts
// from 1. Truncated is true when the server holds more findings after this page.
func SearchPage(ctx context.Context, c *api.Client, opts SearchOptions, page, pageSize int) (SearchResult, error) {
	if page <= 0 || pageSize <= 0 {
		return SearchResult{}, fmt.Errorf("%w: page %d, page size %d", ErrInvalidPage, page, pageSize)
	}

	query, err := opts.query()
	if err != nil {
		return SearchResult{}, err
	}
	query.Page, query.PageSize = &page, &pageSize

	body, err := c.CreateAdminFindingsRaw(ctx, query)
	if err != nil {
		return SearchResult{}, err
	}
	out, err := decodeSearchPage(body)
	if err != nil {
		return SearchResult{}, err
	}

	if len(out.Findings) > pageSize {
		out.Findings = out.Findings[:pageSize]
	}
	return SearchResult{
		Findings:  out.Findings,
		Total:     *out.Total,
		Returned:  len(out.Findings),
		Truncated: out.HasMoreData || *out.Total > (page-1)*pageSize+len(out.Findings),
	}, nil
}

// Count returns the number of findings that match the filters of opts, as the
// server reports it. It reads one finding, whatever opts.Limit is.
func Count(ctx context.Context, c *api.Client, opts SearchOptions) (int, error) {
	query, err := opts.query()
	if err != nil {
		return 0, err
	}
	page, pageSize := 1, 1
	query.Page, query.PageSize = &page, &pageSize

	body, err := c.CreateAdminFindingsRaw(ctx, query)
	if err != nil {
		return 0, err
	}
	out, err := decodeSearchPage(body)
	if err != nil {
		return 0, err
	}
	return *out.Total, nil
}

func decodeSearchPage(body []byte) (searchPage, error) {
	var out searchPage
	if err := json.Unmarshal(body, &out); err != nil {
		return out, fmt.Errorf("%w: %w", ErrUnreadableResponse, err)
	}
	if out.Findings == nil {
		return out, fmt.Errorf("%w: no findings field", ErrUnreadableResponse)
	}
	if out.Total == nil || *out.Total < 0 {
		return out, fmt.Errorf("%w: missing or invalid total", ErrUnreadableResponse)
	}
	return out, nil
}

func (o SearchOptions) query() (models.ModelsUnifiedFindingsQuery, error) {
	query := models.ModelsUnifiedFindingsQuery{Type: o.APITypes, MetricState: o.MetricStates}
	if !o.IncludePRBranches {
		query.IsPushWorkflow = new(true)
	}
	if o.Repository != "" {
		query.Repository = RepositoryFilter(o.Repository)
	}
	if o.Severity != "" {
		if !slices.Contains(Severities, strings.ToLower(o.Severity)) {
			return query, fmt.Errorf("%w %q, valid severities: %s", ErrInvalidSeverity, o.Severity, strings.Join(Severities, ", "))
		}
		query.Severity = []string{strings.ToUpper(o.Severity)}
	}
	if o.Priority != "" {
		if !slices.Contains(Priorities, strings.ToLower(o.Priority)) {
			return query, fmt.Errorf("%w %q, valid priorities: %s", ErrInvalidPriority, o.Priority, strings.Join(Priorities, ", "))
		}
		query.PriorityLabel = []string{strings.ToUpper(o.Priority)}
	}
	if o.From != "" {
		if err := checkFilterTime("from", o.From); err != nil {
			return query, err
		}
		query.FromDate = &o.From
	}
	if o.To != "" {
		if err := checkFilterTime("to", o.To); err != nil {
			return query, err
		}
		query.ToDate = &o.To
	}

	yes, no := true, false
	switch o.Status {
	case "":
	case "open":
		query.IsResolved = &no
	case "fixed":
		query.IsFixed = &yes
	case "false_positive":
		query.IsFalsePositive = &yes
	case "accepted_risk":
		query.IsAllowlisted = &yes
	default:
		return query, fmt.Errorf("%w %q, valid statuses: %s", ErrInvalidStatus, o.Status, strings.Join(Statuses, ", "))
	}
	return query, nil
}

// checkFilterTime rejects a time that the server cannot parse. The server ignores
// such a filter, and the search then returns findings outside the window. A plain
// date is rejected, because it does not say which end of the day "to" means.
func checkFilterTime(name, value string) error {
	for _, layout := range []string{time.RFC3339, "2006-01-02T15:04:05"} {
		if _, err := time.Parse(layout, value); err == nil {
			return nil
		}
	}
	return fmt.Errorf("%w for %s: %q, use RFC 3339 such as 2026-11-01T00:00:00Z", ErrInvalidTime, name, value)
}

// RepositoryFilter returns the values of the "repository" filter of a unified
// findings query for a repository. The server matches them exactly: most findings
// hold the bare name, and a pentest finding holds the full name if it has one.
// With only one of the two, the other findings do not match.
func RepositoryFilter(repo string) []string {
	name := repo[strings.LastIndex(repo, "/")+1:]
	if name == repo {
		return []string{repo}
	}
	return []string{repo, name}
}
