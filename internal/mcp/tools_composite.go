package mcp

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"

	"github.com/nullify-platform/cli/internal/api"
	"github.com/nullify-platform/cli/internal/findings"

	"github.com/mark3labs/mcp-go/mcp"
	"github.com/mark3labs/mcp-go/server"
)

// scannerTypes are the finding types that the composite tools fan out over, in
// the order that they report them. Each is a key of findings.Types.
var scannerTypes = []string{"sast", "sca_dependencies", "sca_containers", "secrets", "pentest", "bughunt", "cspm", "scpm"}

// maxRepoFindings is the most findings a scanner type that get_findings_for_repo returns.
const maxRepoFindings = 50

// errRepositoryRequired reports a call with no repository on a server that started for no repository.
var errRepositoryRequired = errors.New("repository is required: pass owner/name, or * for every repository")

// compactFields are the fields of a finding that get_findings_for_repo returns. nullify_get_finding returns the full record.
var compactFields = []string{
	"id", "type", "title", "aiTitle", "severity", "effectivePriority", "priorityLabel", "repository", "branch",
	"filePath", "startLine", "package", "version", "vulnerabilitiesCVEIds", "cwe", "ruleId", "metricState", "isAllowlisted",
}

// maxListItems is the most items of a list field that a compact finding keeps. A container image can have
// thousands of CVE IDs.
const maxListItems = 10

// compactSearch is a findings search result with the main fields of each finding.
type compactSearch struct {
	Findings  []map[string]json.RawMessage `json:"findings"`
	Total     int                          `json:"total"`
	Returned  int                          `json:"returned"`
	Truncated bool                         `json:"truncated"`
}

// compactResult keeps the compactFields of each finding that have a value. A list field longer than maxListItems
// keeps its first items, and a <field>Total field gives the full count.
func compactResult(result findings.SearchResult) compactSearch {
	out := compactSearch{Findings: make([]map[string]json.RawMessage, 0, len(result.Findings)), Total: result.Total, Returned: result.Returned, Truncated: result.Truncated}
	for _, raw := range result.Findings {
		var all map[string]json.RawMessage
		if err := json.Unmarshal(raw, &all); err != nil {
			out.Findings = append(out.Findings, map[string]json.RawMessage{"raw": raw})
			continue
		}
		kept := map[string]json.RawMessage{}
		for _, field := range compactFields {
			value, ok := all[field]
			if !ok || isEmptyJSON(value) {
				continue
			}
			var items []json.RawMessage
			if json.Unmarshal(value, &items) == nil && len(items) > maxListItems {
				value, _ = json.Marshal(items[:maxListItems])
				kept[field+"Total"], _ = json.Marshal(len(items))
			}
			kept[field] = value
		}
		out.Findings = append(out.Findings, kept)
	}
	return out
}

func isEmptyJSON(value json.RawMessage) bool {
	switch strings.TrimSpace(string(value)) {
	case "", "null", `""`, "[]", "{}":
		return true
	default:
		return false
	}
}

// limitPtr returns a *int for the limit field on input structs.
func limitPtr(n int) *int {
	v := n
	return &v
}

func registerCompositeTools(s *server.MCPServer, c *api.Client, d Defaults) {
	registerPostureSummaryTool(s, c, d)

	s.AddTool(
		readOnlyTool("get_findings_for_repo",
			mcp.WithDescription("Get the findings of one repository across all scanner types, with the main fields of each finding. "+
				"Without a repository argument it uses the repository this server started with. Pass * for every repository. "+
				fmt.Sprintf("At most %d findings a scanner type are returned. ", maxRepoFindings)+findingsSearchScope),
			mcp.WithString("repository", mcp.Description(repositoryFilterHelp+" Pass * for every repository.")),
			mcp.WithString("severity", mcp.Description("Filter by severity"), mcp.Enum("critical", "high", "medium", "low")),
			mcp.WithNumber("limit", mcp.Description(fmt.Sprintf("Max results per scanner (default 20, at most %d)", maxRepoFindings))),
		),
		func(ctx context.Context, req mcp.CallToolRequest) (*mcp.CallToolResult, error) {
			args := req.GetArguments()
			limit := min(getIntArg(args, "limit", 20), maxRepoFindings)
			explicit := getStringArg(args, "repository")
			severity := getStringArg(args, "severity")
			if explicit == "" && d.Repository == "" {
				return toolError(errRepositoryRequired), nil
			}

			parts := []string{"Scope: " + d.postureScope(explicit)}
			// Fan out over the unified /admin/findings endpoint per type:
			// repository/severity are honored there (the per-scanner GET list
			// endpoints silently drop both).
			for _, name := range scannerTypes {
				apiTypes := findings.Types[name].APITypes
				if !findings.HasRepository(apiTypes) {
					parts = append(parts, fmt.Sprintf("--- %s ---\nNot listed: these findings have no repository.", name))
					continue
				}

				result, err := findings.Search(ctx, c, findings.SearchOptions{
					APITypes:   apiTypes,
					Severity:   severity,
					Repository: d.searchRepository(explicit, apiTypes),
					Limit:      limit,
				})
				if err != nil {
					parts = append(parts, fmt.Sprintf("--- %s ---\nError: %v", name, err))
					continue
				}
				b, _ := json.MarshalIndent(compactResult(result), "", "  ")
				parts = append(parts, fmt.Sprintf("--- %s ---\n%s", name, string(b)))
			}
			return toolResult(strings.Join(parts, "\n\n")), nil
		},
	)

	s.AddTool(
		readOnlyTool("get_critical_path",
			mcp.WithDescription("Get critical and high severity findings across all scanner types — the most urgent issues. "+findingsSearchScope),
			mcp.WithNumber("limit", mcp.Description("Max results per scanner per severity (default 10)")),
		),
		func(ctx context.Context, req mcp.CallToolRequest) (*mcp.CallToolResult, error) {
			limit := getIntArg(req.GetArguments(), "limit", 10)
			var parts []string
			for _, name := range scannerTypes {
				apiTypes := findings.Types[name].APITypes
				for _, sev := range []string{"critical", "high"} {
					result, err := findings.Search(ctx, c, findings.SearchOptions{
						APITypes:   apiTypes,
						Severity:   sev,
						Repository: d.searchRepository("", apiTypes),
						Limit:      limit,
					})
					if err != nil {
						parts = append(parts, fmt.Sprintf("--- %s (%s) ---\nError: %v", name, sev, err))
						continue
					}
					if len(result.Findings) == 0 {
						continue
					}
					b, _ := json.MarshalIndent(result.Findings, "", "  ")
					parts = append(parts, fmt.Sprintf("--- %s (%s) ---\n%s", name, sev, string(b)))
				}
			}
			note := d.fanOutNote()
			if len(parts) == 0 {
				return withNote(toolResult("No critical or high severity findings found."), note), nil
			}
			return withNote(toolResult(strings.Join(parts, "\n\n")), note), nil
		},
	)

	s.AddTool(
		readOnlyTool("get_security_trends",
			mcp.WithDescription("Security metrics: current posture overview plus how it has changed over time."),
			mcp.WithString("period", mcp.Description("Time period"), mcp.Enum("7d", "30d", "90d", "365d")),
		),
		func(ctx context.Context, req mcp.CallToolRequest) (*mcp.CallToolResult, error) {
			period := getStringArg(req.GetArguments(), "period")
			if period == "" {
				period = "30d"
			}
			overview, err := c.CreateAdminMetricsOverview(ctx, metricsOverviewInput(d.metricsRepository()))
			if err != nil {
				return toolError(err), nil
			}
			overTime, err := c.CreateAdminMetricsOverTime(ctx, metricsOverTimeInput(period, d.metricsRepository()))
			if err != nil {
				return toolError(err), nil
			}
			ovBytes, _ := json.Marshal(overview)
			otBytes, _ := json.Marshal(overTime)
			return withNote(toolResult(fmt.Sprintf("--- Current Overview ---\n%s\n\n--- Trends (%s) ---\n%s", string(ovBytes), period, string(otBytes))), d.metricsRepositoryNote()), nil
		},
	)
}
