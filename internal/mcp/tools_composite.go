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

// errRepositoryRequired reports a call with no repository on a server that started for no repository.
var errRepositoryRequired = errors.New("repository is required: pass owner/name, or * for every repository")

// errCursorType reports a get_findings_for_repo cursor used with another type argument.
var errCursorType = errors.New("the cursor belongs to another finding type: leave type out or pass the type of the cursor")

// repoTypeResult is the findings of one scanner type in get_findings_for_repo.
type repoTypeResult struct {
	Type string `json:"type"`
	*findingPage
	// Note says why a type lists nothing, for example that its findings have no repository.
	Note  string `json:"note,omitempty"`
	Error string `json:"error,omitempty"`
}

// repoFindings is the result of get_findings_for_repo.
type repoFindings struct {
	Scope string           `json:"scope"`
	Types []repoTypeResult `json:"types"`
}

// limitPtr returns a *int for the limit field on input structs.
func limitPtr(n int) *int {
	v := n
	return &v
}

func registerCompositeTools(s *server.MCPServer, c *api.Client, d Defaults) {
	registerPostureSummaryTool(s, c, d)
	registerRepoFindingsTool(s, c, d)

	s.AddTool(
		readOnlyTool("get_critical_path",
			mcp.WithDescription("Get critical and high severity findings across all scanner types, as compact rows (id, type, priority, severity, title, location). Call nullify_get_finding for the full record of a finding. "+findingsSearchScope),
			mcp.WithNumber("limit", mcp.Description(fmt.Sprintf("Max results per scanner per severity (default 10, at most %d)", maxPageSize))),
		),
		func(ctx context.Context, req mcp.CallToolRequest) (*mcp.CallToolResult, error) {
			limit := min(max(getIntArg(req.GetArguments(), "limit", 10), 1), maxPageSize)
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
					page, err := toPage(result, "", 1, limit)
					if err != nil {
						parts = append(parts, fmt.Sprintf("--- %s (%s) ---\nError: %v", name, sev, err))
						continue
					}
					page.NextCursor = ""
					b, err := json.Marshal(page)
					if err != nil {
						return toolError(err), nil
					}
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
			mcp.WithDescription("Security metrics: current posture overview plus how it has changed over time. "+findings.PushScopeDescription),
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

// repoTypePage reads one page of the findings of scanner type name for get_findings_for_repo.
func registerRepoFindingsTool(s *server.MCPServer, c *api.Client, d Defaults) {
	s.AddTool(
		readOnlyTool("get_findings_for_repo",
			mcp.WithDescription("Get the findings of one repository across all scanner types, as compact rows (id, type, priority, severity, title, location). "+
				"Without a repository argument it uses the repository this server started with, and with neither it refuses. Pass * for every repository. "+
				fmt.Sprintf("Each type returns one page of at most %d rows; a type with more rows gives a next_cursor, and a call with that cursor returns the next page of that type only. ", maxPageSize)+
				"Call nullify_get_finding for the full record of a finding. "+findingsSearchScope),
			mcp.WithString("repository", mcp.Description(repositoryFilterHelp+" Pass * for every repository.")),
			mcp.WithString("type", mcp.Description("Only this scanner type"), mcp.Enum(scannerTypes...)),
			mcp.WithString("severity", mcp.Description("Filter by severity"), mcp.Enum("critical", "high", "medium", "low")),
			mcp.WithString("priority", mcp.Description("Filter by priority"), mcp.Enum(findings.Priorities...)),
			mcp.WithNumber("limit", mcp.Description(fmt.Sprintf("Rows per scanner type (default %d, at most %d)", defaultPageSize, maxPageSize))),
			mcp.WithString("cursor", mcp.Description("The next_cursor of an earlier result, to read the next page of that type. Keep the other arguments the same.")),
		),
		func(ctx context.Context, req mcp.CallToolRequest) (*mcp.CallToolResult, error) {
			args := req.GetArguments()
			explicit := getStringArg(args, "repository")
			if explicit == "" && d.Repository == "" {
				return toolError(errRepositoryRequired), nil
			}

			at, err := decodeCursor(getStringArg(args, "cursor"), pageSize(args))
			if err != nil {
				return toolError(err), nil
			}
			only := getStringArg(args, "type")
			if at.Scope != "" && only != "" && at.Scope != only {
				return toolError(errCursorType), nil
			}
			if at.Scope != "" {
				only = at.Scope
			}

			out := repoFindings{Scope: d.listScope(explicit)}
			for _, name := range scannerTypes {
				if only != "" && name != only {
					continue
				}
				out.Types = append(out.Types, repoTypePage(ctx, c, d, name, explicit, getStringArg(args, "severity"), getStringArg(args, "priority"), at))
			}

			b, err := json.Marshal(out)
			if err != nil {
				return toolError(err), nil
			}
			return toolResult(string(b)), nil
		},
	)
}

func repoTypePage(ctx context.Context, c *api.Client, d Defaults, name, explicit, severity, priority string, at cursor) repoTypeResult {
	apiTypes := findings.Types[name].APITypes
	if !findings.HasRepository(apiTypes) {
		return repoTypeResult{Type: name, Note: "Not listed: these findings have no repository."}
	}

	result, err := findings.SearchPage(ctx, c, findings.SearchOptions{
		APITypes:   apiTypes,
		Severity:   severity,
		Priority:   priority,
		Repository: d.searchRepository(explicit, apiTypes),
	}, at.Page, at.Size)
	if err != nil {
		return repoTypeResult{Type: name, Error: err.Error()}
	}
	page, err := toPage(result, name, at.Page, at.Size)
	if err != nil {
		return repoTypeResult{Type: name, Error: err.Error()}
	}
	return repoTypeResult{Type: name, findingPage: &page}
}

// listScope says which repositories get_findings_for_repo lists for the repository argument repo.
func (d Defaults) listScope(repo string) string {
	switch {
	case repo == allRepositories:
		return "every repository"
	case repo != "":
		return "repository " + repo
	default:
		return "repository " + d.Repository + ", the default this server started with. Pass repository * for every repository."
	}
}
