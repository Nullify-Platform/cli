package mcp

import (
	"context"
	"fmt"

	"github.com/mark3labs/mcp-go/mcp"
	"github.com/mark3labs/mcp-go/server"

	"github.com/nullify-platform/cli/internal/api"
	"github.com/nullify-platform/cli/internal/findings"
)

// DefensiveTools is the complete external-agent allowlist. Adding a tool to
// another registry or marking it read-only never grants external access.
func DefensiveTools() []string {
	return []string{
		"nullify_search_findings", "nullify_get_finding",
		"nullify_get_finding_triage", "nullify_get_fix_status",
		"get_security_posture_summary", "get_pentest_report",
		"nullify_repository_context", "nullify_recall_memories",
		"nullify_who_owns", "nullify_get_execution_recipe",
		"nullify_list_telemetry_sources", "nullify_check_package",
	}
}

// NewDefensiveServer exposes existing defensive reads only. c must be bound
// to the authenticated chat's tenant. There is no organization selector,
// resource registry, prompt registry, or general-purpose API proxy.
func NewDefensiveServer(c *api.Client, d Defaults) *server.MCPServer {
	allowed := make(map[string]bool)
	for _, name := range DefensiveTools() {
		allowed[name] = true
	}
	s := server.NewMCPServer("Nullify defensive reads", "1",
		server.WithToolCapabilities(false),
		server.WithToolHandlerMiddleware(func(next server.ToolHandlerFunc) server.ToolHandlerFunc {
			return func(ctx context.Context, req mcp.CallToolRequest) (*mcp.CallToolResult, error) {
				if !allowed[req.Params.Name] {
					return toolError(fmt.Errorf("tool is not allowed")), nil
				}
				for _, key := range []string{"org", "tenant", "tenantId", "installationId", "host", "url"} {
					if _, ok := req.GetArguments()[key]; ok {
						return toolError(fmt.Errorf("scope overrides are not allowed")), nil
					}
				}
				return next(ctx, req)
			}
		}),
	)
	registerSearchTool(s, c, d)
	registerPostureSummaryTool(s, c, d)
	for _, verb := range findings.Verbs {
		if allowed[verb.Tool] && !verb.Write {
			registerVerbTool(s, c, verb)
		}
	}
	s.AddTool(readOnlyTool("get_pentest_report",
		mcp.WithDescription("Retrieve an existing completed security assessment report. This never starts a run."),
		mcp.WithString("scan_id", mcp.Required(), mcp.Description("Existing report's scan ID"))),
		func(ctx context.Context, req mcp.CallToolRequest) (*mcp.CallToolResult, error) {
			return wrapTyped(c.ListDastPentestScansScanIdReport(ctx, api.ListDastPentestScansScanIdReportInput{
				ScanID: getStringArg(req.GetArguments(), "scan_id"),
			}))
		})
	registerRepositoryContextTool(s, c, d)
	registerRecallMemoriesTool(s, c, d)
	registerWhoOwnsTool(s, c, d)
	registerExecutionRecipeTool(s, c, d)
	registerListTelemetrySourcesTool(s, c)
	registerCheckPackageTool(s, c)
	return s
}
