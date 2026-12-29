package mcp

import (
	"context"
	"encoding/json"

	"github.com/nullify-platform/cli/internal/api"

	"github.com/mark3labs/mcp-go/mcp"
	"github.com/mark3labs/mcp-go/server"
)

func registerRepositoryLookupTools(s *server.MCPServer, c *api.Client) {
	s.AddTool(
		readOnlyTool("list_repositories",
			mcp.WithDescription("List repositories Nullify monitors for the authenticated installation. A result with a nextToken has more repositories: pass it as next_token to read the next page."),
			mcp.WithNumber("limit", mcp.Description("Max results")),
			mcp.WithString("next_token", mcp.Description("The nextToken of the previous page, to read the page after it")),
		),
		func(ctx context.Context, req mcp.CallToolRequest) (*mcp.CallToolResult, error) {
			args := req.GetArguments()
			return wrapTyped(c.ListContextRepositories(ctx, api.ListContextRepositoriesInput{
				Limit:     optionalPositive(getIntArg(args, "limit", 0)),
				NextToken: optionalString(getStringArg(args, "next_token")),
			}))
		},
	)

	s.AddTool(
		readOnlyTool("get_repository",
			mcp.WithDescription("Get a repository by its internal repository ID."),
			mcp.WithString("repository_id", mcp.Required(), mcp.Description("Internal repository ID")),
		),
		func(ctx context.Context, req mcp.CallToolRequest) (*mcp.CallToolResult, error) {
			return wrapDownload(c.GetContextRepositoriesRepositoryId(ctx, api.GetContextRepositoriesRepositoryIdInput{
				RepositoryID: getStringArg(req.GetArguments(), "repository_id"),
			}))
		},
	)
}

// registerContextTools exposes repository/application inventory and SBOM
// retrieval. SBOM generate/resolve are pipeline-internal (need clone URL /
// commit SHA) and are intentionally left to `nullify api context`.
func registerContextTools(s *server.MCPServer, c *api.Client) {
	registerContextSearch(s, c)
	registerRepositoryLookupTools(s, c)

	s.AddTool(
		readOnlyTool("list_applications",
			mcp.WithDescription("List applications (logical groupings of repositories) in the org. totalCount is the number of applications: pass offset to read the ones after the first page."),
			mcp.WithNumber("limit", mcp.Description("Max results")),
			mcp.WithNumber("offset", mcp.Description("Number of applications to skip")),
		),
		func(ctx context.Context, req mcp.CallToolRequest) (*mcp.CallToolResult, error) {
			args := req.GetArguments()
			return wrapTyped(c.ListContextApplications(ctx, api.ListContextApplicationsInput{
				Limit:  optionalPositive(getIntArg(args, "limit", 0)),
				Offset: optionalPositive(getIntArg(args, "offset", 0)),
			}))
		},
	)

	s.AddTool(
		readOnlyTool("get_application",
			mcp.WithDescription("Get an application by its ID."),
			mcp.WithString("application_id", mcp.Required(), mcp.Description("Application ID")),
		),
		func(ctx context.Context, req mcp.CallToolRequest) (*mcp.CallToolResult, error) {
			return wrapTyped(c.GetContextApplicationsApplicationId(ctx, api.GetContextApplicationsApplicationIdInput{
				ApplicationID: getStringArg(req.GetArguments(), "application_id"),
			}))
		},
	)

	s.AddTool(
		readOnlyTool("get_latest_sbom",
			mcp.WithDescription("Get the newest SBOM revision metadata and a short-lived download URL for each repository project, without inline SBOM content. Use list_dependencies for dependency questions."),
			mcp.WithString("repository_id", mcp.Required(), mcp.Description("Internal repository ID")),
		),
		func(ctx context.Context, req mcp.CallToolRequest) (*mcp.CallToolResult, error) {
			return wrapDownload(c.ListContextSbomsRepositoryRepositoryIdLatest(ctx, api.ListContextSbomsRepositoryRepositoryIdLatestInput{
				RepositoryID: getStringArg(req.GetArguments(), "repository_id"),
				PreferURL:    new(true),
			}))
		},
	)

	s.AddTool(
		readOnlyTool("get_sbom",
			mcp.WithDescription("Get the newest SBOM revision metadata and a short-lived download URL for a repository project, without inline SBOM content. Use list_dependencies for dependency questions."),
			mcp.WithString("repository_id", mcp.Required(), mcp.Description("Internal repository ID")),
			mcp.WithString("project_id", mcp.Required(), mcp.Description("Project ID within the repository")),
		),
		func(ctx context.Context, req mcp.CallToolRequest) (*mcp.CallToolResult, error) {
			args := req.GetArguments()
			return wrapDownload(c.GetContextSbomsRepositoryRepositoryIdProjectProjectId(ctx, api.GetContextSbomsRepositoryRepositoryIdProjectProjectIdInput{
				RepositoryID: getStringArg(args, "repository_id"),
				ProjectID:    getStringArg(args, "project_id"),
				PageSize:     new(1),
				PreferURL:    new(true),
			}))
		},
	)

	s.AddTool(
		readOnlyTool("list_dependencies",
			mcp.WithDescription("List third-party dependencies across all monitored repositories. Useful for understanding the supply chain. Paginated via cursor."),
			mcp.WithNumber("pageSize", mcp.Description("Max results per page")),
			mcp.WithString("cursor", mcp.Description("Pagination cursor from a previous response")),
		),
		func(ctx context.Context, req mcp.CallToolRequest) (*mcp.CallToolResult, error) {
			args := req.GetArguments()
			in := api.ListContextDepsInput{}
			if n := getIntArg(args, "pageSize", 0); n > 0 {
				ps := int32(n)
				in.PageSize = &ps
			}
			if cur := getStringArg(args, "cursor"); cur != "" {
				in.Cursor = &cur
			}
			return wrapTyped(c.ListContextDeps(ctx, in))
		},
	)

	s.AddTool(
		readOnlyTool("get_dependency_exposure",
			mcp.WithDescription("Get exposure analysis for a specific dependency: which repositories use it and how (internet-facing vs internal)."),
			mcp.WithString("ecosystem", mcp.Required(), mcp.Description("Package ecosystem (e.g. npm, pypi, maven, go, nuget)")),
			mcp.WithString("name", mcp.Required(), mcp.Description("Dependency name to check exposure for")),
			mcp.WithString("range", mcp.Description("Version range filter (optional)")),
		),
		func(ctx context.Context, req mcp.CallToolRequest) (*mcp.CallToolResult, error) {
			args := req.GetArguments()
			eco := getStringArg(args, "ecosystem")
			name := getStringArg(args, "name")
			in := api.ListContextDepsExposureInput{
				Ecosystem: &eco,
				Name:      &name,
			}
			if r := getStringArg(args, "range"); r != "" {
				in.Range = &r
			}
			return wrapTyped(c.ListContextDepsExposure(ctx, in))
		},
	)
}

// wrapTyped is a small adapter for tool handlers that call a typed method
// returning (*T, error): it marshals the response to JSON and wraps it as an
// MCP tool result. (The typed equivalent of the legacy wrap() helper.)
func wrapTyped[T any](out *T, err error) (*mcp.CallToolResult, error) {
	if err != nil {
		return toolError(err), nil
	}
	b, err := json.Marshal(out)
	if err != nil {
		return toolError(err), nil
	}
	return toolResult(string(b)), nil
}
