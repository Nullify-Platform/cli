package mcp

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/url"
	"strconv"
	"strings"

	"github.com/mark3labs/mcp-go/mcp"
	"github.com/mark3labs/mcp-go/server"

	"github.com/nullify-platform/cli/internal/api"
)

func registerWhoOwnsTool(s *server.MCPServer, c *api.Client, d Defaults) {
	s.AddTool(
		readOnlyTool("nullify_who_owns",
			mcp.WithDescription("Find the owning team, CODEOWNERS, team lead, Slack channel, ticket project, and suggested reviewers for a repository or file path."),
			mcp.WithString("repository_id", mcp.Description("Internal repository ID (optional if repository or default repo is available)")),
			mcp.WithString("repository", mcp.Description("Repository owner/name (defaults to the server's repository)")),
			mcp.WithString("file_path", mcp.Description("Optional relative file path within the repository")),
		),
		func(ctx context.Context, req mcp.CallToolRequest) (*mcp.CallToolResult, error) {
			args := req.GetArguments()
			data, err := fetchCodeOwnership(ctx, c, d, getStringArg(args, "repository_id"), getStringArg(args, "repository"), getStringArg(args, "file_path"))
			return wrapRaw(data, err)
		},
	)
}

func registerOrgContextTools(s *server.MCPServer, c *api.Client, d Defaults) {
	registerWhoOwnsTool(s, c, d)

	s.AddTool(
		readOnlyTool("nullify_get_team",
			mcp.WithDescription("Get details of an organization team by ID, including members, repositories, Slack channel, and ticket routing."),
			mcp.WithString("team_id", mcp.Required(), mcp.Description("Team ID")),
		),
		func(ctx context.Context, req mcp.CallToolRequest) (*mcp.CallToolResult, error) {
			teamID := strings.TrimSpace(getStringArg(req.GetArguments(), "team_id"))
			if teamID == "" {
				return toolError(errors.New("team_id is required")), nil
			}
			data, err := doAPIGet(ctx, c, "/admin/teams/"+url.PathEscape(teamID), nil)
			if err != nil && isHTTPStatus(err, http.StatusNotFound) {
				out, fallbackErr := c.GetAdminTeamTeamID(ctx, api.GetAdminTeamTeamIDInput{TeamID: teamID})
				if fallbackErr == nil {
					return wrapTyped(out, nil)
				}
			}
			return wrapRaw(data, err)
		},
	)

	s.AddTool(
		readOnlyTool("nullify_search_org_chart",
			mcp.WithDescription("Search people and teams in the organization's org chart."),
			mcp.WithString("query", mcp.Required(), mcp.Description("Name, email, role, or team search query")),
			mcp.WithNumber("limit", mcp.Description("Max results to return")),
		),
		func(ctx context.Context, req mcp.CallToolRequest) (*mcp.CallToolResult, error) {
			args := req.GetArguments()
			q := strings.TrimSpace(getStringArg(args, "query"))
			if q == "" {
				return toolError(errors.New("query is required")), nil
			}
			params := url.Values{"q": {q}}
			if limit := getIntArg(args, "limit", 0); limit > 0 {
				params.Set("limit", strconv.Itoa(limit))
			}
			data, err := doAPIGet(ctx, c, "/admin/org-chart/search", params)
			return wrapRaw(data, err)
		},
	)
}

func fetchCodeOwnership(ctx context.Context, c *api.Client, d Defaults, repoID, repo, filePath string) (json.RawMessage, error) {
	repoID = strings.TrimSpace(repoID)
	repo = strings.TrimSpace(repo)
	if repo == "" {
		repo = d.Repository
	}
	if repoID == "" && repo != "" {
		resolved, err := resolveRepositoryID(ctx, c, "", repo)
		if err == nil && resolved != "" {
			repoID = resolved
		} else {
			repoID = repo
		}
	}
	if repoID == "" {
		return nil, errors.New("repository_id or repository is required")
	}

	params := url.Values{"repositoryId": {repoID}}
	if fp := strings.TrimSpace(filePath); fp != "" {
		params.Set("filePath", fp)
	}
	return doAPIGet(ctx, c, "/admin/code-ownership", params)
}
