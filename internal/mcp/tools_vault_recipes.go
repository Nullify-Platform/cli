package mcp

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/url"
	"strings"

	"github.com/mark3labs/mcp-go/mcp"
	"github.com/mark3labs/mcp-go/server"

	"github.com/nullify-platform/cli/internal/api"
	"github.com/nullify-platform/cli/internal/api/models"
)

func registerExecutionRecipeTool(s *server.MCPServer, c *api.Client, d Defaults) {
	s.AddTool(
		readOnlyTool("nullify_get_execution_recipe",
			mcp.WithDescription("Get verified build, test, and run execution recipes for a repository or project."),
			mcp.WithString("repository_id", mcp.Description("Internal repository ID (optional if repository or default repo is set)")),
			mcp.WithString("repository", mcp.Description("Repository owner/name (defaults to the server's repository)")),
			mcp.WithString("project_id", mcp.Description("Optional project ID within the repository")),
		),
		func(ctx context.Context, req mcp.CallToolRequest) (*mcp.CallToolResult, error) {
			args := req.GetArguments()
			repo := strings.TrimSpace(getStringArg(args, "repository"))
			if repo == "" {
				repo = d.Repository
			}
			repoID, err := resolveRepositoryID(ctx, c, getStringArg(args, "repository_id"), repo)
			if err != nil {
				return toolError(err), nil
			}
			projectID := strings.TrimSpace(getStringArg(args, "project_id"))
			if projectID != "" {
				return redactToolResult(wrapTyped(c.ListContextRepositoriesRepositoryIdProjectsProjectIdExecutionRecipe(ctx, api.ListContextRepositoriesRepositoryIdProjectsProjectIdExecutionRecipeInput{
					RepositoryID: repoID,
					ProjectID:    projectID,
				})))
			}

			data, err := doAPIGet(ctx, c, "/context/repositories/"+url.PathEscape(repoID)+"/execution-recipes", nil)
			if err == nil && hasExecutionRecipePayload(data) {
				return redactToolResult(wrapRaw(data, nil))
			}
			if err == nil || isHTTPStatus(err, http.StatusNotFound) || isHTTPStatus(err, http.StatusMethodNotAllowed) {
				if fallback, fbErr := fetchPerProjectExecutionRecipes(ctx, c, repoID); fbErr == nil && len(fallback) > 0 {
					return redactToolResult(wrapTyped(&struct {
						RepositoryID string                                            `json:"repositoryId"`
						Resolutions  []models.EndpointsGetProjectExecutionRecipeOutput `json:"resolutions"`
					}{
						RepositoryID: repoID,
						Resolutions:  fallback,
					}, nil))
				}
			}
			return redactToolResult(wrapRaw(data, err))
		},
	)
}

func hasExecutionRecipePayload(data []byte) bool {
	var env struct {
		Recipes    []json.RawMessage `json:"recipes"`
		Resolution json.RawMessage   `json:"resolution"`
	}
	if json.Unmarshal(data, &env) != nil {
		return false
	}
	return len(env.Recipes) > 0 || (len(env.Resolution) > 0 && string(env.Resolution) != "null")
}

func fetchPerProjectExecutionRecipes(ctx context.Context, c *api.Client, repoID string) ([]models.EndpointsGetProjectExecutionRecipeOutput, error) {
	repoOut, err := c.GetContextRepositoriesRepositoryId(ctx, api.GetContextRepositoriesRepositoryIdInput{
		RepositoryID: repoID,
	})
	if err != nil || repoOut == nil {
		return nil, err
	}
	var out []models.EndpointsGetProjectExecutionRecipeOutput
	for _, p := range repoOut.Repository.Projects {
		if p.ID == nil || strings.TrimSpace(*p.ID) == "" {
			continue
		}
		res, resErr := c.ListContextRepositoriesRepositoryIdProjectsProjectIdExecutionRecipe(ctx, api.ListContextRepositoriesRepositoryIdProjectsProjectIdExecutionRecipeInput{
			RepositoryID: repoID,
			ProjectID:    strings.TrimSpace(*p.ID),
		})
		if resErr == nil && res != nil {
			out = append(out, *res)
		}
	}
	return out, nil
}

func registerVaultAndRecipeTools(s *server.MCPServer, c *api.Client, d Defaults) {
	registerExecutionRecipeTool(s, c, d)

	s.AddTool(
		readOnlyTool("nullify_list_vault_documents",
			mcp.WithDescription("List Vault architecture docs, runbooks, and uploaded documents in the organization."),
			mcp.WithString("search", mcp.Description("Optional filename or keyword filter")),
			mcp.WithNumber("limit", mcp.Description("Max documents to return")),
			mcp.WithNumber("offset", mcp.Description("Pagination offset")),
		),
		func(ctx context.Context, req mcp.CallToolRequest) (*mcp.CallToolResult, error) {
			args := req.GetArguments()
			search := getStringArg(args, "search")
			if err := checkSecretInput("search", search); err != nil {
				return toolError(err), nil
			}
			return redactToolResult(wrapTyped(c.ListContextVaultFiles(ctx, api.ListContextVaultFilesInput{
				Search: optionalString(search),
				Limit:  optionalPositive(getIntArg(args, "limit", 0)),
				Offset: optionalPositive(getIntArg(args, "offset", 0)),
			})))
		},
	)

	s.AddTool(
		readOnlyTool("nullify_read_vault_document",
			mcp.WithDescription("Read extracted text pages from a Vault document by document ID."),
			mcp.WithString("document_id", mcp.Required(), mcp.Description("Vault document ID")),
			mcp.WithNumber("start_page", mcp.Description("Optional first page to read (1-based)")),
			mcp.WithNumber("end_page", mcp.Description("Optional last page to read (inclusive)")),
			mcp.WithNumber("max_chars", mcp.Description("Optional character cap")),
			mcp.WithString("next_token", mcp.Description("Pagination token from a previous read")),
		),
		func(ctx context.Context, req mcp.CallToolRequest) (*mcp.CallToolResult, error) {
			args := req.GetArguments()
			docID := strings.TrimSpace(getStringArg(args, "document_id"))
			if docID == "" {
				return toolError(errors.New("document_id is required")), nil
			}
			return redactToolResult(wrapTyped(c.ListContextVaultDocumentDocumentIdText(ctx, api.ListContextVaultDocumentDocumentIdTextInput{
				DocumentID: docID,
				StartPage:  optionalPositive(getIntArg(args, "start_page", 0)),
				EndPage:    optionalPositive(getIntArg(args, "end_page", 0)),
				MaxChars:   optionalPositive(getIntArg(args, "max_chars", 0)),
				NextToken:  optionalString(getStringArg(args, "next_token")),
			})))
		},
	)
}
