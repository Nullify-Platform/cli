package mcp

import (
	"context"
	"errors"
	"strings"

	"github.com/mark3labs/mcp-go/mcp"
	"github.com/mark3labs/mcp-go/server"

	"github.com/nullify-platform/cli/internal/api"
)

func registerGroundRulesTool(s *server.MCPServer, c *api.Client) {
	s.AddTool(
		readOnlyTool("nullify_get_ground_rules",
			mcp.WithDescription("Get the switches that stop Nullify's own automation: whether it may open, comment on or close pull requests and tickets, and send messages. These are not rules for writing code: nullify_get_ways_of_working has the written rules of the organization and its teams."),
		),
		func(ctx context.Context, _ mcp.CallToolRequest) (*mcp.CallToolResult, error) {
			return wrapTyped(c.ListManagerGroundrules(ctx, api.ListManagerGroundrulesInput{}))
		},
	)
}

func registerAppAndDeploymentTools(s *server.MCPServer, c *api.Client, d Defaults) {
	s.AddTool(
		readOnlyTool("nullify_get_app_schema",
			mcp.WithDescription("Get the OpenAPI / GraphQL / API schema for a monitored application."),
			mcp.WithString("application_id", mcp.Required(), mcp.Description("Application ID")),
		),
		func(ctx context.Context, req mcp.CallToolRequest) (*mcp.CallToolResult, error) {
			appID := strings.TrimSpace(getStringArg(req.GetArguments(), "application_id"))
			if appID == "" {
				return toolError(errors.New("application_id is required")), nil
			}
			return wrapTyped(c.ListContextApplicationsApplicationIdSchema(ctx, api.ListContextApplicationsApplicationIdSchemaInput{
				ApplicationID: appID,
			}))
		},
	)

	s.AddTool(
		readOnlyTool("nullify_list_artifact_deployments",
			mcp.WithDescription("List artifact-to-cloud-compute deployments (containers, lambdas, services) mapped in Nullify Context."),
			mcp.WithString("artifact_id", mcp.Description("Filter by artifact ID")),
			mcp.WithString("repository_id", mcp.Description("Filter by internal repository ID")),
			mcp.WithString("repository", mcp.Description("Filter by repository owner/name")),
			mcp.WithString("cloud_resource_id", mcp.Description("Filter by cloud resource ID")),
			mcp.WithString("compute_type", mcp.Description("Filter by compute type (e.g. eks, ecs, lambda)")),
			mcp.WithBoolean("include_deleted", mcp.Description("Include deleted deployments")),
			mcp.WithNumber("limit", mcp.Description("Max deployments to return")),
			mcp.WithString("next_token", mcp.Description("Pagination token from a previous response")),
		),
		func(ctx context.Context, req mcp.CallToolRequest) (*mcp.CallToolResult, error) {
			args := req.GetArguments()
			repoID := strings.TrimSpace(getStringArg(args, "repository_id"))
			if repoID == "" {
				if repo := strings.TrimSpace(getStringArg(args, "repository")); repo != "" {
					resolved, err := resolveRepositoryID(ctx, c, "", repo)
					if err != nil {
						return toolError(err), nil
					}
					repoID = resolved
				}
			}
			in := api.ListContextArtifactDeploymentsInput{
				ArtifactID:      optionalString(getStringArg(args, "artifact_id")),
				RepositoryID:    optionalString(repoID),
				CloudResourceID: optionalString(getStringArg(args, "cloud_resource_id")),
				ComputeType:     optionalString(getStringArg(args, "compute_type")),
				Limit:           optionalPositive(getIntArg(args, "limit", 0)),
				NextToken:       optionalString(getStringArg(args, "next_token")),
			}
			if inc, ok := getBoolArg(args, "include_deleted"); ok {
				in.IncludeDeleted = &inc
			}
			return wrapTyped(c.ListContextArtifactDeployments(ctx, in))
		},
	)
}

func registerCloudReconTools(s *server.MCPServer, c *api.Client) {
	s.AddTool(
		readOnlyTool("nullify_get_cloud_exposures",
			mcp.WithDescription("Get network exposures (public endpoints, load balancers, open ports) for a connected cloud account."),
			mcp.WithString("account_id", mcp.Required(), mcp.Description("Cloud account ID")),
		),
		func(ctx context.Context, req mcp.CallToolRequest) (*mcp.CallToolResult, error) {
			accountID := strings.TrimSpace(getStringArg(req.GetArguments(), "account_id"))
			if accountID == "" {
				return toolError(errors.New("account_id is required")), nil
			}
			return wrapTyped(c.ListContextCloudReconAccountsAccountIdNetworkExposures(ctx, api.ListContextCloudReconAccountsAccountIdNetworkExposuresInput{
				AccountID: accountID,
			}))
		},
	)

	s.AddTool(
		readOnlyTool("nullify_get_cloud_iam_posture",
			mcp.WithDescription("Get cloud IAM posture (privileged roles, over-permissive policies, trust risks) for a connected cloud account."),
			mcp.WithString("account_id", mcp.Required(), mcp.Description("Cloud account ID")),
		),
		func(ctx context.Context, req mcp.CallToolRequest) (*mcp.CallToolResult, error) {
			accountID := strings.TrimSpace(getStringArg(req.GetArguments(), "account_id"))
			if accountID == "" {
				return toolError(errors.New("account_id is required")), nil
			}
			return wrapTyped(c.ListContextCloudReconAccountsAccountIdIamPosture(ctx, api.ListContextCloudReconAccountsAccountIdIamPostureInput{
				AccountID: accountID,
			}))
		},
	)
}
