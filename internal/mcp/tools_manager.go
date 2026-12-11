package mcp

import (
	"context"

	"github.com/nullify-platform/cli/internal/api"

	"github.com/mark3labs/mcp-go/mcp"
	"github.com/mark3labs/mcp-go/server"
)

func registerManagerTools(s *server.MCPServer, c *api.Client) {
	s.AddTool(
		readOnlyTool("list_campaigns",
			mcp.WithDescription("List remediation campaigns — coordinated efforts to fix groups of related findings. Pass page to read the pages after the first."),
			mcp.WithNumber("limit", mcp.Description("Max results per page")),
			mcp.WithNumber("page", mcp.Description("Page number, starting at 1")),
		),
		func(ctx context.Context, req mcp.CallToolRequest) (*mcp.CallToolResult, error) {
			args := req.GetArguments()
			in := api.ListManagerCampaignsInput{
				PageSize: optionalPositive(getIntArg(args, "limit", 0)),
				Page:     optionalPositive(getIntArg(args, "page", 0)),
			}
			return wrapTyped(c.ListManagerCampaigns(ctx, in))
		},
	)

	s.AddTool(
		readOnlyTool("get_campaign",
			mcp.WithDescription("Get a remediation campaign by ID, including progress and assigned findings."),
			mcp.WithString("campaign_id", mcp.Required(), mcp.Description("The campaign ID")),
		),
		func(ctx context.Context, req mcp.CallToolRequest) (*mcp.CallToolResult, error) {
			return wrapTyped(c.GetManagerCampaignsCampaignId(ctx, api.GetManagerCampaignsCampaignIdInput{
				CampaignID: getStringArg(req.GetArguments(), "campaign_id"),
			}))
		},
	)

	s.AddTool(
		readOnlyTool("list_action_items",
			mcp.WithDescription("List action items: decisions and questions that need a person, ordered by priority. Pass page to read the pages after the first."),
			mcp.WithNumber("limit", mcp.Description("Max results per page")),
			mcp.WithNumber("page", mcp.Description("Page number, starting at 1")),
		),
		func(ctx context.Context, req mcp.CallToolRequest) (*mcp.CallToolResult, error) {
			args := req.GetArguments()
			in := api.ListManagerActionItemsInput{
				PageSize: optionalPositive(getIntArg(args, "limit", 0)),
				Page:     optionalPositive(getIntArg(args, "page", 0)),
			}
			return wrapTyped(c.ListManagerActionItems(ctx, in))
		},
	)
}
