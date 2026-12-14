package mcp

import (
	"testing"

	"github.com/mark3labs/mcp-go/mcp"
	"github.com/mark3labs/mcp-go/server"
	"github.com/stretchr/testify/require"
)

func TestDiscoveryTools(t *testing.T) {
	for _, tt := range []struct {
		name                     string
		args                     map[string]any
		method, path, body, want string
	}{
		{"nullify_search_context", map[string]any{"source": "documents", "query": "checkout"}, "POST", "/context/vault/search", `{"results":[{"fileName":"Runbook","startPage":7,"text":"deploy"}]}`, "Page 7"},
		{"nullify_search_context", map[string]any{"source": "assets", "query": "checkout"}, "GET", "/context/asset-graph/retrieve", `{"results":[{"nodeId":"a","nodeKind":"repository","name":"checkout"}]}`, "checkout"},
		{"nullify_search_context", map[string]any{"source": "memories", "query": "checkout"}, "POST", "/context/memories/search", `{"results":[{"memory":{"id":"m","content":"Billing team"}}]}`, "Billing team"},
		{"nullify_search_tickets", map[string]any{"query": "checkout"}, "GET", "/admin/ticketing/tickets", `{"tickets":[{"ticketIdentifier":"ENG-42","assigneeEmail":"hidden"}]}`, "ENG-42"},
		{"nullify_list_slack_channels", map[string]any{"cursor": "after"}, "GET", "/admin/integrations/slack/channels", `{"connected":true,"channels":[{"name":"team","description":"hidden"}]}`, "team"},
		{"nullify_list_linear_teams", nil, "GET", "/admin/integrations/linear/teams", `{"teams":[{"name":"payments","key":"PAY"}],"version":"hidden"}`, "payments"},
		{"nullify_list_integrations", nil, "GET", "/admin/integrations/catalog", `{"connectors":[{"displayName":"Linear","externalId":"hidden"}]}`, "Linear"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			ft := &fakeTransport{respond: func(capturedReq) (int, string) { return 200, tt.body }}
			s := server.NewMCPServer("test", "1", server.WithToolCapabilities(true))
			registerTools(s, testClient(ft), ToolSetAdmin, Defaults{})
			r := callFindingTool(t, s, tt.name, tt.args)
			require.False(t, r.IsError, r.Content)
			require.Len(t, ft.requests, 1)
			req := ft.requests[0]
			require.Equal(t, tt.method, req.method)
			require.Equal(t, tt.path, req.path)
			text := r.Content[0].(mcp.TextContent).Text
			require.Contains(t, text, tt.want)
			require.NotContains(t, text, "hidden")
			switch {
			case tt.args["cursor"] != nil:
				require.Equal(t, "after", ft.queries[0].Get("cursor"))
			case tt.method == "POST":
				require.Contains(t, string(req.body), `"query":"checkout"`)
			case tt.args["query"] != nil:
				require.Equal(t, "checkout", ft.queries[0].Get("q"))
			}
		})
	}
}

func TestDiscoveryRejectsBadQueryAndHidesUpstreamError(t *testing.T) {
	ft := &fakeTransport{respond: func(capturedReq) (int, string) { return 403, `{"error":"hidden"}` }}
	s := server.NewMCPServer("test", "1", server.WithToolCapabilities(true))
	registerTools(s, testClient(ft), ToolSetAdmin, Defaults{})
	for _, args := range []map[string]any{
		{"source": "all", "query": "test"},
		{"source": "tickets", "query": "test"},
		{"source": "assets", "query": "https://example.org/?sig=test"},
	} {
		r := callFindingTool(t, s, "nullify_search_context", args)
		require.True(t, r.IsError)
	}
	require.Empty(t, ft.requests)
	r := callFindingTool(t, s, "nullify_list_linear_teams", nil)
	require.True(t, r.IsError)
	text := r.Content[0].(mcp.TextContent).Text
	require.Contains(t, text, "403")
	require.NotContains(t, text, "hidden")
}

func TestRepositoryInsights(t *testing.T) {
	ft := &fakeTransport{respond: func(req capturedReq) (int, string) {
		require.Equal(t, "GET", req.method)
		switch req.path {
		case "/admin/repositories":
			return 200, `{"repositories":[{"owner":"demo","repository":"api","repositoryId":"17","isEnrolled":true}]}`
		case "/context/repositories/17":
			return 200, `{"repository":{"description":"Demo API","cloudAccounts":[{"accountId":"demo-prod","narrative":"private"}],"cacheKey":"private"}}`
		case "/context/cloud-recon/accounts/demo-prod/overview":
			return 200, `{"overview":{"accountId":"demo-prod","exposure":{"publicDataStoreCount":0},"topHotspots":[{"title":"private"}]}}`
		}
		return 403, `{"message":"private"}`
	}}
	s := server.NewMCPServer("test", "1", server.WithToolCapabilities(true))
	registerTools(s, testClient(ft), ToolSetDefault, Defaults{Repository: "demo/api"})
	for _, bad := range []any{"*", "", 1} {
		res := callFindingTool(t, s, "nullify_repository_context", map[string]any{"repository": bad})
		require.True(t, res.IsError)
	}
	require.Empty(t, ft.requests)
	res := callFindingTool(t, s, "nullify_repository_context", nil)
	require.False(t, res.IsError, res.Content)
	require.Len(t, ft.requests, 2)
	require.Equal(t, "api", ft.queries[0].Get("search"))
	require.Equal(t, "true", ft.queries[1].Get("preferUrl"))
	text := res.Content[0].(mcp.TextContent).Text
	require.Contains(t, text, "demo-prod")
	require.NotContains(t, text, "private")

	res = callFindingTool(t, s, "nullify_cloud_network", map[string]any{"account_id": "demo-prod"})
	require.False(t, res.IsError, res.Content)
	text = res.Content[0].(mcp.TextContent).Text
	require.Contains(t, text, `"count":0`)
	require.Contains(t, text, `"count":null`)
	require.NotContains(t, text, "private")
	res = callFindingTool(t, s, "nullify_cloud_network", map[string]any{"account_id": "other"})
	require.True(t, res.IsError)
	require.NotContains(t, res.Content[0].(mcp.TextContent).Text, "private")
	require.Len(t, ft.requests, 4)
}
