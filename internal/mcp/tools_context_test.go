package mcp

import (
	"net/http"
	"net/url"
	"testing"

	"github.com/mark3labs/mcp-go/mcp"

	"github.com/mark3labs/mcp-go/server"
	"github.com/stretchr/testify/require"
)

func TestListRepositoriesPages(t *testing.T) {
	tests := []struct {
		name  string
		args  map[string]any
		query url.Values
	}{
		{name: "the first page", args: map[string]any{"limit": 10}, query: url.Values{"limit": {"10"}}},
		{name: "a later page", args: map[string]any{"limit": 10, "next_token": "t1"}, query: url.Values{"limit": {"10"}, "nextToken": {"t1"}}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			ft := &fakeTransport{}
			s := server.NewMCPServer("test", "1", server.WithToolCapabilities(true))
			registerContextTools(s, testClient(ft))

			result := callFindingTool(t, s, "list_repositories", tt.args)

			require.False(t, result.IsError, result.Content)
			require.Len(t, ft.requests, 1)
			require.Equal(t, "/context/repositories", ft.requests[0].path)
			require.Equal(t, tt.query, ft.queries[0])
		})
	}
}

func TestGetSBOMRequestsNewestRevisionURL(t *testing.T) {
	tests := []struct {
		name     string
		response string
		want     string
	}{
		{name: "revision URL", response: `{"urls":[{"commitSha":"abc123","url":"https://documents.example/sbom?signature=synthetic"}]}`, want: `{"urls":[{"commitSha":"abc123","url":"https://documents.example/sbom?signature=synthetic"}]}`},
		{name: "empty results", response: `{"urls":[]}`, want: `{}`},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			ft := &fakeTransport{respond: func(capturedReq) (int, string) { return http.StatusOK, tt.response }}
			client := testClient(ft)
			client.DefaultParams["azureOrganizationId"] = "example-org"
			s := server.NewMCPServer("test", "1", server.WithToolCapabilities(true))
			registerContextTools(s, client)

			result := callFindingTool(t, s, "get_sbom", map[string]any{"repository_id": "repo ?one", "project_id": "project#one"})

			require.False(t, result.IsError, result.Content)
			require.Equal(t, []capturedReq{{method: http.MethodGet, path: "/context/sboms/repository/repo ?one/project/project#one"}}, ft.requests)
			require.Equal(t, []url.Values{{"pageSize": {"1"}, "preferUrl": {"true"}, "azureOrganizationId": {"example-org"}}}, ft.queries)
			require.Len(t, result.Content, 1)
			text, ok := result.Content[0].(mcp.TextContent)
			require.True(t, ok)
			require.JSONEq(t, tt.want, text.Text)
		})
	}
}

func TestGetSBOMPreservesAPIError(t *testing.T) {
	ft := &fakeTransport{respond: func(capturedReq) (int, string) { return http.StatusNotFound, `{"message":"SBOM not found"}` }}
	s := server.NewMCPServer("test", "1", server.WithToolCapabilities(true))
	registerContextTools(s, testClient(ft))

	result := callFindingTool(t, s, "get_sbom", map[string]any{"repository_id": "repo", "project_id": "project"})

	require.True(t, result.IsError)
	require.Len(t, ft.requests, 1)
	require.Equal(t, url.Values{"pageSize": {"1"}, "preferUrl": {"true"}}, ft.queries[0])
	require.Len(t, result.Content, 1)
	text, ok := result.Content[0].(mcp.TextContent)
	require.True(t, ok)
	require.Contains(t, text.Text, "404")
	require.Contains(t, text.Text, "SBOM not found")
}
