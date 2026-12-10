package mcp

import (
	"net/url"
	"testing"

	"github.com/mark3labs/mcp-go/server"
	"github.com/stretchr/testify/require"
)

func TestListToolsReadLaterPages(t *testing.T) {
	tests := []struct {
		name     string
		register func(*server.MCPServer, *fakeTransport)
		tool     string
		path     string
		args     map[string]any
		query    url.Values
	}{
		{
			name:     "teams first page",
			register: func(s *server.MCPServer, ft *fakeTransport) { registerAdminTools(s, testClient(ft), Defaults{}) },
			tool:     "list_teams",
			path:     "/admin/teams",
			args:     map[string]any{"limit": 10},
			query:    url.Values{"limit": {"10"}},
		},
		{
			name:     "teams next page",
			register: func(s *server.MCPServer, ft *fakeTransport) { registerAdminTools(s, testClient(ft), Defaults{}) },
			tool:     "list_teams",
			path:     "/admin/teams",
			args:     map[string]any{"limit": 10, "next_token": "t1"},
			query:    url.Values{"limit": {"10"}, "nextToken": {"t1"}},
		},
		{
			name:     "applications first page",
			register: func(s *server.MCPServer, ft *fakeTransport) { registerContextTools(s, testClient(ft)) },
			tool:     "list_applications",
			path:     "/context/applications",
			args:     map[string]any{"limit": 10},
			query:    url.Values{"limit": {"10"}},
		},
		{
			name:     "applications after an offset",
			register: func(s *server.MCPServer, ft *fakeTransport) { registerContextTools(s, testClient(ft)) },
			tool:     "list_applications",
			path:     "/context/applications",
			args:     map[string]any{"limit": 10, "offset": 10},
			query:    url.Values{"limit": {"10"}, "offset": {"10"}},
		},
		{
			name:     "campaigns first page",
			register: func(s *server.MCPServer, ft *fakeTransport) { registerManagerTools(s, testClient(ft)) },
			tool:     "list_campaigns",
			path:     "/manager/campaigns",
			args:     map[string]any{"limit": 10},
			query:    url.Values{"pageSize": {"10"}},
		},
		{
			name:     "campaigns second page",
			register: func(s *server.MCPServer, ft *fakeTransport) { registerManagerTools(s, testClient(ft)) },
			tool:     "list_campaigns",
			path:     "/manager/campaigns",
			args:     map[string]any{"limit": 10, "page": 2},
			query:    url.Values{"pageSize": {"10"}, "page": {"2"}},
		},
		{
			name:     "action items first page",
			register: func(s *server.MCPServer, ft *fakeTransport) { registerManagerTools(s, testClient(ft)) },
			tool:     "list_action_items",
			path:     "/manager/action-items",
			args:     map[string]any{"limit": 10},
			query:    url.Values{"pageSize": {"10"}},
		},
		{
			name:     "action items second page",
			register: func(s *server.MCPServer, ft *fakeTransport) { registerManagerTools(s, testClient(ft)) },
			tool:     "list_action_items",
			path:     "/manager/action-items",
			args:     map[string]any{"limit": 10, "page": 2},
			query:    url.Values{"pageSize": {"10"}, "page": {"2"}},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			ft := &fakeTransport{}
			s := server.NewMCPServer("test", "1", server.WithToolCapabilities(true))
			tt.register(s, ft)

			result := callFindingTool(t, s, tt.tool, tt.args)

			require.False(t, result.IsError, result.Content)
			require.Len(t, ft.requests, 1)
			require.Equal(t, tt.path, ft.requests[0].path)
			require.Equal(t, tt.query, ft.queries[0])
		})
	}
}
