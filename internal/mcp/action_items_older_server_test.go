package mcp

import (
	"testing"

	"github.com/mark3labs/mcp-go/mcp"
	"github.com/mark3labs/mcp-go/server"
	"github.com/stretchr/testify/require"
)

func TestListActionItemsReadsOlderServer(t *testing.T) {
	ft := &fakeTransport{respond: func(capturedReq) (int, string) {
		return 200, `{"actionItems":[{"id":"A1","title":"Who owns it?"},{"id":"A2","title":"Run it?","viewerCan":{"drive":true,"answer":true,"cancel":true}}],"numItems":2}`
	}}
	s := server.NewMCPServer("test", "1", server.WithToolCapabilities(true))
	registerManagerTools(s, testClient(ft))

	result := callFindingTool(t, s, "list_action_items", nil)

	require.False(t, result.IsError, result.Content)
	require.Len(t, result.Content, 1)
	text, ok := result.Content[0].(mcp.TextContent)
	require.True(t, ok)
	require.Contains(t, text.Text, "Who owns it?")
	require.Contains(t, text.Text, "Run it?")
	require.NotContains(t, text.Text, "viewerCan")
}
