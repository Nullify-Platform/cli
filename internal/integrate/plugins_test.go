package integrate

import (
	"os"
	"testing"

	"github.com/stretchr/testify/require"
)

// TestPluginsUseLocalMCP checks that the Claude Code and Codex plugins start the local MCP server, which serves
// Nullify Cloud and self-hosted installations, in the form that each client reads.
func TestPluginsUseLocalMCP(t *testing.T) {
	tests := []struct {
		name string
		path string
		want string
	}{
		{
			name: "claude code",
			path: "../../integrations/claude-code/.mcp.json",
			want: `{"mcpServers": {"nullify": {"command": "nullify", "args": ["mcp", "serve"]}}}`,
		},
		{
			name: "codex",
			path: "../../integrations/codex/mcp.json",
			want: `{
				"$schema": "https://agent-plugins.org/schemas/1.0.0/mcp.schema.json",
				"mcpServers": {"nullify": {"type": "stdio", "command": "nullify", "args": ["mcp", "serve"]}}
			}`,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := os.ReadFile(tt.path)

			require.ErrorIs(t, err, nil)
			require.JSONEq(t, tt.want, string(got))
		})
	}
}
