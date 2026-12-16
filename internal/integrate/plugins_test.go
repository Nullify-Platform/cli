package integrate

import (
	"encoding/json"
	"net/url"
	"os"
	"path/filepath"
	"testing"
)

// TestPluginsUseHostedMCP checks that the Claude Code and Codex plugins declare the hosted MCP server in the form
// that each client reads, so that installing a plugin needs no local binary for MCP.
func TestPluginsUseHostedMCP(t *testing.T) {
	tests := []struct {
		name     string
		path     string
		wantType string
	}{
		{name: "claude code", path: "../../integrations/claude-code/.mcp.json", wantType: "http"},
		{name: "codex", path: "../../integrations/codex/mcp.json", wantType: "streamable-http"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			data, err := os.ReadFile(filepath.FromSlash(tt.path))
			if err != nil {
				t.Fatal(err)
			}
			var config struct {
				MCPServers map[string]map[string]any `json:"mcpServers"`
			}
			if err := json.Unmarshal(data, &config); err != nil {
				t.Fatalf("parse %s: %v", tt.path, err)
			}

			server, ok := config.MCPServers["nullify"]
			if !ok {
				t.Fatalf("%s has no nullify server", tt.path)
			}
			if _, local := server["command"]; local {
				t.Errorf("%s starts a local command %v, want the hosted server", tt.path, server["command"])
			}
			if server["type"] != tt.wantType {
				t.Errorf("type = %v, want %q", server["type"], tt.wantType)
			}

			raw, _ := server["url"].(string)
			u, err := url.Parse(raw)
			if err != nil || u.Scheme != "https" || u.Host != "mcp.nullify.ai" || u.Path != "/mcp" {
				t.Errorf("url = %q, want the hosted server https://mcp.nullify.ai/mcp", raw)
			}
		})
	}
}
