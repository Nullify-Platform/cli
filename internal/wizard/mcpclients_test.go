package wizard

import (
	"bytes"
	"os"
	"os/exec"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestConfigureMCPClientsAsksFirst(t *testing.T) {
	claudeProject := `{"mcpServers":{"nullify":{"command":"nullify","args":["mcp","serve"]}}}`
	tests := []struct {
		name        string
		projectDirs []string
		homeDirs    []string
		onPath      bool
		answer      bool
		mcpURL      string
		wantFiles   map[string]string
		wantOut     []string
		wantAsked   int
	}{
		{
			name:      "claude code on the path gets the project file after a yes",
			onPath:    true,
			answer:    true,
			wantFiles: map[string]string{".mcp.json": claudeProject},
			wantOut:   []string{"Warning: the hosted server did not answer", "Configured MCP for Claude Code", "claude mcp add --scope user nullify -- nullify mcp serve"},
			wantAsked: 1,
		},
		{
			name:      "claude code with a no changes nothing",
			onPath:    true,
			answer:    false,
			wantFiles: map[string]string{},
			wantOut:   []string{"Did not change", "No MCP config was changed."},
			wantAsked: 1,
		},
		{
			name:      "claude code found by its home directory",
			homeDirs:  []string{".claude"},
			answer:    true,
			wantFiles: map[string]string{".mcp.json": claudeProject},
			wantOut:   []string{"Configured MCP for Claude Code"},
			wantAsked: 1,
		},
		{
			name:        "vs code gets servers with the stdio type",
			projectDirs: []string{".vscode"},
			answer:      true,
			wantFiles:   map[string]string{".vscode/mcp.json": `{"servers":{"nullify":{"type":"stdio","command":"nullify","args":["mcp","serve"]}}}`},
			wantOut:     []string{"Configured MCP for VS Code"},
			wantAsked:   1,
		},
		{
			name:        "cursor gets mcp servers",
			projectDirs: []string{".cursor"},
			answer:      true,
			wantFiles:   map[string]string{".cursor/mcp.json": `{"mcpServers":{"nullify":{"command":"nullify","args":["mcp","serve"]}}}`},
			wantOut:     []string{"Configured MCP for Cursor"},
			wantAsked:   1,
		},
		{
			name:      "claude code gets the hosted server when it answered the probe",
			onPath:    true,
			answer:    true,
			mcpURL:    "https://api.nullify.ai/mcp",
			wantFiles: map[string]string{".mcp.json": `{"mcpServers":{"nullify":{"type":"http","url":"https://api.nullify.ai/mcp"}}}`},
			wantOut:   []string{"hosted server at https://api.nullify.ai/mcp", "claude mcp add --transport http --scope user nullify https://api.nullify.ai/mcp"},
			wantAsked: 1,
		},
		{
			name:        "vs code gets the hosted server over http",
			projectDirs: []string{".vscode"},
			answer:      true,
			mcpURL:      "https://api.nullify.ai/mcp",
			wantFiles:   map[string]string{".vscode/mcp.json": `{"servers":{"nullify":{"type":"http","url":"https://api.nullify.ai/mcp"}}}`},
			wantOut:     []string{"Configured MCP for VS Code"},
			wantAsked:   1,
		},
		{
			name:        "cursor gets the hosted server url",
			projectDirs: []string{".cursor"},
			answer:      true,
			mcpURL:      "https://api.nullify.ai/mcp",
			wantFiles:   map[string]string{".cursor/mcp.json": `{"mcpServers":{"nullify":{"url":"https://api.nullify.ai/mcp"}}}`},
			wantOut:     []string{"Configured MCP for Cursor"},
			wantAsked:   1,
		},
		{
			name:      "no client detected",
			wantFiles: map[string]string{},
			wantOut:   []string{"No AI tools detected"},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			project, home := t.TempDir(), t.TempDir()
			for _, dir := range tt.projectDirs {
				require.NoError(t, os.MkdirAll(filepath.Join(project, dir), 0o700))
			}
			for _, dir := range tt.homeDirs {
				require.NoError(t, os.MkdirAll(filepath.Join(home, dir), 0o700))
			}
			asked := 0
			env := mcpEnv{
				projectRoot: project,
				home:        home,
				lookPath: func(file string) (string, error) {
					return map[bool]string{true: "/usr/local/bin/claude"}[tt.onPath && file == "claude"],
						map[bool]error{false: exec.ErrNotFound}[tt.onPath && file == "claude"]
				},
				confirm: func(string) bool {
					asked++
					return tt.answer
				},
				mcpURL:  tt.mcpURL,
				mcpNote: "the hosted server did not answer",
			}
			var out bytes.Buffer

			configureMCPClients(&out, env)

			files := map[string]string{}
			for _, name := range []string{".mcp.json", ".vscode/mcp.json", ".cursor/mcp.json"} {
				data, err := os.ReadFile(filepath.Join(project, name))
				files[name] = string(data)
				delete(files, map[bool]string{true: name}[err != nil])
			}
			require.Equal(t, tt.wantAsked, asked)
			require.Equal(t, len(tt.wantFiles), len(files))
			for name, want := range tt.wantFiles {
				require.JSONEq(t, want, files[name])
			}
			for _, want := range tt.wantOut {
				require.Contains(t, out.String(), want)
			}
			require.NoFileExists(t, filepath.Join(home, ".claude.json"))
		})
	}
}
