package integrate

import (
	"encoding/json"
	"os"
	"path"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

// tomlLines returns the lines of a TOML text without comments, blank lines and indentation.
func tomlLines(text string) []string {
	var lines []string
	for _, l := range strings.Split(text, "\n") {
		l = strings.TrimSpace(l)
		if l != "" && !strings.HasPrefix(l, "#") {
			lines = append(lines, l)
		}
	}
	return lines
}

func managedFile(t *testing.T, m ManagedPlan, target, name string) ManagedFile {
	t.Helper()
	for _, f := range m.Files {
		if f.Target == target && f.Name == name {
			return f
		}
	}
	t.Fatalf("no %s %s in %v", target, name, m.Files)
	return ManagedFile{}
}

// TestManagedMatchesKit compares each payload with the file of the device management kit, with the CLI path put in.
func TestManagedMatchesKit(t *testing.T) {
	tests := []struct {
		name     string
		os       string
		cli      string
		restrict bool
		target   string
		file     string
		golden   string
	}{
		{name: "claude code settings on macos", os: OSMacOS, cli: "/opt/nullify/bin/nullify", target: "claude-code", file: "managed-settings.d/50-nullify.json", golden: "claude-code-50-nullify.json"},
		{name: "claude code settings on linux", os: OSLinux, cli: "/opt/nullify/bin/nullify", target: "claude-code", file: "managed-settings.d/50-nullify.json", golden: "claude-code-50-nullify.json"},
		{name: "claude code settings with another path", os: OSLinux, cli: "/usr/local/nullify/bin/nullify", target: "claude-code", file: "managed-settings.d/50-nullify.json", golden: "claude-code-50-nullify.json"},
		{name: "claude code settings on windows", os: OSWindows, cli: `C:\Program Files\Nullify\bin\nullify.exe`, target: "claude-code", file: "managed-settings.d/50-nullify.json", golden: "windows/claude-code-50-nullify.json"},
		{name: "claude code mcp on macos", os: OSMacOS, cli: "/opt/nullify/bin/nullify", target: "claude-code", file: "managed-mcp.json", golden: "claude-code-managed-mcp.json"},
		{name: "claude code mcp on windows", os: OSWindows, cli: `C:\Program Files\Nullify\bin\nullify.exe`, target: "claude-code", file: "managed-mcp.json", golden: "windows/claude-code-managed-mcp.json"},
		{name: "codex requirements on macos", os: OSMacOS, cli: "/opt/nullify/bin/nullify", target: "codex", file: "requirements.toml", golden: "codex-requirements.toml"},
		{name: "codex requirements with another path", os: OSMacOS, cli: "/usr/local/nullify/bin/nullify", target: "codex", file: "requirements.toml", golden: "codex-requirements.toml"},
		{name: "codex requirements with the mcp allowlist", os: OSLinux, cli: "/opt/nullify/bin/nullify", restrict: true, target: "codex", file: "requirements.toml", golden: "codex-requirements-restrict-mcp.toml"},
		{name: "codex requirements on windows", os: OSWindows, cli: `C:\Program Files\Nullify\bin\nullify.exe`, target: "codex", file: "requirements.toml", golden: "windows/codex-requirements.toml"},
		{name: "codex managed config", os: OSLinux, cli: "/opt/nullify/bin/nullify", target: "codex", file: "managed_config.toml", golden: "codex-managed_config.toml"},
		{name: "cursor hooks on macos", os: OSMacOS, cli: "/opt/nullify/bin/nullify", target: "cursor", file: "hooks.json", golden: "cursor-hooks.json"},
		{name: "cursor hooks on windows", os: OSWindows, cli: `C:\Program Files\Nullify\bin\nullify.exe`, target: "cursor", file: "hooks.json", golden: "windows/cursor-hooks.json"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			golden, err := os.ReadFile(filepath.Join("testdata", "managed", tt.golden))
			require.ErrorIs(t, err, nil)
			def := DefaultCLIPath(tt.os)
			want := strings.NewReplacer(def, tt.cli, path.Dir(def)+`"`, path.Dir(tt.cli)+`"`).Replace(string(golden))

			m, err := Managed(ManagedOptions{Target: "all", OS: tt.os, CLIPath: tt.cli, RestrictMCP: tt.restrict})
			require.ErrorIs(t, err, nil)
			got := managedFile(t, m, tt.target, tt.file)

			if strings.HasSuffix(tt.golden, ".toml") {
				require.Equal(t, tomlLines(want), tomlLines(got.Content))
				return
			}
			var w, g any
			require.ErrorIs(t, json.Unmarshal([]byte(want), &w), nil)
			require.ErrorIs(t, json.Unmarshal([]byte(got.Content), &g), nil)
			require.Equal(t, w, g)
		})
	}
}

func TestManaged(t *testing.T) {
	tests := []struct {
		name      string
		opts      ManagedOptions
		wantErr   error
		wantFiles []string
		want      []string
		never     []string
	}{
		{
			name:      "claude code with the local server",
			opts:      ManagedOptions{Target: "claude-code", OS: OSMacOS},
			wantFiles: []string{"claude-code managed-settings.d/50-nullify.json", "claude-code managed-mcp.json"},
			want:      []string{"CLI path: /opt/nullify/bin/nullify, the standard install path on macos", "com.anthropic.claudecode", "exclusive control", "2.1.295"},
			never:     []string{"allowedMcpServers", "managedMcpServers", `"nullify packages`},
		},
		{
			name:      "claude code with the hosted server provides it and keeps the local one as the fallback",
			opts:      ManagedOptions{Target: "claude-code", OS: OSLinux, MCPURL: "https://api.nullify.ai/mcp"},
			wantFiles: []string{"claude-code managed-settings.d/50-nullify.json"},
			want:      []string{`"managedMcpServers": {`, `"url": "https://api.nullify.ai/mcp"`, "2.1.259", "Fallback", `"command": "/opt/nullify/bin/nullify"`},
			never:     []string{"allowedMcpServers"},
		},
		{
			name:      "claude code with the mcp allowlist warns",
			opts:      ManagedOptions{Target: "claude-code", OS: OSLinux, RestrictMCP: true},
			wantFiles: []string{"claude-code managed-settings.d/50-nullify.json", "claude-code managed-mcp.json"},
			want:      []string{`"serverCommand": [`, "Warning: allowedMcpServers blocks every MCP server"},
		},
		{
			name:      "claude code with the hosted server and the allowlist lists its url",
			opts:      ManagedOptions{Target: "claude-code", OS: OSLinux, RestrictMCP: true, MCPURL: "https://api.nullify.ai/mcp"},
			wantFiles: []string{"claude-code managed-settings.d/50-nullify.json"},
			want:      []string{`"serverUrl": "https://api.nullify.ai/mcp"`},
			never:     []string{"serverCommand"},
		},
		{
			name:      "codex with the hosted server",
			opts:      ManagedOptions{Target: "codex", OS: OSMacOS, RestrictMCP: true, MCPURL: "https://api.nullify.ai/mcp"},
			wantFiles: []string{"codex requirements.toml", "codex managed_config.toml"},
			want:      []string{"identity = { url = \"https://api.nullify.ai/mcp\" }", "url = \"https://api.nullify.ai/mcp\"", "codex mcp login nullify", "requirements_toml_base64", "config_toml_base64", "turns off every MCP server"},
		},
		{
			name:      "codex on windows says the hook form is untested",
			opts:      ManagedOptions{Target: "codex", OS: OSWindows},
			wantFiles: []string{"codex requirements.toml", "codex managed_config.toml"},
			want:      []string{"Test it on one machine first", "command_windows", `%ProgramData%\OpenAI\Codex\requirements.toml`, "the user can change it"},
			never:     []string{"[mcp_servers.nullify.identity]"},
		},
		{
			name:      "cursor allows only the read-only tools of the default set",
			opts:      ManagedOptions{Target: "cursor", OS: OSLinux},
			wantFiles: []string{"cursor hooks.json", "cursor permissions.json"},
			want:      []string{`"nullify:get_findings_for_repo"`, `"nullify:nullify_search_findings"`, `"nullify:list_organizations"`, "replaces the allowlist"},
			never:     []string{"nullify:*", "nullify:nullify_fix_finding", "nullify:nullify_allowlist_finding", "nullify:nullify_start_cloud_scan", "nullify:get_metrics_overview"},
		},
		{
			name:      "copilot policy checks tools and warns that a missing cli blocks them",
			opts:      ManagedOptions{Target: "copilot", OS: OSLinux},
			wantFiles: []string{"copilot policy.d/nullify.json"},
			want:      []string{"/etc/github-copilot/policy.d/nullify.json", `"bash": "/opt/nullify/bin/nullify packages check --hook copilot"`, "Install the CLI before you deploy", "root must own the file"},
			never:     []string{"powershell"},
		},
		{
			name:      "gemini on windows with the hosted server",
			opts:      ManagedOptions{Target: "gemini", OS: OSWindows, MCPURL: "https://api.nullify.ai/mcp"},
			wantFiles: []string{"gemini settings.json"},
			want:      []string{`C:\ProgramData\gemini-cli\settings.json`, `"httpUrl": "https://api.nullify.ai/mcp"`, `& 'C:\\Program Files\\Nullify\\bin\\nullify.exe' hooks stop --hook gemini`},
		},
		{
			name:      "vscode on macos names the payload type",
			opts:      ManagedOptions{Target: "vscode", OS: OSMacOS},
			wantFiles: []string{"vscode policy AllowedExtensions (setting extensions.allowed)"},
			want:      []string{"com.microsoft.VSCode", `{"nullify.nullify-vscode": true}`, "Merge this entry"},
		},
		{
			name: "all prints every target", opts: ManagedOptions{Target: "all", OS: OSWindows, CLIPath: `D:\Tools\nullify.exe`},
			wantFiles: []string{
				"claude-code managed-settings.d/50-nullify.json", "claude-code managed-mcp.json", "codex requirements.toml", "codex managed_config.toml",
				"cursor hooks.json", "cursor permissions.json", "copilot policy.d/nullify.json", "gemini settings.json", "vscode policy AllowedExtensions (setting extensions.allowed)",
			},
			want: []string{`CLI path: D:\Tools\nullify.exe, from --cli-path`, `windows_managed_dir = 'D:\Tools'`, `& 'D:\\Tools\\nullify.exe' secrets scan-file --hook cursor`},
		},
		{name: "a relative cli path is refused", opts: ManagedOptions{Target: "codex", OS: OSLinux, CLIPath: "bin/nullify"}, wantErr: ErrRelativeCLIPath},
		{name: "a unix path is refused for windows", opts: ManagedOptions{Target: "codex", OS: OSWindows, CLIPath: "/opt/nullify/bin/nullify"}, wantErr: ErrRelativeCLIPath},
		{name: "an http mcp url is refused", opts: ManagedOptions{Target: "codex", OS: OSLinux, MCPURL: "http://api.nullify.ai/mcp"}, wantErr: ErrBadMCPURL},
		{name: "an unknown os", opts: ManagedOptions{Target: "codex", OS: "darwin"}, wantErr: ErrUnknownOS},
		{name: "an unknown target", opts: ManagedOptions{Target: "jetbrains", OS: OSLinux}, wantErr: ErrUnknownTarget},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			m, err := Managed(tt.opts)

			require.ErrorIs(t, err, tt.wantErr)
			var files []string
			for _, f := range m.Files {
				files = append(files, f.Target+" "+f.Name)
			}
			require.Equal(t, tt.wantFiles, files)
			text := m.Render()
			for _, want := range tt.want {
				require.Contains(t, text, want)
			}
			for _, never := range tt.never {
				require.NotContains(t, text, never)
			}
		})
	}
}

func TestHookCommandsFor(t *testing.T) {
	tests := []struct {
		name string
		os   string
		cli  string
		want HookCommands
	}{
		{
			name: "a plain unix path",
			os:   OSLinux, cli: "/opt/nullify/bin/nullify",
			want: HookCommands{Claude: "/opt/nullify/bin/nullify secrets scan-file --hook x", Codex: "/opt/nullify/bin/nullify secrets scan-file --hook x", Cursor: "/opt/nullify/bin/nullify secrets scan-file --hook x"},
		},
		{
			name: "a unix path with a space and a quote",
			os:   OSMacOS, cli: "/Applications/Nullify Tools/it's/nullify",
			want: HookCommands{
				Claude: `'/Applications/Nullify Tools/it'\''s/nullify' secrets scan-file --hook x`,
				Codex:  `'/Applications/Nullify Tools/it'\''s/nullify' secrets scan-file --hook x`,
				Cursor: `'/Applications/Nullify Tools/it'\''s/nullify' secrets scan-file --hook x`,
			},
		},
		{
			name: "the windows default path",
			os:   OSWindows, cli: `C:\Program Files\Nullify\bin\nullify.exe`,
			want: HookCommands{
				Claude:     `C:\Program Files\Nullify\bin\nullify.exe`,
				ClaudeArgs: []string{"secrets", "scan-file", "--hook", "x"},
				Codex:      `"C:\Program Files\Nullify\bin\nullify.exe" secrets scan-file --hook x`,
				Cursor:     `& 'C:\Program Files\Nullify\bin\nullify.exe' secrets scan-file --hook x`,
			},
		},
		{
			name: "a windows path with a quote",
			os:   OSWindows, cli: `C:\Users\O'Neil\nullify.exe`,
			want: HookCommands{
				Claude:     `C:\Users\O'Neil\nullify.exe`,
				ClaudeArgs: []string{"secrets", "scan-file", "--hook", "x"},
				Codex:      `"C:\Users\O'Neil\nullify.exe" secrets scan-file --hook x`,
				Cursor:     `& 'C:\Users\O''Neil\nullify.exe' secrets scan-file --hook x`,
			},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			require.Equal(t, tt.want, HookCommandsFor(tt.os, tt.cli, "secrets", "scan-file", "--hook", "x"))
		})
	}
}
