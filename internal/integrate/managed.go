package integrate

import (
	"fmt"
	"strings"
)

// ManagedTargets are the targets that have managed payloads, in the order that 'all' prints them.
var ManagedTargets = []string{"claude-code", "codex", "cursor", "vscode"}

// managedPayloads are the payloads of docs/managed-settings.md section 5, with their paths for each platform.
var managedPayloads = map[string]string{
	"claude-code": `Claude Code

managed-settings.json, as a fragment for managed-settings.d/50-nullify.json so that it merges with your own policy.
  macOS:          /Library/Application Support/ClaudeCode/managed-settings.d/50-nullify.json
                  (or the managed preferences domain com.anthropic.claudecode with the same keys)
  Linux and WSL:  /etc/claude-code/managed-settings.d/50-nullify.json
  Windows:        C:\Program Files\ClaudeCode\managed-settings.d\50-nullify.json
Or merge the keys into managed-settings.json in the same folder.

{
  "hooks": {
    "PreToolUse": [
      { "matcher": "Bash", "hooks": [{ "type": "command", "command": "nullify packages check --hook claude-code", "timeout": 30 }] }
    ],
    "PostToolUse": [
      { "matcher": "Edit|Write", "hooks": [{ "type": "command", "command": "nullify secrets scan-file --hook claude-code", "timeout": 30 }] }
    ]
  },
  "allowedMcpServers": [{ "serverName": "nullify" }, { "serverCommand": ["nullify", "mcp", "serve"] }]
}

managed-mcp.json
  macOS:          /Library/Application Support/ClaudeCode/managed-mcp.json
  Linux and WSL:  /etc/claude-code/managed-mcp.json
  Windows:        C:\Program Files\ClaudeCode\managed-mcp.json

Warning: managed-mcp.json takes exclusive control of MCP in Claude Code. Add every other MCP server that your
organisation needs to the same file.

{ "mcpServers": { "nullify": { "type": "stdio", "command": "nullify", "args": ["mcp", "serve"] } } }
`,
	"codex": `Codex

requirements.toml allows the Nullify MCP server. Codex has no key that forces a server on, so the server itself
goes in managed_config.toml below.
  Linux and macOS:  /etc/codex/requirements.toml
  Windows:          %ProgramData%\OpenAI\Codex\requirements.toml
  macOS MDM:        domain com.openai.codex, key requirements_toml_base64 (the file in base64)

[mcp_servers.nullify.identity]
command = { executable = "nullify", args = [ { match = "exact", value = "mcp" }, { match = "exact", value = "serve" } ] }

managed_config.toml
  Linux and macOS:  /etc/codex/managed_config.toml
  Windows:          ~/.codex/managed_config.toml
  macOS MDM:        domain com.openai.codex, key config_toml_base64 (the file in base64)

[mcp_servers.nullify]
command = "nullify"
args = ["mcp", "serve"]
`,
	"cursor": `Cursor

~/.cursor/permissions.json for each user, distributed by MDM. It allows the Nullify MCP tools to run.

{ "mcpAllowlist": ["nullify:*"] }

~/.cursor/mcp.json (global)

{ "mcpServers": { "nullify": { "type": "stdio", "command": "nullify", "args": ["mcp", "serve"] } } }
`,
	"vscode": `VS Code

Policy AllowedExtensions (setting extensions.allowed). A policy value replaces the user's setting, so merge this
entry into your organisation's existing allow list; do not deploy it alone.

{"nullify.nullify-vscode": true}

  Linux:    /etc/vscode/policy.json
            {"AllowedExtensions": {"nullify.nullify-vscode": true}}
  Windows:  registry key Software\Policies\Microsoft\VSCode, value AllowedExtensions (REG_SZ, the JSON above)
  macOS:    configuration profile key AllowedExtensions (string, the JSON above)
`,
}

// Managed returns the managed payloads of target, or of every target for "all", with the path of each payload on
// each platform. It never writes a file.
func Managed(target string) (string, error) {
	targets := []string{target}
	if target == "all" {
		targets = ManagedTargets
	}

	parts := make([]string, 0, len(targets))
	for _, t := range targets {
		payload, ok := managedPayloads[t]
		if !ok {
			return "", fmt.Errorf("%w %q for --managed, valid targets: %s, all", ErrUnknownTarget, t, strings.Join(ManagedTargets, ", "))
		}
		parts = append(parts, payload)
	}
	return "Nullify does not write these files. Deploy them with your device management tool.\n\n" +
		strings.Join(parts, "\n---\n\n"), nil
}
