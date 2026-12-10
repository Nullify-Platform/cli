package integrate

import (
	"encoding/json"
	"fmt"
	"path/filepath"
	"strings"
)

// Guidance tells a coding agent how to use Nullify. AGENTS.md and the Cursor rule hold it.
const Guidance = `## Nullify security checks

- Before you install or add a package (npm, pnpm, yarn, pip, uv, poetry, conda), run ` + "`nullify packages check -- <install command>`" + `, or ` + "`nullify packages check <ecosystem>:<name>@<version>`" + ` for each new package. Do not install a package that it reports as blocked. If it cannot check a package, tell the user.
- After you create or change a file, run ` + "`nullify secrets scan-file <path>`" + `. If it reports a secret, remove the value from the file and read it from an environment variable or a secret store.
- For the security findings of this repository (open issues, their priority, triage and fixes), use the Nullify MCP tools, such as ` + "`get_findings_for_repo`, `nullify_search_findings` and `nullify_get_finding`" + `.
`

// Plugin is where the Claude Code plugin of this repository is published.
const (
	PluginMarketplaceRepo = "Nullify-Platform/cli"
	PluginMarketplace     = "nullify-cli"
	PluginName            = "nullify"
)

func snippet(v any) string {
	b, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return fmt.Sprint(v)
	}
	return string(b)
}

func (p *planner) claudeCode() error {
	switch p.plan.Scope {
	case ScopeProject:
		if err := p.jsonServer(filepath.Join(p.project, ".mcp.json"), "mcpServers", stdioServer); err != nil {
			return err
		}
	case ScopeUser:
		if err := p.claudeUserServer(); err != nil {
			return err
		}
	}

	scope := p.plan.Scope
	p.plan.Notes = append(p.plan.Notes, "Optional: the Nullify plugin for Claude Code adds the /nullify-review command and hooks that check "+
		"packages before Bash installs them and scan each edited file for secrets. It also brings the Nullify MCP server, so with "+
		"the plugin the entry above is not needed. Claude Code asks before it adds the plugin. To install it, run:\n"+
		"    claude plugin marketplace add "+PluginMarketplaceRepo+"\n"+
		"    claude plugin install "+PluginName+"@"+PluginMarketplace+" --scope "+scope+"\n"+
		"Or, to offer it to everyone who opens this project, add this to .claude/settings.json:\n"+
		indent(snippet(map[string]any{
			"extraKnownMarketplaces": map[string]any{PluginMarketplace: map[string]any{"source": map[string]any{"source": "github", "repo": PluginMarketplaceRepo}}},
			"enabledPlugins":         map[string]any{PluginName + "@" + PluginMarketplace: true},
		})))
	return nil
}

// claudeUserServer plans 'claude mcp add --scope user'. Claude Code keeps user servers in .claude.json in
// CLAUDE_CONFIG_DIR, else in the home directory. The plan reads that file only to see if the server is there.
func (p *planner) claudeUserServer() error {
	if _, err := p.env.LookPath("claude"); err != nil {
		return fmt.Errorf("%w: install Claude Code, or use --scope project to write .mcp.json", ErrClaudeNotFound)
	}

	config := filepath.Join(p.env.Home, ".claude.json")
	if dir := p.env.Getenv("CLAUDE_CONFIG_DIR"); dir != "" {
		config = filepath.Join(dir, ".claude.json")
	}
	data, err := read(config)
	if err != nil {
		return err
	}
	if data != nil {
		var cfg struct {
			MCPServers map[string]json.RawMessage `json:"mcpServers"`
		}
		if err := json.Unmarshal(data, &cfg); err != nil {
			return fmt.Errorf("%w: %s: %w", ErrUnreadableConfig, config, err)
		}
		if have, ok := cfg.MCPServers["nullify"]; ok {
			var server struct {
				Command string   `json:"command"`
				Args    []string `json:"args"`
			}
			if json.Unmarshal(have, &server) == nil && server.Command == mcpCommand[0] && strings.Join(server.Args, " ") == strings.Join(mcpCommand[1:], " ") {
				p.plan.Unchanged = append(p.plan.Unchanged, "the nullify MCP server in "+config)
				return nil
			}
			return fmt.Errorf("%w: %s already has a different nullify MCP server; remove it with 'claude mcp remove nullify --scope user' first", ErrUnreadableConfig, config)
		}
	}

	p.plan.Commands = append(p.plan.Commands, append([]string{"claude", "mcp", "add", "--scope", "user", "nullify", "--"}, mcpCommand...))
	return nil
}

func (p *planner) codex() error {
	home := filepath.Join(p.env.Home, ".codex")
	if dir := p.env.Getenv("CODEX_HOME"); dir != "" {
		home = dir
	}

	config := filepath.Join(home, "config.toml")
	before, err := read(config)
	if err != nil {
		return err
	}
	after, err := setCodexServer(string(before))
	if err != nil {
		return fmt.Errorf("%s: %w", config, err)
	}
	p.file(config, before, []byte(after))

	agents := filepath.Join(p.project, "AGENTS.md")
	if p.plan.Scope == ScopeUser {
		agents = filepath.Join(home, "AGENTS.md")
	}
	if err := p.markedBlock(agents); err != nil {
		return err
	}

	if p.plan.Scope == ScopeProject {
		p.plan.Notes = append(p.plan.Notes, "Codex reads MCP servers from "+config+", so the server is set for every project. The guidance goes to this project's AGENTS.md.")
	}
	return nil
}

func (p *planner) markedBlock(path string) error {
	before, err := read(path)
	if err != nil {
		return err
	}
	p.file(path, before, []byte(setMarkedBlock(string(before), Guidance)))
	return nil
}

// cursorRule is the Cursor project rule that holds Guidance.
const cursorRule = "---\ndescription: Nullify security checks for package installs, secrets and findings\nglobs:\nalwaysApply: true\n---\n\n" + Guidance

func (p *planner) cursor() error {
	if p.plan.Scope == ScopeUser {
		if err := p.jsonServer(filepath.Join(p.env.Home, ".cursor", "mcp.json"), "mcpServers", stdioServer); err != nil {
			return err
		}
		p.plan.Notes = append(p.plan.Notes, "Cursor rules belong to a project. Run 'nullify integrate cursor' in a project to add .cursor/rules/nullify.mdc.")
		return nil
	}

	if err := p.jsonServer(filepath.Join(p.project, ".cursor", "mcp.json"), "mcpServers", stdioServer); err != nil {
		return err
	}
	rule := filepath.Join(p.project, ".cursor", "rules", "nullify.mdc")
	before, err := read(rule)
	if err != nil {
		return err
	}
	p.file(rule, before, []byte(cursorRule))
	return nil
}

// vscodeExtensionNote tells a person how to install the Nullify VS Code extension.
const vscodeExtensionNote = "Install the Nullify extension for inline findings and the IDE connection: run 'code --install-extension nullify.nullify-vscode', or search for nullify.nullify-vscode in the Extensions view."

func (p *planner) vscode() error {
	if p.plan.Scope == ScopeUser {
		return fmt.Errorf("%w: VS Code keeps user MCP servers in its profile. Run 'MCP: Open User Configuration' from the Command Palette and add this under \"servers\":\n%s",
			ErrScopeNotSupported, snippet(map[string]any{"nullify": stdioServer}))
	}
	if err := p.jsonServer(filepath.Join(p.project, ".vscode", "mcp.json"), "servers", stdioServer); err != nil {
		return err
	}
	p.plan.Notes = append(p.plan.Notes, vscodeExtensionNote)
	return nil
}

// pasteServer is the MCP server entry for an editor that a person configures by hand.
var pasteServer = map[string]any{"mcpServers": map[string]any{"nullify": serverEntry{Command: mcpCommand[0], Args: mcpCommand[1:]}}}

func (p *planner) windsurf() {
	p.plan.Notes = append(p.plan.Notes, "Windsurf has no project MCP file that nullify can change safely, so nullify writes nothing. "+
		"Open Windsurf Settings > Cascade > MCP servers, select View raw config (mcp_config.json), and add this entry to \"mcpServers\":\n"+indent(snippet(pasteServer)))
}

func (p *planner) jetbrains() {
	p.plan.Notes = append(p.plan.Notes, "JetBrains IDEs keep MCP servers in the IDE settings, so nullify writes nothing. "+
		"Open Settings | Tools | AI Assistant | Model Context Protocol (MCP), add a server, select the JSON form, and paste:\n"+indent(snippet(pasteServer)))
}
