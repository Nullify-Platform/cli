package integrate

import (
	"context"
	"encoding/json"
	"fmt"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"
)

// Guidance tells a coding agent how to use Nullify. AGENTS.md and the Cursor rule hold it.
const Guidance = `## Nullify security checks

- Before you install or add a package (npm, pnpm, yarn, bun, pip, uv, poetry, conda, go, cargo, gem, brew), run ` + "`nullify packages check -- <install command>`" + `, or ` + "`nullify packages check <ecosystem>:<name>@<version>`" + ` for each new package. Do not install a package that it reports as blocked. If it cannot check a package, tell the user.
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

// typedServer is the MCP server entry of Claude Code and VS Code, which name the transport with type.
func (p *planner) typedServer() any {
	if p.env.MCPURL != "" {
		return remoteServer{Type: "http", URL: p.env.MCPURL}
	}
	return p.stdioServer()
}

// signInNote tells the user how the client signs in to the hosted MCP server.
func (p *planner) signInNote(how string) {
	if p.env.MCPURL != "" {
		p.plan.Notes = append(p.plan.Notes, "The Nullify MCP server is the hosted server at "+p.env.MCPURL+". "+how)
	}
}

func (p *planner) claudeCode() error {
	p.signInNote("Claude Code opens the browser for you to sign in to Nullify the first time it connects; run /mcp to sign in again.")
	switch p.plan.Scope {
	case ScopeProject:
		p.sharedCABundleNote()
		if err := p.jsonServer(filepath.Join(p.project, ".mcp.json"), "mcpServers", p.typedServer()); err != nil {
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
				URL     string   `json:"url"`
				Command string   `json:"command"`
				Args    []string `json:"args"`
			}
			err := json.Unmarshal(have, &server)
			local := p.env.MCPURL == "" && server.URL == "" && server.Command == mcpCommand[0] && slices.Equal(server.Args, p.userCommand()[1:])
			hosted := p.env.MCPURL != "" && server.Command == "" && server.URL == p.env.MCPURL
			if err == nil && (local || hosted) {
				p.plan.Unchanged = append(p.plan.Unchanged, "the nullify MCP server in "+config)
				return nil
			}
			return fmt.Errorf("%w: %s already has a different nullify MCP server; remove it with 'claude mcp remove nullify --scope user' first", ErrUnreadableConfig, config)
		}
	}

	if p.env.MCPURL != "" {
		p.plan.Commands = append(p.plan.Commands, []string{"claude", "mcp", "add", "--transport", "http", "--scope", "user", "nullify", p.env.MCPURL})
		return nil
	}
	p.plan.Commands = append(p.plan.Commands, append([]string{"claude", "mcp", "add", "--scope", "user", "nullify", "--"}, p.userCommand()...))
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
	p.signInNote("Run 'codex mcp login nullify' once to sign in to Nullify.")
	after, err := setCodexServer(string(before), codexServerFor(p.env.MCPURL, p.userCommand()))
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

// cursorServer is the MCP server entry of Cursor, whose remote entry has only url.
func (p *planner) cursorServer() any {
	if p.env.MCPURL != "" {
		return remoteServer{URL: p.env.MCPURL}
	}
	return p.stdioServer()
}

func (p *planner) cursor() error {
	p.signInNote("Cursor asks you to sign in to Nullify when it first connects.")
	if p.plan.Scope == ScopeUser {
		if err := p.jsonServer(filepath.Join(p.env.Home, ".cursor", "mcp.json"), "mcpServers", p.cursorServer()); err != nil {
			return err
		}
		p.plan.Notes = append(p.plan.Notes, "Cursor rules belong to a project. Run 'nullify integrate cursor' in a project to add .cursor/rules/nullify.mdc.")
		return nil
	}

	p.sharedCABundleNote()
	if err := p.jsonServer(filepath.Join(p.project, ".cursor", "mcp.json"), "mcpServers", p.cursorServer()); err != nil {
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
			ErrScopeNotSupported, snippet(map[string]any{"nullify": p.typedServer()}))
	}
	p.signInNote("VS Code asks you to sign in to Nullify when it first starts the server.")
	p.sharedCABundleNote()
	if err := p.jsonServer(filepath.Join(p.project, ".vscode", "mcp.json"), "servers", p.typedServer()); err != nil {
		return err
	}
	p.plan.Notes = append(p.plan.Notes, vscodeExtensionNote)
	return nil
}

// pasteServer is the MCP server entry for an editor that a person configures by hand.
func (p *planner) pasteServer() map[string]any {
	command := p.userCommand()
	return map[string]any{"mcpServers": map[string]any{"nullify": serverEntry{Command: command[0], Args: command[1:]}}}
}

func (p *planner) windsurf() {
	if p.env.MCPURL != "" {
		p.plan.Notes = append(p.plan.Notes, "This entry is the local server: nullify could not check the Windsurf form for a remote server against the Windsurf documentation.")
	}
	p.plan.Notes = append(p.plan.Notes, "Windsurf has no project MCP file that nullify can change safely, so nullify writes nothing. "+
		"Open Windsurf Settings > Cascade > MCP servers, select View raw config (mcp_config.json), and add this entry to \"mcpServers\":\n"+indent(snippet(p.pasteServer())))
}

func (p *planner) jetbrains() {
	entry := any(p.pasteServer())
	if p.env.MCPURL != "" {
		entry = map[string]any{"mcpServers": map[string]any{"nullify": remoteServer{URL: p.env.MCPURL}}}
	}
	p.plan.Notes = append(p.plan.Notes, "JetBrains IDEs keep MCP servers in the IDE settings, so nullify writes nothing. "+
		"Open Settings | Tools | AI Assistant | Model Context Protocol (MCP), add a server, select the JSON form, and paste:\n"+indent(snippet(entry)))
}

// claudeVersionTimeout bounds 'claude --version'.
const claudeVersionTimeout = 10 * time.Second

// ClaudeVersionNote runs 'claude --version' and tells the user when Claude Code is too old for the blocking
// package hook, or when its version could not be checked. It returns an empty text when the version is new
// enough. It never fails the integration.
func ClaudeVersionNote(ctx context.Context, env Env) string {
	if _, err := env.LookPath("claude"); err != nil {
		return claudeVersionMessage(nil, ErrClaudeNotFound)
	}
	ctx, cancel := context.WithTimeout(ctx, claudeVersionTimeout)
	defer cancel()
	out, err := env.Run(ctx, "claude", "--version")
	if ctx.Err() != nil {
		err = fmt.Errorf("no answer in %s", claudeVersionTimeout)
	}
	return claudeVersionMessage(out, err)
}

// claudeVersionMessage reads the output of 'claude --version', such as "2.1.341 (Claude Code)".
func claudeVersionMessage(out []byte, runErr error) string {
	need := "The blocking package hook (onFailure) needs Claude Code " + MinClaudeOnFailure + " or later."
	if runErr != nil {
		return fmt.Sprintf("Nullify could not check the Claude Code version: %v. %s", runErr, need)
	}

	fields := strings.Fields(string(out))
	have, ok := []int(nil), false
	if len(fields) > 0 {
		have, ok = parseVersion(fields[0])
	}
	if !ok {
		return fmt.Sprintf("Nullify could not read the Claude Code version from %q. %s", strings.TrimSpace(string(out)), need)
	}
	want, _ := parseVersion(MinClaudeOnFailure)
	if slices.Compare(have, want) < 0 {
		return fmt.Sprintf("Claude Code %s is older than %s. %s Update Claude Code with 'claude update'.", fields[0], MinClaudeOnFailure, need)
	}
	return ""
}

// parseVersion reads MAJOR.MINOR.PATCH, with an optional leading v and pre-release or build suffix.
func parseVersion(s string) ([]int, bool) {
	s = strings.TrimPrefix(s, "v")
	if i := strings.IndexAny(s, "-+"); i >= 0 {
		s = s[:i]
	}
	parts := strings.Split(s, ".")
	if len(parts) != 3 {
		return nil, false
	}
	v := make([]int, 3)
	for i, p := range parts {
		n, err := strconv.Atoi(p)
		if err != nil || n < 0 || p == "" || (len(p) > 1 && p[0] == '0') {
			return nil, false
		}
		v[i] = n
	}
	return v, true
}
