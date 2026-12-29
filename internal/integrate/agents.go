package integrate

import (
	"encoding/json"
	"fmt"
	"path"
	"path/filepath"
	"slices"
	"strings"

	"github.com/nullify-platform/cli/internal/agenthook"
)

// hookTimeout is the time in seconds that an agent gives a hook. The hook answers well inside it.
const hookTimeout = 30

// Hook commands of the CLI, without the agent.
var (
	hookPackages = []string{"packages", "check"}
	hookGit      = []string{"git", "check-hook"}
	hookSecrets  = []string{"secrets", "scan-file"}
	hookStop     = []string{"hooks", "stop"}
	hookSession  = []string{"hooks", "session-start"}
)

// agentHooks builds the hook configuration of one agent, with the commands that run the CLI at cli.
type agentHooks struct {
	agent agenthook.Agent
	os    string
	cli   string
}

func (h agentHooks) line(args []string) string {
	args = append(append([]string{}, args...), "--hook", string(h.agent))
	commands := HookCommandsFor(h.os, h.cli, args...)
	switch h.agent {
	case agenthook.Cursor, agenthook.Gemini, agenthook.Copilot:
		return commands.Cursor
	}
	return commands.Codex
}

// handler is a command hook in the form that most agents share, with the timeout in the unit of the agent.
func (h agentHooks) handler(args []string) map[string]any {
	timeout := hookTimeout
	if h.agent == agenthook.Gemini {
		timeout *= 1000
	}
	return map[string]any{"type": "command", "command": h.line(args), "timeout": timeout}
}

// group is a handler with a matcher on the tool name. An empty matcher matches each event.
func (h agentHooks) group(matcher string, args []string) map[string]any {
	g := map[string]any{"hooks": []any{h.handler(args)}}
	if matcher != "" {
		g["matcher"] = matcher
	}
	return g
}

// events returns the hooks of the agent for each of its events.
func (h agentHooks) events() map[string][]any {
	switch h.agent {
	case agenthook.Cursor:
		hook := func(matcher string, args []string) map[string]any {
			m := map[string]any{"command": h.line(args), "timeout": hookTimeout}
			if matcher != "" {
				m["matcher"] = matcher
			}
			return m
		}
		return map[string][]any{
			"beforeShellExecution": {hook(cursorMatcher, hookPackages), hook(`\bgit\b`, hookGit)},
			"afterFileEdit":        {hook("", hookSecrets)},
			"sessionStart":         {hook("", hookSession)},
			"stop":                 {hook("", hookStop)},
		}
	case agenthook.Copilot:
		hook := func(matcher string, args []string) map[string]any {
			m := map[string]any{"type": "command", "timeoutSec": hookTimeout}
			if h.os == OSWindows {
				m["powershell"] = h.line(args)
			} else {
				m["bash"] = h.line(args)
			}
			if matcher != "" {
				m["matcher"] = matcher
			}
			return m
		}
		return map[string][]any{
			"PreToolUse":   {hook("Bash|Write|Edit", hookPackages), hook("Bash", hookGit)},
			"PostToolUse":  {hook("Write|Edit|create|edit|apply_patch", hookSecrets)},
			"SessionStart": {hook("", hookSession)},
			"Stop":         {hook("", hookStop)},
		}
	case agenthook.Gemini:
		return map[string][]any{
			"BeforeTool":   {h.group("run_shell_command|write_file|replace", hookPackages), h.group("run_shell_command", hookGit)},
			"AfterTool":    {h.group("write_file|replace", hookSecrets)},
			"SessionStart": {h.group("", hookSession)},
			"AfterAgent":   {h.group("", hookStop)},
		}
	case agenthook.Antigravity:
		return map[string][]any{
			"PreToolUse":   {h.group("^(run_command|write_file|edit_file)$", hookPackages), h.group("^run_command$", hookGit)},
			"PostToolUse":  {h.group("^(write_file|edit_file)$", hookSecrets)},
			"SessionStart": {h.handler(hookSession)},
			"Stop":         {h.handler(hookStop)},
		}
	case agenthook.Devin:
		return map[string][]any{
			"PreToolUse":   {h.group("^(exec|write|edit|apply_patch)$", hookPackages), h.group("^exec$", hookGit)},
			"PostToolUse":  {h.group("^(write|edit|apply_patch|notebook_edit)$", hookSecrets)},
			"SessionStart": {h.group("", hookSession)},
			"Stop":         {h.group("", hookStop)},
		}
	case agenthook.Junie:
		return map[string][]any{
			"PreToolUse":   {h.group("^(Bash|powershell|Write|Edit|apply_patch)$", hookPackages), h.group("^(Bash|powershell)$", hookGit)},
			"PostToolUse":  {h.group("^(Write|Edit|apply_patch)$", hookSecrets)},
			"SessionStart": {h.group("", hookSession)},
			"Stop":         {h.group("", hookStop)},
		}
	}
	return nil
}

// kiroHooks is the hook file of Kiro, which lists its hooks with a trigger.
func (h agentHooks) kiroHooks() map[string]any {
	hook := func(name, trigger, matcher string, args []string) map[string]any {
		m := map[string]any{"name": name, "trigger": trigger, "timeout": hookTimeout,
			"action": map[string]any{"type": "command", "command": h.line(args)}}
		if matcher != "" {
			m["matcher"] = matcher
		}
		return m
	}
	return map[string]any{"version": "v1", "hooks": []any{
		hook("Nullify package policy", "PreToolUse", "^(execute_bash|execute_pwsh|fs_write|fs_append|str_replace)$", hookPackages),
		hook("Nullify Git policy", "PreToolUse", "^(execute_bash|execute_pwsh)$", hookGit),
		hook("Nullify secret scan", "PostToolUse", "^(fs_write|fs_append|str_replace)$", hookSecrets),
		hook("Nullify session context", "SessionStart", "", hookSession),
		hook("Nullify end of turn check", "Stop", "", hookStop),
	}}
}

// hooks returns the hooks of agent on this machine. They run the CLI by its path, because an application that starts
// from the desktop does not have the PATH of the shell.
func (p *planner) hooks(agent agenthook.Agent) agentHooks {
	cli := p.env.CLI
	if cli == "" {
		cli = mcpCommand[0]
	}
	return agentHooks{agent: agent, os: p.env.OS, cli: cli}
}

// hookNote tells a person how to add the hooks, which belong to the user and not to the project: a project file would
// run the CLI on the computer of everyone who opens the project.
func (p *planner) hookNote() {
	p.plan.Notes = append(p.plan.Notes, "The checks before an install, a commit and a push, and after each file change, are hooks of your user account. "+
		"To add them, run 'nullify integrate "+p.plan.Target+" --scope user'.")
}

// jsonHooks plans the hooks of agent in the hooks object of a JSON configuration file, and keeps the other hooks.
func (p *planner) jsonHooks(path string, agent agenthook.Agent, top map[string]any) error {
	before, _, err := p.pending(path)
	if err != nil {
		return err
	}
	after, err := setHooks(before, agent, p.hooks(agent).events(), top)
	if err != nil {
		return fmt.Errorf("%s: %w", path, err)
	}
	p.replace(path, after)
	return nil
}

// jsonFile plans a whole JSON file that only Nullify writes.
func (p *planner) jsonFile(path string, content any) error {
	before, err := read(path)
	if err != nil {
		return err
	}
	p.file(path, before, []byte(jsonText(content)))
	return nil
}

// pending returns the content that the plan gives path so far, else the content on disk.
func (p *planner) pending(path string) (data []byte, planned bool, err error) {
	for _, f := range p.plan.Files {
		if f.Path == path {
			return f.After, true, nil
		}
	}
	data, err = read(path)
	return data, false, err
}

// replace plans after as the content of path, which the plan may already change.
func (p *planner) replace(path string, after []byte) {
	for i, f := range p.plan.Files {
		if f.Path == path {
			p.plan.Files[i].After = after
			return
		}
	}
	before, err := read(path)
	if err != nil {
		p.err = err
		return
	}
	for i, u := range p.plan.Unchanged {
		if u == path && string(before) != string(after) {
			p.plan.Unchanged = append(p.plan.Unchanged[:i], p.plan.Unchanged[i+1:]...)
			break
		}
		if u == path {
			return
		}
	}
	p.file(path, before, after)
}

// remote returns the hosted server entry with its URL under key, or local when the plan uses the local server.
func (p *planner) remote(key string, local any) any {
	if p.env.MCPURL != "" {
		return map[string]string{key: p.env.MCPURL}
	}
	return local
}

// localServer is the local MCP server entry of the agents that need no transport name.
func localServer() serverEntry {
	return serverEntry{Command: mcpCommand[0], Args: mcpCommand[1:]}
}

func (p *planner) copilot() error {
	p.signInNote("GitHub Copilot opens the browser for you to sign in to Nullify when it first connects.")
	if p.plan.Scope == ScopeProject {
		p.hookNote()
		if err := p.jsonServer(filepath.Join(p.project, ".mcp.json"), "mcpServers", p.typedServer()); err != nil {
			return err
		}
		return p.markedBlock(filepath.Join(p.project, ".github", "copilot-instructions.md"))
	}

	home := p.homeOr("COPILOT_HOME", ".copilot")
	server := map[string]any{"type": "stdio", "command": mcpCommand[0], "args": mcpCommand[1:], "tools": []string{"*"}}
	if p.env.MCPURL != "" {
		server = map[string]any{"type": "http", "url": p.env.MCPURL, "tools": []string{"*"}}
	}
	if err := p.jsonServer(filepath.Join(home, "mcp-config.json"), "mcpServers", server); err != nil {
		return err
	}
	hooks := map[string]any{"version": 1, "hooks": p.hooks(agenthook.Copilot).events()}
	if err := p.jsonFile(filepath.Join(home, "hooks", "nullify.json"), hooks); err != nil {
		return err
	}
	p.plan.Notes = append(p.plan.Notes, "Copilot refuses a tool call when a hook cannot start. If you remove the Nullify CLI, also remove "+
		filepath.Join(home, "hooks", "nullify.json")+".")
	return p.markedBlock(filepath.Join(home, "copilot-instructions.md"))
}

func (p *planner) gemini() error {
	p.signInNote("Run /mcp auth nullify in Gemini CLI to sign in to Nullify.")
	dir, guidance := filepath.Join(p.project, ".gemini"), filepath.Join(p.project, "GEMINI.md")
	if p.plan.Scope == ScopeUser {
		dir = filepath.Join(p.env.Home, ".gemini")
		guidance = filepath.Join(dir, "GEMINI.md")
	}
	settings := filepath.Join(dir, "settings.json")
	if err := p.jsonServer(settings, "mcpServers", p.remote("httpUrl", localServer())); err != nil {
		return err
	}
	if p.plan.Scope == ScopeUser {
		if err := p.jsonHooks(settings, agenthook.Gemini, nil); err != nil {
			return err
		}
	} else {
		p.hookNote()
	}
	return p.markedBlock(guidance)
}

func (p *planner) antigravity() error {
	p.signInNote("Antigravity asks you to sign in to Nullify when it first connects.")
	if p.plan.Scope == ScopeProject {
		p.hookNote()
		if err := p.jsonServer(filepath.Join(p.project, ".agents", "mcp_config.json"), "mcpServers", p.remote("serverUrl", localServer())); err != nil {
			return err
		}
		return p.markedBlock(filepath.Join(p.project, "AGENTS.md"))
	}

	config := filepath.Join(p.env.Home, ".gemini", "config")
	if err := p.jsonServer(filepath.Join(config, "mcp_config.json"), "mcpServers", p.remote("serverUrl", localServer())); err != nil {
		return err
	}
	path := filepath.Join(config, "hooks.json")
	before, err := read(path)
	if err != nil {
		return err
	}
	after, err := setKey(before, "nullify", p.hooks(agenthook.Antigravity).events())
	if err != nil {
		return fmt.Errorf("%s: %w", path, err)
	}
	p.file(path, before, after)
	return p.markedBlock(filepath.Join(p.env.Home, ".gemini", "GEMINI.md"))
}

func (p *planner) opencode() error {
	p.signInNote("Run 'opencode mcp auth nullify' once to sign in to Nullify.")
	server := map[string]any{"type": "local", "command": mcpCommand}
	if p.env.MCPURL != "" {
		server = map[string]any{"type": "remote", "url": p.env.MCPURL}
	}
	config, guidance := filepath.Join(p.project, "opencode.json"), filepath.Join(p.project, "AGENTS.md")
	if p.plan.Scope == ScopeUser {
		dir := filepath.Join(p.homeOr("XDG_CONFIG_HOME", ".config"), "opencode")
		config, guidance = filepath.Join(dir, "opencode.json"), filepath.Join(dir, "AGENTS.md")
		plugin := filepath.Join(dir, "plugins", "nullify.js")
		before, err := read(plugin)
		if err != nil {
			return err
		}
		p.file(plugin, before, []byte(openCodePlugin(p.hooks(agenthook.OpenCode).cli)))
	} else {
		p.hookNote()
	}
	commented, err := read(config + "c")
	if err != nil {
		return err
	}
	if commented != nil {
		return fmt.Errorf("%w: OpenCode uses %sc, whose comments Nullify would lose. Add this entry by hand under \"mcp\", \"servers\":\n%s",
			ErrUnreadableConfig, config, snippet(map[string]any{"nullify": server}))
	}

	before, err := read(config)
	if err != nil {
		return err
	}
	after, err := setNestedServer(before, "mcp", "servers", "nullify", server)
	if err != nil {
		return fmt.Errorf("%s: %w", config, err)
	}
	p.file(config, before, after)
	p.plan.Notes = append(p.plan.Notes, "This needs OpenCode 2. OpenCode 1 reads another form of the MCP and plugin configuration.")
	return p.markedBlock(guidance)
}

func (p *planner) kiro() error {
	p.signInNote("Kiro asks you to sign in to Nullify when it first connects.")
	dir := filepath.Join(p.project, ".kiro")
	if p.plan.Scope == ScopeUser {
		dir = filepath.Join(p.env.Home, ".kiro")
		if err := p.jsonFile(filepath.Join(dir, "hooks", "nullify.json"), p.hooks(agenthook.Kiro).kiroHooks()); err != nil {
			return err
		}
	} else {
		p.hookNote()
	}
	if err := p.jsonServer(filepath.Join(dir, "settings", "mcp.json"), "mcpServers", p.remote("url", localServer())); err != nil {
		return err
	}
	return p.ownFile(filepath.Join(dir, "steering", "nullify.md"), "---\ninclusion: always\n---\n\n"+Guidance)
}

func (p *planner) devin() error {
	p.signInNote("Run 'devin mcp login nullify' once to sign in to Nullify.")
	config, rules := filepath.Join(p.project, ".devin"), filepath.Join(p.project, ".devin", "rules")
	if p.plan.Scope == ScopeUser {
		config, rules = filepath.Join(p.env.Home, ".config", "devin"), filepath.Join(p.env.Home, ".devin", "rules")
		if appData := p.env.Getenv("APPDATA"); p.env.OS == OSWindows && appData != "" {
			config = filepath.Join(appData, "devin")
		}
		if err := p.jsonHooks(filepath.Join(config, "config.json"), agenthook.Devin, nil); err != nil {
			return err
		}
	} else {
		p.hookNote()
	}
	if err := p.jsonServer(filepath.Join(config, "mcp_config.json"), "mcpServers", p.remote("url", localServer())); err != nil {
		return err
	}
	return p.ownFile(filepath.Join(rules, "nullify.md"), "---\ntrigger: always_on\n---\n\n"+Guidance)
}

func (p *planner) junie() error {
	p.signInNote("Junie asks you to sign in to Nullify when it first connects.")
	dir := filepath.Join(p.project, ".junie")
	if p.plan.Scope == ScopeUser {
		dir = filepath.Join(p.env.Home, ".junie")
		if err := p.jsonHooks(filepath.Join(dir, "config.json"), agenthook.Junie, nil); err != nil {
			return err
		}
	} else {
		p.hookNote()
	}
	if err := p.jsonServer(filepath.Join(dir, "mcp", "mcp.json"), "mcpServers", p.remote("url", localServer())); err != nil {
		return err
	}
	return p.markedBlock(filepath.Join(dir, "AGENTS.md"))
}

func (p *planner) visualStudio() error {
	p.signInNote("In Visual Studio, open the file and select Authentication Required above the server.")
	dir := p.project
	if p.plan.Scope == ScopeUser {
		dir = p.env.Home
	}
	p.plan.Notes = append(p.plan.Notes, "Visual Studio reads the server from .mcp.json next to the solution file or in your user folder. In GitHub Copilot Chat, "+
		"select Agent and turn on the Nullify tools. Visual Studio has no hooks, so install the Git hooks for the commit and push checks: 'nullify hooks install --pre-commit --pre-push'.")
	return p.jsonServer(filepath.Join(dir, ".mcp.json"), "servers", p.typedServer())
}

func (p *planner) xcode() {
	p.plan.Notes = append(p.plan.Notes, "Xcode keeps its coding agents apart from the ones in your terminal, so nullify writes nothing. "+
		"In Xcode, open Settings > Intelligence and add an MCP server to the agent that you use, with this command:\n"+
		indent(p.hooks("").cli+" "+strings.Join(mcpCommand[1:], " "))+
		"Xcode does not document hooks for its agents, so install the Git hooks for the commit and push checks: 'nullify hooks install --pre-commit --pre-push'.")
}

// homeOr returns the folder that the environment variable key names, else name in the home folder.
func (p *planner) homeOr(key, name string) string {
	if dir := p.env.Getenv(key); dir != "" {
		return dir
	}
	return filepath.Join(p.env.Home, name)
}

// ownFile plans a text file that only Nullify writes.
func (p *planner) ownFile(path, content string) error {
	before, err := read(path)
	if err != nil {
		return err
	}
	p.file(path, before, []byte(content))
	return nil
}

// setKey returns data with value at the top-level key. Every other key keeps its value and its place.
func setKey(data []byte, key string, value any) ([]byte, error) {
	want, err := marshalAt(value, 1)
	if err != nil {
		return nil, err
	}
	top, err := topObject(data)
	if err != nil {
		return nil, err
	}
	switch i := indexOf(top, key); {
	case i >= 0 && sameJSON(top[i].value, want):
		return data, nil
	case i >= 0:
		top[i].value = want
	default:
		top = append(top, member{key: key, value: want})
	}
	out, err := writeObject(top, 0)
	if err != nil {
		return nil, err
	}
	return append(out, '\n'), nil
}

// setNestedServer returns data with entry as the server name in the object inner of the object outer.
func setNestedServer(data []byte, outer, inner, name string, entry any) ([]byte, error) {
	top, err := topObject(data)
	if err != nil {
		return nil, err
	}
	nested := map[string]json.RawMessage{}
	servers := map[string]json.RawMessage{}
	if i := indexOf(top, outer); i >= 0 {
		if err := json.Unmarshal(top[i].value, &nested); err != nil {
			return nil, fmt.Errorf("%w: %s: %w", ErrUnreadableConfig, outer, err)
		}
		if nested == nil {
			nested = map[string]json.RawMessage{}
		}
	}
	if raw, ok := nested[inner]; ok {
		if err := json.Unmarshal(raw, &servers); err != nil {
			return nil, fmt.Errorf("%w: %s.%s: %w", ErrUnreadableConfig, outer, inner, err)
		}
		if servers == nil {
			servers = map[string]json.RawMessage{}
		}
	}
	if servers[name], err = json.Marshal(entry); err != nil {
		return nil, err
	}
	if nested[inner], err = json.Marshal(servers); err != nil {
		return nil, err
	}
	return setKey(data, outer, nested)
}

// setHooks returns data with the hooks of agent for each event, and the keys of top. It replaces the hooks that an
// earlier run wrote and keeps every other hook.
func setHooks(data []byte, agent agenthook.Agent, events map[string][]any, top map[string]any) ([]byte, error) {
	members, err := topObject(data)
	if err != nil {
		return nil, err
	}
	hooks := map[string]json.RawMessage{}
	if i := indexOf(members, "hooks"); i >= 0 {
		if err := json.Unmarshal(members[i].value, &hooks); err != nil {
			return nil, fmt.Errorf("%w: hooks: %w", ErrUnreadableConfig, err)
		}
		if hooks == nil {
			hooks = map[string]json.RawMessage{}
		}
	}
	for event, ours := range events {
		var entries []json.RawMessage
		if raw, ok := hooks[event]; ok {
			if err := json.Unmarshal(raw, &entries); err != nil {
				return nil, fmt.Errorf("%w: hooks.%s: %w", ErrUnreadableConfig, event, err)
			}
		}
		var next []any
		for _, e := range entries {
			kept, err := withoutOurHooks(e, agent)
			if err != nil {
				return nil, fmt.Errorf("%w: hooks.%s: %w", ErrUnreadableConfig, event, err)
			}
			if kept != nil {
				next = append(next, kept)
			}
		}
		if hooks[event], err = json.Marshal(append(next, ours...)); err != nil {
			return nil, err
		}
	}
	for key, value := range top {
		if indexOf(members, key) >= 0 {
			continue
		}
		if data, err = setKey(data, key, value); err != nil {
			return nil, err
		}
	}
	return setKey(data, "hooks", hooks)
}

// withoutOurHooks returns a hook entry without the hooks that an earlier run wrote for agent, or nil when nothing is
// left. An entry is one hook, or a group that can also hold hooks of the user.
func withoutOurHooks(entry json.RawMessage, agent agenthook.Agent) (json.RawMessage, error) {
	ours := func(raw json.RawMessage) bool { return strings.Contains(string(raw), " --hook "+string(agent)+`"`) }
	if !ours(entry) {
		return entry, nil
	}
	group, err := readObject(entry)
	if err != nil {
		return nil, err
	}
	i := indexOf(group, "hooks")
	if i < 0 {
		return nil, nil
	}
	var handlers []json.RawMessage
	if err := json.Unmarshal(group[i].value, &handlers); err != nil {
		return nil, err
	}
	handlers = slices.DeleteFunc(handlers, ours)
	if len(handlers) == 0 {
		return nil, nil
	}
	if group[i].value, err = json.Marshal(handlers); err != nil {
		return nil, err
	}
	return writeObject(group, 0)
}

func topObject(data []byte) ([]member, error) {
	if len(strings.TrimSpace(string(data))) == 0 {
		return nil, nil
	}
	top, err := readObject(data)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrUnreadableConfig, err)
	}
	return top, nil
}

// marshalAt returns v as indented JSON for a value at depth, with & and < as written.
func marshalAt(v any, depth int) (json.RawMessage, error) {
	compact, err := json.Marshal(v)
	if err != nil {
		return nil, err
	}
	var plain any
	if err := json.Unmarshal(compact, &plain); err != nil {
		return nil, err
	}
	text := strings.TrimSuffix(jsonText(plain), "\n")
	return json.RawMessage(strings.ReplaceAll(text, "\n", "\n"+strings.Repeat("  ", depth))), nil
}

// Installed returns the targets whose agent or editor is on this machine, in the order of Targets: its command is on
// PATH, or its folder is in the home folder.
func Installed(env Env, exists func(path string) bool) []string {
	signs := map[string]struct{ commands, folders []string }{
		"claude-code": {commands: []string{"claude"}, folders: []string{".claude"}},
		"codex":       {commands: []string{"codex"}, folders: []string{".codex"}},
		"cursor":      {commands: []string{"cursor", "cursor-agent"}, folders: []string{".cursor"}},
		"copilot":     {commands: []string{"copilot"}},
		"gemini":      {commands: []string{"gemini"}},
		"antigravity": {commands: []string{"agy"}, folders: []string{path.Join(".gemini", "antigravity"), path.Join(".gemini", "config")}},
		"opencode":    {commands: []string{"opencode"}, folders: []string{path.Join(".config", "opencode")}},
		"kiro":        {commands: []string{"kiro", "kiro-cli"}, folders: []string{".kiro"}},
		"devin":       {commands: []string{"devin"}, folders: []string{path.Join(".config", "devin")}},
		"junie":       {commands: []string{"junie"}, folders: []string{".junie"}},
	}
	var found []string
	for _, target := range Targets {
		sign := signs[target]
		here := false
		for _, c := range sign.commands {
			_, err := env.LookPath(c)
			here = here || err == nil
		}
		for _, f := range sign.folders {
			here = here || exists(filepath.Join(env.Home, filepath.FromSlash(f)))
		}
		if here {
			found = append(found, target)
		}
	}
	return found
}
