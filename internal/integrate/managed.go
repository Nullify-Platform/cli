package integrate

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"path"
	"regexp"
	"slices"
	"strings"

	"github.com/nullify-platform/cli/internal/agenthook"
	"github.com/nullify-platform/cli/internal/localfirewall"
	"github.com/nullify-platform/cli/internal/mcp"
)

// ManagedTargets are the targets that have managed payloads, in the order that 'all' prints them.
var ManagedTargets = []string{"claude-code", "codex", "cursor", "copilot", "gemini", "vscode"}

// Operating systems of the managed payloads.
const (
	OSMacOS   = "macos"
	OSLinux   = "linux"
	OSWindows = "windows"
)

// ManagedOSes are the operating systems that --os accepts.
var ManagedOSes = []string{OSMacOS, OSLinux, OSWindows}

// Errors of Managed.
var (
	ErrUnknownOS       = errors.New("unknown operating system")
	ErrRelativeCLIPath = errors.New("the CLI path must be absolute")
	ErrBadMCPURL       = errors.New("the MCP URL must be an https URL")
)

// MinClaudeOnFailure is the first Claude Code version that reads the onFailure key of a hook.
const MinClaudeOnFailure = "2.1.295"

// minClaudeManagedMCP is the first Claude Code version that reads managedMcpServers.
const minClaudeManagedMCP = "2.1.259"

// DefaultCLIPath returns the standard install path of the CLI on os.
func DefaultCLIPath(os string) string {
	if os == OSWindows {
		return `C:\Program Files\Nullify\bin\nullify.exe`
	}
	return "/opt/nullify/bin/nullify"
}

var cursorMatcher = `\b(` + strings.Join(localfirewall.ShimmedManagers(), "|") + `)\b`

// ManagedOptions selects the managed payloads.
type ManagedOptions struct {
	// Target is one of ManagedTargets, or "all".
	Target string
	// OS is one of ManagedOSes.
	OS string
	// CLIPath is the absolute path of the CLI on the managed devices. Empty is DefaultCLIPath.
	CLIPath string
	// RestrictMCP adds the MCP allowlists, which block every other MCP server.
	RestrictMCP bool
	// MCPURL is the hosted Nullify MCP server. Empty uses the local server, 'nullify mcp serve'.
	MCPURL string
}

// ManagedFile is one payload and where an administrator deploys it.
type ManagedFile struct {
	Target string
	// Name names the payload, such as "managed-settings.d/50-nullify.json".
	Name string
	// Where lists the paths and device management keys of the payload on the operating system.
	Where []string
	// Format is json, toml or text.
	Format  string
	Content string
	// Notes are what the administrator must know before deploying the payload. Warnings come first.
	Notes []string
}

// ManagedPlan is the set of managed payloads for one operating system.
type ManagedPlan struct {
	OS      string
	CLIPath string
	// DefaultPath is true when CLIPath is DefaultCLIPath.
	DefaultPath bool
	MCPURL      string
	Files       []ManagedFile
}

// Managed returns the managed payloads of o.Target, or of every target for "all". It never writes a file.
func Managed(o ManagedOptions) (ManagedPlan, error) {
	targets := []string{o.Target}
	if o.Target == "all" {
		targets = ManagedTargets
	}
	for _, t := range targets {
		if !slices.Contains(ManagedTargets, t) {
			return ManagedPlan{}, fmt.Errorf("%w %q for --managed, valid targets: %s, all", ErrUnknownTarget, t, strings.Join(ManagedTargets, ", "))
		}
	}
	if !slices.Contains(ManagedOSes, o.OS) {
		return ManagedPlan{}, fmt.Errorf("%w %q, valid values: %s", ErrUnknownOS, o.OS, strings.Join(ManagedOSes, ", "))
	}

	m := ManagedPlan{OS: o.OS, CLIPath: o.CLIPath, MCPURL: o.MCPURL}
	if m.CLIPath == "" {
		m.CLIPath, m.DefaultPath = DefaultCLIPath(o.OS), true
	}
	if !absoluteOn(o.OS, m.CLIPath) {
		return ManagedPlan{}, fmt.Errorf("%w on %s: %q", ErrRelativeCLIPath, o.OS, m.CLIPath)
	}
	if o.MCPURL != "" {
		u, err := url.Parse(o.MCPURL)
		if err != nil || u.Scheme != "https" || u.Host == "" {
			return ManagedPlan{}, fmt.Errorf("%w: %q", ErrBadMCPURL, o.MCPURL)
		}
	}

	p := managedPrinter{ManagedOptions: o, cli: m.CLIPath}
	for _, t := range targets {
		switch t {
		case "claude-code":
			m.Files = append(m.Files, p.claudeCode()...)
		case "codex":
			m.Files = append(m.Files, p.codex()...)
		case "cursor":
			m.Files = append(m.Files, p.cursor()...)
		case "copilot":
			m.Files = append(m.Files, p.copilot())
		case "gemini":
			m.Files = append(m.Files, p.gemini())
		case "vscode":
			m.Files = append(m.Files, p.vscode())
		}
	}
	return m, nil
}

var windowsAbsolute = regexp.MustCompile(`^([A-Za-z]:\\|\\\\[^\\]+\\[^\\]+\\)`)

// absoluteOn reports whether p is an absolute path on os, whatever the operating system that runs the CLI.
func absoluteOn(os, p string) bool {
	if os == OSWindows {
		return windowsAbsolute.MatchString(p)
	}
	return strings.HasPrefix(p, "/")
}

type managedPrinter struct {
	ManagedOptions
	cli string
}

// HookCommands holds the hook command of the CLI for each agent on one operating system.
type HookCommands struct {
	// Claude is the Claude Code hook: a shell command, or a program and its arguments when Args is set.
	Claude     string
	ClaudeArgs []string
	Codex      string
	Cursor     string
}

// HookCommandsFor returns the hook commands that run the CLI at cli with args on os. Claude Code on Windows runs
// the program directly, so no shell parses the path. Cursor on Windows runs hooks in PowerShell, so the path is
// a PowerShell string after the call operator. Codex does not document its Windows shell, so its form is the one
// that the device management kit uses.
func HookCommandsFor(os, cli string, args ...string) HookCommands {
	line := strings.Join(args, " ")
	if os != OSWindows {
		c := shellQuote(cli) + " " + line
		return HookCommands{Claude: c, Codex: c, Cursor: c}
	}
	return HookCommands{
		Claude:     cli,
		ClaudeArgs: args,
		Codex:      `"` + cli + `" ` + line,
		Cursor:     "& '" + strings.ReplaceAll(cli, "'", "''") + "' " + line,
	}
}

var shellSafe = regexp.MustCompile(`^[A-Za-z0-9_./+:@%=-]+$`)

// shellQuote returns s as one word for a POSIX shell.
func shellQuote(s string) string {
	if shellSafe.MatchString(s) {
		return s
	}
	return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'"
}

type claudeHook struct {
	Type      string   `json:"type"`
	Command   string   `json:"command"`
	Args      []string `json:"args,omitempty"`
	Timeout   int      `json:"timeout"`
	OnFailure string   `json:"onFailure,omitempty"`
}

type claudeMatcher struct {
	Matcher string       `json:"matcher"`
	Hooks   []claudeHook `json:"hooks"`
}

// claudeStop is a group of an event that has no matcher.
type claudeStop struct {
	Hooks []claudeHook `json:"hooks"`
}

type claudeManaged struct {
	Hooks struct {
		PreToolUse  []claudeMatcher `json:"PreToolUse"`
		PostToolUse []claudeMatcher `json:"PostToolUse"`
		Stop        []claudeStop    `json:"Stop"`
	} `json:"hooks"`
	ManagedMCPServers map[string]remoteServer `json:"managedMcpServers,omitempty"`
	AllowedMCPServers []map[string]any        `json:"allowedMcpServers,omitempty"`
}

// remoteServer is a remote MCP server entry. Type is empty for the clients that read only url.
type remoteServer struct {
	Type string `json:"type,omitempty"`
	URL  string `json:"url"`
}

func (p managedPrinter) claudeHook(onFailure string, args ...string) claudeHook {
	c := HookCommandsFor(p.OS, p.cli, args...)
	return claudeHook{Type: "command", Command: c.Claude, Args: c.ClaudeArgs, Timeout: 30, OnFailure: onFailure}
}

func (p managedPrinter) claudeCode() []ManagedFile {
	var s claudeManaged
	s.Hooks.PreToolUse = []claudeMatcher{
		{Matcher: "Bash|PowerShell|Write|Edit|MultiEdit", Hooks: []claudeHook{p.claudeHook("block", "packages", "check", "--hook", "claude-code")}},
		{Matcher: "Bash|PowerShell", Hooks: []claudeHook{p.claudeHook("block", "git", "check-hook", "--hook", "claude-code")}},
	}
	s.Hooks.PostToolUse = []claudeMatcher{{Matcher: "Edit|MultiEdit|Write|NotebookEdit", Hooks: []claudeHook{p.claudeHook("", "secrets", "scan-file", "--hook", "claude-code")}}}
	s.Hooks.Stop = []claudeStop{{Hooks: []claudeHook{p.claudeHook("", "hooks", "stop", "--hook", "claude-code")}}}

	notes := []string{}
	if p.RestrictMCP {
		entry := map[string]any{"serverCommand": []string{p.cli, "mcp", "serve"}}
		if p.MCPURL != "" {
			entry = map[string]any{"serverUrl": p.MCPURL}
		}
		s.AllowedMCPServers = []map[string]any{entry}
		notes = append(notes, "Warning: allowedMcpServers blocks every MCP server that it does not list. Add every other MCP server that your organisation uses to the list.")
	}
	if p.MCPURL != "" {
		s.ManagedMCPServers = map[string]remoteServer{"nullify": {Type: "http", URL: p.MCPURL}}
		notes = append(notes, "managedMcpServers gives every user the hosted Nullify MCP server and keeps their own servers. It needs Claude Code "+
			minClaudeManagedMCP+" or later; earlier versions ignore it. Each user signs in to Nullify in the browser the first time Claude Code connects (run /mcp).")
	}
	notes = append(notes,
		"onFailure \"block\" needs Claude Code "+MinClaudeOnFailure+" or later. With it, Claude Code blocks every shell command while the CLI at "+p.cli+" is missing or broken.",
		"The package hook runs on every shell command and returns at once for a command that is not a package install.",
		"If you already deploy Claude Code managed settings, merge these keys into that source.")

	files := []ManagedFile{{
		Target: "claude-code", Name: "managed-settings.d/50-nullify.json", Format: "json", Content: jsonText(s),
		Where: map[string][]string{
			OSMacOS:   {"/Library/Application Support/ClaudeCode/managed-settings.d/50-nullify.json", "or the same keys in the managed preferences domain com.anthropic.claudecode (configuration profile)"},
			OSLinux:   {"/etc/claude-code/managed-settings.d/50-nullify.json"},
			OSWindows: {`C:\Program Files\ClaudeCode\managed-settings.d\50-nullify.json`},
		}[p.OS],
		Notes: notes,
	}}

	local := jsonText(map[string]any{"mcpServers": map[string]any{"nullify": serverEntry{Type: "stdio", Command: p.cli, Args: mcpCommand[1:]}}})
	mcpWhere := map[string][]string{
		OSMacOS:   {"/Library/Application Support/ClaudeCode/managed-mcp.json"},
		OSLinux:   {"/etc/claude-code/managed-mcp.json"},
		OSWindows: {`C:\Program Files\ClaudeCode\managed-mcp.json`},
	}[p.OS]
	exclusive := "Warning: managed-mcp.json takes exclusive control of MCP in Claude Code: users can no longer use their own MCP servers. Add every other MCP server that your organisation needs to the same file."
	if p.MCPURL != "" {
		files[0].Notes = append(files[0].Notes, "Fallback when the hosted server is not available to your organisation: deploy managed-mcp.json ("+
			strings.Join(mcpWhere, ", ")+") with the local server instead. "+exclusive+"\n"+indent(local))
		return files
	}
	return append(files, ManagedFile{
		Target: "claude-code", Name: "managed-mcp.json", Format: "json", Content: local, Where: mcpWhere,
		Notes: []string{exclusive, "This file is optional: without it, each user adds the server with 'nullify integrate claude-code'."},
	})
}

func (p managedPrinter) codex() []ManagedFile {
	cmds := func(args ...string) string { return HookCommandsFor(p.OS, p.cli, args...).Codex }

	var r strings.Builder
	r.WriteString("[features]\nhooks = true\n\n[hooks]\n")
	if p.OS == OSWindows {
		fmt.Fprintf(&r, "windows_managed_dir = %s\n", tomlString(p.cli[:strings.LastIndex(p.cli, `\`)]))
	} else {
		fmt.Fprintf(&r, "managed_dir = %s\n", tomlString(path.Dir(p.cli)))
	}
	fmt.Fprintf(&r, "\n[[hooks.PreToolUse]]\nmatcher = \"^(Bash|apply_patch)$\"\n\n[[hooks.PreToolUse.hooks]]\ntype = \"command\"\ncommand = %s\ntimeout = 30\n",
		tomlString(cmds("packages", "check", "--hook", "codex")))
	fmt.Fprintf(&r, "\n[[hooks.PreToolUse]]\nmatcher = \"^Bash$\"\n\n[[hooks.PreToolUse.hooks]]\ntype = \"command\"\ncommand = %s\ntimeout = 30\n",
		tomlString(cmds("git", "check-hook", "--hook", "codex")))
	fmt.Fprintf(&r, "\n[[hooks.PostToolUse]]\nmatcher = \"^apply_patch$\"\n\n[[hooks.PostToolUse.hooks]]\ntype = \"command\"\ncommand = %s\ntimeout = 30\n",
		tomlString(cmds("secrets", "scan-file", "--hook", "codex")))
	fmt.Fprintf(&r, "\n[[hooks.Stop]]\n\n[[hooks.Stop.hooks]]\ntype = \"command\"\ncommand = %s\ntimeout = 30\n",
		tomlString(cmds("hooks", "stop", "--hook", "codex")))

	notes := []string{}
	if p.RestrictMCP {
		if p.MCPURL != "" {
			fmt.Fprintf(&r, "\n[mcp_servers.nullify]\nidentity = { url = %s }\n", tomlString(p.MCPURL))
		} else {
			fmt.Fprintf(&r, "\n[mcp_servers.nullify.identity]\ncommand = { executable = %s, args = [ { match = \"exact\", value = \"mcp\" }, { match = \"exact\", value = \"serve\" } ] }\n",
				tomlString(p.cli))
		}
		notes = append(notes, "Warning: an [mcp_servers] table in requirements.toml is an allowlist. Codex turns off every MCP server that no entry matches, so add an entry for every other MCP server that your organisation uses.")
	}
	if p.OS == OSWindows {
		notes = append(notes, "Codex does not document the shell that runs hook commands on Windows, so this command form is untested. Test it on one machine first. "+
			"Codex documents command_windows as a Windows-only override of command; it does not name the shell either.")
	}
	notes = append(notes, "If you already deploy requirements, merge these tables into your file.")

	server := fmt.Sprintf("[mcp_servers.nullify]\ncommand = %s\nargs = [\"mcp\", \"serve\"]\n", tomlString(p.cli))
	serverNotes := []string{"Codex applies these defaults again each time it starts. Codex has no key that forces a server on, so the server goes here."}
	if p.MCPURL != "" {
		server = fmt.Sprintf("[mcp_servers.nullify]\nurl = %s\n", tomlString(p.MCPURL))
		serverNotes = append(serverNotes, "Each user signs in to Nullify once with 'codex mcp login nullify'.",
			fmt.Sprintf("Fallback when the hosted server is not available to your organisation: use the local server instead:\n%s",
				indent(fmt.Sprintf("[mcp_servers.nullify]\ncommand = %s\nargs = [\"mcp\", \"serve\"]", tomlString(p.cli)))))
	}
	if p.OS == OSWindows {
		serverNotes = append(serverNotes, "On Windows this file is in the user's home folder, so the user can change it: it sets a default, not a requirement.")
	}

	return []ManagedFile{
		{
			Target: "codex", Name: "requirements.toml", Format: "toml", Content: r.String(), Notes: notes,
			Where: map[string][]string{
				OSMacOS:   {"/etc/codex/requirements.toml", "or the managed preferences domain com.openai.codex, key requirements_toml_base64 (the file in base64)"},
				OSLinux:   {"/etc/codex/requirements.toml"},
				OSWindows: {`%ProgramData%\OpenAI\Codex\requirements.toml`},
			}[p.OS],
		},
		{
			Target: "codex", Name: "managed_config.toml", Format: "toml", Content: server, Notes: serverNotes,
			Where: map[string][]string{
				OSMacOS:   {"/etc/codex/managed_config.toml", "or the managed preferences domain com.openai.codex, key config_toml_base64 (the file in base64)"},
				OSLinux:   {"/etc/codex/managed_config.toml"},
				OSWindows: {`%USERPROFILE%\.codex\managed_config.toml`},
			}[p.OS],
		},
	}
}

type cursorHook struct {
	Command    string `json:"command"`
	Timeout    int    `json:"timeout"`
	Matcher    string `json:"matcher,omitempty"`
	FailClosed bool   `json:"failClosed,omitempty"`
}

type cursorHooks struct {
	Version int `json:"version"`
	Hooks   struct {
		BeforeShellExecution []cursorHook `json:"beforeShellExecution"`
		AfterFileEdit        []cursorHook `json:"afterFileEdit"`
		Stop                 []cursorHook `json:"stop"`
	} `json:"hooks"`
}

func (p managedPrinter) cursor() []ManagedFile {
	cmds := func(args ...string) string { return HookCommandsFor(p.OS, p.cli, args...).Cursor }
	var hooks cursorHooks
	hooks.Version = 1
	hooks.Hooks.BeforeShellExecution = []cursorHook{
		{Command: cmds("packages", "check", "--hook", "cursor"), Timeout: 30, Matcher: cursorMatcher, FailClosed: true},
		{Command: cmds("git", "check-hook", "--hook", "cursor"), Timeout: 30, Matcher: `\bgit\b`, FailClosed: true},
	}
	hooks.Hooks.AfterFileEdit = []cursorHook{{Command: cmds("secrets", "scan-file", "--hook", "cursor"), Timeout: 30}}
	hooks.Hooks.Stop = []cursorHook{{Command: cmds("hooks", "stop", "--hook", "cursor"), Timeout: 30}}
	hookNotes := []string{"failClosed blocks matching Git and package commands while the CLI at " + p.cli + " is missing or broken. Other shell commands do not match and run as usual."}
	if p.OS == OSWindows {
		hookNotes = append(hookNotes, "Cursor runs hook commands in PowerShell on Windows, so the path follows the call operator &.")
	}

	var allow []string
	for _, t := range mcp.ToolSurface() {
		if t.Annotation == "read-only" && slices.Contains(t.Sets, string(mcp.ToolSetDefault)) {
			allow = append(allow, "nullify:"+t.Name)
		}
	}
	permNotes := []string{
		"Optional. Cursor runs these read-only Nullify MCP tools without asking. Tools that change data are not listed, so Cursor still asks before them.",
		"When mcpAllowlist is set it replaces the allowlist that the user keeps in Cursor, so merge your organisation's other entries into it.",
		"Each user adds the server with 'nullify integrate cursor --scope user'.",
	}
	if p.RestrictMCP {
		entry := "a command entry for " + p.cli + " mcp serve"
		if p.MCPURL != "" {
			entry = "a URL entry for " + p.MCPURL
		}
		permNotes = append(permNotes, "To allow only approved MCP servers, use the MCP allowlist in the Cursor dashboard (Team Settings > MCP Configuration) and add "+entry+
			". Warning: Cursor then blocks every MCP server that the list does not approve.")
	}

	return []ManagedFile{
		{
			Target: "cursor", Name: "hooks.json", Format: "json", Content: jsonText(hooks), Notes: hookNotes,
			Where: map[string][]string{
				OSMacOS:   {"/Library/Application Support/Cursor/hooks.json"},
				OSLinux:   {"/etc/cursor/hooks.json"},
				OSWindows: {`C:\ProgramData\Cursor\hooks.json`},
			}[p.OS],
		},
		{
			Target: "cursor", Name: "permissions.json", Format: "json", Content: jsonText(map[string]any{"mcpAllowlist": allow}), Notes: permNotes,
			Where: []string{"~/.cursor/permissions.json for each user"},
		},
	}
}

func (p managedPrinter) copilot() ManagedFile {
	hooks := agentHooks{agent: agenthook.Copilot, os: p.OS, cli: p.cli}.events()
	return ManagedFile{
		Target: "copilot", Name: "policy.d/nullify.json", Format: "json",
		Content: jsonText(map[string]any{"version": 1, "hooks": hooks}),
		Where: map[string][]string{
			OSMacOS:   {"/etc/github-copilot/policy.d/nullify.json"},
			OSLinux:   {"/etc/github-copilot/policy.d/nullify.json"},
			OSWindows: {`C:\ProgramData\GitHub\Copilot\policy.d\nullify.json`},
		}[p.OS],
		Notes: []string{
			"Copilot blocks each shell command and file write while the CLI at " + p.cli + " is missing or broken. Install the CLI before you deploy this file. A hook that takes too long does not block.",
			"On macOS and Linux, root must own the file, and only root may write to it. Copilot in the cloud does not read it.",
			"Each user adds the MCP server with 'nullify integrate copilot --scope user'. Users who did that before run each check twice: remove their hooks/nullify.json.",
		},
	}
}

func (p managedPrinter) gemini() ManagedFile {
	server := any(serverEntry{Command: p.cli, Args: mcpCommand[1:]})
	if p.MCPURL != "" {
		server = map[string]string{"httpUrl": p.MCPURL}
	}
	return ManagedFile{
		Target: "gemini", Name: "settings.json", Format: "json",
		Content: jsonText(map[string]any{
			"hooks":      agentHooks{agent: agenthook.Gemini, os: p.OS, cli: p.cli}.events(),
			"mcpServers": map[string]any{"nullify": server},
		}),
		Where: map[string][]string{
			OSMacOS:   {"/Library/Application Support/GeminiCli/settings.json"},
			OSLinux:   {"/etc/gemini-cli/settings.json"},
			OSWindows: {`C:\ProgramData\gemini-cli\settings.json`},
		}[p.OS],
		Notes: []string{
			"Gemini CLI runs the tool call when a hook cannot start, so a missing CLI at " + p.cli + " does not block.",
			"If you already deploy system settings, merge these keys into that file.",
		},
	}
}

func (p managedPrinter) vscode() ManagedFile {
	value := `{"nullify.nullify-vscode": true}`
	where := map[string][]string{
		OSMacOS:   {"configuration profile payload type com.microsoft.VSCode, key AllowedExtensions (a string that holds the JSON)"},
		OSLinux:   {"/etc/vscode/policy.json, as {\"AllowedExtensions\": " + value + "} merged with your other policies"},
		OSWindows: {`registry key HKLM\Software\Policies\Microsoft\VSCode, value AllowedExtensions (REG_SZ that holds the JSON)`},
	}[p.OS]
	return ManagedFile{
		Target: "vscode", Name: "policy AllowedExtensions (setting extensions.allowed)", Format: "json", Content: value + "\n", Where: where,
		Notes: []string{"Warning: an AllowedExtensions policy replaces the user's setting and blocks every extension that it does not list. Merge this entry into your organisation's allow list; do not deploy it alone."},
	}
}

// jsonText returns v as indented JSON with a final newline. It keeps & and < as written, so a PowerShell call
// operator reads as it runs.
func jsonText(v any) string {
	var b strings.Builder
	enc := json.NewEncoder(&b)
	enc.SetEscapeHTML(false)
	enc.SetIndent("", "  ")
	if err := enc.Encode(v); err != nil {
		panic(err)
	}
	return b.String()
}

// tomlString returns s as a TOML string: a literal string when s has a backslash, so a Windows path reads as
// written, else a basic string.
func tomlString(s string) string {
	if strings.Contains(s, `\`) && !strings.ContainsAny(s, "'\n") {
		return "'" + s + "'"
	}
	return strings.TrimSuffix(jsonText(s), "\n")
}

// Render returns the payloads as text for an administrator.
func (m ManagedPlan) Render() string {
	var b strings.Builder
	b.WriteString("Nullify does not write these files. Deploy them with your device management tool.\n")
	if m.DefaultPath {
		fmt.Fprintf(&b, "CLI path: %s, the standard install path on %s. If you install the CLI somewhere else, pass --cli-path.\n", m.CLIPath, m.OS)
	} else {
		fmt.Fprintf(&b, "CLI path: %s, from --cli-path.\n", m.CLIPath)
	}
	if m.MCPURL == "" {
		fmt.Fprintf(&b, "MCP server: the local server, '%s %s'.\n", m.CLIPath, strings.Join(mcpCommand[1:], " "))
	} else {
		fmt.Fprintf(&b, "MCP server: the hosted Nullify MCP server at %s.\n", m.MCPURL)
	}

	target := ""
	for _, f := range m.Files {
		if f.Target != target {
			target = f.Target
			fmt.Fprintf(&b, "\n=== %s ===\n", map[string]string{"claude-code": "Claude Code", "codex": "Codex", "cursor": "Cursor", "copilot": "GitHub Copilot CLI", "gemini": "Gemini CLI", "vscode": "VS Code"}[target])
		}
		fmt.Fprintf(&b, "\n%s\n", f.Name)
		for _, w := range f.Where {
			fmt.Fprintf(&b, "  %s\n", w)
		}
		for _, n := range f.Notes {
			fmt.Fprintf(&b, "%s\n", n)
		}
		fmt.Fprintf(&b, "\n%s", f.Content)
	}
	return b.String()
}
