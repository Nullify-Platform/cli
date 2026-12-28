package managed

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"maps"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"time"
)

// Status is the result of one compliance check.
type Status string

const (
	// StatusOK: the device complies.
	StatusOK Status = "ok"
	// StatusDrift: the device does not comply.
	StatusDrift Status = "drift"
	// StatusUnknown: the check could not confirm compliance. It counts as drift.
	StatusUnknown Status = "unknown"
	// StatusMissing: the managed settings are missing or not valid.
	StatusMissing Status = "missing"
	// StatusWarning: something to look at that does not stop compliance, such as an unknown key.
	StatusWarning Status = "warning"
)

// helperTimeout bounds 'nullify-pkg status'.
const helperTimeout = 15 * time.Second

// Check is one compliance check.
type Check struct {
	Name   string   `json:"name"`
	Status Status   `json:"status"`
	Detail string   `json:"detail"`
	Items  []string `json:"items,omitempty"`
}

// Report is the compliance report of the device.
type Report struct {
	// Present is false when no managed settings file was found or the files could not be read.
	Present bool     `json:"present"`
	Files   []string `json:"files"`
	Checks  []Check  `json:"checks"`
}

// Compliant reports whether the managed settings are present and every check is ok or a warning.
func (r Report) Compliant() bool {
	if !r.Present {
		return false
	}
	for _, c := range r.Checks {
		if c.Status == StatusDrift || c.Status == StatusUnknown {
			return false
		}
	}
	return true
}

// IntegrationPaths are the files of the editor and agent integrations that the audit reads.
type IntegrationPaths struct {
	// ClaudeDir holds Claude Code's managed-settings.json, managed-settings.d and managed-mcp.json.
	ClaudeDir string
	// ClaudePlist is the macOS managed preferences file of Claude Code, or "".
	ClaudePlist string
	// CodexRequirements is Codex's requirements.toml.
	CodexRequirements string
	// CodexPlist is the macOS managed preferences file of Codex, or "".
	CodexPlist string
	// CursorPermissions is ~/.cursor/permissions.json. It is optional: the audit reports it as information.
	CursorPermissions string
	// CursorHooks is Cursor's enterprise hooks.json.
	CursorHooks string
	// VSCodeExtensions are the folders where VS Code installs extensions.
	VSCodeExtensions []string
	// VSCodePolicy is the VS Code policy file on Linux, or "".
	VSCodePolicy string
}

// DefaultIntegrationPaths returns the integration files on goos for the user with home folder home. On Windows the
// folders come from the system, not from %ProgramFiles% or %ProgramData%, which a user can change; if the system
// cannot give them, the default folders are used. The environment is not read.
func DefaultIntegrationPaths(goos, home string) (IntegrationPaths, error) {
	p := IntegrationPaths{
		CursorPermissions: filepath.Join(home, ".cursor", "permissions.json"),
		VSCodeExtensions: []string{filepath.Join(home, ".vscode", "extensions"), filepath.Join(home, ".vscode-server", "extensions"),
			filepath.Join(home, ".cursor", "extensions")},
	}
	switch goos {
	case "darwin":
		p.ClaudeDir = "/Library/Application Support/ClaudeCode"
		p.ClaudePlist = "/Library/Managed Preferences/com.anthropic.claudecode.plist"
		p.CodexRequirements = "/etc/codex/requirements.toml"
		p.CodexPlist = "/Library/Managed Preferences/com.openai.codex.plist"
		p.CursorHooks = "/Library/Application Support/Cursor/hooks.json"
	case "windows":
		programFiles, programData, err := windowsFolders()
		if err != nil {
			return IntegrationPaths{}, err
		}
		p.ClaudeDir = filepath.Join(programFiles, "ClaudeCode")
		p.CodexRequirements = filepath.Join(programData, "OpenAI", "Codex", "requirements.toml")
		p.CursorHooks = filepath.Join(programData, "Cursor", "hooks.json")
	default:
		p.ClaudeDir = "/etc/claude-code"
		p.CodexRequirements = "/etc/codex/requirements.toml"
		p.CursorHooks = "/etc/cursor/hooks.json"
		p.VSCodePolicy = "/etc/vscode/policy.json"
	}
	return p, nil
}

// AuditConfig is the input of Audit.
type AuditConfig struct {
	Settings *Settings
	// LoadErr is the error of Load. With an error, the report has only the settings check.
	LoadErr error
	// Version is the check of the CLI version against minimumVersion, which the caller makes.
	Version Check
	Env     func(string) string
	// Packages are the configuration files of the package managers.
	Packages PackagePaths
	// Integrations are the files of the editor and agent integrations.
	Integrations IntegrationPaths
	// GatewayHost returns the host of the organisation's package firewall gateway.
	GatewayHost func(ctx context.Context) (string, error)
	// PackageRoute verifies one pinned launcher and returns its ecosystem.
	PackageRoute func(settings *Settings, name string) (string, error)
	// PackageGate checks the system helper against the exact gateway and ecosystem.
	PackageGate func(ctx context.Context, host, ecosystem string) error
	// LookPath finds a program on PATH, as exec.LookPath does.
	LookPath func(file string) (string, error)
	// GitHooks returns the state of each required git hook in the repository of the working folder: "installed", or
	// what is wrong. ok is false outside a git repository.
	GitHooks func(ctx context.Context, names []string) (states map[string]string, ok bool, err error)
	// HostedMCP returns the URL of the hosted Nullify MCP server, or "" and a note that says why the agents use the
	// local server ('nullify mcp serve') instead, and names the answer of the hosted server. nil: the audit does not check the MCP server.
	HostedMCP func(ctx context.Context) (url, note string)
}

// Audit checks that the device complies with the managed settings, see docs/managed-settings.md section 4.
func Audit(ctx context.Context, cfg AuditConfig) Report {
	s := cfg.Settings
	if cfg.LoadErr != nil {
		return Report{Files: []string{}, Checks: []Check{{Name: "Managed settings", Status: StatusMissing, Detail: cfg.LoadErr.Error()}}}
	}
	if !s.Present() {
		return Report{Files: []string{}, Checks: []Check{{Name: "Managed settings", Status: StatusMissing,
			Detail: "No managed settings were found on this device, so it is not managed by your organisation."}}}
	}

	r := Report{Present: true, Files: s.Files}
	settingsCheck := Check{Name: "Managed settings", Status: StatusOK, Items: s.Files,
		Detail: fmt.Sprintf("Read %d %s. Each is owned by an administrator and only an administrator can change it.",
			len(s.Files), plural(len(s.Files), "file", "files"))}
	if len(s.Unknown) > 0 {
		settingsCheck.Status = StatusWarning
		settingsCheck.Detail += " This CLI does not know these keys, so they have no effect: " + strings.Join(s.Unknown, ", ") + "."
	}
	r.Checks = append(r.Checks, settingsCheck, cfg.Version)

	if s.RequiredGuardrails.PackagePolicy {
		r.Checks = append(r.Checks, auditPackages(ctx, cfg)...)
	}
	if len(s.RequiredGuardrails.GitHooks) > 0 {
		r.Checks = append(r.Checks, auditGitHooks(ctx, cfg))
	}
	var hostedUnavailable bool
	if cfg.HostedMCP != nil && len(s.RequiredIntegrations) > 0 {
		hosted := auditHostedMCP(ctx, cfg)
		hostedUnavailable = hosted.Status == StatusWarning
		r.Checks = append(r.Checks, hosted)
	}
	for _, target := range s.RequiredIntegrations {
		r.Checks = append(r.Checks, auditIntegration(ctx, cfg, target, hostedUnavailable))
	}
	return r
}

// auditHostedMCP says which Nullify MCP server the agents can use. The local server is compliant too, so its check
// is a warning, never drift.
func auditHostedMCP(ctx context.Context, cfg AuditConfig) Check {
	url, note := cfg.HostedMCP(ctx)
	if url != "" {
		return Check{Name: "Nullify MCP server", Status: StatusOK, Detail: "The hosted Nullify MCP server answers at " + url + "."}
	}
	return Check{Name: "Nullify MCP server", Status: StatusWarning, Detail: note}
}

func plural(n int, one, many string) string {
	if n == 1 {
		return one
	}
	return many
}

// auditPackages checks that the package managers resolve through the firewall gateway, and reads the device helper.
func auditPackages(ctx context.Context, cfg AuditConfig) []Check {
	if cfg.Settings.RequiredGuardrails.PackageGateway != "" {
		return auditPinnedPackages(ctx, cfg)
	}
	helper, protected := auditHelper(ctx, cfg)

	check := Check{Name: "Package managers"}
	registries, readErr := ReadRegistries(cfg.Packages, cfg.Env)
	gateway, gatewayErr := cfg.GatewayHost(ctx)
	var off []string
	for _, m := range Managers {
		used, shadowed := Effective(registries, m)
		for _, reg := range used {
			line := fmt.Sprintf("%s: %s (%s, %s)", m, reg.URL, reg.Source, reg.Scope)
			if reg.Extra {
				line += ", extra index"
			}
			check.Items = append(check.Items, line)
			if gateway != "" && !throughGateway(reg.URL, gateway) {
				off = append(off, line)
			}
		}
		for _, sh := range shadowed {
			check.Items = append(check.Items, fmt.Sprintf("%s: %s (%s, %s) is overridden by a %s setting",
				m, sh.URL, sh.Source, sh.Scope, used[0].Scope))
		}
	}

	switch {
	case readErr != nil:
		check.Status, check.Detail = StatusUnknown, "Some package manager settings could not be read: "+readErr.Error()
	case gatewayErr != nil && protected:
		check.Status, check.Detail = StatusOK, "The device helper protects this device. The firewall gateway could not be confirmed "+
			"for the settings below: "+gatewayErr.Error()
	case gatewayErr != nil:
		check.Status, check.Detail = StatusUnknown, "The firewall gateway could not be confirmed, so these settings could not be "+
			"compared with it: "+gatewayErr.Error()
	case len(off) > 0 && protected:
		check.Status, check.Detail = StatusOK, fmt.Sprintf("The device helper protects this device. These settings do not name "+
			"the gateway %s: %s", gateway, strings.Join(off, "; "))
	case len(off) > 0:
		check.Status, check.Detail = StatusDrift, fmt.Sprintf("These settings do not go through the firewall gateway %s: %s",
			gateway, strings.Join(off, "; "))
	default:
		check.Status, check.Detail = StatusOK, "Every package manager goes through the firewall gateway "+gateway+"."
	}
	return []Check{check, helper}
}

func auditPinnedPackages(ctx context.Context, cfg AuditConfig) []Check {
	guard := cfg.Settings.RequiredGuardrails
	launchers := Check{Name: "Package managers", Status: StatusOK, Detail: "Each configured launcher resolves to this CLI and has a trusted native executable."}
	helper := Check{Name: "Device helper", Status: StatusOK, Detail: "The system helper verified the configured gateway and enforcement checks."}
	ecosystems := make(map[string]bool)
	if len(guard.PackageManagerPaths) == 0 {
		launchers.Status = StatusWarning
		launchers.Detail = "No managed package launchers are configured. Only the npm gateway probe runs."
		ecosystems["npm"] = true
	}
	for _, name := range slices.Sorted(maps.Keys(guard.PackageManagerPaths)) {
		if cfg.PackageRoute == nil {
			launchers.Status = StatusUnknown
			launchers.Detail = "The CLI could not verify the configured package launchers."
			break
		}
		eco, err := cfg.PackageRoute(cfg.Settings, name)
		if eco != "" {
			ecosystems[eco] = true
		}
		if err != nil || eco == "" {
			launchers.Status = StatusDrift
			launchers.Detail = "Check the listed launchers, managed PATH, packageManagerPaths and local source overrides."
			launchers.Items = append(launchers.Items, name)
		}
	}

	if len(ecosystems) == 0 || cfg.PackageGate == nil {
		helper.Status = StatusUnknown
		helper.Detail = "The CLI could not check the system helper against the configured gateway."
	} else {
		for _, eco := range slices.Sorted(maps.Keys(ecosystems)) {
			if err := cfg.PackageGate(ctx, guard.PackageGateway, eco); err != nil {
				helper.Status = StatusUnknown
				helper.Detail = "The system helper could not verify enforcement. Check its installation, enrollment, gateway and outbound network policy."
				helper.Items = append(helper.Items, eco)
			}
		}
	}
	return []Check{launchers, helper}
}

// throughGateway reports whether a registry URL is on the gateway host or below it.
func throughGateway(raw, gateway string) bool {
	h, g := RegistryHost(raw), strings.ToLower(gateway)
	return h != "" && (h == g || strings.HasSuffix(h, "."+g))
}

// auditHelper reads 'nullify-pkg status'. It never runs 'nullify-pkg selftest', which writes files.
func auditHelper(ctx context.Context, cfg AuditConfig) (Check, bool) {
	check := Check{Name: "Device helper"}
	path, err := cfg.LookPath("nullify-pkg")
	if err != nil {
		check.Status, check.Detail = StatusWarning, "nullify-pkg is not installed, so the device helper does not protect this device."
		return check, false
	}
	ctx, cancel := context.WithTimeout(ctx, helperTimeout)
	defer cancel()

	out, _ := exec.CommandContext(ctx, path, "status", "--json").Output()
	var status helperStatus
	if json.Unmarshal(out, &status) == nil && status.State != "" {
		return helperCheck(check, status)
	}

	out, err = exec.CommandContext(ctx, path, "status").Output()
	lines := strings.Split(strings.TrimSpace(string(out)), "\n")
	first := strings.TrimSpace(lines[0])
	switch {
	case first == "Protected.":
		check.Status, check.Detail = StatusOK, "nullify-pkg status: Protected."
		return check, true
	case strings.HasPrefix(first, "Not protected"):
		check.Status, check.Detail = StatusDrift, "nullify-pkg status: "+first
		for _, l := range lines[1:] {
			if l = strings.TrimSpace(l); strings.HasPrefix(l, "-") || strings.HasPrefix(l, "•") {
				check.Items = append(check.Items, strings.TrimSpace(strings.TrimLeft(l, "-• ")))
			}
		}
	case err != nil:
		check.Status, check.Detail = StatusUnknown, "nullify-pkg status did not run: "+err.Error()
	default:
		check.Status, check.Detail = StatusUnknown, fmt.Sprintf("nullify-pkg status gave an answer that this CLI does not know: %q", first)
	}
	return check, false
}

// helperStatus is the part of 'nullify-pkg status --json' that the audit reads.
type helperStatus struct {
	State    string   `json:"state"`
	Problems []string `json:"problems"`
	DeviceID string   `json:"deviceId"`
}

// helperCheck turns the state of 'nullify-pkg status --json' into a check.
func helperCheck(check Check, status helperStatus) (Check, bool) {
	check.Items = status.Problems
	switch status.State {
	case "protected":
		check.Status, check.Detail = StatusOK, "nullify-pkg status: protected."
		return check, true
	case "overridden", "config_missing", "egress_open", "not_enrolled", "revoked", "token_expired":
		check.Status, check.Detail = StatusDrift, "nullify-pkg status: "+strings.ReplaceAll(status.State, "_", " ")+"."
	default:
		check.Status, check.Detail = StatusUnknown, fmt.Sprintf("nullify-pkg status gave a state that this CLI does not know: %q", status.State)
	}
	return check, false
}

func auditGitHooks(ctx context.Context, cfg AuditConfig) Check {
	check := Check{Name: "Git hooks"}
	names := cfg.Settings.RequiredGuardrails.GitHooks
	states, inRepo, err := cfg.GitHooks(ctx, names)
	switch {
	case err != nil:
		check.Status, check.Detail = StatusUnknown, "The git hooks could not be read: "+err.Error()
		return check
	case !inRepo:
		check.Status, check.Detail = StatusOK, "Not in a git repository. Run this in a repository to check its git hooks."
		return check
	}
	check.Status, check.Detail = StatusOK, "The required git hooks are installed in this repository."
	for _, name := range names {
		state := states[name]
		check.Items = append(check.Items, name+": "+state)
		if state != "installed" {
			check.Status = StatusDrift
			check.Detail = "This repository is missing required git hooks. Run 'nullify hooks install --pre-commit --pre-push', or " +
				"start 'nullify' here, which installs them."
		}
	}
	return check
}

// auditIntegration checks that target is configured on the device.
func auditIntegration(ctx context.Context, cfg AuditConfig, target string, hostedUnavailable bool) Check {
	p := cfg.Integrations
	switch target {
	case "claude-code":
		return auditClaudeCode(ctx, p, hostedUnavailable)
	case "codex":
		return auditCodex(ctx, p)
	case "cursor":
		return auditCursor(p)
	case "vscode":
		return auditVSCode(p)
	}
	return Check{Name: "Integration " + target, Status: StatusUnknown,
		Detail: "This CLI cannot check " + target + " yet. Check its setup by hand."}
}

// claudeSettings is the part of Claude Code's managed settings that the audit reads.
type claudeSettings struct {
	Hooks map[string][]struct {
		Hooks []struct {
			Command string   `json:"command"`
			Args    []string `json:"args"`
		} `json:"hooks"`
	} `json:"hooks"`
	AllowedMcpServers []struct {
		ServerName string `json:"serverName"`
	} `json:"allowedMcpServers"`
	MCPServers        map[string]json.RawMessage `json:"mcpServers"`
	ManagedMcpServers json.RawMessage            `json:"managedMcpServers"`
}

func auditClaudeCode(ctx context.Context, p IntegrationPaths, hostedUnavailable bool) Check {
	check := Check{Name: "Integration claude-code"}
	files := []string{filepath.Join(p.ClaudeDir, "managed-settings.json")}
	if entries, err := os.ReadDir(filepath.Join(p.ClaudeDir, "managed-settings.d")); err == nil {
		for _, e := range entries {
			if strings.HasSuffix(e.Name(), ".json") && !strings.HasPrefix(e.Name(), ".") {
				files = append(files, filepath.Join(p.ClaudeDir, "managed-settings.d", e.Name()))
			}
		}
	}
	files = append(files, filepath.Join(p.ClaudeDir, "managed-mcp.json"))

	commands := map[string][]string{}
	mcp := false
	var problems []string
	read := func(path string, data []byte) {
		var s claudeSettings
		if err := json.Unmarshal(data, &s); err != nil {
			problems = append(problems, fmt.Sprintf("%s does not parse: %s", path, err))
			return
		}
		check.Items = append(check.Items, "read "+path)
		for event, groups := range s.Hooks {
			for _, g := range groups {
				for _, h := range g.Hooks {
					commands[event] = append(commands[event], strings.TrimSpace(h.Command+" "+strings.Join(h.Args, " ")))
				}
			}
		}
		_, inMCP := s.MCPServers["nullify"]
		mcp = mcp || inMCP || bytes.Contains(s.ManagedMcpServers, []byte(`"nullify"`)) || slices.ContainsFunc(s.AllowedMcpServers, func(a struct {
			ServerName string `json:"serverName"`
		}) bool {
			return a.ServerName == "nullify"
		})
	}
	for _, f := range files {
		data, err := os.ReadFile(f)
		switch {
		case errors.Is(err, fs.ErrNotExist):
			continue
		case err != nil:
			problems = append(problems, fmt.Sprintf("%s cannot be read: %s", f, err))
			continue
		}
		read(f, data)
	}
	if p.ClaudePlist != "" {
		if data, ok, err := plistJSON(ctx, p.ClaudePlist); err != nil {
			problems = append(problems, err.Error())
		} else if ok {
			read(p.ClaudePlist, data)
		}
	}

	for _, want := range []string{"packages check", "git check-hook", "secrets scan-file"} {
		event := "PreToolUse"
		if want == "secrets scan-file" {
			event = "PostToolUse"
		}
		if !slices.ContainsFunc(commands[event], func(c string) bool { return runsHook(c, want, "claude-code") }) {
			problems = append(problems, fmt.Sprintf("no managed hook runs 'nullify %s --hook claude-code'", want))
		}
	}
	if !mcp {
		if hostedUnavailable && len(problems) == 0 {
			check.Status = StatusWarning
			check.Detail = "Claude Code's managed Nullify hooks are installed. The hosted MCP server did not answer and no managed file names the Nullify MCP server, which can occur with the default installer fallback."
			return check
		}
		problems = append(problems, "no managed file names the Nullify MCP server")
	}
	return integrationResult(check, problems, "Claude Code's managed settings start the Nullify MCP server and run the Nullify hooks.",
		"nullify integrate claude-code --managed --print")
}

func integrationResult(check Check, problems []string, okText, fix string) Check {
	if len(problems) == 0 {
		check.Status, check.Detail = StatusOK, okText
		return check
	}
	check.Status = StatusDrift
	check.Detail = strings.Join(problems, "; ") + ". Ask your IT team to deploy the payload of '" + fix + "'."
	return check
}

func auditCodex(ctx context.Context, p IntegrationPaths) Check {
	check := Check{Name: "Integration codex"}
	var problems []string
	var requirements []string
	data, err := os.ReadFile(p.CodexRequirements)
	switch {
	case err == nil:
		check.Items = append(check.Items, "read "+p.CodexRequirements)
		requirements = append(requirements, string(data))
	case !errors.Is(err, fs.ErrNotExist):
		problems = append(problems, fmt.Sprintf("%s cannot be read: %s", p.CodexRequirements, err))
	}
	if p.CodexPlist != "" {
		if raw, ok, err := plistJSON(ctx, p.CodexPlist); err != nil {
			problems = append(problems, err.Error())
		} else if ok {
			var prefs struct {
				Requirements string `json:"requirements_toml_base64"`
			}
			if err := json.Unmarshal(raw, &prefs); err == nil {
				decoded, err := base64.StdEncoding.DecodeString(prefs.Requirements)
				if err == nil {
					requirements = append(requirements, string(decoded))
				}
				check.Items = append(check.Items, "read "+p.CodexPlist)
			}
		}
	}

	var lines []string
	for _, line := range strings.Split(strings.Join(requirements, "\n"), "\n") {
		if line = strings.TrimSpace(line); line != "" && !strings.HasPrefix(line, "#") {
			lines = append(lines, line)
		}
	}
	var preCommands []string
	inPreTool := false
	for _, line := range lines {
		if strings.HasPrefix(line, "[") {
			inPreTool = line == "[[hooks.PreToolUse.hooks]]"
		} else if inPreTool && strings.HasPrefix(line, "command ") {
			preCommands = append(preCommands, line)
		}
	}
	for _, want := range []string{"packages check", "git check-hook"} {
		if !slices.ContainsFunc(preCommands, func(line string) bool { return runsHook(line, want, "codex") }) {
			problems = append(problems, fmt.Sprintf("Codex requirements do not run 'nullify %s --hook codex' in a [[hooks.PreToolUse]] hook", want))
		}
	}
	if slices.ContainsFunc(lines, func(line string) bool { return strings.HasPrefix(line, "[mcp_servers.nullify") }) {
		check.Items = append(check.Items, "info: Codex requirements allow the Nullify MCP server")
	} else {
		check.Items = append(check.Items, "info: Codex requirements do not name the Nullify MCP server (optional)")
	}
	return integrationResult(check, problems, "Codex requirements run the Nullify Git and package checks.", "nullify integrate codex --managed --print")
}

func auditCursor(p IntegrationPaths) Check {
	check := Check{Name: "Integration cursor"}
	var problems []string
	data, err := os.ReadFile(p.CursorHooks)
	switch {
	case errors.Is(err, fs.ErrNotExist):
		problems = append(problems, p.CursorHooks+" does not exist")
	case err != nil:
		problems = append(problems, fmt.Sprintf("%s cannot be read: %s", p.CursorHooks, err))
	default:
		check.Items = append(check.Items, "read "+p.CursorHooks)
		type shellHook struct {
			Command    string `json:"command"`
			FailClosed bool   `json:"failClosed"`
		}
		var hooks struct {
			Hooks map[string][]shellHook `json:"hooks"`
		}
		if err := json.Unmarshal(data, &hooks); err != nil {
			problems = append(problems, fmt.Sprintf("%s does not parse: %s", p.CursorHooks, err))
		} else {
			for _, want := range []string{"packages check", "git check-hook"} {
				if !slices.ContainsFunc(hooks.Hooks["beforeShellExecution"], func(h shellHook) bool {
					return h.FailClosed && runsHook(h.Command, want, "cursor")
				}) {
					problems = append(problems, fmt.Sprintf("%s needs 'nullify %s --hook cursor' with failClosed before shell commands", p.CursorHooks, want))
				}
			}
		}
	}

	perms, err := os.ReadFile(p.CursorPermissions)
	var allow struct {
		MCPAllowlist []string `json:"mcpAllowlist"`
	}
	switch {
	case err == nil && json.Unmarshal(perms, &allow) == nil && slices.ContainsFunc(allow.MCPAllowlist, func(e string) bool { return strings.HasPrefix(e, "nullify:") }):
		check.Items = append(check.Items, "info: "+p.CursorPermissions+" allows Nullify MCP tools")
	default:
		check.Items = append(check.Items, "info: "+p.CursorPermissions+" does not allow Nullify MCP tools (optional)")
	}
	return integrationResult(check, problems, "Cursor's enterprise hooks run the Nullify Git and package checks.", "nullify integrate cursor --managed --print")
}

// runsHook reports whether a hook command runs 'nullify <sub> --hook <agent>'. The nullify program may be given by
// an absolute path, such as /opt/nullify/bin/nullify or "C:\Program Files\Nullify\nullify.exe".
func runsHook(command, sub, agent string) bool {
	return strings.Contains(command, "nullify") && strings.Contains(command, sub) && strings.Contains(command, "--hook "+agent)
}

func auditVSCode(p IntegrationPaths) Check {
	check := Check{Name: "Integration vscode"}
	var problems []string
	installed := ""
	for _, dir := range p.VSCodeExtensions {
		matches, _ := filepath.Glob(filepath.Join(dir, "nullify.nullify-vscode-*"))
		if len(matches) > 0 {
			installed = matches[0]
			break
		}
	}
	if installed == "" {
		problems = append(problems, "the extension nullify.nullify-vscode is not installed in "+strings.Join(p.VSCodeExtensions, " or "))
	} else {
		check.Items = append(check.Items, "installed: "+installed)
	}
	if p.VSCodePolicy != "" {
		data, err := os.ReadFile(p.VSCodePolicy)
		switch {
		case errors.Is(err, fs.ErrNotExist):
		case err != nil:
			problems = append(problems, fmt.Sprintf("%s cannot be read: %s", p.VSCodePolicy, err))
		default:
			var policy struct {
				AllowedExtensions json.RawMessage `json:"AllowedExtensions"`
			}
			if err := json.Unmarshal(data, &policy); err != nil {
				problems = append(problems, fmt.Sprintf("%s does not parse: %s", p.VSCodePolicy, err))
			} else if len(policy.AllowedExtensions) > 0 && !allowsExtension(policy.AllowedExtensions) {
				problems = append(problems, p.VSCodePolicy+" sets AllowedExtensions without nullify.nullify-vscode")
			}
		}
	} else {
		check.Items = append(check.Items, "the AllowedExtensions policy is not read on this system")
	}
	return integrationResult(check, problems, "The Nullify VS Code extension is installed.", "nullify integrate vscode --managed --print")
}

// allowsExtension reports whether an AllowedExtensions value, an object or a JSON string of one, allows the Nullify
// extension.
func allowsExtension(raw json.RawMessage) bool {
	var text string
	if json.Unmarshal(raw, &text) == nil {
		raw = []byte(text)
	}
	var allowed map[string]json.RawMessage
	if json.Unmarshal(raw, &allowed) != nil {
		return false
	}
	for _, key := range []string{"nullify.nullify-vscode", "nullify"} {
		if v, ok := allowed[key]; ok && !bytes.Equal(bytes.TrimSpace(v), []byte("false")) {
			return true
		}
	}
	return false
}

// plistJSON converts a macOS preferences file to JSON. ok is false when it does not exist. Unlike the Nullify
// managed preferences, the owner is not checked, because the audit only reads it.
func plistJSON(ctx context.Context, path string) ([]byte, bool, error) {
	if _, err := os.Stat(path); errors.Is(err, fs.ErrNotExist) {
		return nil, false, nil
	}
	ctx, cancel := context.WithTimeout(ctx, plistTimeout)
	defer cancel()
	out, err := exec.CommandContext(ctx, "/usr/bin/plutil", "-convert", "json", "-o", "-", "--", path).Output()
	if err != nil {
		return nil, false, fmt.Errorf("%s cannot be converted with plutil: %w", path, err)
	}
	return out, true, nil
}

// ReportedIntegrations are the integration targets of a device report.
var ReportedIntegrations = []string{"claude-code", "codex", "cursor", "vscode"}

// AuditIntegrations checks every integration in ReportedIntegrations, also the ones that the settings do not require.
func AuditIntegrations(ctx context.Context, cfg AuditConfig) map[string]Check {
	out := map[string]Check{}
	hostedUnavailable := cfg.HostedMCP != nil && auditHostedMCP(ctx, cfg).Status == StatusWarning
	for _, target := range ReportedIntegrations {
		out[target] = auditIntegration(ctx, cfg, target, hostedUnavailable)
	}
	return out
}
