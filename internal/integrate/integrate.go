// Package integrate wires Nullify into coding agents and editors: it plans each change to their configuration,
// shows it, and applies it only when the caller asks.
package integrate

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"github.com/aymanbagabas/go-udiff"
)

// Targets are the agents and editors that integrate supports, in the order that help shows them.
var Targets = []string{"claude-code", "codex", "cursor", "vscode", "windsurf", "jetbrains"}

// Scopes of an integration.
const (
	ScopeProject = "project"
	ScopeUser    = "user"
)

// Errors of Plan and Apply.
var (
	ErrUnknownTarget       = errors.New("unknown target")
	ErrUnknownScope        = errors.New("unknown scope")
	ErrScopeNotSupported   = errors.New("scope not supported for this target")
	ErrUnreadableConfig    = errors.New("the configuration file cannot be read safely")
	ErrClaudeNotFound      = errors.New("the claude command is not on PATH")
	ErrChangedSincePlanned = errors.New("the file changed after the plan was made")
)

// BackupSuffix ends the name of the copy that Apply makes of a file before its first change.
const BackupSuffix = ".nullify-bak"

// Env is what a plan reads from the machine.
type Env struct {
	// Home is the home directory of the user.
	Home string
	// Dir is the working directory. The project is the git repository that holds it, else Dir.
	Dir string
	// Getenv reads an environment variable.
	Getenv func(key string) string
	// LookPath finds a command on PATH.
	LookPath func(file string) (string, error)
	// Run runs a command and returns its combined output.
	Run func(ctx context.Context, name string, args ...string) ([]byte, error)
	// MCPURL is the hosted Nullify MCP server that answered ProbeHostedMCP. Empty uses the local server,
	// 'nullify mcp serve'.
	MCPURL string
	// MCPNote tells the user why the plan uses the local server. Empty adds no note.
	MCPNote string
}

// FileChange is a file that a plan writes. Before is nil when the file does not exist.
type FileChange struct {
	Path   string
	Before []byte
	After  []byte
}

// Plan is what an integration changes. Files and Commands hold only real changes, so a plan with neither changes
// nothing.
type Plan struct {
	Target string
	Scope  string
	Files  []FileChange
	// Commands are commands to run, such as 'claude mcp add'.
	Commands [][]string
	// Unchanged names each part that is already set up.
	Unchanged []string
	// Notes are steps that a person does by hand, such as installing an editor extension.
	Notes []string
}

// Empty reports whether the plan changes nothing.
func (p Plan) Empty() bool {
	return len(p.Files) == 0 && len(p.Commands) == 0
}

// mcpCommand is the command that every client runs to start the Nullify MCP server.
var mcpCommand = []string{"nullify", "mcp", "serve"}

// serverEntry is an MCP server entry, with its keys in the order that the client documentation shows them.
type serverEntry struct {
	Type    string   `json:"type,omitempty"`
	Command string   `json:"command"`
	Args    []string `json:"args"`
}

// stdioServer is the MCP server entry of Claude Code, Cursor and VS Code.
var stdioServer = serverEntry{Type: "stdio", Command: mcpCommand[0], Args: mcpCommand[1:]}

// Build plans the integration of target at scope. An empty scope is the default of the target: project, except
// for Codex, whose MCP server is in the user configuration.
func Build(env Env, target, scope string) (Plan, error) {
	if !slices.Contains(Targets, target) {
		return Plan{}, fmt.Errorf("%w %q, valid targets: %s", ErrUnknownTarget, target, strings.Join(Targets, ", "))
	}
	if scope != "" && scope != ScopeProject && scope != ScopeUser {
		return Plan{}, fmt.Errorf("%w %q, valid scopes: %s, %s", ErrUnknownScope, scope, ScopeProject, ScopeUser)
	}
	if scope == "" {
		scope = ScopeProject
	}

	p := planner{env: env, plan: Plan{Target: target, Scope: scope}, project: projectRoot(env.Dir)}
	if env.MCPNote != "" {
		p.plan.Notes = append(p.plan.Notes, env.MCPNote)
	}
	var err error
	switch target {
	case "claude-code":
		err = p.claudeCode()
	case "codex":
		err = p.codex()
	case "cursor":
		err = p.cursor()
	case "vscode":
		err = p.vscode()
	case "windsurf":
		p.windsurf()
	case "jetbrains":
		p.jetbrains()
	}
	if err != nil {
		return Plan{}, err
	}
	return p.plan, nil
}

type planner struct {
	env     Env
	plan    Plan
	project string
}

// file adds the change of the file at path from its text to after, or names it as unchanged.
func (p *planner) file(path string, before []byte, after []byte) {
	if before != nil && string(before) == string(after) {
		p.plan.Unchanged = append(p.plan.Unchanged, path)
		return
	}
	p.plan.Files = append(p.plan.Files, FileChange{Path: path, Before: before, After: after})
}

// read returns the content of path, nil when it does not exist.
func read(path string) ([]byte, error) {
	data, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrUnreadableConfig, err)
	}
	return data, nil
}

// jsonServer plans the MCP server entry of a JSON configuration file.
func (p *planner) jsonServer(path, container string, entry any) error {
	before, err := read(path)
	if err != nil {
		return err
	}
	after, err := setServer(before, container, "nullify", entry)
	if err != nil {
		return fmt.Errorf("%s: %w. Add this entry by hand under %q:\n%s", path, err, container, snippet(entry))
	}
	p.file(path, before, after)
	return nil
}

// projectRoot returns the top directory of the git repository that holds dir, else dir.
func projectRoot(dir string) string {
	for d := dir; ; d = filepath.Dir(d) {
		if _, err := os.Stat(filepath.Join(d, ".git")); err == nil {
			return d
		}
		if filepath.Dir(d) == d {
			return dir
		}
	}
}

// Render returns the plan as text for a person: each file with a diff of its content, each command, and the notes.
func (p Plan) Render() string {
	var b strings.Builder
	for _, f := range p.Files {
		if f.Before == nil {
			fmt.Fprintf(&b, "Create %s:\n", f.Path)
		} else {
			fmt.Fprintf(&b, "Change %s (a copy goes to %s%s first):\n", f.Path, f.Path, BackupSuffix)
		}
		b.WriteString(indent(udiff.Unified(f.Path, f.Path, string(f.Before), string(f.After))))
		b.WriteString("\n")
	}
	for _, c := range p.Commands {
		fmt.Fprintf(&b, "Run: %s\n\n", strings.Join(c, " "))
	}
	for _, u := range p.Unchanged {
		fmt.Fprintf(&b, "Already set up: %s\n", u)
	}
	if len(p.Unchanged) > 0 {
		b.WriteString("\n")
	}
	for _, n := range p.Notes {
		b.WriteString(n)
		b.WriteString("\n\n")
	}
	return b.String()
}

func indent(text string) string {
	lines := strings.Split(strings.TrimRight(text, "\n"), "\n")
	for i, l := range lines {
		lines[i] = "    " + l
	}
	return strings.Join(lines, "\n") + "\n"
}

// Apply makes the changes of p. Before the first change to a file it copies the file to <file>.nullify-bak. It
// refuses a file whose content changed after the plan was made. It returns a line for each change made.
func Apply(ctx context.Context, env Env, p Plan) ([]string, error) {
	var done []string
	for _, f := range p.Files {
		line, err := applyFile(f)
		if err != nil {
			return done, err
		}
		done = append(done, line)
	}

	for _, c := range p.Commands {
		out, err := env.Run(ctx, c[0], c[1:]...)
		if err != nil {
			return done, fmt.Errorf("%s: %w: %s", strings.Join(c, " "), err, strings.TrimSpace(string(out)))
		}
		done = append(done, "Ran: "+strings.Join(c, " "))
	}
	return done, nil
}

func applyFile(f FileChange) (string, error) {
	now, err := read(f.Path)
	if err != nil {
		return "", err
	}
	if string(now) != string(f.Before) || (now == nil) != (f.Before == nil) {
		return "", fmt.Errorf("%w: %s", ErrChangedSincePlanned, f.Path)
	}

	mode := os.FileMode(0o644)
	if info, err := os.Stat(f.Path); err == nil {
		mode = info.Mode().Perm()
	}
	if err := os.MkdirAll(filepath.Dir(f.Path), 0o755); err != nil {
		return "", err
	}

	backup := ""
	if f.Before != nil {
		backup = f.Path + BackupSuffix
		if _, err := os.Stat(backup); errors.Is(err, os.ErrNotExist) {
			if err := os.WriteFile(backup, f.Before, mode); err != nil {
				return "", err
			}
		} else {
			backup = ""
		}
	}

	if err := writeAtomic(f.Path, f.After, mode); err != nil {
		return "", err
	}
	switch {
	case f.Before == nil:
		return "Created " + f.Path, nil
	case backup != "":
		return "Changed " + f.Path + " (copy of the old file: " + backup + ")", nil
	default:
		return "Changed " + f.Path + " (the copy from the first change stays at " + f.Path + BackupSuffix + ")", nil
	}
}

// writeAtomic writes data to a new file next to path and renames it over path, so a reader never sees half a file.
func writeAtomic(path string, data []byte, mode os.FileMode) error {
	tmp, err := os.CreateTemp(filepath.Dir(path), "."+filepath.Base(path)+".*")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())

	if _, err := tmp.Write(data); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Chmod(tmp.Name(), mode); err != nil {
		return err
	}
	return os.Rename(tmp.Name(), path)
}
