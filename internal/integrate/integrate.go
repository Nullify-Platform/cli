// Package integrate wires Nullify into coding agents and editors: it plans each change to their configuration,
// shows it, and applies it only when the caller asks.
package integrate

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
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
	ErrLinkedConfig        = errors.New("the configuration file is reached through a symbolic link, which Nullify does not change")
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
	// CABundle is the absolute path of the extra certificate authorities of the CLI. The local server gets it as
	// an argument, because an editor often starts without the environment of the shell. Empty passes none.
	CABundle string
}

// FileChange is a file that a plan writes. Before is nil when the file does not exist.
type FileChange struct {
	Path   string
	Before []byte
	After  []byte
	// root is the project or home folder that holds Path. Apply refuses a link between root and Path.
	root string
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

// userCommand is mcpCommand for a configuration that only this user reads, with the CA bundle of the CLI.
func (p *planner) userCommand() []string {
	if p.env.CABundle == "" {
		return mcpCommand
	}
	return append(slices.Clone(mcpCommand), "--ca-bundle", p.env.CABundle)
}

// stdioServer is the local MCP server entry of Claude Code, Cursor and VS Code. People share a project
// configuration, so it never holds the path of a CA bundle on this computer.
func (p *planner) stdioServer() serverEntry {
	command := mcpCommand
	if p.plan.Scope == ScopeUser {
		command = p.userCommand()
	}
	return serverEntry{Type: "stdio", Command: command[0], Args: command[1:]}
}

// sharedCABundleNote tells the user how the local server of a project configuration finds the CA bundle.
func (p *planner) sharedCABundleNote() {
	if p.env.CABundle == "" || p.env.MCPURL != "" || p.plan.Scope != ScopeProject {
		return
	}
	p.plan.Notes = append(p.plan.Notes, "The project configuration does not name your CA bundle, because other people use that file. "+
		"Set NULLIFY_CA_BUNDLE="+p.env.CABundle+" in the environment that starts the editor or agent, or every Nullify call there can fail with a certificate error.")
}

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
	if err == nil {
		err = p.err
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
	// err is the first file that the plan cannot change safely.
	err error
}

// file adds the change of the file at path from its text to after, or names it as unchanged. It refuses a file
// that is, or sits in a folder that is, a symbolic link below the project or home folder, because the change would
// go to the file that the link points to.
func (p *planner) file(path string, before []byte, after []byte) {
	if before != nil && string(before) == string(after) {
		p.plan.Unchanged = append(p.plan.Unchanged, path)
		return
	}
	root := p.rootOf(path)
	if err := noLinks(root, path); err != nil {
		if p.err == nil {
			p.err = err
		}
		return
	}
	p.plan.Files = append(p.plan.Files, FileChange{Path: path, Before: before, After: after, root: root})
}

// rootOf returns the project or home folder that holds path, else the folder of path.
func (p *planner) rootOf(path string) string {
	for _, root := range []string{p.project, p.env.Home} {
		if root == "" {
			continue
		}
		rel, err := filepath.Rel(root, path)
		if err == nil && rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
			return root
		}
	}
	return filepath.Dir(path)
}

// noLinks returns ErrLinkedConfig when path, or a folder between root and path, is a symbolic link.
func noLinks(root, path string) error {
	for d := path; d != root && d != filepath.Dir(d); d = filepath.Dir(d) {
		info, err := os.Lstat(d)
		if errors.Is(err, fs.ErrNotExist) {
			continue
		}
		if err != nil {
			return fmt.Errorf("%w: %w", ErrUnreadableConfig, err)
		}
		if info.Mode()&fs.ModeSymlink == 0 {
			continue
		}
		target, err := os.Readlink(d)
		if err != nil {
			return fmt.Errorf("%w: %s: %w", ErrLinkedConfig, d, err)
		}
		return fmt.Errorf("%w: %s points to %s. Change the file there by hand, or remove the link", ErrLinkedConfig, d, target)
	}
	return nil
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
	root := f.root
	if root == "" {
		root = filepath.Dir(f.Path)
	}
	if err := noLinks(root, f.Path); err != nil {
		return "", err
	}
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
		made, err := writeBackup(f.Path+BackupSuffix, f.Before, mode)
		if err != nil {
			return "", err
		}
		if made {
			backup = f.Path + BackupSuffix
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

// writeBackup writes data to a new file at path. It keeps a file that is already there, the copy from the first
// change, and refuses a symbolic link. made is true when it wrote the file. It never writes through a link.
func writeBackup(path string, data []byte, mode os.FileMode) (made bool, err error) {
	info, err := os.Lstat(path)
	switch {
	case err == nil && info.Mode()&fs.ModeSymlink != 0:
		return false, fmt.Errorf("%w: %s", ErrLinkedConfig, path)
	case err == nil:
		return false, nil
	case !errors.Is(err, fs.ErrNotExist):
		return false, err
	}

	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, mode)
	if err != nil {
		return false, err
	}
	if _, err := f.Write(data); err != nil {
		f.Close()
		return false, err
	}
	return true, f.Close()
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
