package agenthook

import (
	"cmp"
	"encoding/json"
	"errors"
	"fmt"
	"path/filepath"
	"slices"
	"strings"
)

// Errors of Parse.
var (
	// ErrNotJSON is returned when the hook call is not valid JSON.
	ErrNotJSON = errors.New("the hook call is not valid JSON")
	// ErrNotObject is returned when the hook call is not a JSON object.
	ErrNotObject = errors.New("the hook call must be a JSON object")
)

// Tools of a Call. A tool that is none of these keeps the name that the agent gave it.
const (
	ToolBash       = "Bash"
	ToolPowerShell = "PowerShell"
	ToolWrite      = "Write"
	ToolEdit       = "Edit"
	ToolMultiEdit  = "MultiEdit"
	ToolPatch      = "apply_patch"
	ToolNotebook   = "NotebookEdit"
)

// Call is a hook call in one shape, whatever agent sent it.
type Call struct {
	// SessionID identifies the session of the agent. It is empty when the agent sends none.
	SessionID string
	// Cwd is the folder that the call runs in. It is empty when the agent sends none.
	Cwd string
	// ToolName is one of the Tool constants, or the agent's own name for another tool.
	ToolName  string
	ToolInput Input
	// StopActive reports that the turn already continued because of a stop hook.
	StopActive bool
	// StopReported reports that the agent says whether StopActive is set.
	StopReported bool
}

// Input holds the arguments of a tool call.
type Input struct {
	// Command is the shell command, or the patch of an apply_patch call.
	Command  string
	FilePath string
	// Content is the new file, the text to append when Append is set, or the new cell of a notebook.
	Content    string
	Append     bool
	OldString  string
	NewString  string
	ReplaceAll bool
	Edits      []Edit
	// Unreadable reports that a file write has no change under a name that Parse knows.
	Unreadable bool
}

// Edit replaces one text of a file.
type Edit struct {
	OldString  string
	NewString  string
	ReplaceAll bool
}

// IsShell reports whether the call runs a shell command.
func (c Call) IsShell() bool {
	return c.ToolName == ToolBash || c.ToolName == ToolPowerShell
}

// Env is what Parse reads from the machine.
type Env struct {
	GOOS   string
	Getenv func(key string) string
}

// tools maps the tool names of every agent, in lower case, to the Tool constants.
var tools = map[string]string{
	"bash": ToolBash, "shell": ToolBash, "exec": ToolBash, "execute_bash": ToolBash, "execute_cmd": ToolBash,
	"run_shell_command": ToolBash, "run_command": ToolBash,
	"powershell": ToolPowerShell, "execute_pwsh": ToolPowerShell,
	"write": ToolWrite, "create": ToolWrite, "write_file": ToolWrite, "fs_write": ToolWrite, "fs_append": ToolWrite,
	"edit": ToolEdit, "replace": ToolEdit, "edit_file": ToolEdit, "str_replace": ToolEdit, "str_replace_editor": ToolEdit,
	"multiedit":   ToolMultiEdit,
	"apply_patch": ToolPatch, "patch": ToolPatch,
	"notebookedit": ToolNotebook, "notebook_edit": ToolNotebook,
}

// powerShellOnWindows are the agents that run a shell command in PowerShell on Windows and name the tool as on other
// systems.
var powerShellOnWindows = map[Agent]bool{Cursor: true, Copilot: true, Gemini: true}

const beginPatch = "*** Begin Patch"

// Parse reads the hook call of agent in data.
func Parse(agent Agent, data []byte, env Env) (Call, error) {
	var raw fields
	if err := json.Unmarshal(data, &raw); err != nil {
		if json.Valid(data) {
			return Call{}, ErrNotObject
		}
		return Call{}, fmt.Errorf("%w: %w", ErrNotJSON, err)
	}
	if raw == nil {
		return Call{}, ErrNotObject
	}

	call := Call{
		SessionID:    raw.text("session_id", "sessionId", "conversation_id", "conversationId"),
		Cwd:          cmp.Or(raw.text("cwd"), raw.first("workspace_roots"), raw.first("workspacePaths")),
		StopActive:   raw.flag("stop_hook_active", "continuationActive") || raw.number("loop_count") > 0,
		StopReported: raw["stop_hook_active"] != nil || raw["continuationActive"] != nil || raw["loop_count"] != nil,
	}
	if call.Cwd == "" && agent == Devin && env.Getenv != nil {
		call.Cwd = env.Getenv("DEVIN_PROJECT_DIR")
	}

	name, args := raw.text("tool_name", "toolName"), raw["tool_input"]
	if nested := raw.object("toolCall"); nested != nil {
		name, args = nested.text("name"), nested["args"]
	}
	if args == nil {
		args = raw["toolArgs"]
	}
	if name == "" && agent == Cursor {
		name, args = cursorEvent(raw), data
	}
	call.read(name, args)
	if call.ToolName == ToolBash && env.GOOS == "windows" && powerShellOnWindows[agent] {
		call.ToolName = ToolPowerShell
	}
	return call, nil
}

// cursorEvent returns the tool of a Cursor event that has its arguments at the top level: beforeShellExecution has a
// command, and afterFileEdit has a file and its edits.
func cursorEvent(raw fields) string {
	switch {
	case raw["command"] != nil:
		return ToolBash
	case raw["file_path"] != nil:
		return ToolMultiEdit
	}
	return ""
}

// read sets the tool of the call and its arguments.
func (c *Call) read(name string, args json.RawMessage) {
	c.ToolName = name
	tool, known := tools[strings.ToLower(name)]
	if !known {
		return
	}
	c.ToolName = tool

	var text string
	if json.Unmarshal(args, &text) == nil {
		args = json.RawMessage(text)
	}
	var in fields
	if json.Unmarshal(args, &in) != nil {
		in = nil
	}
	if c.IsShell() {
		c.ToolInput.Command = in.text("command", "CommandLine")
		if dir := in.text("working_directory", "dir_path", "workdir", "Cwd"); dir != "" {
			if !filepath.IsAbs(dir) && c.Cwd != "" {
				dir = filepath.Join(c.Cwd, dir)
			}
			c.Cwd = dir
		}
		return
	}

	for _, patch := range []string{in.text("patchText", "patch", "input", "command"), text} {
		if strings.Contains(patch, beginPatch) {
			c.ToolName, c.ToolInput.Command = ToolPatch, patch
			return
		}
	}
	if c.ToolName == ToolPatch {
		c.ToolInput.Unreadable = true
		return
	}
	c.readFile(name, in)
}

// readFile sets the arguments of a call that writes a file.
func (c *Call) readFile(name string, in fields) {
	c.ToolInput.FilePath = in.text("file_path", "filePath", "path", "Path", "notebook_path")
	c.ToolInput.Content = in.text(contentKeys...)
	c.ToolInput.Append = strings.EqualFold(name, "fs_append") || in.flag("Append")
	one := in.edit()
	c.ToolInput.OldString, c.ToolInput.NewString, c.ToolInput.ReplaceAll = one.OldString, one.NewString, one.ReplaceAll

	readable := in.has(newTextKeys...)
	var edits []fields
	if json.Unmarshal(in["edits"], &edits) == nil && len(edits) > 0 {
		readable = true
		for _, e := range edits {
			c.ToolInput.Edits = append(c.ToolInput.Edits, e.edit())
			readable = readable && e.has(newTextKeys...)
		}
	}

	switch operation := in.text("command"); {
	case operation == "view":
		c.ToolName = operation
	case operation == "create":
		c.ToolName = ToolWrite
	case c.ToolName == ToolWrite && (one.OldString != "" || operation == "str_replace"):
		c.ToolName = ToolEdit
	case c.ToolName == ToolEdit && len(c.ToolInput.Edits) > 0:
		c.ToolName = ToolMultiEdit
	}
	if c.ToolName == ToolWrite || c.ToolName == ToolNotebook || c.ToolInput.Append {
		readable = in.has(contentKeys...)
	}
	c.ToolInput.Unreadable = !readable
}

// contentKeys and newTextKeys are the names that agents give to the new file and to the text that an edit adds.
var (
	contentKeys = []string{"content", "Content", "contents", "file_text", "text", "new_source"}
	newTextKeys = []string{"new_string", "newString", "new_str", "newStr", "Replacement"}
)

// fields is a JSON object whose keys differ between agents.
type fields map[string]json.RawMessage

// text returns the first of keys that holds a text.
func (f fields) text(keys ...string) string {
	return first[string](f, keys)
}

// has reports whether one of keys holds a text, which can be empty.
func (f fields) has(keys ...string) bool {
	return slices.ContainsFunc(keys, func(key string) bool {
		var text *string
		return json.Unmarshal(f[key], &text) == nil && text != nil
	})
}

// flag returns the first of keys that holds a boolean.
func (f fields) flag(keys ...string) bool {
	return first[bool](f, keys)
}

func (f fields) number(key string) float64 {
	return first[float64](f, []string{key})
}

func (f fields) object(key string) fields {
	return first[fields](f, []string{key})
}

// first returns the first text of the list at key.
func (f fields) first(key string) string {
	if list := first[[]string](f, []string{key}); len(list) > 0 {
		return list[0]
	}
	return ""
}

func (f fields) edit() Edit {
	return Edit{
		OldString:  f.text("old_string", "oldString", "old_str", "oldStr", "Target"),
		NewString:  f.text(newTextKeys...),
		ReplaceAll: f.flag("replace_all", "replaceAll", "allow_multiple"),
	}
}

func first[T any](f fields, keys []string) T {
	for _, key := range keys {
		var v *T
		if raw, ok := f[key]; ok && json.Unmarshal(raw, &v) == nil && v != nil {
			return *v
		}
	}
	var zero T
	return zero
}
