package agenthook_test

import (
	"testing"

	"github.com/nullify-platform/cli/internal/agenthook"
	"github.com/stretchr/testify/require"
)

func TestParse(t *testing.T) {
	const patch = "*** Begin Patch\n*** Add File: a.txt\n+a\n*** End Patch"
	tests := []struct {
		name    string
		agent   agenthook.Agent
		goos    string
		data    string
		want    agenthook.Call
		wantErr error
	}{
		{name: "claude code runs a command", agent: agenthook.ClaudeCode,
			data: `{"session_id":"s","cwd":"/p","hook_event_name":"PreToolUse","tool_name":"Bash","tool_input":{"command":"npm i a"}}`,
			want: agenthook.Call{SessionID: "s", Cwd: "/p", ToolName: "Bash", ToolInput: agenthook.Input{Command: "npm i a"}}},
		{name: "claude code changes a notebook", agent: agenthook.ClaudeCode,
			data: `{"cwd":"/p","tool_name":"NotebookEdit","tool_input":{"notebook_path":"/p/a.ipynb","new_source":"x = 1"}}`,
			want: agenthook.Call{Cwd: "/p", ToolName: "NotebookEdit", ToolInput: agenthook.Input{FilePath: "/p/a.ipynb", Content: "x = 1"}}},
		{name: "claude code continues after a stop hook", agent: agenthook.ClaudeCode,
			data: `{"session_id":"s","cwd":"/p","hook_event_name":"Stop","stop_hook_active":true}`,
			want: agenthook.Call{SessionID: "s", Cwd: "/p", StopActive: true, StopReported: true}},
		{name: "codex applies a patch", agent: agenthook.Codex,
			data: `{"cwd":"/p","tool_name":"apply_patch","tool_input":{"command":"*** Begin Patch\n*** Add File: a.txt\n+a\n*** End Patch"}}`,
			want: agenthook.Call{Cwd: "/p", ToolName: "apply_patch", ToolInput: agenthook.Input{Command: patch}}},
		{name: "cursor runs a command", agent: agenthook.Cursor,
			data: `{"conversation_id":"c","command":"npm i a","cwd":"/p","hook_event_name":"beforeShellExecution"}`,
			want: agenthook.Call{SessionID: "c", Cwd: "/p", ToolName: "Bash", ToolInput: agenthook.Input{Command: "npm i a"}}},
		{name: "cursor runs a command on Windows", agent: agenthook.Cursor, goos: "windows",
			data: `{"command":"npm i a","cwd":"C:\\p"}`,
			want: agenthook.Call{Cwd: `C:\p`, ToolName: "PowerShell", ToolInput: agenthook.Input{Command: "npm i a"}}},
		{name: "cursor changed a file", agent: agenthook.Cursor,
			data: `{"file_path":"a.go","edits":[{"old_string":"a","new_string":"b"}],"workspace_roots":["/p"]}`,
			want: agenthook.Call{Cwd: "/p", ToolName: "MultiEdit", ToolInput: agenthook.Input{FilePath: "a.go", Edits: []agenthook.Edit{{OldString: "a", NewString: "b"}}}}},
		{name: "cursor stops after a follow-up", agent: agenthook.Cursor, data: `{"conversation_id":"c","status":"completed","loop_count":1}`,
			want: agenthook.Call{SessionID: "c", StopActive: true, StopReported: true}},
		{name: "copilot creates a file", agent: agenthook.Copilot,
			data: `{"session_id":"s","cwd":"/p","tool_name":"Write","tool_input":{"path":"/p/a.txt","file_text":"a"}}`,
			want: agenthook.Call{SessionID: "s", Cwd: "/p", ToolName: "Write", ToolInput: agenthook.Input{FilePath: "/p/a.txt", Content: "a"}}},
		{name: "copilot sends a patch as text", agent: agenthook.Copilot,
			data: `{"cwd":"/p","tool_name":"Edit","tool_input":"*** Begin Patch\n*** Add File: a.txt\n+a\n*** End Patch"}`,
			want: agenthook.Call{Cwd: "/p", ToolName: "apply_patch", ToolInput: agenthook.Input{Command: patch}}},
		{name: "copilot sends its own field names and arguments as text", agent: agenthook.Copilot, goos: "windows",
			data: `{"sessionId":"s","cwd":"/p","toolName":"bash","toolArgs":"{\"command\":\"npm i a\"}"}`,
			want: agenthook.Call{SessionID: "s", Cwd: "/p", ToolName: "PowerShell", ToolInput: agenthook.Input{Command: "npm i a"}}},
		{name: "gemini runs a command in a folder of the project", agent: agenthook.Gemini,
			data: `{"session_id":"s","cwd":"/p","tool_name":"run_shell_command","tool_input":{"command":"npm i a","dir_path":"web"}}`,
			want: agenthook.Call{SessionID: "s", Cwd: "/p/web", ToolName: "Bash", ToolInput: agenthook.Input{Command: "npm i a"}}},
		{name: "gemini replaces text", agent: agenthook.Gemini,
			data: `{"cwd":"/p","tool_name":"replace","tool_input":{"file_path":"/p/a","old_string":"a","new_string":"b","allow_multiple":true}}`,
			want: agenthook.Call{Cwd: "/p", ToolName: "Edit", ToolInput: agenthook.Input{FilePath: "/p/a", OldString: "a", NewString: "b", ReplaceAll: true}}},
		{name: "antigravity runs a command", agent: agenthook.Antigravity,
			data: `{"toolCall":{"id":"t","name":"run_command","args":{"CommandLine":"npm test","WaitMsBeforeAsync":5000}},"stepIdx":19,"hookEventName":"PreToolUse","cwd":"/p","conversationId":"c","workspacePaths":["/p"]}`,
			want: agenthook.Call{SessionID: "c", Cwd: "/p", ToolName: "Bash", ToolInput: agenthook.Input{Command: "npm test"}}},
		{name: "antigravity appends to a file", agent: agenthook.Antigravity,
			data: `{"toolCall":{"name":"write_file","args":{"Path":"/p/a","Content":"x","Append":true}},"workspacePaths":["/p"]}`,
			want: agenthook.Call{Cwd: "/p", ToolName: "Write", ToolInput: agenthook.Input{FilePath: "/p/a", Content: "x", Append: true}}},
		{name: "antigravity edits a file", agent: agenthook.Antigravity,
			data: `{"toolCall":{"name":"edit_file","args":{"Path":"/p/a","Target":"a","Replacement":"b"}},"continuationActive":true}`,
			want: agenthook.Call{ToolName: "Edit", StopActive: true, StopReported: true, ToolInput: agenthook.Input{FilePath: "/p/a", OldString: "a", NewString: "b"}}},
		{name: "opencode edits a file", agent: agenthook.OpenCode,
			data: `{"cwd":"/p","tool_name":"edit","tool_input":{"path":"a","oldString":"a","newString":"b","replaceAll":true}}`,
			want: agenthook.Call{Cwd: "/p", ToolName: "Edit", ToolInput: agenthook.Input{FilePath: "a", OldString: "a", NewString: "b", ReplaceAll: true}}},
		{name: "opencode applies a patch", agent: agenthook.OpenCode,
			data: `{"cwd":"/p","tool_name":"patch","tool_input":{"patchText":"*** Begin Patch\n*** Add File: a.txt\n+a\n*** End Patch"}}`,
			want: agenthook.Call{Cwd: "/p", ToolName: "apply_patch", ToolInput: agenthook.Input{Command: patch}}},
		{name: "kiro appends to a file", agent: agenthook.Kiro,
			data: `{"session_id":"s","cwd":"/p","tool_name":"fs_append","tool_input":{"path":"/p/a","text":"x"}}`,
			want: agenthook.Call{SessionID: "s", Cwd: "/p", ToolName: "Write", ToolInput: agenthook.Input{FilePath: "/p/a", Content: "x", Append: true}}},
		{name: "kiro replaces text with its write tool", agent: agenthook.Kiro,
			data: `{"cwd":"/p","tool_name":"fs_write","tool_input":{"command":"str_replace","path":"/p/a","old_str":"a","new_str":"b"}}`,
			want: agenthook.Call{Cwd: "/p", ToolName: "Edit", ToolInput: agenthook.Input{FilePath: "/p/a", OldString: "a", NewString: "b"}}},
		{name: "devin sends no folder", agent: agenthook.Devin,
			data: `{"hook_event_name":"PreToolUse","tool_name":"exec","tool_input":{"command":"npm i a","shell_id":"main"},"session_id":"s"}`,
			want: agenthook.Call{SessionID: "s", Cwd: "/devin", ToolName: "Bash", ToolInput: agenthook.Input{Command: "npm i a"}}},
		{name: "junie writes a file", agent: agenthook.Junie,
			data: `{"hook_event_name":"PostToolUse","tool_name":"Write","tool_input":{"file_path":"/p/a","content":"a"},"tool_response":{"output":"ok"}}`,
			want: agenthook.Call{ToolName: "Write", ToolInput: agenthook.Input{FilePath: "/p/a", Content: "a"}}},
		{name: "another tool keeps its name", agent: agenthook.ClaudeCode, data: `{"tool_name":"Glob","tool_input":{"pattern":"**"}}`,
			want: agenthook.Call{ToolName: "Glob"}},
		{name: "a call that is not JSON", agent: agenthook.Gemini, data: `{`, wantErr: agenthook.ErrNotJSON},
		{name: "a call that is a list", agent: agenthook.Gemini, data: `[]`, wantErr: agenthook.ErrNotObject},
		{name: "a call that is null", agent: agenthook.Gemini, data: `null`, wantErr: agenthook.ErrNotObject},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			getenv := func(key string) string { return map[string]string{"DEVIN_PROJECT_DIR": "/devin"}[key] }

			got, err := agenthook.Parse(tt.agent, []byte(tt.data), agenthook.Env{GOOS: tt.goos, Getenv: getenv})

			require.ErrorIs(t, err, tt.wantErr)
			require.Equal(t, tt.want, got)
		})
	}
}
