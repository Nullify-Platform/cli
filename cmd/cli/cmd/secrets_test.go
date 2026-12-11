package cmd

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestSecretsScanFileHook(t *testing.T) {
	key := "AKIA" + "Q7RZ4XBN2LMKP3WD"
	oldKey := "AKIA" + "M4TY3VCX5NBQ6RZK"
	withOld := "package app\n\nconst legacy = \"" + oldKey + "\"\n\nfunc run() {}\n"
	added := withOld + "const key = \"" + key + "\"\n"
	patch := func(body string) string {
		command, err := json.Marshal(body)
		require.NoError(t, err)
		return `{"cwd": "DIR", "tool_name": "apply_patch", "tool_input": {"command": ` + string(command) + `}}`
	}

	tests := []struct {
		name       string
		hook       string
		files      map[string]string
		stdin      string
		wantCode   int
		wantStderr []string
		wantStdout string
		never      []string
	}{
		{
			name: "claude code: a written secret blocks with file, line and rule", hook: "claude-code",
			files:    map[string]string{"config.go": "package app\n\nconst key = \"" + key + "\"\n"},
			stdin:    `{"cwd": "DIR", "tool_name": "Write", "tool_input": {"file_path": "DIR/config.go", "content": "x"}}`,
			wantCode: hookBlockExit, wantStderr: []string{"config.go:3: AWS", "environment variable"}, never: []string{key},
		},
		{
			name: "claude code: a clean file passes", hook: "claude-code",
			files: map[string]string{"config.go": "package app\n"},
			stdin: `{"cwd": "DIR", "tool_name": "Write", "tool_input": {"file_path": "DIR/config.go"}}`,
		},
		{
			name: "claude code: an edit that adds no secret passes when the file already holds one", hook: "claude-code",
			files: map[string]string{"config.go": withOld},
			stdin: `{"cwd": "DIR", "tool_name": "Edit", "tool_input": {"file_path": "DIR/config.go", "old_string": "func run() {}", "new_string": "func run() {}"}}`,
		},
		{
			name: "claude code: an edit that adds a secret blocks on its line only", hook: "claude-code",
			files:    map[string]string{"config.go": added},
			stdin:    `{"cwd": "DIR", "tool_name": "Edit", "tool_input": {"file_path": "config.go", "old_string": "", "new_string": "const key = \"` + key + `\""}}`,
			wantCode: hookBlockExit, wantStderr: []string{"Nullify found 1 secret", "config.go:6:"}, never: []string{key, oldKey, "config.go:3:"},
		},
		{
			name: "claude code: a multi edit that adds a secret blocks", hook: "claude-code",
			files:    map[string]string{"config.go": added},
			stdin:    `{"cwd": "DIR", "tool_name": "MultiEdit", "tool_input": {"file_path": "DIR/config.go", "edits": [{"old_string": "a", "new_string": "const key = \"` + key + `\""}]}}`,
			wantCode: hookBlockExit, wantStderr: []string{"config.go:6:"}, never: []string{"config.go:3:"},
		},
		{
			name: "claude code: an edit whose new text is not in the file counts every secret", hook: "claude-code",
			files:    map[string]string{"config.go": withOld},
			stdin:    `{"cwd": "DIR", "tool_name": "Edit", "tool_input": {"file_path": "DIR/config.go", "new_string": "text that a later edit replaced"}}`,
			wantCode: hookBlockExit, wantStderr: []string{"config.go:3:"}, never: []string{oldKey},
		},
		{
			name: "claude code: a deleted file warns and does not block", hook: "claude-code",
			stdin:      `{"cwd": "DIR", "tool_name": "Write", "tool_input": {"file_path": "DIR/missing.go"}}`,
			wantStdout: `{"systemMessage":"Nullify could not scan for secrets: scan DIR/missing.go: open DIR/missing.go: no such file or directory"}`,
		},
		{
			name: "claude code: a call that is not JSON warns and does not block", hook: "claude-code",
			stdin:      `not json`,
			wantStdout: `{"systemMessage":"Nullify could not scan for secrets: the hook call cannot be read: invalid character 'o' in literal null (expecting 'u')"}`,
		},
		{
			name: "claude code: another tool warns and does not block", hook: "claude-code",
			stdin:      `{"tool_name": "Bash", "tool_input": {"command": "ls"}}`,
			wantStdout: `{"systemMessage":"Nullify could not scan for secrets: the hook call cannot be read: the tool \"Bash\" is not Edit, MultiEdit or Write"}`,
		},
		{
			name: "codex: a patch that adds a secret to a file blocks on its line only", hook: "codex",
			files:    map[string]string{"config.go": added},
			stdin:    patch("*** Begin Patch\n*** Update File: config.go\n@@\n func run() {}\n+const key = \"" + key + "\"\n*** End Patch\n"),
			wantCode: hookBlockExit, wantStderr: []string{"Nullify found 1 secret in the change to config.go", "config.go:6:"}, never: []string{key, "config.go:3:"},
		},
		{
			name: "codex: a patch that adds a file with a secret blocks", hook: "codex",
			files:    map[string]string{"new/creds.go": "package new\n\nconst k = \"" + key + "\"\n"},
			stdin:    patch("apply_patch <<'EOF'\n*** Begin Patch\n*** Add File: new/creds.go\n+package new\n+\n+const k = \"" + key + "\"\n*** End Patch\nEOF\n"),
			wantCode: hookBlockExit, wantStderr: []string{"new/creds.go:3:"}, never: []string{key},
		},
		{
			name: "codex: a patch that only removes lines passes", hook: "codex",
			files: map[string]string{"config.go": withOld},
			stdin: patch("*** Begin Patch\n*** Update File: config.go\n@@\n-var x = 1\n func run() {}\n*** End Patch"),
		},
		{
			name: "codex: a patch that deletes a file passes", hook: "codex",
			stdin: patch("*** Begin Patch\n*** Delete File: gone.go\n*** End Patch"),
		},
		{
			name: "codex: a moved file is scanned at its new path", hook: "codex",
			files:    map[string]string{"moved.go": added},
			stdin:    patch("*** Begin Patch\n*** Update File: config.go\n*** Move to: moved.go\n@@\n func run() {}\n+const key = \"" + key + "\"\n*** End of File\n*** End Patch"),
			wantCode: hookBlockExit, wantStderr: []string{"moved.go:6:"}, never: []string{"config.go"},
		},
		{
			name: "codex: a secret blocks and a file that is gone is named", hook: "codex",
			files:    map[string]string{"config.go": added},
			stdin:    patch("*** Begin Patch\n*** Update File: gone.go\n@@\n+x\n*** Update File: config.go\n@@\n+const key = \"" + key + "\"\n*** End Patch"),
			wantCode: hookBlockExit, wantStderr: []string{"config.go:6:", "could not scan a file for secrets: scan gone.go"},
		},
		{
			name: "codex: a file that is gone warns and does not block", hook: "codex",
			stdin:      patch("*** Begin Patch\n*** Update File: gone.go\n@@\n+x\n*** End Patch"),
			wantStdout: `{"systemMessage":"Nullify could not scan for secrets: scan gone.go: open DIR/gone.go: no such file or directory"}`,
		},
		{
			name: "codex: another tool warns and does not block", hook: "codex",
			stdin:      `{"tool_name": "Bash", "tool_input": {"command": "ls"}}`,
			wantStdout: `{"systemMessage":"Nullify could not scan for secrets: the hook call cannot be read: the tool \"Bash\" is not apply_patch"}`,
		},
		{
			name: "codex: a call with no patch warns and does not block", hook: "codex",
			stdin:      `{"tool_name": "apply_patch", "tool_input": {}}`,
			wantStdout: `{"systemMessage":"Nullify could not scan for secrets: the hook call cannot be read: tool_input.command holds no patch"}`,
		},
		{
			name: "cursor: an edit that adds a secret is reported with exit 2", hook: "cursor",
			files:    map[string]string{"config.go": added},
			stdin:    `{"hook_event_name": "afterFileEdit", "file_path": "DIR/config.go", "edits": [{"old_string": "", "new_string": "const key = \"` + key + `\""}], "workspace_roots": ["DIR"]}`,
			wantCode: hookBlockExit, wantStderr: []string{"DIR/config.go:6:"}, never: []string{key, ":3:"},
		},
		{
			name: "cursor: a relative path is read from the workspace root", hook: "cursor",
			files:    map[string]string{"config.go": added},
			stdin:    `{"file_path": "config.go", "edits": [{"new_string": "const key = \"` + key + `\""}], "workspace_roots": ["DIR"]}`,
			wantCode: hookBlockExit, wantStderr: []string{"config.go:6:"},
		},
		{
			name: "cursor: a clean edit passes", hook: "cursor",
			files: map[string]string{"config.go": withOld},
			stdin: `{"file_path": "DIR/config.go", "edits": [{"old_string": "a", "new_string": "func run() {}"}]}`,
		},
		{
			name: "cursor: a file that is gone warns on stderr and does not block", hook: "cursor",
			stdin:      `{"file_path": "DIR/gone.go", "edits": []}`,
			wantStderr: []string{"Nullify could not scan for secrets: scan DIR/gone.go: open DIR/gone.go: no such file or directory"},
		},
		{
			name: "cursor: a call that is not JSON warns on stderr and does not block", hook: "cursor",
			stdin:      `{`,
			wantStderr: []string{"Nullify could not scan for secrets: the hook call cannot be read: unexpected end of JSON input"},
		},
		{
			name: "an unknown hook is a usage error", hook: "gemini",
			stdin:    `{}`,
			wantCode: ExitUsageError,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			dir := t.TempDir()
			for name, content := range tt.files {
				require.NoError(t, os.MkdirAll(filepath.Dir(filepath.Join(dir, name)), 0o755))
				require.NoError(t, os.WriteFile(filepath.Join(dir, name), []byte(content), 0o600))
			}

			var stdout, stderr bytes.Buffer
			rootCmd.SetIn(strings.NewReader(strings.ReplaceAll(tt.stdin, "DIR", dir)))
			rootCmd.SetOut(&stdout)
			rootCmd.SetErr(&stderr)
			rootCmd.SetArgs([]string{"secrets", "scan-file", "--hook", tt.hook})
			t.Cleanup(func() {
				rootCmd.SetIn(nil)
				rootCmd.SetOut(nil)
				rootCmd.SetErr(nil)
				rootCmd.SetArgs(nil)
			})

			err := rootCmd.Execute()

			require.Equal(t, tt.wantCode, ExitCodeForError(err), stderr.String())
			require.Equal(t, strings.ReplaceAll(tt.wantStdout, "DIR", dir), strings.TrimSpace(stdout.String()))
			for _, want := range tt.wantStderr {
				require.Contains(t, stderr.String(), strings.ReplaceAll(want, "DIR", dir))
			}
			for _, never := range tt.never {
				require.NotContains(t, stderr.String(), never)
			}
			require.Equal(t, len(tt.wantStderr) == 0, strings.TrimSpace(stderr.String()) == "", stderr.String())
		})
	}
}
