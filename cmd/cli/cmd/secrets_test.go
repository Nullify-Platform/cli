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

	tests := []struct {
		name     string
		file     string
		target   string
		input    map[string]any
		wantCode int
		wantErr  []string
		never    []string
	}{
		{
			name:     "a written secret blocks with file, line and rule",
			target:   "config.go",
			file:     "package app\n\nconst key = \"" + key + "\"\n",
			input:    map[string]any{"tool_name": "Write", "tool_input": map[string]any{"content": "x"}},
			wantCode: hookBlockExit,
			wantErr:  []string{"config.go:3: AWS", "environment variable"},
			never:    []string{key},
		},
		{
			name:   "a clean file passes",
			target: "config.go",
			file:   "package app\n",
			input:  map[string]any{"tool_name": "Write", "tool_input": map[string]any{"content": "package app\n"}},
		},
		{
			name:   "an edit that adds no secret passes when the file already holds one",
			target: "config.go",
			file:   withOld,
			input:  map[string]any{"tool_name": "Edit", "tool_input": map[string]any{"old_string": "func run() {}", "new_string": "func run() {}"}},
		},
		{
			name:     "an edit that adds a secret blocks on its line only",
			target:   "config.go",
			file:     withOld + "\nconst key = \"" + key + "\"\n",
			input:    map[string]any{"tool_name": "Edit", "tool_input": map[string]any{"old_string": "", "new_string": "const key = \"" + key + "\""}},
			wantCode: hookBlockExit,
			wantErr:  []string{"Nullify found 1 secret", "config.go:7:"},
			never:    []string{key, oldKey, "config.go:3:"},
		},
		{
			name:     "a multi edit that adds a secret blocks",
			target:   "config.go",
			file:     withOld + "\nconst key = \"" + key + "\"\n",
			input:    map[string]any{"tool_name": "MultiEdit", "tool_input": map[string]any{"edits": []map[string]any{{"old_string": "a", "new_string": "const key = \"" + key + "\""}}}},
			wantCode: hookBlockExit,
			wantErr:  []string{"config.go:7:"},
			never:    []string{"config.go:3:"},
		},
		{
			name:     "an edit whose new text is not in the file counts every secret",
			target:   "config.go",
			file:     withOld,
			input:    map[string]any{"tool_name": "Edit", "tool_input": map[string]any{"old_string": "a", "new_string": "text that a later edit replaced"}},
			wantCode: hookBlockExit,
			wantErr:  []string{"config.go:3:"},
			never:    []string{oldKey},
		},
		{
			name:     "a file that cannot be read is reported",
			target:   "missing.go",
			input:    map[string]any{"tool_name": "Write", "tool_input": map[string]any{}},
			wantCode: 1,
			wantErr:  []string{"could not scan", "missing.go"},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			dir := t.TempDir()
			path := filepath.Join(dir, "config.go")
			require.NoError(t, os.WriteFile(path, []byte(tt.file), 0o600))
			tt.input["tool_input"].(map[string]any)["file_path"] = filepath.Join(dir, tt.target)
			tt.input["cwd"] = dir
			stdin, err := json.Marshal(tt.input)
			require.NoError(t, err)

			var stdout, stderr bytes.Buffer
			rootCmd.SetIn(bytes.NewReader(stdin))
			rootCmd.SetOut(&stdout)
			rootCmd.SetErr(&stderr)
			rootCmd.SetArgs([]string{"secrets", "scan-file", "--hook", "claude-code"})
			t.Cleanup(func() {
				rootCmd.SetIn(nil)
				rootCmd.SetOut(nil)
				rootCmd.SetErr(nil)
				rootCmd.SetArgs(nil)
			})

			err = rootCmd.Execute()

			require.Equal(t, tt.wantCode, ExitCodeForError(err), stderr.String())
			require.Empty(t, stdout.String())
			for _, want := range tt.wantErr {
				require.Contains(t, stderr.String(), want)
			}
			for _, never := range tt.never {
				require.NotContains(t, stderr.String(), never)
			}
			require.Equal(t, tt.wantCode == 0, strings.TrimSpace(stderr.String()) == "")
		})
	}
}
