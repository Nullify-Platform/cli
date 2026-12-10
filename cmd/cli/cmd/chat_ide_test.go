//go:build !windows

package cmd

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strconv"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/nullify-platform/cli/internal/ide"
	"github.com/nullify-platform/cli/internal/tui"
)

func TestIDEPick(t *testing.T) {
	tests := []struct {
		name     string
		locks    map[int]string // port -> workspace folder; "" is the working folder
		target   string
		wantPort int
		wantErr  error
	}{
		{name: "no editor is open", wantErr: errNoEditor},
		{name: "the one editor of this folder", locks: map[int]string{41001: ""}, wantPort: 41001},
		{name: "two editors of this folder need a port", locks: map[int]string{41001: "", 41002: ""}, wantErr: errManyEditors},
		{name: "a port picks one of two editors", locks: map[int]string{41001: "", 41002: ""}, target: "41002", wantPort: 41002},
		{name: "a port that no editor uses", locks: map[int]string{41001: ""}, target: "41009", wantErr: errEditorNotFound},
		{name: "an editor of another folder", locks: map[int]string{41001: "/somewhere/else"}, wantErr: errNoEditorHere},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			home, err := filepath.EvalSymlinks(t.TempDir())
			require.NoError(t, err)
			t.Setenv("HOME", home)
			cwd := filepath.Join(home, "project")
			require.NoError(t, os.MkdirAll(cwd, 0o755))
			dir := filepath.Join(home, ".nullify", "ide")
			require.NoError(t, os.MkdirAll(dir, 0o700))
			for port, workspace := range tt.locks {
				data, err := json.Marshal(ide.Lock{ProtocolVersion: 1, PID: os.Getpid(), IDEName: "Visual Studio Code", IDEVersion: "1.107.0",
					ExtensionVersion: "0.1.0", Transport: "ws", Port: port, AuthToken: "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
					WorkspaceFolders: []string{map[bool]string{true: cwd, false: workspace}[workspace == ""]}})
				require.NoError(t, err)
				require.NoError(t, os.WriteFile(filepath.Join(dir, strconv.Itoa(port)+".lock"), data, 0o600))
			}

			lock, err := newIDEBridge(cwd).pick(tt.target)

			require.ErrorIs(t, err, tt.wantErr)
			require.Equal(t, tt.wantPort, lock.Port)
		})
	}
}

func TestEditorContext(t *testing.T) {
	lines := ide.Range{Start: ide.Position{Line: 5}, End: ide.Position{Line: 9, Character: 2}}
	query := "const q = `SELECT * FROM users WHERE id = ${id}`;"
	tests := []struct {
		name      string
		in        ide.Context
		want      tui.IDEContext
		wantLabel string
	}{
		{name: "nothing open"},
		{name: "an active file and no selection", in: ide.Context{ActiveFile: &ide.ActiveFile{Path: "/src/app/db.js"}},
			want: tui.IDEContext{ActiveFile: "/src/app/db.js"}},
		{name: "a selection is sent with its lines counted from 1",
			in:        ide.Context{ActiveFile: &ide.ActiveFile{Path: "/src/app/db.js"}, Selection: &ide.Selection{Path: "/src/app/db.js", Range: lines, Text: query, Truncated: true}},
			want:      tui.IDEContext{ActiveFile: "/src/app/db.js", SelectionPath: "/src/app/db.js", Selection: query, StartLine: 6, EndLine: 10, Truncated: true},
			wantLabel: "db.js:6-10 selected"},
		{name: "a selection in a sensitive file is withheld",
			in:        ide.Context{Selection: &ide.Selection{Path: "/src/app/.env", Range: ide.Range{Start: ide.Position{Line: 2}, End: ide.Position{Line: 2}}, Text: "DEBUG=1"}},
			want:      tui.IDEContext{SelectionPath: "/src/app/.env", StartLine: 3, EndLine: 3, Withheld: "the file may hold secrets"},
			wantLabel: ".env:3 selected"},
		{name: "a selection with a secret is withheld",
			in:        ide.Context{Selection: &ide.Selection{Path: "/src/app/deploy.sh", Range: lines, Text: "export GITHUB_TOKEN=ghp_R4nd0mT0k3nV4lu3F0rT3st1ngPurp0s3s12"}},
			want:      tui.IDEContext{SelectionPath: "/src/app/deploy.sh", StartLine: 6, EndLine: 10, Withheld: "it may hold a secret (github-pat)"},
			wantLabel: "deploy.sh:6-10 selected"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			require.Equal(t, tt.want, editorContext(tt.in))
			require.Equal(t, tt.wantLabel, selectionLabel(tt.in))
		})
	}
}
