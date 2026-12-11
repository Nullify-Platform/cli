//go:build !windows

package cmd

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/nullify-platform/cli/internal/ide"
	"github.com/nullify-platform/cli/internal/permissions"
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

			lock, err := newIDEBridge(cwd, home, nil).pick(tt.target)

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
		localOff  bool
		untrusted bool
		want      tui.IDEContext
		wantLabel string
	}{
		{name: "nothing open"},
		{name: "an active file and no selection", in: ide.Context{ActiveFile: &ide.ActiveFile{Path: "ROOT/app/db.js"}},
			want: tui.IDEContext{ActiveFile: "ROOT/app/db.js"}},
		{name: "a selection is sent with its lines counted from 1",
			in:        ide.Context{ActiveFile: &ide.ActiveFile{Path: "ROOT/app/db.js"}, Selection: &ide.Selection{Path: "ROOT/app/db.js", Range: lines, Text: query, Truncated: true}},
			want:      tui.IDEContext{ActiveFile: "ROOT/app/db.js", SelectionPath: "ROOT/app/db.js", Selection: query, StartLine: 6, EndLine: 10, Truncated: true},
			wantLabel: "db.js:6-10 selected"},
		{name: "a selection in a sensitive file is withheld",
			in:        ide.Context{Selection: &ide.Selection{Path: "ROOT/app/.env", Range: ide.Range{Start: ide.Position{Line: 2}, End: ide.Position{Line: 2}}, Text: "DEBUG=1"}},
			want:      tui.IDEContext{SelectionPath: "ROOT/app/.env", StartLine: 3, EndLine: 3, Withheld: "the file may hold secrets"},
			wantLabel: ".env:3 selected"},
		{name: "a selection with a secret is withheld",
			in:        ide.Context{Selection: &ide.Selection{Path: "ROOT/app/deploy.sh", Range: lines, Text: "export GITHUB_TOKEN=ghp_R4nd0mT0k3nV4lu3F0rT3st1ngPurp0s3s12"}},
			want:      tui.IDEContext{SelectionPath: "ROOT/app/deploy.sh", StartLine: 6, EndLine: 10, Withheld: "it may hold a secret (github-pat)"},
			wantLabel: "deploy.sh:6-10 selected"},
		{name: "a selection in a file that a deny rule covers is withheld",
			in:        ide.Context{Selection: &ide.Selection{Path: "ROOT/secrets/keys.txt", Range: lines, Text: "rotate on Monday"}},
			want:      tui.IDEContext{SelectionPath: "ROOT/secrets/keys.txt", StartLine: 6, EndLine: 10, Withheld: "your permission rules do not allow Nullify to read the file"},
			wantLabel: "keys.txt:6-10 selected"},
		{name: "a selection outside the project folder is withheld",
			in:        ide.Context{Selection: &ide.Selection{Path: "OUTSIDE/notes.txt", Range: lines, Text: "rotate on Monday"}},
			want:      tui.IDEContext{SelectionPath: "OUTSIDE/notes.txt", StartLine: 6, EndLine: 10, Withheld: "Nullify must ask you before it reads the file"},
			wantLabel: "notes.txt:6-10 selected"},
		{name: "a selection is withheld when local tools are off", localOff: true,
			in:        ide.Context{Selection: &ide.Selection{Path: "ROOT/app/db.js", Range: lines, Text: query}},
			want:      tui.IDEContext{SelectionPath: "ROOT/app/db.js", StartLine: 6, EndLine: 10, Withheld: "local tools are off"},
			wantLabel: "db.js:6-10 selected"},
		{name: "a selection is withheld in a folder that is not trusted", untrusted: true,
			in:        ide.Context{Selection: &ide.Selection{Path: "ROOT/app/db.js", Range: lines, Text: query}},
			want:      tui.IDEContext{SelectionPath: "ROOT/app/db.js", StartLine: 6, EndLine: 10, Withheld: "this folder is not trusted"},
			wantLabel: "db.js:6-10 selected"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			home, root, outside := resolvedTempDir(t), resolvedTempDir(t), resolvedTempDir(t)
			require.NoError(t, os.MkdirAll(filepath.Join(home, ".nullify"), 0o700))
			require.NoError(t, os.WriteFile(filepath.Join(home, ".nullify", "settings.json"),
				[]byte(`{"permissions":{"deny":["Read(secrets/**)"]}}`), 0o600))
			trustHome := map[bool]string{false: home, true: t.TempDir()}[tt.untrusted]
			require.NoError(t, permissions.Trust(trustHome, root))
			engine, err := permissions.Load(context.Background(), permissions.Options{Root: root, Cwd: root, Home: home, GOOS: runtime.GOOS})
			require.NoError(t, err)
			bridge := newIDEBridge(root, home, map[bool]*permissions.Engine{false: engine, true: nil}[tt.localOff])
			paths := strings.NewReplacer("ROOT", root, "OUTSIDE", outside)
			in, want := withPaths(t, paths, tt.in), withPaths(t, paths, tt.want)

			require.Equal(t, want, bridge.editorContext(context.Background(), in))
			require.Equal(t, tt.wantLabel, selectionLabel(in))
		})
	}
}

func resolvedTempDir(t *testing.T) string {
	t.Helper()
	dir, err := filepath.EvalSymlinks(t.TempDir())
	require.NoError(t, err)
	return dir
}

// withPaths returns v with the ROOT and OUTSIDE placeholders of its paths replaced.
func withPaths[T any](t *testing.T, paths *strings.Replacer, v T) T {
	t.Helper()
	data, err := json.Marshal(v)
	require.NoError(t, err)
	var out T
	require.NoError(t, json.Unmarshal([]byte(paths.Replace(string(data))), &out))
	return out
}

func TestIDEHeldContext(t *testing.T) {
	at := time.Date(2026, 12, 11, 4, 0, 0, 0, time.UTC)
	sel := func(line int) ide.Context {
		return ide.Context{Selection: &ide.Selection{Path: "/w/db.js", Range: ide.Range{Start: ide.Position{Line: line}, End: ide.Position{Line: line}}}}
	}
	type hold struct {
		c       ide.Context
		at      time.Time
		initial bool
	}
	tests := []struct {
		name      string
		holds     []hold
		err       error
		now       time.Time
		wantLabel string
		want      ide.Context
		wantNote  string
		wantOK    bool
	}{
		{name: "the read at connect shows the selection at once", holds: []hold{{c: sel(5), at: at, initial: true}},
			err: errors.New("closed"), now: at, wantLabel: "db.js:6 selected"},
		{name: "a selection change that came first wins over the read at connect",
			holds: []hold{{c: sel(5), at: at}, {c: sel(9), at: at.Add(time.Second), initial: true}},
			err:   context.DeadlineExceeded, now: at.Add(2 * time.Second), wantLabel: "db.js:6 selected", want: sel(5), wantOK: true},
		{name: "a timed out read sends the fresh held selection", holds: []hold{{c: sel(5), at: at}},
			err: fmt.Errorf("ide/getContext: %w", context.DeadlineExceeded), now: at.Add(4 * time.Second),
			wantLabel: "db.js:6 selected", want: sel(5), wantOK: true},
		{name: "a timed out read sends an old held selection with a note", holds: []hold{{c: sel(5), at: at}},
			err: context.DeadlineExceeded, now: at.Add(2 * time.Minute), wantLabel: "db.js:6 selected", want: sel(5), wantOK: true,
			wantNote: "The editor did not answer in time, so the editor context it reported 2m0s ago was sent; it may be out of date."},
		{name: "a timed out read with nothing held fails", err: context.DeadlineExceeded, now: at},
		{name: "another failure does not use the held selection", holds: []hold{{c: sel(5), at: at}},
			err: ide.ErrClosed, now: at, wantLabel: "db.js:6 selected"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			conn := &ide.Conn{}
			b := newIDEBridge("/w", "/home/u", nil)
			b.conn = conn
			for _, h := range tt.holds {
				b.hold(conn, h.c, h.at, h.initial)
			}

			got, note, ok := b.heldContext(conn, tt.err, tt.now)

			require.Equal(t, tt.wantLabel, b.Selection())
			require.Equal(t, tt.want, got)
			require.Equal(t, tt.wantNote, note)
			require.Equal(t, tt.wantOK, ok)
		})
	}
}
