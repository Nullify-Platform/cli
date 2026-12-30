package integrate

import (
	"cmp"
	"errors"
	"path/filepath"
	"testing"

	"github.com/nullify-platform/cli/internal/agenthook"
	"github.com/stretchr/testify/require"
)

func TestSetHooks(t *testing.T) {
	events := map[string][]any{"stop": {map[string]any{"command": "/new/nullify hooks stop --hook cursor"}}}
	tests := []struct {
		name    string
		data    string
		want    string
		wantErr error
	}{
		{name: "an empty file", want: `{"version": 1, "hooks": {"stop": [{"command": "/new/nullify hooks stop --hook cursor"}]}}`},
		{
			name: "it replaces its own hook and keeps the others",
			data: `{"version": 2, "hooks": {"stop": [{"command": "/old/nullify hooks stop --hook cursor"}, {"command": "mine && ok"}], "sessionStart": [{"command": "a"}]}}`,
			want: `{"version": 2, "hooks": {"stop": [{"command": "mine && ok"}, {"command": "/new/nullify hooks stop --hook cursor"}], "sessionStart": [{"command": "a"}]}}`,
		},
		{
			name: "it keeps the hook of a user in its own group",
			data: `{"version": 1, "hooks": {"stop": [{"matcher": "*", "hooks": [{"command": "/old/nullify hooks stop --hook cursor"}, {"command": "my-linter"}]}, {"hooks": [{"command": "/old/nullify git check-hook --hook cursor"}]}]}}`,
			want: `{"version": 1, "hooks": {"stop": [{"matcher": "*", "hooks": [{"command": "my-linter"}]}, {"command": "/new/nullify hooks stop --hook cursor"}]}}`,
		},
		{name: "null hooks", data: `{"hooks": null}`, want: `{"version": 1, "hooks": {"stop": [{"command": "/new/nullify hooks stop --hook cursor"}]}}`},
		{name: "hooks that are not an object", data: `{"hooks": []}`, wantErr: ErrUnreadableConfig},
		{name: "an event that is not a list", data: `{"hooks": {"stop": {}}}`, wantErr: ErrUnreadableConfig},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := setHooks([]byte(tt.data), agenthook.Cursor, events, map[string]any{"version": 1})

			require.ErrorIs(t, err, tt.wantErr)
			require.JSONEq(t, cmp.Or(tt.want, "null"), cmp.Or(string(got), "null"))
		})
	}
}

func TestSetNestedServer(t *testing.T) {
	const want = `{"mcp": {"servers": {"nullify": "x"}}}`
	tests := []struct {
		name    string
		data    string
		want    string
		wantErr error
	}{
		{name: "a null section", data: `{"mcp": null}`, want: want},
		{name: "null servers", data: `{"mcp": {"servers": null}}`, want: want},
		{name: "the server of a user stays", data: `{"mcp": {"servers": {"mine": 1}}}`, want: `{"mcp": {"servers": {"mine": 1, "nullify": "x"}}}`},
		{name: "a section that is not an object", data: `{"mcp": []}`, wantErr: ErrUnreadableConfig},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := setNestedServer([]byte(tt.data), "mcp", "servers", "nullify", "x")

			require.ErrorIs(t, err, tt.wantErr)
			require.JSONEq(t, cmp.Or(tt.want, "null"), cmp.Or(string(got), "null"))
		})
	}
}

func TestHookLine(t *testing.T) {
	const unix, windows = "/opt/my tools/nullify", `C:\Program Files\Nullify\bin\nullify.exe`
	tests := []struct {
		name, os, cli string
		agent         agenthook.Agent
		want          string
	}{
		{name: "a unix path with a space", os: OSMacOS, cli: unix, agent: agenthook.Gemini, want: `'/opt/my tools/nullify' hooks stop --hook gemini`},
		{name: "copilot on windows runs powershell", os: OSWindows, cli: windows, agent: agenthook.Copilot, want: `& 'C:\Program Files\Nullify\bin\nullify.exe' hooks stop --hook copilot`},
		{name: "kiro on windows runs a quoted path", os: OSWindows, cli: windows, agent: agenthook.Kiro, want: `"C:\Program Files\Nullify\bin\nullify.exe" hooks stop --hook kiro`},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			require.Equal(t, tt.want, agentHooks{agent: tt.agent, os: tt.os, cli: tt.cli}.line(hookStop))
		})
	}
}

func TestHookTimeoutUnit(t *testing.T) {
	tests := []struct {
		agent agenthook.Agent
		want  int
	}{
		{agent: agenthook.Gemini, want: 30_000},
		{agent: agenthook.Antigravity, want: 30},
		{agent: agenthook.Devin, want: 30},
		{agent: agenthook.Junie, want: 30},
	}
	for _, tt := range tests {
		t.Run(string(tt.agent), func(t *testing.T) {
			require.Equal(t, tt.want, agentHooks{agent: tt.agent, os: OSLinux, cli: "nullify"}.handler(hookStop)["timeout"])
		})
	}
}

func TestInstalled(t *testing.T) {
	tests := []struct {
		name     string
		commands map[string]error
		folders  map[string]bool
		want     []string
	}{
		{name: "nothing"},
		{name: "commands and folders, in the order of the targets", commands: map[string]error{"agy": nil, "claude": nil}, folders: map[string]bool{".junie": true, ".cursor": true},
			want: []string{"claude-code", "cursor", "antigravity", "junie"}},
		{name: "the folder of Antigravity is not Gemini CLI", folders: map[string]bool{".gemini/config": true}, want: []string{"antigravity"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			env := Env{Home: "/home/a", LookPath: func(name string) (string, error) {
				err, ok := tt.commands[name]
				return name, map[bool]error{true: err, false: errors.New("not found")}[ok]
			}}

			got := Installed(env, func(path string) bool {
				rel, _ := filepath.Rel(env.Home, path)
				return tt.folders[filepath.ToSlash(rel)]
			})

			require.Equal(t, tt.want, got)
		})
	}
}
