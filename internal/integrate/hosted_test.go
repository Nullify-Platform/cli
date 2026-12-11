package integrate

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestProbeHostedMCP(t *testing.T) {
	challenge := func(status int, header string) func(w http.ResponseWriter) {
		return func(w http.ResponseWriter) {
			w.Header().Set("WWW-Authenticate", header)
			w.WriteHeader(status)
		}
	}
	hangUp := func(w http.ResponseWriter) {
		conn, _, err := w.(http.Hijacker).Hijack()
		require.ErrorIs(t, err, nil)
		conn.Close()
	}

	tests := []struct {
		name    string
		serve   func(w http.ResponseWriter)
		wantErr error
	}{
		{name: "the hosted server asks for OAuth", serve: challenge(401, `Bearer resource_metadata="https://api.nullify.ai/.well-known/oauth-protected-resource/mcp"`)},
		{name: "the server flag is off", serve: challenge(404, ""), wantErr: ErrHostedMCPUnavailable},
		{name: "401 without resource metadata", serve: challenge(401, `Bearer realm="nullify"`), wantErr: ErrHostedMCPUnavailable},
		{name: "a server that answers without sign-in", serve: challenge(200, ""), wantErr: ErrHostedMCPUnavailable},
		{name: "a gateway error", serve: challenge(502, ""), wantErr: ErrHostedMCPUnavailable},
		{name: "the connection drops", serve: hangUp, wantErr: ErrHostedMCPUnavailable},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var (
				mu    sync.Mutex
				asked []string
			)
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				mu.Lock()
				asked = append(asked, r.Method+" "+r.URL.Path+" auth="+r.Header.Get("Authorization"))
				mu.Unlock()
				tt.serve(w)
			}))
			t.Cleanup(srv.Close)

			err := ProbeHostedMCP(context.Background(), srv.Client(), srv.URL+"/mcp")

			require.ErrorIs(t, err, tt.wantErr)
			mu.Lock()
			defer mu.Unlock()
			require.Equal(t, []string{"POST /mcp auth="}, asked)
		})
	}
}

func TestBuildHostedServer(t *testing.T) {
	const url = "https://api.nullify.ai/mcp"
	tests := []struct {
		name, target, scope string
		wantFile            string
		wantText            string
		wantCommand         string
		wantNote            string
	}{
		{name: "claude code project", target: "claude-code", wantFile: "proj/.mcp.json", wantText: `"type": "http",` + "\n" + `      "url": "` + url + `"`, wantNote: "/mcp"},
		{name: "claude code user", target: "claude-code", scope: "user", wantCommand: "claude mcp add --transport http --scope user nullify " + url, wantNote: "sign in"},
		{name: "codex", target: "codex", wantFile: "home/.codex/config.toml", wantText: "[mcp_servers.nullify]\nurl = \"" + url + "\"\n", wantNote: "codex mcp login nullify"},
		{name: "cursor", target: "cursor", wantFile: "proj/.cursor/mcp.json", wantText: `"nullify": {` + "\n" + `      "url": "` + url + `"` + "\n    }", wantNote: "Cursor asks you to sign in"},
		{name: "vscode", target: "vscode", wantFile: "proj/.vscode/mcp.json", wantText: `"type": "http",` + "\n" + `      "url": "` + url + `"`, wantNote: "VS Code asks you to sign in"},
		{name: "jetbrains", target: "jetbrains", wantNote: `"url": "` + url + `"`},
		{name: "windsurf keeps the local server", target: "windsurf", wantNote: "could not check the Windsurf form"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			m := newMachine(t, nil)
			root := filepath.Dir(m.home)
			env := m.Env(true)
			env.MCPURL = url

			plan, err := Build(env, tt.target, tt.scope)

			require.ErrorIs(t, err, nil)
			files := map[string]string{}
			for _, f := range plan.Files {
				files[strings.TrimPrefix(f.Path, root+"/")] = string(f.After)
			}
			require.Contains(t, files[tt.wantFile], tt.wantText)
			var commands []string
			for _, c := range plan.Commands {
				commands = append(commands, strings.Join(c, " "))
			}
			require.Contains(t, strings.Join(commands, "\n"), tt.wantCommand)
			require.Contains(t, strings.Join(plan.Notes, "\n"), tt.wantNote)
		})
	}
}

func TestBuildShowsWhyTheServerIsLocal(t *testing.T) {
	m := newMachine(t, nil)
	env := m.Env(true)
	env.MCPNote = "You did not sign in through Nullify (nullify.ai)."

	plan, err := Build(env, "cursor", "")

	require.ErrorIs(t, err, nil)
	require.Equal(t, env.MCPNote, plan.Notes[0])
	require.Contains(t, string(plan.Files[0].After), `"command": "nullify"`)
}

func TestClaudeVersionMessage(t *testing.T) {
	tests := []struct {
		name   string
		out    string
		runErr error
		want   string
	}{
		{name: "a new version", out: "2.1.341 (Claude Code)\n"},
		{name: "the first version with onFailure", out: "2.1.295 (Claude Code)"},
		{name: "a later major version", out: "v3.0.0"},
		{name: "an old version", out: "2.1.294 (Claude Code)", want: "Claude Code 2.1.294 is older than 2.1.295. The blocking package hook (onFailure) needs Claude Code 2.1.295 or later. Update Claude Code with 'claude update'."},
		{name: "an old minor version with a longer patch", out: "2.0.999", want: "Claude Code 2.0.999 is older than 2.1.295."},
		{name: "a pre-release of an old version", out: "2.1.200-beta.1 (Claude Code)", want: "is older than 2.1.295"},
		{name: "output that is not a version", out: "command not found", want: `Nullify could not read the Claude Code version from "command not found". The blocking package hook (onFailure) needs Claude Code 2.1.295 or later.`},
		{name: "no output", out: "", want: `could not read the Claude Code version from ""`},
		{name: "claude is not on PATH", runErr: ErrClaudeNotFound, want: "Nullify could not check the Claude Code version: the claude command is not on PATH. The blocking package hook (onFailure) needs Claude Code 2.1.295 or later."},
		{name: "claude fails", runErr: errors.New("exit status 1"), want: "could not check the Claude Code version: exit status 1."},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := claudeVersionMessage([]byte(tt.out), tt.runErr)

			require.Contains(t, got, tt.want)
			require.Equal(t, tt.want == "", got == "")
		})
	}
}

func TestClaudeVersionNote(t *testing.T) {
	tests := []struct {
		name    string
		onPath  bool
		output  string
		wantRun []string
		want    string
	}{
		{name: "an old claude", onPath: true, output: "2.1.100 (Claude Code)", wantRun: []string{"claude --version"}, want: "Claude Code 2.1.100 is older than 2.1.295."},
		{name: "a new claude", onPath: true, output: "2.1.300 (Claude Code)", wantRun: []string{"claude --version"}},
		{name: "no claude", onPath: false, want: "the claude command is not on PATH"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			m := newMachine(t, nil)
			env := m.Env(tt.onPath)
			var ran []string
			env.Run = func(_ context.Context, name string, args ...string) ([]byte, error) {
				ran = append(ran, strings.Join(append([]string{name}, args...), " "))
				return []byte(tt.output), nil
			}

			got := ClaudeVersionNote(context.Background(), env)

			require.Equal(t, tt.wantRun, ran)
			require.Contains(t, got, tt.want)
			require.Equal(t, tt.want == "", got == "")
		})
	}
}
