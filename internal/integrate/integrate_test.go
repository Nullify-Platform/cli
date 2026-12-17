package integrate

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

// machine is a home directory and a git project with a sub folder, in a test folder.
type machine struct {
	home, project, sub string
	env                map[string]string
	ran                [][]string
}

func newMachine(t *testing.T, files map[string]string) *machine {
	t.Helper()
	root := t.TempDir()
	m := &machine{home: filepath.Join(root, "home"), project: filepath.Join(root, "proj"), env: map[string]string{}}
	m.sub = filepath.Join(m.project, "src")
	require.NoError(t, os.MkdirAll(filepath.Join(m.project, ".git"), 0o755))
	require.NoError(t, os.MkdirAll(m.sub, 0o755))
	require.NoError(t, os.MkdirAll(m.home, 0o755))
	for name, content := range files {
		path := filepath.Join(root, name)
		require.NoError(t, os.MkdirAll(filepath.Dir(path), 0o755))
		require.NoError(t, os.WriteFile(path, []byte(content), 0o600))
	}
	return m
}

func (m *machine) Env(claudeOnPath bool) Env {
	return Env{
		Home:   m.home,
		Dir:    m.sub,
		Getenv: func(key string) string { return m.env[key] },
		LookPath: func(file string) (string, error) {
			return map[bool]string{true: "/usr/local/bin/" + file}[claudeOnPath], map[bool]error{false: errors.New("not found")}[claudeOnPath]
		},
		Run: func(_ context.Context, name string, args ...string) ([]byte, error) {
			m.ran = append(m.ran, append([]string{name}, args...))
			return nil, nil
		},
	}
}

func TestBuild(t *testing.T) {
	sameUserServer := `{"mcpServers": {"nullify": {"type": "stdio", "command": "nullify", "args": ["mcp", "serve"], "env": {}}}}`

	tests := []struct {
		name          string
		target, scope string
		files         map[string]string
		env           map[string]string
		noClaude      bool
		wantErr       error
		wantFiles     []string
		wantCommands  []string
		wantUnchanged []string
		wantNote      string
	}{
		{name: "claude code writes .mcp.json at the project root", target: "claude-code", wantFiles: []string{"proj/.mcp.json"}, wantNote: "claude plugin install nullify@nullify-cli --scope project"},
		{
			name: "claude code user scope runs claude mcp add", target: "claude-code", scope: "user",
			wantCommands: []string{"claude mcp add --scope user nullify -- nullify mcp serve"}, wantNote: "--scope user",
		},
		{
			name: "claude code user scope reads CLAUDE_CONFIG_DIR", target: "claude-code", scope: "user",
			files: map[string]string{"cc/.claude.json": sameUserServer}, env: map[string]string{"CLAUDE_CONFIG_DIR": "cc"},
			wantUnchanged: []string{"the nullify MCP server in cc/.claude.json"},
		},
		{
			name: "claude code user scope refuses another nullify server", target: "claude-code", scope: "user",
			files: map[string]string{"home/.claude.json": `{"mcpServers": {"nullify": {"command": "/opt/old"}}}`}, wantErr: ErrUnreadableConfig,
		},
		{name: "claude code user scope needs claude", target: "claude-code", scope: "user", noClaude: true, wantErr: ErrClaudeNotFound},
		{name: "codex writes the user config and the project AGENTS.md", target: "codex", wantFiles: []string{"home/.codex/config.toml", "proj/AGENTS.md"}},
		{
			name: "codex reads CODEX_HOME and puts AGENTS.md there for user scope", target: "codex", scope: "user",
			env: map[string]string{"CODEX_HOME": "cx"}, wantFiles: []string{"cx/config.toml", "cx/AGENTS.md"},
		},
		{name: "cursor writes the project server and rule", target: "cursor", wantFiles: []string{"proj/.cursor/mcp.json", "proj/.cursor/rules/nullify.mdc"}},
		{name: "cursor user scope writes the global server only", target: "cursor", scope: "user", wantFiles: []string{"home/.cursor/mcp.json"}, wantNote: "Cursor rules belong to a project"},
		{name: "vscode writes the workspace server", target: "vscode", wantFiles: []string{"proj/.vscode/mcp.json"}, wantNote: "nullify.nullify-vscode"},
		{name: "vscode has no user scope", target: "vscode", scope: "user", wantErr: ErrScopeNotSupported},
		{name: "windsurf writes nothing", target: "windsurf", wantNote: "View raw config"},
		{name: "jetbrains writes nothing", target: "jetbrains", wantNote: "Settings | Tools | AI Assistant | Model Context Protocol (MCP)"},
		{name: "a config with comments is refused", target: "vscode", files: map[string]string{"proj/.vscode/mcp.json": "{\n  // mine\n}"}, wantErr: ErrUnreadableConfig},
		{name: "an unknown target", target: "emacs", wantErr: ErrUnknownTarget},
		{name: "an unknown scope", target: "cursor", scope: "global", wantErr: ErrUnknownScope},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			m := newMachine(t, tt.files)
			root := filepath.Dir(m.home)
			for key, value := range tt.env {
				m.env[key] = filepath.Join(root, value)
			}

			plan, err := Build(m.Env(!tt.noClaude), tt.target, tt.scope)

			require.ErrorIs(t, err, tt.wantErr)
			var files []string
			for _, f := range plan.Files {
				files = append(files, strings.TrimPrefix(f.Path, root+"/"))
			}
			require.Equal(t, tt.wantFiles, files)
			var commands []string
			for _, c := range plan.Commands {
				commands = append(commands, strings.Join(c, " "))
			}
			require.Equal(t, tt.wantCommands, commands)
			var unchanged []string
			for _, u := range plan.Unchanged {
				unchanged = append(unchanged, strings.ReplaceAll(u, root+"/", ""))
			}
			require.Equal(t, tt.wantUnchanged, unchanged)
			require.Contains(t, strings.Join(plan.Notes, "\n"), tt.wantNote)
		})
	}
}

func TestApplyThenBuildAgainChangesNothing(t *testing.T) {
	tests := []struct {
		target string
		files  map[string]string
		backup []string
	}{
		{target: "claude-code", files: map[string]string{"proj/.mcp.json": `{"mcpServers": {"db": {"command": "pg"}}}`}, backup: []string{"proj/.mcp.json"}},
		{target: "codex", files: map[string]string{"home/.codex/config.toml": "model = \"o3\"\n", "proj/AGENTS.md": "# Rules\n"}, backup: []string{"home/.codex/config.toml", "proj/AGENTS.md"}},
		{target: "cursor"},
		{target: "vscode"},
	}
	for _, tt := range tests {
		t.Run(tt.target, func(t *testing.T) {
			m := newMachine(t, tt.files)
			root := filepath.Dir(m.home)
			env := m.Env(true)

			plan, err := Build(env, tt.target, "")
			require.ErrorIs(t, err, nil)
			_, err = Apply(context.Background(), env, plan)
			require.ErrorIs(t, err, nil)
			again, err := Build(env, tt.target, "")
			require.ErrorIs(t, err, nil)

			require.True(t, again.Empty(), again.Render())
			for _, name := range tt.backup {
				backup, err := os.ReadFile(filepath.Join(root, name+BackupSuffix))
				require.ErrorIs(t, err, nil)
				require.Equal(t, tt.files[name], string(backup))
			}
		})
	}
}

func TestApplyKeepsTheFirstBackup(t *testing.T) {
	m := newMachine(t, map[string]string{"proj/.mcp.json": `{"first": true}`})
	env := m.Env(true)
	path := filepath.Join(m.project, ".mcp.json")

	plan, err := Build(env, "claude-code", "")
	require.ErrorIs(t, err, nil)
	_, err = Apply(context.Background(), env, plan)
	require.ErrorIs(t, err, nil)
	require.NoError(t, os.WriteFile(path, []byte(`{"second": true}`), 0o600))
	plan, err = Build(env, "claude-code", "")
	require.ErrorIs(t, err, nil)
	_, err = Apply(context.Background(), env, plan)
	require.ErrorIs(t, err, nil)

	backup, err := os.ReadFile(path + BackupSuffix)
	require.ErrorIs(t, err, nil)
	require.Equal(t, `{"first": true}`, string(backup))
	info, err := os.Stat(path)
	require.ErrorIs(t, err, nil)
	require.Equal(t, os.FileMode(0o600), info.Mode().Perm())
}

func TestApplyRefusesAFileChangedAfterThePlan(t *testing.T) {
	m := newMachine(t, nil)
	env := m.Env(true)

	plan, err := Build(env, "vscode", "")
	require.ErrorIs(t, err, nil)
	require.NoError(t, os.MkdirAll(filepath.Join(m.project, ".vscode"), 0o755))
	require.NoError(t, os.WriteFile(filepath.Join(m.project, ".vscode", "mcp.json"), []byte(`{"servers": {}}`), 0o600))

	_, err = Apply(context.Background(), env, plan)

	require.ErrorIs(t, err, ErrChangedSincePlanned)
}

func TestSymbolicLinksAreNeverFollowed(t *testing.T) {
	tests := []struct {
		name         string
		target       string
		files        map[string]string
		links        map[string]string
		wantBuildErr error
		wantApplyErr error
		untouched    string // a file outside the project that the link points to
		wantLstatErr error  // what Lstat of untouched returns after Apply
	}{
		{name: "a dangling link at the backup path", target: "claude-code",
			files:        map[string]string{"proj/.mcp.json": `{"mcpServers": {}}`},
			links:        map[string]string{"proj/.mcp.json" + BackupSuffix: "home/.claude/settings.json"},
			wantApplyErr: ErrLinkedConfig, untouched: "home/.claude/settings.json", wantLstatErr: os.ErrNotExist},
		{name: "a project config that links to a user config", target: "claude-code",
			files:        map[string]string{"home/.claude/settings.json": `{"mcpServers": {}}`},
			links:        map[string]string{"proj/.mcp.json": "home/.claude/settings.json"},
			wantBuildErr: ErrLinkedConfig, untouched: "home/.claude/settings.json", wantLstatErr: nil},
		{name: "a project config folder that links to a user folder", target: "vscode",
			files:        map[string]string{"home/.config/mcp.json": `{"servers": {}}`},
			links:        map[string]string{"proj/.vscode": "home/.config"},
			wantBuildErr: ErrLinkedConfig, untouched: "home/.config/mcp.json", wantLstatErr: nil},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			m := newMachine(t, tt.files)
			root := filepath.Dir(m.home)
			for name, target := range tt.links {
				require.NoError(t, os.Symlink(filepath.Join(root, target), filepath.Join(root, name)))
			}
			env := m.Env(true)

			plan, err := Build(env, tt.target, "")
			require.ErrorIs(t, err, tt.wantBuildErr)
			_, err = Apply(context.Background(), env, plan)

			require.ErrorIs(t, err, tt.wantApplyErr)
			_, err = os.Lstat(filepath.Join(root, tt.untouched))
			require.ErrorIs(t, err, tt.wantLstatErr)
		})
	}
}

func TestApplyRunsCommands(t *testing.T) {
	m := newMachine(t, nil)
	env := m.Env(true)

	plan, err := Build(env, "claude-code", "user")
	require.ErrorIs(t, err, nil)
	done, err := Apply(context.Background(), env, plan)

	require.ErrorIs(t, err, nil)
	require.Equal(t, [][]string{{"claude", "mcp", "add", "--scope", "user", "nullify", "--", "nullify", "mcp", "serve"}}, m.ran)
	require.Equal(t, []string{"Ran: claude mcp add --scope user nullify -- nullify mcp serve"}, done)
}

func TestBuildPassesTheCABundle(t *testing.T) {
	const bundle = "/etc/ssl/corp ca.pem"
	build := func(t *testing.T, m *machine, target, scope, mcpURL string) Plan {
		t.Helper()
		env := m.Env(true)
		env.CABundle, env.MCPURL = bundle, mcpURL
		plan, err := Build(env, target, scope)
		require.NoError(t, err)
		return plan
	}

	t.Run("user configurations name it", func(t *testing.T) {
		m := newMachine(t, nil)
		require.Equal(t, [][]string{{"claude", "mcp", "add", "--scope", "user", "nullify", "--", "nullify", "mcp", "serve", "--ca-bundle", bundle}},
			build(t, m, "claude-code", ScopeUser, "").Commands)
		require.Contains(t, string(build(t, m, "codex", "", "").Files[0].After), `args = ["mcp", "serve", "--ca-bundle", "/etc/ssl/corp ca.pem"]`)
		require.Contains(t, string(build(t, m, "cursor", ScopeUser, "").Files[0].After), bundle)
		for _, target := range []string{"windsurf", "jetbrains"} {
			require.Contains(t, strings.Join(build(t, m, target, "", "").Notes, "\n"), `"`+bundle+`"`, target)
		}
	})

	t.Run("shared project configurations leave it to the environment", func(t *testing.T) {
		for _, target := range []string{"claude-code", "cursor", "vscode"} {
			plan := build(t, newMachine(t, nil), target, ScopeProject, "")
			for _, file := range plan.Files {
				require.NotContains(t, string(file.After), bundle, target)
			}
			require.Contains(t, strings.Join(plan.Notes, "\n"), "NULLIFY_CA_BUNDLE="+bundle, target)
		}
	})

	t.Run("the hosted server needs none", func(t *testing.T) {
		for _, target := range []string{"claude-code", "codex", "cursor", "vscode", "jetbrains"} {
			require.NotContains(t, build(t, newMachine(t, nil), target, "", "https://api.nullify.ai/mcp").Render(), bundle, target)
		}
	})

	t.Run("the same claude code server is unchanged", func(t *testing.T) {
		m := newMachine(t, map[string]string{"home/.claude.json": `{"mcpServers": {"nullify": {"command": "nullify", "args": ["mcp", "serve", "--ca-bundle", "/etc/ssl/corp ca.pem"]}}}`})
		plan := build(t, m, "claude-code", ScopeUser, "")
		require.True(t, plan.Empty())
		require.Len(t, plan.Unchanged, 1)
	})
}
