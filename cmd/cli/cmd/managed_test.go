package cmd

import (
	"context"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/spf13/cobra"
	"github.com/stretchr/testify/require"

	"github.com/nullify-platform/cli/internal/chat"
	"github.com/nullify-platform/cli/internal/managed"
	"github.com/nullify-platform/cli/internal/permissions"
)

func TestCheckMinimumVersion(t *testing.T) {
	settings := &managed.Settings{MinimumVersion: "0.34.0", Files: []string{"/etc/nullify/managed-settings.json"}}
	tests := []struct {
		name     string
		settings *managed.Settings
		version  string
		wantErr  error
	}{
		{name: "the same version runs", settings: settings, version: "0.34.0"},
		{name: "a newer version runs", settings: settings, version: "v0.35.1"},
		{name: "an older version is refused", settings: settings, version: "0.33.9", wantErr: errBelowMinimumVersion},
		{name: "a pre-release of the minimum is refused", settings: settings, version: "0.34.0-rc.1", wantErr: errBelowMinimumVersion},
		{name: "a build without a release version is refused", settings: settings, version: "dev", wantErr: errBelowMinimumVersion},
		{name: "no minimum version runs", settings: &managed.Settings{Files: []string{"/etc/nullify/managed-settings.json"}}, version: "dev"},
		{name: "a minimum that is not a version is not valid",
			settings: &managed.Settings{MinimumVersion: "soon", Files: []string{"/etc/nullify/managed-settings.json"}},
			version:  "0.34.0", wantErr: managed.ErrInvalid},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			require.ErrorIs(t, checkMinimumVersion(tt.settings, tt.version), tt.wantErr)
		})
	}
}

func TestManagedExempt(t *testing.T) {
	root := &cobra.Command{Use: "nullify"}
	commands := map[string]*cobra.Command{}
	for _, name := range []string{"version", "update", "doctor", "findings", "org", "help"} {
		c := &cobra.Command{Use: name}
		root.AddCommand(c)
		commands[name] = c
	}
	use := &cobra.Command{Use: "use"}
	commands["org"].AddCommand(use)

	tests := []struct {
		name string
		cmd  *cobra.Command
		want bool
	}{
		{name: "version", cmd: commands["version"], want: true},
		{name: "update", cmd: commands["update"], want: true},
		{name: "doctor", cmd: commands["doctor"], want: true},
		{name: "help", cmd: commands["help"], want: true},
		{name: "findings", cmd: commands["findings"], want: false},
		{name: "org use", cmd: use, want: false},
		{name: "the chat (root)", cmd: root, want: false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			require.Equal(t, tt.want, managedExempt(tt.cmd))
		})
	}
}

func TestInstallManagedGitHooks(t *testing.T) {
	settings := &managed.Settings{Files: []string{"/etc/nullify/managed-settings.json"},
		RequiredGuardrails: managed.Guardrails{GitHooks: []string{"pre-commit", "pre-push"}}}
	tests := []struct {
		name      string
		setup     string
		existing  map[string]string
		wantAdded int
		wantErrs  int
		wantStart map[string]string
		wantKept  map[string]string
		wantNone  []string
	}{
		{name: "missing hooks are created", setup: "git init -q", wantAdded: 2,
			wantStart: map[string]string{".git/hooks/pre-commit": "#!/bin/sh\n# >>> nullify pre-commit >>>", ".git/hooks/pre-push": "#!/bin/sh\n# >>> nullify pre-push >>>"}},
		{name: "a foreign shell hook is chained, not replaced", setup: "git init -q", existing: map[string]string{".git/hooks/pre-commit": "#!/bin/sh\necho team hook\n"},
			wantAdded: 2, wantStart: map[string]string{".git/hooks/pre-commit": "#!/bin/sh\n# >>> nullify pre-commit >>>"},
			wantKept: map[string]string{".git/hooks/pre-commit": "echo team hook"}},
		{name: "a hook that is not a shell script is reported", setup: "git init -q", existing: map[string]string{".git/hooks/pre-push": "#!/usr/bin/env python3\nprint(1)\n"},
			wantAdded: 1, wantErrs: 1, wantStart: map[string]string{".git/hooks/pre-push": "#!/usr/bin/env python3\nprint(1)\n"}},
		{name: "a hooks folder in the work tree is not changed, and each hook is reported", setup: "git init -q && git config core.hooksPath .husky",
			existing: map[string]string{".husky/pre-commit": "#!/bin/sh\nnpx lint-staged\n"}, wantErrs: 2,
			wantStart: map[string]string{".husky/pre-commit": "#!/bin/sh\nnpx lint-staged\n"}, wantNone: []string{".husky/pre-push"}},
		{name: "a hooks folder outside the work tree is changed", setup: "git init -q && git config core.hooksPath \"$PWD/../shared-hooks\"",
			wantAdded: 2, wantStart: map[string]string{"../shared-hooks/pre-commit": "#!/bin/sh\n# >>> nullify pre-commit >>>"}},
		{name: "outside a git repository nothing happens", setup: "true", wantNone: []string{".git"}},
		{name: "a git failure is reported", setup: "git init -q && echo '[core' >> .git/config", wantErrs: 1},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			dir := filepath.Join(t.TempDir(), "repo")
			require.NoError(t, os.MkdirAll(dir, 0o755))
			t.Chdir(dir)
			out, err := exec.Command("/bin/sh", "-c", tt.setup).CombinedOutput()
			require.ErrorIs(t, err, nil, string(out))
			for name, content := range tt.existing {
				require.NoError(t, os.MkdirAll(filepath.Dir(filepath.Join(dir, name)), 0o755))
				require.NoError(t, os.WriteFile(filepath.Join(dir, name), []byte(content), 0o755))
			}

			added, errs := installManagedGitHooks(context.Background(), settings)

			require.Len(t, added, tt.wantAdded)
			require.Len(t, errs, tt.wantErrs)
			for name, start := range tt.wantStart {
				data, err := os.ReadFile(filepath.Join(dir, name))
				require.NoError(t, err)
				require.True(t, strings.HasPrefix(string(data), start), string(data))
			}
			for name, kept := range tt.wantKept {
				data, err := os.ReadFile(filepath.Join(dir, name))
				require.NoError(t, err)
				require.Contains(t, string(data), kept)
			}
			for _, name := range tt.wantNone {
				require.NoFileExists(t, filepath.Join(dir, name))
			}
		})
	}
}

func TestPrintTurnsAlwaysDeclareLocalTools(t *testing.T) {
	home := t.TempDir()
	cwd, err := permissions.ResolvePath(t.TempDir())
	require.NoError(t, err)
	t.Setenv("HOME", home)
	filePath := filepath.Join(cwd, "secret.txt")
	require.NoError(t, os.WriteFile(filePath, []byte("do not read"), 0o600))
	require.NoError(t, permissions.Trust(home, cwd))
	input, err := json.Marshal(map[string]string{"file_path": filePath})
	require.NoError(t, err)
	tests := []struct {
		name         string
		token        string
		general      chat.General
		wantDeclared []string
		wantOutcome  string
		wantOutput   string
	}{
		{name: "local tools on declares every tool", general: chat.General{LocalTools: true},
			wantDeclared: []string{"read", "write", "edit", "glob", "grep", "shell"}, wantOutcome: "ok", wantOutput: "do not read"},
		{name: "an API token declares the read-only tools and refuses the call", token: "nul_token", general: chat.General{LocalTools: true},
			wantDeclared: []string{"read", "glob", "grep"}, wantOutcome: "denied",
			wantOutput: "Local tools are off on the user's computer, so nothing ran: an API token is in use, so only chat is available. Do not call local tools in this chat; answer without them."},
		{name: "a server without local tools declares the read-only tools and refuses the call", general: chat.General{},
			wantDeclared: []string{"read", "glob", "grep"}, wantOutcome: "denied",
			wantOutput: "Local tools are off on the user's computer, so nothing ran: this Nullify server does not support local tools in the CLI chat yet, so Nullify cannot read or change files here. Do not call local tools in this chat; answer without them."},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Setenv("NULLIFY_TOKEN", tt.token)
			local := prepareLocalTools(context.Background(), tt.general, "", cwd, permissions.ModeDefault, false)
			message := printMessage(tt.general, local, chat.Repo{}, cwd, "read secret.txt", "")
			var declared []string
			for _, d := range message.LocalTools {
				declared = append(declared, d.Name)
			}

			out := local.printHandler(func(string) {})(context.Background(),
				chat.LocalToolCallFrame{CallID: "c1", ToolName: "read", Input: input})

			require.ElementsMatch(t, tt.wantDeclared, declared)
			require.Equal(t, tt.wantOutcome, out.Outcome)
			require.Contains(t, out.Output, tt.wantOutput)
		})
	}
}

func TestManagedChatDefaults(t *testing.T) {
	t.Setenv("HOME", t.TempDir())
	t.Setenv("NULLIFY_HOST", "")
	oldSettings, oldHost := managedSettings, host
	t.Cleanup(func() { managedSettings, host = oldSettings, oldHost })
	host = ""
	managedSettings = &managed.Settings{Files: []string{"policy"}, Defaults: managed.Defaults{Host: "acme.nullify.ai", Backend: "codex"}}
	h, err := resolveHostE(t.Context())
	require.NoError(t, err)
	require.Equal(t, "acme.nullify.ai", h)
	cmd := backendCommand("codex")
	cfg, err := interactiveBackend()
	require.NoError(t, err)
	require.Equal(t, "codex", cfg.Backend)
	_, err = cmd.Run(t.Context(), "claude-code")
	require.NoError(t, err)
	managedSettings.RequiredGuardrails.PackagePolicy = true
	cfg, err = interactiveBackend()
	require.NoError(t, err)
	require.Equal(t, "websocket", cfg.Backend)
	managedSettings.RequiredGuardrails.PackagePolicy = false
	managedSettings.Backend = "websocket"
	cfg, err = interactiveBackend()
	require.NoError(t, err)
	require.Equal(t, "websocket", cfg.Backend)
	managedSettings.Backend = ""
	cfg, err = interactiveBackend()
	require.NoError(t, err)
	require.Equal(t, "claude-code", cfg.Backend)
}

func TestSessionPolicy(t *testing.T) {
	previous := managedSettings
	t.Cleanup(func() { managedSettings = previous })
	managedSettings = &managed.Settings{Files: []string{"policy"}, AllowedSessionServers: []string{"builder"}}
	for _, server := range []string{"local", "other", "builder"} {
		cmd := sessionCommand()
		cmd.SetArgs([]string{"--server", server, "stop", "example"})
		cmd.SilenceUsage, cmd.SilenceErrors = true, true
		err := cmd.ExecuteContext(t.Context())
		if server == "builder" {
			require.ErrorContains(t, err, "--yes")
		} else {
			require.ErrorContains(t, err, "allowedSessionServers")
		}
	}
}
