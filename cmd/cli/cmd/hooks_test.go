package cmd

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/require"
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
