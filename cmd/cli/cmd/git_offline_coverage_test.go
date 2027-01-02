package cmd

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"testing"

	"github.com/nullify-platform/cli/internal/pkgpolicy"
	"github.com/stretchr/testify/require"
)

func TestOfflineCommitCoverage(t *testing.T) {
	dir := t.TempDir()
	require.NoError(t, exec.CommandContext(t.Context(), "git", "-C", dir, "init", "-q").Run())
	require.NoError(t, os.WriteFile(filepath.Join(dir, "notes.txt"), []byte("local documentation"), 0600))
	require.NoError(t, exec.CommandContext(t.Context(), "git", "-C", dir, "add", "notes.txt").Run())
	missing := filepath.Join(t.TempDir(), "private-directory")
	canceled, cancel := context.WithCancel(t.Context())
	cancel()
	expired, stop := context.WithTimeout(t.Context(), 0)
	defer stop()
	for _, tt := range []struct {
		name string
		ctx  context.Context
		dirs []string
		want string
	}{
		{"unreadable", t.Context(), []string{missing}, "[incomplete] Cannot safely inspect"},
		{"partial", t.Context(), []string{missing, dir}, "[incomplete] Cannot safely inspect"},
		{"canceled", canceled, []string{missing}, "was canceled"},
		{"timeout", expired, []string{missing}, "timed out"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			gate, message := offlineGitGate(tt.ctx, tt.dirs, errors.New("private details"))
			require.Equal(t, pkgpolicy.GateWarn, gate)
			require.Contains(t, message, tt.want)
			require.Contains(t, message, "could not complete the local secrets check")
			require.NotContains(t, message, "Nullify checked this commit")
			require.NotContains(t, message, "private")
		})
	}
}
