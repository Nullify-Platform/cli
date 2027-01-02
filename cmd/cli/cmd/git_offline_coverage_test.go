package cmd

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/nullify-platform/cli/internal/pkgpolicy"
	"github.com/nullify-platform/cli/internal/scanfile"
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
		{"unreadable", t.Context(), []string{missing}, "Files checked: 0."},
		{"partial", t.Context(), []string{missing, dir}, "Files checked: 1."},
		{"canceled", canceled, []string{missing}, "was canceled"},
		{"timeout", expired, []string{missing}, "timed out"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			gate, message := offlineCommitGate(tt.ctx, tt.dirs, errors.New("private details"))
			require.Equal(t, pkgpolicy.GateWarn, gate)
			require.Contains(t, message, tt.want)
			require.Contains(t, message, "Repository checks that failed: 1.")
			require.NotContains(t, message, "Nullify checked this commit")
			require.NotContains(t, message, "private")
		})
	}
}

func TestOfflineDenialLimitsOutput(t *testing.T) {
	scan := scanfile.ChangeScan{Skipped: []string{"private details"}}
	for i := range 35 {
		scan.Findings = append(scan.Findings, scanfile.NormalizedFinding{File: "notes\nfile", StartLine: i + 1, Message: "fixture"})
	}
	message := offlineDenial(scan)
	require.Equal(t, 5, strings.Count(message, "[secrets]"))
	require.Contains(t, message, "notes file:5")
	require.Contains(t, message, "30 more")
	require.NotContains(t, message, "private")
	require.NotContains(t, message, "\n")
}
