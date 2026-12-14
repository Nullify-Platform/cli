package hooks

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/nullify-platform/cli/internal/statefile"
)

func TestHookSettingsSizeLimit(t *testing.T) {
	for _, source := range []Source{SourceUser, SourceProject, SourceLocal} {
		t.Run(string(source), func(t *testing.T) {
			cfg := Config{Home: t.TempDir(), Root: t.TempDir(), Trusted: true}
			path := map[Source]string{
				SourceUser:    filepath.Join(cfg.Home, ".nullify", "settings.json"),
				SourceProject: filepath.Join(cfg.Root, ".nullify", "settings.json"),
				SourceLocal:   filepath.Join(cfg.Root, ".nullify", "settings.local.json"),
			}[source]
			require.NoError(t, os.MkdirAll(filepath.Dir(path), 0o700))
			require.NoError(t, os.WriteFile(path, []byte("{}"), 0o600))
			require.NoError(t, os.Truncate(path, maxSettingsBytes+1))
			_, err := Load(cfg)
			require.ErrorIs(t, err, ErrInvalidSettings)
			require.ErrorIs(t, err, statefile.ErrTooLarge)
			require.ErrorContains(t, err, path)
		})
	}
}

func TestApprovalSizeLimit(t *testing.T) {
	home, root := t.TempDir(), t.TempDir()
	path := approvalsPath(home)
	require.NoError(t, os.MkdirAll(filepath.Dir(path), 0o700))
	require.NoError(t, os.WriteFile(path, []byte("{}"), 0o600))
	require.NoError(t, os.Truncate(path, maxApprovalBytes+1))
	_, err := readApprovals(home)
	require.ErrorIs(t, err, statefile.ErrTooLarge)
	require.ErrorIs(t, saveApproval(home, root, Hook{Source: SourceProject, Event: Stop, Command: "echo"}), statefile.ErrTooLarge)
	info, err := os.Stat(path)
	require.NoError(t, err)
	require.Equal(t, int64(maxApprovalBytes+1), info.Size())
}
