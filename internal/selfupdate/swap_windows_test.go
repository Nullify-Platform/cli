//go:build windows

package selfupdate

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestInspectExecutableWindows(t *testing.T) {
	dir := t.TempDir()
	exe := filepath.Join(dir, "nullify.exe")
	require.NoError(t, os.WriteFile(exe, []byte("old"), 0o600))
	original, err := InspectExecutable(exe)
	require.NoError(t, err)

	require.NoError(t, os.Rename(exe, exe+".previous"))
	require.NoError(t, os.WriteFile(exe, []byte("new"), 0o600))
	current, err := InspectExecutable(exe)
	require.NoError(t, err)
	require.False(t, os.SameFile(original, current))
}

func TestSwapExecutableWindows(t *testing.T) {
	for _, tt := range []struct {
		name  string
		stage bool
		want  string
	}{
		{name: "replace", stage: true, want: "new"},
		{name: "restore after failed replacement", want: "old"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			dir := t.TempDir()
			exe := filepath.Join(dir, "nullify.exe")
			stage := filepath.Join(dir, "staged.exe")
			older := exe + ".old-1"
			require.NoError(t, os.WriteFile(exe, []byte("old"), 0o600))
			require.NoError(t, os.WriteFile(older, []byte("older"), 0o600))
			if tt.stage {
				require.NoError(t, os.WriteFile(stage, []byte("new"), 0o600))
				require.NoError(t, swapExecutable(stage, exe))
			} else {
				require.Error(t, swapExecutable(stage, exe))
			}

			got, err := os.ReadFile(exe)
			require.NoError(t, err)
			require.Equal(t, tt.want, string(got))
			backups, err := filepath.Glob(exe + ".old-*")
			require.NoError(t, err)
			require.Len(t, backups, 1)
			backup, err := os.ReadFile(backups[0])
			require.NoError(t, err)
			if tt.stage {
				require.Equal(t, "old", string(backup))
			} else {
				require.Equal(t, "older", string(backup))
			}
		})
	}
}
