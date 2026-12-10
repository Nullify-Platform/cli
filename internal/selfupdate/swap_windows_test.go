//go:build windows

package selfupdate

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/require"
)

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
			require.NoError(t, os.WriteFile(exe, []byte("old"), 0o600))
			if tt.stage {
				require.NoError(t, os.WriteFile(stage, []byte("new"), 0o600))
				require.NoError(t, swapExecutable(stage, exe))
			} else {
				require.Error(t, swapExecutable(stage, exe))
			}

			got, err := os.ReadFile(exe)
			require.NoError(t, err)
			require.Equal(t, tt.want, string(got))
			entries, err := os.ReadDir(dir)
			require.NoError(t, err)
			require.Len(t, entries, 1)
		})
	}
}
