//go:build !windows

package managed

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestCheckOwner(t *testing.T) {
	dir := t.TempDir()
	userFile := filepath.Join(dir, "user.json")
	require.NoError(t, os.WriteFile(userFile, []byte("{}"), 0o600))

	tests := []struct {
		name    string
		path    string
		wantErr error
	}{
		{name: "a file that root owns and only root writes", path: "/etc/hosts", wantErr: nil},
		{name: "a folder that root owns and only root writes", path: "/etc", wantErr: nil},
		{name: "a file that the user owns", path: userFile, wantErr: ErrUnsafe},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			info, err := os.Stat(tt.path)
			require.NoError(t, err)

			require.ErrorIs(t, checkOwner(tt.path, info), tt.wantErr)
		})
	}
}
