//go:build !windows

package lib

import (
	"os"
	"path/filepath"
	"syscall"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestReadGitFileRefusesSpecialFiles(t *testing.T) {
	tests := []struct {
		name   string
		create func(path string) error
	}{
		{name: "named pipe", create: func(path string) error { return syscall.Mkfifo(path, 0o644) }},
		{name: "link to an endless device", create: func(path string) error { return os.Symlink("/dev/zero", path) }},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "HEAD")
			require.NoError(t, tt.create(path))

			got, err := ReadGitFile(path)

			require.ErrorIs(t, err, ErrGitFile)
			require.Nil(t, got)
		})
	}
}
