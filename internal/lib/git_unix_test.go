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
		read   func(path string) ([]byte, error)
	}{
		{name: "named pipe", create: func(path string) error { return syscall.Mkfifo(path, 0o644) }, read: ReadGitFile},
		{name: "link to an endless device", create: func(path string) error { return os.Symlink("/dev/zero", path) },
			read: ReadGitFile},
		{name: "named pipe read through links", create: func(path string) error { return syscall.Mkfifo(path, 0o644) },
			read: ReadLinkedGitFile},
		{name: "link to an endless device read through links", create: func(path string) error {
			return os.Symlink("/dev/zero", path)
		}, read: ReadLinkedGitFile},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "HEAD")
			require.NoError(t, tt.create(path))

			got, err := tt.read(path)

			require.ErrorIs(t, err, ErrGitFile)
			require.Nil(t, got)
		})
	}
}
