//go:build !windows

package permissions

import (
	"context"
	"os"
	"path/filepath"
	"syscall"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestLoadRefusesSpecialSettingsFiles(t *testing.T) {
	tests := []struct {
		name   string
		create func(path string) error
	}{
		{name: "named pipe", create: func(path string) error { return syscall.Mkfifo(path, 0o644) }},
		{name: "link to an endless device", create: func(path string) error { return os.Symlink("/dev/zero", path) }},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			fx := newFixture(t, fixture{})
			file := projectSettingsPath(fx.root)
			require.NoError(t, os.MkdirAll(filepath.Dir(file), 0o755))
			require.NoError(t, tt.create(file))

			_, err := Load(context.Background(), Options{Root: fx.root, Cwd: fx.root, Home: fx.home, GOOS: "linux"})

			require.ErrorIs(t, err, ErrInvalidSettings)
		})
	}
}
