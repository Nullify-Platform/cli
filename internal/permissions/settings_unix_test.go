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

func TestLoadDoesNotWaitForSpecialGitConfigFiles(t *testing.T) {
	tests := []struct {
		name   string
		file   string
		create func(path string) error
	}{
		{name: "config of the repository is a named pipe", file: ".git/config", create: func(path string) error { return syscall.Mkfifo(path, 0o644) }},
		{name: "config of the repository links to an endless device", file: ".git/config", create: func(path string) error { return os.Symlink("/dev/zero", path) }},
		{name: "the .git file is a named pipe", file: ".git", create: func(path string) error { return syscall.Mkfifo(path, 0o644) }},
		{name: "an included file is a named pipe", file: "shared.cfg", create: func(path string) error { return syscall.Mkfifo(path, 0o644) }},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			fx := newFixture(t, fixture{files: map[string]string{"main.go": "package main"}})
			require.NoError(t, os.MkdirAll(filepath.Join(fx.root, ".git"), 0o755))
			require.NoError(t, os.WriteFile(filepath.Join(fx.root, ".git", "config"), []byte("[include]\n\tpath = ../shared.cfg\n"), 0o600))
			require.NoError(t, os.RemoveAll(filepath.Join(fx.root, tt.file)))
			require.NoError(t, tt.create(filepath.Join(fx.root, tt.file)))

			_, err := Load(context.Background(), Options{Root: fx.root, Cwd: fx.root, Home: fx.home, GOOS: "linux"})

			require.ErrorIs(t, err, nil)
		})
	}
}
