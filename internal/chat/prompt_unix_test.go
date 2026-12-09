//go:build !windows

package chat

import (
	"os"
	"path/filepath"
	"syscall"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestReadRepoRefusesSpecialGitFiles(t *testing.T) {
	tests := []struct {
		name   string
		file   string
		create func(path string) error
		want   Repo
	}{
		{name: "HEAD is a named pipe", file: ".git/HEAD", create: func(path string) error { return syscall.Mkfifo(path, 0o644) },
			want: Repo{Remote: "github.com/acme/app"}},
		{name: "HEAD links to an endless device", file: ".git/HEAD", create: func(path string) error { return os.Symlink("/dev/zero", path) },
			want: Repo{Remote: "github.com/acme/app"}},
		{name: "config is a named pipe", file: ".git/config", create: func(path string) error { return syscall.Mkfifo(path, 0o644) },
			want: Repo{Branch: "main"}},
		{name: "the .git file is a named pipe", file: ".git", create: func(path string) error { return syscall.Mkfifo(path, 0o644) },
			want: Repo{}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			root := t.TempDir()
			files := map[string]string{".git/HEAD": "ref: refs/heads/main\n", ".git/config": "[remote \"origin\"]\n\turl = https://github.com/acme/app\n"}
			for name, content := range files {
				require.NoError(t, os.MkdirAll(filepath.Join(root, ".git"), 0o755))
				require.NoError(t, os.WriteFile(filepath.Join(root, name), []byte(content), 0o600))
			}
			require.NoError(t, os.RemoveAll(filepath.Join(root, tt.file)))
			require.NoError(t, tt.create(filepath.Join(root, tt.file)))

			got := ReadRepo(root)
			got.Root = ""

			require.Equal(t, tt.want, got)
		})
	}
}
