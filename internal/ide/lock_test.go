//go:build !windows

package ide

import (
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/require"
)

const testPort = 53817

func specLock(workspace string) Lock {
	return Lock{
		ProtocolVersion:  1,
		PID:              os.Getpid(),
		IDEName:          "Visual Studio Code",
		IDEVersion:       "1.107.0",
		ExtensionVersion: "0.1.0",
		Transport:        "ws",
		Port:             testPort,
		AuthToken:        testToken,
		WorkspaceFolders: []string{workspace},
	}
}

func writeLockFile(t *testing.T, dir, name string, lock Lock, mode os.FileMode) {
	t.Helper()
	data, err := json.Marshal(lock)
	require.NoError(t, err)
	require.NoError(t, os.WriteFile(filepath.Join(dir, name), data, mode))
	require.NoError(t, os.Chmod(filepath.Join(dir, name), mode))
}

func writeLockSymlink(t *testing.T, dir, name string, lock Lock, mode os.FileMode) {
	t.Helper()
	target := t.TempDir()
	writeLockFile(t, target, name, lock, mode)
	require.NoError(t, os.Symlink(filepath.Join(target, name), filepath.Join(dir, name)))
}

func exitedPID(t *testing.T) int {
	t.Helper()
	exe, err := os.Executable()
	require.NoError(t, err)
	cmd := exec.Command(exe, "-test.run=^$")
	require.NoError(t, cmd.Run())
	return cmd.Process.Pid
}

func TestReadLock(t *testing.T) {
	workspace := t.TempDir()
	cwd := filepath.Join(workspace, "src")
	deadPID := exitedPID(t)
	name := "53817.lock"

	tests := []struct {
		name    string
		write   func(t *testing.T, dir, name string, lock Lock, mode os.FileMode)
		mode    os.FileMode
		edit    func(l *Lock)
		want    func(dir string) Lock
		wantErr error
	}{
		{
			name:  "good lock",
			write: writeLockFile,
			mode:  0o600,
			edit:  func(*Lock) {},
			want: func(dir string) Lock {
				l := specLock(workspace)
				l.Path = filepath.Join(dir, name)
				l.Cwd = cwd
				return l
			},
		},
		{name: "group readable", write: writeLockFile, mode: 0o640, edit: func(*Lock) {}, want: noLock, wantErr: ErrLockMode},
		{name: "symbolic link", write: writeLockSymlink, mode: 0o600, edit: func(*Lock) {}, want: noLock, wantErr: ErrLockSymlink},
		{name: "dead pid", write: writeLockFile, mode: 0o600, edit: func(l *Lock) { l.PID = deadPID }, want: noLock, wantErr: ErrProcessDead},
		{name: "port mismatch", write: writeLockFile, mode: 0o600, edit: func(l *Lock) { l.Port = 53818 }, want: noLock, wantErr: ErrLockPort},
		{name: "short token", write: writeLockFile, mode: 0o600, edit: func(l *Lock) { l.AuthToken = testToken[:62] }, want: noLock, wantErr: ErrLockToken},
		{name: "token not hex", write: writeLockFile, mode: 0o600, edit: func(l *Lock) { l.AuthToken = "zz" + testToken[2:] }, want: noLock, wantErr: ErrLockToken},
		{name: "transport", write: writeLockFile, mode: 0o600, edit: func(l *Lock) { l.Transport = "tcp" }, want: noLock, wantErr: ErrLockTransport},
		{name: "newer protocol", write: writeLockFile, mode: 0o600, edit: func(l *Lock) { l.ProtocolVersion = 2 }, want: noLock, wantErr: ErrLockVersion},
		{name: "workspace mismatch", write: writeLockFile, mode: 0o600, edit: func(l *Lock) { l.WorkspaceFolders = []string{t.TempDir()} }, want: noLock, wantErr: ErrWorkspaceMismatch},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			dir := t.TempDir()
			lock := specLock(workspace)
			tt.edit(&lock)
			tt.write(t, dir, name, lock, tt.mode)

			got, err := readLock(dir, name, cwd)
			require.ErrorIs(t, err, tt.wantErr)
			require.Equal(t, tt.want(dir), got)
		})
	}
}

func noLock(string) Lock {
	return Lock{}
}

func TestInspect(t *testing.T) {
	workspace := t.TempDir()

	tests := []struct {
		name      string
		dirMode   os.FileMode
		files     map[string]os.FileMode
		wantPaths []string
		wantErr   error
	}{
		{
			name:      "lock files only",
			dirMode:   0o700,
			files:     map[string]os.FileMode{"53817.lock": 0o600, "53817.lock.tmp": 0o600, "notes.lock": 0o600},
			wantPaths: []string{"53817.lock"},
		},
		{
			name:    "group writable directory",
			dirMode: 0o770,
			files:   map[string]os.FileMode{"53817.lock": 0o600},
			wantErr: ErrDirMode,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			dir := filepath.Join(t.TempDir(), "ide")
			require.NoError(t, os.Mkdir(dir, 0o700))
			for name, mode := range tt.files {
				writeLockFile(t, dir, name, specLock(workspace), mode)
			}
			require.NoError(t, os.Chmod(dir, tt.dirMode))

			got, err := inspect(dir, workspace)
			require.ErrorIs(t, err, tt.wantErr)
			require.Equal(t, tt.wantPaths, candidateNames(t, got))
		})
	}
}

func TestInspectMissingDirectory(t *testing.T) {
	got, err := inspect(filepath.Join(t.TempDir(), "ide"), t.TempDir())
	require.NoError(t, err)
	require.Empty(t, got)
}

func candidateNames(t *testing.T, candidates []Candidate) []string {
	t.Helper()
	var names []string
	for _, c := range candidates {
		require.NoError(t, c.Err)
		names = append(names, filepath.Base(c.Path))
	}
	return names
}

func TestWorkspaceMatches(t *testing.T) {
	tests := []struct {
		name    string
		cwd     string
		folders []string
		want    bool
	}{
		{name: "same folder", cwd: "/src/api", folders: []string{"/src/api"}, want: true},
		{name: "cwd inside folder", cwd: "/src/api/cmd", folders: []string{"/src/api"}, want: true},
		{name: "folder inside cwd", cwd: "/src", folders: []string{"/src/api"}, want: true},
		{name: "second folder", cwd: "/src/web", folders: []string{"/src/api", "/src/web/"}, want: true},
		{name: "sibling with same prefix", cwd: "/src/api2", folders: []string{"/src/api"}, want: false},
		{name: "relative folder", cwd: "/src/api", folders: []string{"src/api"}, want: false},
		{name: "no folders", cwd: "/src/api", want: false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			require.Equal(t, tt.want, workspaceMatches(tt.cwd, tt.folders))
		})
	}
}
