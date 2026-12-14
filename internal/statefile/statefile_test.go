package statefile

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestSizeLimits(t *testing.T) {
	path := filepath.Join(t.TempDir(), "state")
	require.NoError(t, Replace(path, []byte("abc"), 3))
	require.ErrorIs(t, Replace(path, []byte("abcd"), 3), ErrTooLarge)
	_, err := Read(path, 2)
	require.ErrorIs(t, err, ErrTooLarge)
	data, err := Read(path, 3)
	require.NoError(t, err)
	require.Equal(t, "abc", string(data))

	info, err := os.Stat(path)
	require.NoError(t, err)
	require.Equal(t, os.FileMode(0o600), info.Mode().Perm())
}

func TestReadRefusesLinksAndDirectories(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "state")
	link := filepath.Join(dir, "link")
	require.NoError(t, Replace(path, []byte("abc"), 3))
	require.NoError(t, os.Symlink(path, link))
	_, err := Read(link, 3)
	require.Error(t, err)
	_, err = Read(dir, 3)
	require.Error(t, err)
}

func TestCheckWriteProtectsDestination(t *testing.T) {
	path := filepath.Join(t.TempDir(), "settings")
	require.NoError(t, CheckWrite(path, []byte("abc"), 3))
	require.NoError(t, Replace(path, []byte("abc"), 3))
	require.NoError(t, CheckWrite(path, []byte("abc"), 3))
	require.ErrorIs(t, CheckWrite(path, []byte("abcd"), 3), ErrTooLarge)
	require.ErrorIs(t, CheckWrite(path, nil, 2), ErrTooLarge)
	require.Error(t, CheckWrite(filepath.Dir(path), nil, 3))
}
