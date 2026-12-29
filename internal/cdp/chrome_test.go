package cdp

import (
	"os"
	"path/filepath"
	"runtime"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestChromePath(t *testing.T) {
	for _, tt := range []struct {
		name, platform, configured, native, want string
	}{
		{"snap outside service path", "linux", "", "", snapChromium},
		{"native first", "linux", "", "google-chrome", "google-chrome"},
		{"explicit first", "linux", "/opt/chrome", "google-chrome", "/opt/chrome"},
		{"missing override avoids new fallback", "linux", "/unavailable", "", ""},
		{"other platform", "darwin", "", "", ""},
	} {
		t.Run(tt.name, func(t *testing.T) {
			lookup := func(name string) (string, error) {
				if name == snapChromium || name == tt.native || name == "/opt/chrome" {
					return name, nil
				}
				return "", os.ErrNotExist
			}
			require.Equal(t, tt.want, chromePath(tt.configured, tt.platform, lookup))
		})
	}
}

func TestSnapTempProfile(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("Unix profile permissions")
	}
	home := t.TempDir()
	t.Setenv("HOME", home)
	base := filepath.Join(home, "snap", "chromium", "common")
	first, err := TempProfile(snapChromium, "nullify-browser-*")
	require.NoError(t, err)
	second, err := TempProfile(snapChromium, "nullify-browser-*")
	require.NoError(t, err)
	require.NotEqual(t, first, second)
	for _, dir := range []string{first, second} {
		require.Equal(t, base, filepath.Dir(dir))
		info, err := os.Stat(dir)
		require.NoError(t, err)
		require.Equal(t, os.FileMode(0700), info.Mode().Perm())
	}
	require.NoError(t, os.RemoveAll(first))
	require.DirExists(t, second)
	require.NoError(t, os.Chmod(base, 0777))
	_, err = TempProfile(snapChromium, "nullify-browser-*")
	require.Error(t, err)
}

func TestSnapTempProfileRejectsSymlink(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("Unix profile permissions")
	}
	home := t.TempDir()
	t.Setenv("HOME", home)
	require.NoError(t, os.Symlink(t.TempDir(), filepath.Join(home, "snap")))
	_, err := TempProfile(snapChromium, "nullify-browser-*")
	require.Error(t, err)
}
