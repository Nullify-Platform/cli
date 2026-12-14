package tui

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/nullify-platform/cli/internal/statefile"
)

func TestPreferencesPreserveUnreadableFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), preferencesFile)
	initial := preferences{path: path, Theme: "light"}
	require.NoError(t, initial.save())
	require.NoError(t, os.Truncate(path, maxPreferencesBytes+1))
	require.ErrorIs(t, initial.save(), statefile.ErrTooLarge)

	prefs, err := loadPreferences(path)
	require.ErrorIs(t, err, statefile.ErrTooLarge)
	prefs.Theme = "dark"
	require.ErrorIs(t, prefs.save(), statefile.ErrTooLarge)
	info, err := os.Stat(path)
	require.NoError(t, err)
	require.Equal(t, int64(maxPreferencesBytes+1), info.Size())

	require.NoError(t, os.WriteFile(path, []byte("{"), 0o600))
	prefs, err = loadPreferences(path)
	require.Error(t, err)
	require.Error(t, prefs.save())
	data, err := os.ReadFile(path)
	require.NoError(t, err)
	require.Equal(t, "{", string(data))
}

func TestPreferencesRejectOversizedUpdate(t *testing.T) {
	path := filepath.Join(t.TempDir(), preferencesFile)
	prefs := preferences{path: path, Theme: "light"}
	require.NoError(t, prefs.save())
	prefs.StatusLine = strings.Repeat("x", maxPreferencesBytes)
	require.ErrorIs(t, prefs.save(), statefile.ErrTooLarge)
	got, err := loadPreferences(path)
	require.NoError(t, err)
	require.Equal(t, preferences{path: path, Theme: "light"}, got)
}
