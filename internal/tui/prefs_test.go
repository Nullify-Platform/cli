package tui

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/nullify-platform/cli/internal/statefile"
)

func TestActiveBackendStatus(t *testing.T) {
	for _, tt := range []struct {
		name, backend, org, footer, detail, absent string
	}{
		{"hosted", "", "acme", "  acme", "Chat model      Auto", "Backend         "},
		{"provider", "codex", "acme", "  codex · acme", "Backend         codex (provider default model)", "Chat model      "},
		{"long organization", "claude-code", strings.Repeat("界", 24), "  claude-code", "Backend         claude-code (provider default model)", "Chat model      "},
	} {
		t.Run(tt.name, func(t *testing.T) {
			opts := chatOnly(t)
			opts.Org, opts.Backend = tt.org, tt.backend
			m := newModel(t.Context(), opts, &backgroundWork{})
			m.width = 32

			require.Equal(t, tt.footer, m.statusView())
			_, cmd := runStatus(m, "")
			detail := cmd().(outputMsg).text
			if tt.backend != "" {
				require.Contains(t, detail, "Read-only Nullify tools")
				require.NotContains(t, detail, "Mode            ")
			}
			require.Contains(t, detail, tt.detail)
			require.NotContains(t, detail, tt.absent)
		})
	}
}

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
