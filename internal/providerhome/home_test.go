package providerhome

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestResolveProfiles(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("CLAUDE_CONFIG_DIR", "")
	t.Setenv("CODEX_HOME", "")
	t.Setenv("ANTIGRAVITY_CONFIG_DIR", "")

	tests := []struct {
		agent    string
		provider string
		envKey   string
		profile  string
	}{
		{agent: "claude-code", provider: "claude", envKey: "CLAUDE_CONFIG_DIR", profile: "work"},
		{agent: "codex", provider: "codex", envKey: "CODEX_HOME", profile: "work"},
		{agent: "antigravity", provider: "antigravity", envKey: "ANTIGRAVITY_CONFIG_DIR", profile: "work"},
	}

	root := filepath.Join(home, ".nullify", "subscriptions")
	require.NoError(t, os.MkdirAll(root, 0o700))
	for _, tc := range tests {
		t.Run(tc.agent, func(t *testing.T) {
			base := filepath.Join(root, tc.provider)
			dir := filepath.Join(base, tc.profile)
			require.NoError(t, os.MkdirAll(dir, 0o700))
			require.NoError(t, os.WriteFile(filepath.Join(base, ".active"), []byte(tc.profile+"\n"), 0o600))

			got, err := Resolve(tc.agent)
			require.NoError(t, err)
			require.Equal(t, tc.envKey, got.Key)
			require.Equal(t, dir, got.Dir)
			require.True(t, got.Named)
		})
	}
}
