//go:build !windows

package hooks

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestManagedHooks(t *testing.T) {
	managed := json.RawMessage(`{"PreToolUse":[{"matcher":"shell","hooks":[{"type":"command","command":"echo managed >> order"}]}]}`)
	tests := []struct {
		name        string
		managedOnly bool
		wantOrder   string
		wantSources []Source
	}{
		{name: "managed hooks run first, and a project hook runs without approval only when it is managed",
			wantOrder: "managed\nuser\n", wantSources: []Source{SourceManaged, SourceUser, SourceProject}},
		{name: "managed hooks only drops the hooks of the settings files",
			managedOnly: true, wantOrder: "managed\n", wantSources: []Source{SourceManaged}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			home, root := t.TempDir(), t.TempDir()
			writeSettings(t, filepath.Join(home, ".nullify", "settings.json"), PreToolUse, "shell", "echo user >> order", 0)
			writeSettings(t, filepath.Join(root, ".nullify", "settings.json"), PreToolUse, "shell", "echo project >> order", 0)

			r, err := Load(Config{Home: home, Root: root, Managed: managed, ManagedFile: "/etc/nullify/managed-settings.json",
				ManagedOnly: tt.managedOnly, Trusted: true})
			require.NoError(t, err)
			r.PreToolUse(context.Background(), "shell", json.RawMessage(`{}`))

			order, err := os.ReadFile(filepath.Join(root, "order"))
			require.NoError(t, err)
			require.Equal(t, tt.wantOrder, string(order))
			var sources []Source
			for _, h := range r.Hooks() {
				sources = append(sources, h.Source)
			}
			require.Equal(t, tt.wantSources, sources)
		})
	}
}

func TestManagedHooksRefuseInvalidHooks(t *testing.T) {
	_, err := Load(Config{Home: t.TempDir(), Root: t.TempDir(), Managed: json.RawMessage(`{"Unknown":[]}`), ManagedFile: "/etc/nullify/managed-settings.json"})

	require.ErrorIs(t, err, ErrInvalidSettings)
	require.ErrorContains(t, err, "/etc/nullify/managed-settings.json")
}
