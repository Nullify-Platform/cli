package cmd

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/nullify-platform/cli/internal/integrate"
	"github.com/spf13/cobra"
	"github.com/stretchr/testify/require"
)

func TestIntegrateAll(t *testing.T) {
	const servers, comments = "{}", "{\n  // mine\n}"
	tests := []struct {
		name    string
		files   map[string]string
		wantErr error
		want    []string
		wantOut string
	}{
		{name: "no agent", wantOut: "Nullify found no coding agent on this computer"},
		{name: "each agent that is here", files: map[string]string{".junie/mcp/mcp.json": servers, ".kiro/settings/mcp.json": servers},
			want: []string{".junie/config.json", ".kiro/hooks/nullify.json"}, wantOut: "Found: kiro, junie"},
		{name: "an agent that fails does not stop the next one", files: map[string]string{".kiro/settings/mcp.json": comments, ".junie/mcp/mcp.json": servers},
			wantErr: integrate.ErrUnreadableConfig, want: []string{".junie/config.json"}, wantOut: "Nullify is set up for junie."},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			home := t.TempDir()
			t.Setenv("HOME", home)
			t.Setenv("USERPROFILE", home)
			t.Setenv("PATH", t.TempDir())
			t.Chdir(t.TempDir())
			for name, content := range tt.files {
				require.NoError(t, os.MkdirAll(filepath.Dir(filepath.Join(home, name)), 0o700))
				require.NoError(t, os.WriteFile(filepath.Join(home, name), []byte(content), 0o600))
			}
			saved := integrateFlags
			t.Cleanup(func() { integrateFlags = saved })
			integrateFlags.scope, integrateFlags.yes = integrate.ScopeUser, true
			var out strings.Builder
			cmd := &cobra.Command{Use: "integrate"}
			cmd.SetContext(t.Context())
			cmd.SetOut(&out)
			cmd.SetErr(&out)

			err := integrateCmd.RunE(cmd, []string{"all"})

			require.ErrorIs(t, err, tt.wantErr)
			require.Contains(t, out.String(), tt.wantOut)
			for _, name := range tt.want {
				require.FileExists(t, filepath.Join(home, name))
			}
		})
	}
}
