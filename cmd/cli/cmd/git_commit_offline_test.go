package cmd

import (
	"bytes"
	"cmp"
	"os"
	"os/exec"
	"path/filepath"
	"testing"

	"github.com/spf13/cobra"
	"github.com/stretchr/testify/require"
)

func TestCommitHookScansForSecretsWhenSignedOut(t *testing.T) {
	const notice = "Nullify checked this commit for secrets only: "
	tests := []struct {
		name     string
		content  string
		config   string
		args     []string
		wantExit int
		want     string
	}{
		{name: "a clean change passes and says what was checked", content: "a = 1\n", args: []string{"--hook"}, wantExit: ExitSuccess, want: notice},
		{name: "a staged secret stops the commit", content: "key = \"AKIA" + "Z7QX5RTWPLM2VN4K\"\n", args: []string{"--hook"}, wantExit: ExitFindings, want: "a.py:1"},
		{name: "the message hook does not repeat the scan", content: "key = \"AKIA" + "Z7QX5RTWPLM2VN4K\"\n", args: []string{"--hook", "--commit-msg", "MSG"}, wantExit: ExitSuccess, want: "Nullify did not check the commit message: "},
		{name: "a scan that cannot run lets the commit through and says so", content: "a = 1\n", config: "filter.x=y.clean", args: []string{"--hook"}, wantExit: ExitSuccess, want: "Nullify did not check this commit: "},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			resetCommandFlags(t)
			t.Setenv("HOME", t.TempDir())
			for _, name := range []string{"NULLIFY_TOKEN", "NULLIFY_HOST", "NULLIFY_ORG", "NULLIFY_GITHUB_OWNER_ID", "GITHUB_ACTIONS"} {
				t.Setenv(name, "")
			}
			dir := t.TempDir()
			t.Chdir(dir)
			require.NoError(t, os.WriteFile(filepath.Join(dir, "a.py"), []byte(tt.content), 0o600))
			for _, args := range [][]string{{"init", "-q"}, {"add", "a.py"}, {"config", cmp.Or(tt.config, "nullify.test"), "cat"}} {
				require.NoError(t, exec.CommandContext(t.Context(), "git", args...).Run())
			}
			var stderr bytes.Buffer
			cmd := &cobra.Command{}
			cmd.SetContext(t.Context())
			cmd.SetErr(&stderr)

			err := checkGitCommit(t.Context(), cmd, tt.args)

			require.Equal(t, tt.wantExit, ExitCodeForError(err))
			require.Contains(t, stderr.String(), tt.want)
		})
	}
}
