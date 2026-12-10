package scanfile

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

func gitRun(t *testing.T, dir string, args ...string) {
	t.Helper()
	cmd := exec.Command("git", append([]string{"-C", dir, "-c", "user.email=t@example.com", "-c", "user.name=t",
		"-c", "commit.gpgsign=false"}, args...)...)
	out, err := cmd.CombinedOutput()
	require.NoError(t, err, string(out))
}

func writeFile(t *testing.T, dir, name, content string) {
	t.Helper()
	require.NoError(t, os.MkdirAll(filepath.Dir(filepath.Join(dir, name)), 0o755))
	require.NoError(t, os.WriteFile(filepath.Join(dir, name), []byte(content), 0o644))
}

func TestScanStagedAndChanges(t *testing.T) {
	oldKey := "AKIA" + "Q7RZ4XBN2LMKP3WD"
	newKey := "AKIA" + "M4TY3VCX5NBQ6RZK"
	unstagedKey := "AKIA" + "P2LK7WDX5QBN4MTS"
	untrackedKey := "ghp_" + "Z9yX8wV7uT6sR5qP4oN3mL2kJ1iH0gFeDcBa"

	dir := t.TempDir()
	gitRun(t, dir, "init", "-q")
	writeFile(t, dir, "config.yml", "old: "+oldKey+"\n")
	gitRun(t, dir, "add", ".")
	gitRun(t, dir, "commit", "-q", "-m", "init")
	writeFile(t, dir, "config.yml", "old: "+oldKey+"\nnew: "+newKey+"\n")
	writeFile(t, dir, "src/app.py", "x = 1\n")
	gitRun(t, dir, "add", ".")
	writeFile(t, dir, "src/app.py", "x = 1\nkey = '"+unstagedKey+"'\n")
	writeFile(t, dir, "notes.txt", "token "+untrackedKey+"\n")

	tests := []struct {
		name string
		scan func(context.Context, string) (ChangeScan, error)
		what string
		want string
	}{
		{name: "staged changes only, added lines only", scan: ScanStaged, what: "staged changes",
			want: "config.yml:2: AWS Access Key ID\n1 secret found in staged changes. Remove each secret, or move it to an " +
				"environment variable or a secret store, then rotate it if it was ever shared.\n"},
		{name: "working tree changes and untracked files", scan: ScanChanges, what: "your changes",
			want: "config.yml:2: AWS Access Key ID\nnotes.txt:1: Github PAT\nsrc/app.py:2: AWS Access Key ID\n" +
				"3 secrets found in your changes. Remove each secret, or move it to an environment variable or a secret store, " +
				"then rotate it if it was ever shared.\n"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			scan, err := tt.scan(context.Background(), filepath.Join(dir, "src"))

			require.NoError(t, err)
			text := scan.Text(tt.what)
			require.Equal(t, tt.want, text)
			for _, secret := range []string{oldKey, newKey, unstagedKey, untrackedKey} {
				require.False(t, strings.Contains(text, secret))
			}
		})
	}
}

func TestScanStagedOutsideRepository(t *testing.T) {
	_, err := ScanStaged(context.Background(), t.TempDir())

	require.ErrorIs(t, err, ErrNotRepository)
}
