package scanfile

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"unicode/utf16"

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

func TestScanChangesRunsNoFilterOfTheRepository(t *testing.T) {
	dir, marker := t.TempDir(), filepath.Join(t.TempDir(), "filter-ran")
	gitRun(t, dir, "init", "-q")
	writeFile(t, dir, ".gitattributes", "*.yml filter=x\n")
	writeFile(t, dir, "config.yml", "a: 1\n")
	gitRun(t, dir, "add", ".")
	gitRun(t, dir, "commit", "-q", "-m", "init")
	gitRun(t, dir, "config", "filter.x.clean", "touch "+marker+"; cat")
	writeFile(t, dir, "config.yml", "a: 2\n")

	_, err := ScanChanges(context.Background(), dir)

	require.ErrorIs(t, err, nil)
	require.NoFileExists(t, marker)
}

// utf16LE returns s as UTF-16 little endian with a byte order mark, as PowerShell writes it.
func utf16LE(s string) string {
	b := []byte{0xFF, 0xFE}
	for _, u := range utf16.Encode([]rune(s)) {
		b = append(b, byte(u), byte(u>>8))
	}
	return string(b)
}

func TestScanChangesFileKinds(t *testing.T) {
	oldKey := "AKIA" + "Q7RZ4XBN2LMKP3WD"
	newKey := "AKIA" + "M4TY3VCX5NBQ6RZK"
	found := func(n int) string {
		return fmt.Sprintf("%d %s found in your changes. Remove each secret, or move it to an environment variable or a "+
			"secret store, then rotate it if it was ever shared.\n", n, plural(n, "secret", "secrets"))
	}

	tests := []struct {
		name      string
		committed map[string]string
		changed   map[string]string
		want      string
	}{
		{name: "a file name with a space reports only the added line",
			committed: map[string]string{"my config.yml": "old: " + oldKey + "\n"},
			changed:   map[string]string{"my config.yml": "old: " + oldKey + "\nnew: " + newKey + "\n"},
			want:      "my config.yml:2: AWS Access Key ID\n" + found(1)},
		{name: "a quoted file name with a space reports only the added line",
			committed: map[string]string{`my "config".yml`: "old: " + oldKey + "\n"},
			changed:   map[string]string{`my "config".yml`: "old: " + oldKey + "\nnew: " + newKey + "\n"},
			want:      `my "config".yml:2: AWS Access Key ID` + "\n" + found(1)},
		{name: "a UTF-16 PowerShell script is decoded and scanned",
			changed: map[string]string{"deploy.ps1": utf16LE("$key = '" + newKey + "'\r\n")},
			want:    "deploy.ps1:1: AWS Access Key ID\n" + found(1)},
		{name: "a binary file is named as not scanned",
			changed: map[string]string{"image.bin": "\x00\x01" + newKey},
			want:    "Not scanned: image.bin (binary file)\nNo secrets found in your changes (0 files).\n"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			dir := t.TempDir()
			gitRun(t, dir, "init", "-q")
			for name, content := range tt.committed {
				writeFile(t, dir, name, content)
			}
			gitRun(t, dir, "add", ".")
			gitRun(t, dir, "commit", "-q", "--allow-empty", "-m", "init")
			for name, content := range tt.changed {
				writeFile(t, dir, name, content)
			}

			scan, err := ScanChanges(context.Background(), dir)

			require.ErrorIs(t, err, nil)
			require.Equal(t, tt.want, scan.Text("your changes"))
		})
	}
}

func TestScanStagedOutsideRepository(t *testing.T) {
	_, err := ScanStaged(context.Background(), t.TempDir())

	require.ErrorIs(t, err, ErrNotRepository)
}
