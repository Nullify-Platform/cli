package scanfile

import (
	"cmp"
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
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
		name string
		// interHunkContext is the git setting that prints unchanged lines between two hunks.
		interHunkContext string
		diffOpts         string
		// mnemonicPrefix is the git setting that changes the a/ and b/ of a diff.
		mnemonicPrefix bool
		committed      map[string]string
		changed        map[string]string
		want           string
	}{
		{name: "a file name with a space reports only the added line",
			committed: map[string]string{"my config.yml": "old: " + oldKey + "\n"},
			changed:   map[string]string{"my config.yml": "old: " + oldKey + "\nnew: " + newKey + "\n"},
			want:      "my config.yml:2: AWS Access Key ID\n" + found(1)},
		{name: "a quoted file name with a space reports only the added line",
			committed: map[string]string{`my "config".yml`: "old: " + oldKey + "\n"},
			changed:   map[string]string{`my "config".yml`: "old: " + oldKey + "\nnew: " + newKey + "\n"},
			want:      `my "config".yml:2: AWS Access Key ID` + "\n" + found(1)},
		{name: "an added line that looks like a diff header",
			committed: map[string]string{"a.c": "old: " + oldKey + "\n"},
			changed:   map[string]string{"a.c": "++ i;\nold: " + oldKey + "\nnew: " + newKey + "\n"},
			want:      "a.c:3: AWS Access Key ID\n" + found(1)},
		{name: "a removed line that looks like a diff header",
			committed: map[string]string{"a.sql": "-- b/x\nold: " + oldKey + "\n"},
			changed:   map[string]string{"a.sql": "++ b/y\nold: " + oldKey + "\nnew: " + newKey + "\n"},
			want:      "a.sql:3: AWS Access Key ID\n" + found(1)},
		{name: "git prints the lines between two changes", interHunkContext: "10",
			committed: map[string]string{"a.txt": "1\n2\n3\n4\n5\n6\n7\n8\n", "b.txt": "x\nold: " + oldKey + "\n"},
			changed:   map[string]string{"a.txt": "one\n2\n3\n4\n5\n6\n7\nnew: " + newKey + "\n", "b.txt": "y\nold: " + oldKey + "\n"},
			want:      "a.txt:8: AWS Access Key ID\n" + found(1)},
		{name: "git prints the lines around a change", diffOpts: "--unified=3",
			committed: map[string]string{"a.txt": "1\n2\n3\n4\n5\n6\n7\n8\n9\n", "b.txt": "x\nold: " + oldKey + "\n"},
			changed:   map[string]string{"a.txt": "one\n2\n3\n4\n5\n6\n7\n8\nnew: " + newKey + "\n", "b.txt": "y\nold: " + oldKey + "\n"},
			want:      "a.txt:9: AWS Access Key ID\n" + found(1)},
		{name: "the repository uses other diff prefixes", mnemonicPrefix: true,
			committed: map[string]string{"a.yml": "old: " + oldKey + "\nx: 1\n"},
			changed:   map[string]string{"a.yml": "old: " + oldKey + "\nx: 2\n"},
			want:      "No secrets found in your changes (1 file).\n"},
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
			gitRun(t, dir, "config", "diff.mnemonicPrefix", strconv.FormatBool(tt.mnemonicPrefix))
			gitRun(t, dir, "config", "diff.interHunkContext", cmp.Or(tt.interHunkContext, "0"))
			t.Setenv("GIT_DIFF_OPTS", tt.diffOpts)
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

func TestScanDuringAMerge(t *testing.T) {
	theirs, mine := "AKIA"+"Q7RZ4XBN2LMKP3WD", "AKIA"+"M4TY3VCX5NBQ6RZK"
	dir := t.TempDir()
	gitRun(t, dir, "init", "-q", "-b", "main")
	writeFile(t, dir, "a.txt", "base\n")
	gitRun(t, dir, "add", ".")
	gitRun(t, dir, "commit", "-q", "-m", "base")
	gitRun(t, dir, "checkout", "-q", "-b", "topic")
	writeFile(t, dir, "mine.txt", "x\n")
	gitRun(t, dir, "add", ".")
	gitRun(t, dir, "commit", "-q", "-m", "topic")
	gitRun(t, dir, "checkout", "-q", "main")
	writeFile(t, dir, "a.txt", "base\nkey: "+theirs+"\n")
	writeFile(t, dir, "theirs.txt", "key: "+theirs+"\n")
	gitRun(t, dir, "add", ".")
	gitRun(t, dir, "commit", "-q", "-m", "theirs")
	gitRun(t, dir, "checkout", "-q", "topic")
	gitRun(t, dir, "merge", "-q", "--no-commit", "--no-ff", "main")
	writeFile(t, dir, "a.txt", "base\nkey: "+theirs+"\nnew: "+mine+"\n")
	gitRun(t, dir, "add", ".")
	writeFile(t, dir, "deploy.ps1", utf16LE("$key = '"+mine+"'\r\n"))
	writeFile(t, dir, ".gitattributes", "*.env -diff\n")
	writeFile(t, dir, "b.env", "new: "+mine+"\n")
	gitRun(t, dir, "add", ".")
	writeFile(t, dir, "untracked.txt", "new: "+mine+"\n")

	staged, stagedErr := ScanStaged(context.Background(), dir)
	changes, changesErr := ScanChanges(context.Background(), dir)

	require.NoError(t, stagedErr)
	require.NoError(t, changesErr)
	require.Contains(t, staged.Text("it"), "a.txt:3: AWS Access Key ID\nb.env:1: AWS Access Key ID\ndeploy.ps1:1: AWS Access Key ID\n3 secrets found")
	require.Contains(t, changes.Text("it"), "a.txt:3: AWS Access Key ID\nb.env:1: AWS Access Key ID\ndeploy.ps1:1: AWS Access Key ID\nuntracked.txt:1: AWS Access Key ID\n4 secrets found")
}

func TestScanDuringAMergeWithNoNewText(t *testing.T) {
	key, mine := "AKIA"+"Q7RZ4XBN2LMKP3WD", "AKIA"+"M4TY3VCX5NBQ6RZK"
	tests := []struct {
		name   string
		onMain [][]string
		merge  []string
		staged [][]string
	}{
		{name: "several branches", merge: []string{"one", "two"}},
		{name: "a renamed file", onMain: [][]string{{"mv", "one.txt", "new.txt"}, {"commit", "-q", "-m", "rename"}}, merge: []string{"one"}},
		{name: "a new mode", merge: []string{"two"}, staged: [][]string{{"update-index", "--chmod=+x", "two.txt"}, {"checkout-index", "-f", "two.txt"}}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			dir := t.TempDir()
			text := strings.Repeat("a long line of text\n", 20)
			gitRun(t, dir, "init", "-q", "-b", "main")
			writeFile(t, dir, "one.txt", text)
			writeFile(t, dir, "two.txt", text)
			gitRun(t, dir, "add", ".")
			gitRun(t, dir, "commit", "-q", "-m", "base")
			for _, branch := range []string{"one", "two"} {
				gitRun(t, dir, "checkout", "-q", "-b", branch, "main")
				writeFile(t, dir, branch+".txt", text+"key: "+key+"\n")
				gitRun(t, dir, "commit", "-q", "-a", "-m", branch)
			}
			gitRun(t, dir, "checkout", "-q", "main")
			for _, args := range tt.onMain {
				gitRun(t, dir, args...)
			}
			gitRun(t, dir, append([]string{"merge", "-q", "--no-commit", "--no-ff"}, tt.merge...)...)
			for _, args := range tt.staged {
				gitRun(t, dir, args...)
			}

			staged, stagedErr := ScanStaged(context.Background(), dir)
			changes, changesErr := ScanChanges(context.Background(), dir)
			writeFile(t, dir, "mine.txt", "key: "+key+"\nnew: "+mine+"\n")
			gitRun(t, dir, "add", ".")
			added, addedErr := ScanStaged(context.Background(), dir)

			require.NoError(t, stagedErr)
			require.NoError(t, changesErr)
			require.NoError(t, addedErr)
			require.Empty(t, staged.Findings)
			require.Empty(t, changes.Findings)
			require.Len(t, added.Findings, 2)
		})
	}
}

func TestScanIgnoresATagNamedMergeHead(t *testing.T) {
	key := "AKIA" + "M4TY3VCX5NBQ6RZK"
	dir := t.TempDir()
	gitRun(t, dir, "init", "-q")
	writeFile(t, dir, "a.txt", "key: "+key+"\n")
	gitRun(t, dir, "add", ".")
	gitRun(t, dir, "commit", "-q", "-m", "with the key")
	gitRun(t, dir, "tag", "MERGE_HEAD")
	gitRun(t, dir, "rm", "-q", "a.txt")
	gitRun(t, dir, "commit", "-q", "-m", "without the key")
	writeFile(t, dir, "a.txt", "key: "+key+"\n")
	gitRun(t, dir, "add", ".")

	scan, err := ScanStaged(context.Background(), dir)

	require.NoError(t, err)
	require.Len(t, scan.Findings, 1)
}

func TestScanLeavesOutNestedRepositories(t *testing.T) {
	dir := t.TempDir()
	gitRun(t, dir, "init", "-q")
	writeFile(t, dir, "inner/a.txt", "x\n")
	gitRun(t, dir, "init", "-q", "inner")
	gitRun(t, filepath.Join(dir, "inner"), "add", ".")
	gitRun(t, filepath.Join(dir, "inner"), "commit", "-q", "-m", "init")

	untracked, err := ScanChanges(context.Background(), dir)
	require.NoError(t, err)
	gitRun(t, dir, "-c", "advice.addEmbeddedRepo=false", "add", "inner")
	added, err := ScanStaged(context.Background(), dir)
	require.NoError(t, err)

	require.Empty(t, untracked.Skipped)
	require.Empty(t, added.Skipped)
}

func TestScanOutsideRepositoryIsNotAGitFailure(t *testing.T) {
	broken := t.TempDir()
	require.NoError(t, os.WriteFile(filepath.Join(broken, "git"), []byte("#!/bin/sh\necho 'fatal: detected dubious ownership' >&2\nexit 128\n"), 0o700))
	tests := []struct {
		name    string
		path    string
		want    error
		wantNot error
	}{
		{name: "a folder with no repository", path: os.Getenv("PATH"), want: ErrNotRepository, wantNot: ErrGit},
		{name: "a git that fails", path: broken, want: ErrGit, wantNot: ErrNotRepository},
		{name: "no git", path: t.TempDir(), want: ErrGit, wantNot: ErrNotRepository},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			dir := t.TempDir()
			t.Setenv("PATH", tt.path)

			_, staged := ScanStaged(context.Background(), dir)
			_, changes := ScanChanges(context.Background(), dir)

			require.ErrorIs(t, staged, tt.want)
			require.ErrorIs(t, changes, tt.want)
			require.NotErrorIs(t, staged, tt.wantNot)
		})
	}
}
