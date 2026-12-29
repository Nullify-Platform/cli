package scan

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"
	"testing"

	"github.com/nullify-platform/cli/internal/lib"
	"github.com/nullify-platform/cli/internal/scan/manifest"
	"github.com/stretchr/testify/require"
)

func mkMap(entries ...manifest.Entry) map[entryKey]manifest.Entry {
	m := map[entryKey]manifest.Entry{}
	for _, e := range entries {
		m[entryKey{Ecosystem: e.Ecosystem, Name: e.Name}] = e
	}
	return m
}

func TestDiffEntries(t *testing.T) {
	base := mkMap(
		manifest.Entry{Ecosystem: manifest.EcosystemNPM, Name: "stable", Version: "1.0.0", File: "package-lock.json"},
		manifest.Entry{Ecosystem: manifest.EcosystemNPM, Name: "bumped", Version: "1.0.0", File: "package-lock.json"},
		manifest.Entry{Ecosystem: manifest.EcosystemNPM, Name: "removed", Version: "1.0.0", File: "package-lock.json"},
	)
	head := mkMap(
		manifest.Entry{Ecosystem: manifest.EcosystemNPM, Name: "stable", Version: "1.0.0", File: "package-lock.json"},
		manifest.Entry{Ecosystem: manifest.EcosystemNPM, Name: "bumped", Version: "2.0.0", File: "package-lock.json"},
		manifest.Entry{Ecosystem: manifest.EcosystemNPM, Name: "added", Version: "0.1.0", File: "package-lock.json"},
	)

	got := diffEntries(base, head)
	sort.Slice(got, func(i, j int) bool { return got[i].Name < got[j].Name })

	want := []ChangedDep{
		{Ecosystem: manifest.EcosystemNPM, Name: "added", Version: "0.1.0", Kind: KindAdded, File: "package-lock.json"},
		{Ecosystem: manifest.EcosystemNPM, Name: "bumped", Version: "2.0.0", PreviousVersion: "1.0.0", Kind: KindBumped, File: "package-lock.json"},
		{Ecosystem: manifest.EcosystemNPM, Name: "removed", PreviousVersion: "1.0.0", Kind: KindRemoved, File: "package-lock.json"},
	}
	if len(got) != len(want) {
		t.Fatalf("got %d changes, want %d: %+v", len(got), len(want), got)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Errorf("change[%d] = %+v, want %+v", i, got[i], want[i])
		}
	}
}

func TestDiffEntries_NoChange(t *testing.T) {
	m := mkMap(manifest.Entry{Ecosystem: manifest.EcosystemGo, Name: "x", Version: "v1.0.0"})
	if got := diffEntries(m, m); len(got) != 0 {
		t.Fatalf("expected no changes, got %+v", got)
	}
}

func TestGitRevisionBoundaries(t *testing.T) {
	ctx := context.Background()
	repo := t.TempDir()
	git := func(args ...string) string {
		t.Helper()
		cmd := exec.CommandContext(ctx, "git", args...)
		cmd.Dir = repo
		out, err := cmd.CombinedOutput()
		require.NoError(t, err, "%s", out)
		return strings.TrimSpace(string(out))
	}
	git("init", "--initial-branch=main")
	git("config", "user.email", "test@example.com")
	git("config", "user.name", "Test")
	git("config", "commit.gpgsign", "false")
	path := "-lock.txt"
	require.NoError(t, os.WriteFile(filepath.Join(repo, path), []byte("base\n"), 0600))
	git("add", "--", path)
	git("commit", "-m", "base")
	base := git("rev-parse", "HEAD")
	require.NoError(t, os.WriteFile(filepath.Join(repo, path), []byte("head\n"), 0600))
	git("commit", "-am", "head")
	head := git("rev-parse", "HEAD")

	for _, tt := range []struct{ name, base, head, content string }{
		{"sha", base, head, "head\n"},
		{"branch", "main~", "main", "head\n"},
		{"relative", "HEAD~", "HEAD", "head\n"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			paths, err := listChangedFiles(ctx, repo, tt.base, tt.head)
			require.NoError(t, err)
			require.Equal(t, []string{path}, paths)
			data, err := gitShow(ctx, repo, tt.head, path)
			require.NoError(t, err)
			require.Equal(t, tt.content, string(data))
		})
	}

	t.Run("same commit", func(t *testing.T) {
		paths, err := listChangedFiles(ctx, repo, head, head)
		require.NoError(t, err)
		require.Empty(t, paths)
	})

	for _, tt := range []struct{ name, ref string }{
		{"unknown revision", "missing-branch"},
		{"shell syntax", "HEAD; git tag unexpected"},
		{"two lines", "HEAD\nHEAD"},
		{"revision range", "HEAD~..HEAD"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			_, err := listChangedFiles(ctx, repo, base, tt.ref)
			require.ErrorContains(t, err, "does not name a commit")
			require.Empty(t, git("tag", "--list"))
		})
	}

	for _, tt := range []struct{ name, ref string }{
		{"help", "--help"}, {"short option", "-p"}, {"output option", "--output=unexpected"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			_, err := listChangedFiles(ctx, repo, tt.ref, "HEAD")
			require.ErrorIs(t, err, lib.ErrGitRefOption)
			_, err = listChangedFiles(ctx, repo, "HEAD~", tt.ref)
			require.ErrorIs(t, err, lib.ErrGitRefOption)
			_, err = gitShow(ctx, repo, tt.ref, path)
			require.ErrorIs(t, err, lib.ErrGitRefOption)
			_, err = parseAtRef(ctx, repo, tt.ref, []string{path}, nil)
			require.ErrorIs(t, err, lib.ErrGitRefOption)
			_, err = Diff(ctx, repo, "HEAD~", tt.ref, nil)
			require.ErrorIs(t, err, lib.ErrGitRefOption)
		})
	}
}

func TestDiffUsesTheMergeBase(t *testing.T) {
	lock := func(deps map[string]string) string {
		packages := `"": {}`
		for _, name := range []string{"a", "b", "c"} {
			version, ok := deps[name]
			packages += map[bool]string{true: `, "node_modules/` + name + `": {"version": "` + version + `"}`, false: ""}[ok]
		}
		return `{"lockfileVersion": 3, "packages": {` + packages + `}}`
	}
	tests := []struct {
		name  string
		steps []fixtureStep
		want  []ChangedDep
	}{
		{
			name: "a bump on main after the branch point is not counted",
			steps: []fixtureStep{
				{branch: "main", file: "package-lock.json", content: lock(map[string]string{"a": "1.0.0"})},
				{branch: "feature", from: "main", file: "package-lock.json", content: lock(map[string]string{"a": "1.0.0", "b": "1.0.0"})},
				{branch: "main", file: "package-lock.json", content: lock(map[string]string{"a": "2.0.0"})},
			},
			want: []ChangedDep{{Ecosystem: manifest.EcosystemNPM, Name: "b", Version: "1.0.0", Kind: KindAdded, File: "package-lock.json"}},
		},
		{
			name: "a package.json change without a lockfile change is counted",
			steps: []fixtureStep{
				{branch: "main", file: "package.json", content: `{"dependencies": {"a": "^1.0.0"}}`},
				{branch: "feature", from: "main", file: "package.json", content: `{"dependencies": {"a": "^1.0.0", "left-pad": "1.3.0", "x": "latest"}}`},
			},
			want: []ChangedDep{
				{Ecosystem: manifest.EcosystemNPM, Name: "left-pad", Version: "1.3.0", Kind: KindAdded, File: "package.json"},
				{Ecosystem: manifest.EcosystemNPM, Name: "x", Kind: KindAdded, File: "package.json"},
			},
		},
		{
			name: "a package.json next to a changed lockfile is left to the lockfile",
			steps: []fixtureStep{
				{branch: "main", file: "package.json", content: `{"dependencies": {"a": "^1.0.0"}}`},
				{branch: "main", file: "package-lock.json", content: lock(map[string]string{"a": "1.0.0"})},
				{branch: "feature", from: "main", file: "package.json", content: `{"dependencies": {"a": "^1.0.0", "c": "^3.0.0"}}`},
				{branch: "feature", file: "package-lock.json", content: lock(map[string]string{"a": "1.0.0", "c": "3.1.0"})},
			},
			want: []ChangedDep{{Ecosystem: manifest.EcosystemNPM, Name: "c", Version: "3.1.0", Kind: KindAdded, File: "package-lock.json"}},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			ctx := context.Background()
			repo := t.TempDir()
			git := func(args ...string) {
				cmd := exec.CommandContext(ctx, "git", args...)
				cmd.Dir = repo
				out, err := cmd.CombinedOutput()
				require.NoError(t, err, "%s", out)
			}
			git("init", "--initial-branch=main")
			git("config", "user.email", "test@example.com")
			git("config", "user.name", "Test")
			git("config", "commit.gpgsign", "false")
			git("commit", "--allow-empty", "-m", "init")
			for _, step := range tt.steps {
				git(append([]string{"checkout"}, step.checkoutArgs()...)...)
				require.NoError(t, os.WriteFile(filepath.Join(repo, step.file), []byte(step.content), 0600))
				git("add", "--", step.file)
				git("commit", "-m", step.branch+" "+step.file)
			}

			got, err := Diff(ctx, repo, "main", "feature", manifest.DefaultParsers())
			sort.Slice(got, func(i, j int) bool { return got[i].Name < got[j].Name })

			require.ErrorIs(t, err, nil)
			require.Equal(t, tt.want, got)
		})
	}
}

func TestDiffFollowsRenameConfig(t *testing.T) {
	t.Setenv("GIT_CONFIG_GLOBAL", os.DevNull)
	t.Setenv("GIT_CONFIG_NOSYSTEM", "1")
	removed := []ChangedDep{{Ecosystem: manifest.EcosystemPyPI, Name: "requests", PreviousVersion: "2.31.0", Kind: KindRemoved, File: "requirements.txt"}}
	rename := []string{"mv", "requirements.txt", "archive.txt"}
	tests := []struct {
		name    string
		earlier string // A diff.renames value that renames overrides. Empty adds none.
		renames string // The diff.renames value. Empty leaves it unset.
		change  []string
		want    []ChangedDep
		wantErr string
	}{
		{name: "renames disabled", renames: "false", change: rename, want: removed},
		{name: "renames enabled", renames: "true", change: rename},
		{name: "renames enabled by number", renames: "2", change: rename},
		{name: "renames enabled by suffixed number", renames: "1k", change: rename},
		{name: "unrecognised value", renames: "sometimes", change: rename, wantErr: "git config --type=bool diff.renames"},
		{name: "renames disabled by number", renames: "0", change: rename, want: removed},
		{name: "copy detection", renames: "copies", change: rename},
		{name: "copies overridden by true", earlier: "copies", renames: "true", change: rename},
		{name: "copies overridden by false", earlier: "copies", renames: "false", change: rename, want: removed},
		{name: "value with config syntax", renames: "false\"\nrenames = \"true", change: rename, wantErr: "git config --type=bool diff.renames"},
		{name: "default", change: rename},
		{name: "ordinary deletion", change: []string{"rm", "requirements.txt"}, want: removed},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			ctx := context.Background()
			repo := t.TempDir()
			git := func(args ...string) {
				t.Helper()
				cmd := exec.CommandContext(ctx, "git", args...)
				cmd.Dir = repo
				out, err := cmd.CombinedOutput()
				require.NoError(t, err, "%s", out)
			}
			git("init", "--initial-branch=main")
			git("config", "user.email", "test@example.com")
			git("config", "user.name", "Test")
			git("config", "commit.gpgsign", "false")
			require.NoError(t, os.WriteFile(filepath.Join(repo, "requirements.txt"), []byte("requests==2.31.0\n"), 0600))
			git("add", "--", "requirements.txt")
			git("commit", "-m", "base")
			git("checkout", "-b", "feature")
			git(tt.change...)
			git("commit", "-m", "change")
			// Set the values last, so that the fixture's own git commands never read an invalid one.
			for _, value := range []string{tt.earlier, tt.renames} {
				if value != "" {
					git("config", "--add", "diff.renames", value)
				}
			}

			got, err := Diff(ctx, repo, "main", "feature", manifest.DefaultParsers())

			if tt.wantErr != "" {
				require.ErrorContains(t, err, tt.wantErr)
				return
			}
			require.NoError(t, err)
			require.Equal(t, tt.want, got)
		})
	}
}

// fixtureStep commits one file on a branch. A step with from creates the branch from that branch.
type fixtureStep struct {
	branch, from, file, content string
}

func (s fixtureStep) checkoutArgs() []string {
	return map[bool][]string{true: {"-b", s.branch, s.from}, false: {s.branch}}[s.from != ""]
}
