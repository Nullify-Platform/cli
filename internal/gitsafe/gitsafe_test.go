//go:build !windows

package gitsafe

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

// newRepo returns a repository whose a.txt changed since its commit and uses the filter x, with config added to its
// .git/config and include written to extra.cfg next to it. {marker} in both is the path of marker.
func newRepo(t *testing.T, config, include, marker string) string {
	t.Helper()
	t.Setenv("GIT_CONFIG_GLOBAL", os.DevNull)
	t.Setenv("GIT_CONFIG_NOSYSTEM", "1")
	dir := t.TempDir()
	git := func(args ...string) {
		out, err := exec.Command("git", append([]string{"-C", dir, "-c", "user.email=t@example.com", "-c", "user.name=t",
			"-c", "commit.gpgsign=false"}, args...)...).CombinedOutput()
		require.ErrorIs(t, err, nil, string(out))
	}
	git("init", "-q")
	require.ErrorIs(t, os.WriteFile(filepath.Join(dir, ".gitattributes"), []byte("*.txt filter=x\n"), 0o600), nil)
	require.ErrorIs(t, os.WriteFile(filepath.Join(dir, "a.txt"), []byte("one\n"), 0o600), nil)
	git("add", "-A")
	git("commit", "-q", "-m", "first")
	f, err := os.OpenFile(filepath.Join(dir, ".git", "config"), os.O_APPEND|os.O_WRONLY, 0)
	require.ErrorIs(t, err, nil)
	_, err = f.WriteString(strings.ReplaceAll(config, "{marker}", marker))
	require.ErrorIs(t, err, nil)
	require.ErrorIs(t, f.Close(), nil)
	require.ErrorIs(t, os.WriteFile(filepath.Join(dir, "extra.cfg"), []byte(strings.ReplaceAll(include, "{marker}", marker)), 0o600), nil)
	require.ErrorIs(t, os.WriteFile(filepath.Join(dir, "a.txt"), []byte("two\n"), 0o600), nil)
	return dir
}

func TestOptionsTurnOffRepositoryFilters(t *testing.T) {
	tests := []struct {
		name    string
		config  string
		include string
	}{
		{name: "a required clean filter", config: "[filter \"x\"]\n\tclean = touch {marker}; cat\n\trequired = true\n"},
		{name: "a process filter", config: "[filter \"x\"]\n\tprocess = touch {marker}\n"},
		{name: "a filter in an included file", config: "[include]\n\tpath = ../extra.cfg\n",
			include: "[filter \"x\"]\n\tclean = touch {marker}; cat\n"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			marker := filepath.Join(t.TempDir(), "filter-ran")
			dir := newRepo(t, tt.config, tt.include, marker)

			opts, err := Options(context.Background(), dir)
			require.ErrorIs(t, err, nil)
			out, err := exec.Command("git", append(opts, "-C", dir, "diff", "HEAD", "--stat")...).CombinedOutput()

			require.ErrorIs(t, err, nil, string(out))
			require.Equal(t, " a.txt | 2 +-\n 1 file changed, 1 insertion(+), 1 deletion(-)\n", string(out))
			require.NoFileExists(t, marker)
		})
	}
}

func TestOptionsRefuseAFilterNameThatCannotBeTurnedOff(t *testing.T) {
	dir := newRepo(t, "[filter \"x=y\"]\n\tclean = touch {marker}; cat\n", "", filepath.Join(t.TempDir(), "filter-ran"))

	_, err := Options(context.Background(), dir)

	require.ErrorIs(t, err, ErrUnsafeConfig)
}
