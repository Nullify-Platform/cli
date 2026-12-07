//go:build !windows

package localtools

import (
	"context"
	"encoding/json"
	"os"
	"regexp"
	"syscall"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestReadFIFOIsRefused(t *testing.T) {
	x, env := newTestExecutor(t, fixture{})
	require.NoError(t, syscall.Mkfifo(env.path("pipe"), 0o644))

	got := x.Handle(context.Background(), Call{ID: "c", Name: "read", Input: json.RawMessage(`{"file_path":"pipe"}`)}, nil, nil)

	require.Equal(t, failedRun("local_read: the path is not a regular file"), got)
}

func TestGlobSkipsAGitignoreThatIsAPipe(t *testing.T) {
	x, env := newTestExecutor(t, fixture{files: map[string]string{"main.go": ""}})
	require.NoError(t, syscall.Mkfifo(env.path(".gitignore"), 0o644))

	got := x.Handle(context.Background(), Call{ID: "c", Name: "glob", Input: json.RawMessage(`{"pattern":"**"}`)}, nil, nil)

	require.Equal(t, okResult("main.go\n", "Found 1 file"), got)
}

func swapForPipe(t *testing.T, path, _ string) {
	t.Helper()
	require.NoError(t, os.Remove(path))
	require.NoError(t, syscall.Mkfifo(path, 0o644))
}

func swapForLink(t *testing.T, path, other string) {
	t.Helper()
	require.NoError(t, os.Remove(path))
	require.NoError(t, os.Symlink(other, path))
}

func TestReadRefusesAPipeSwappedInAfterTheCheck(t *testing.T) {
	x, env := newTestExecutor(t, fixture{files: map[string]string{"a.txt": "needle\n"}})
	info, err := os.Lstat(env.path("a.txt"))
	require.NoError(t, err)
	swapForPipe(t, env.path("a.txt"), "")

	_, err = x.impl.openDecided(env.path("a.txt"), info)

	require.ErrorIs(t, err, ErrPathChanged)
}

func TestGrepRefusesAFileSwappedAfterTheWalk(t *testing.T) {
	tests := []struct {
		name string
		swap func(t *testing.T, path, other string)
	}{
		{name: "pipe", swap: swapForPipe},
		{name: "link to another file", swap: swapForLink},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, env := newTestExecutor(t, fixture{files: map[string]string{"a.txt": "needle\n", "b.txt": "needle\n"}})
			info, err := os.Lstat(env.path("a.txt"))
			require.NoError(t, err)
			tt.swap(t, env.path("a.txt"), env.path("b.txt"))
			g := &grepTool{re: regexp.MustCompile("needle")}

			_, _, count := g.match(env.path("a.txt"), info)

			require.Equal(t, 0, count)
		})
	}
}
