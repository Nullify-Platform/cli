package providerhome

import (
	"os"
	"path/filepath"
	"runtime"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestSubscriptionPoolConcurrent(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("USERPROFILE", home)
	t.Setenv("CODEX_HOME", "explicit")
	base := filepath.Join(home, ".nullify", "subscriptions", "codex")
	profiles := []string{"one", "two", "three", "four"}
	for _, name := range profiles {
		require.NoError(t, os.MkdirAll(filepath.Join(base, name), 0700))
	}
	active := filepath.Join(base, ".active")
	require.NoError(t, os.WriteFile(active, []byte("other\n"), 0600))

	var pool Pool
	type selection struct {
		home    Home
		release func()
		err     error
	}
	const sessions = 20
	start := make(chan struct{})
	results := make(chan selection, sessions)
	for range sessions {
		go func() {
			<-start
			selected, release, err := pool.Acquire("codex", profiles)
			results <- selection{selected, release, err}
		}()
	}
	close(start)
	counts := map[string]int{}
	var releaseTwo func()
	for range sessions {
		got := <-results
		require.NoError(t, got.err)
		require.True(t, got.home.Named)
		require.Equal(t, "CODEX_HOME", got.home.Key)
		counts[filepath.Base(got.home.Dir)]++
		t.Cleanup(got.release)
		if filepath.Base(got.home.Dir) == "two" && counts["two"] == 1 {
			releaseTwo = got.release
		}
	}
	require.Equal(t, map[string]int{"one": 5, "two": 5, "three": 5, "four": 5}, counts)
	releaseTwo()
	selected, release, err := pool.Acquire("codex", profiles)
	require.NoError(t, err)
	defer release()
	require.Equal(t, filepath.Join(base, "two"), selected.Dir)
	data, err := os.ReadFile(active)
	require.NoError(t, err)
	require.Equal(t, "other\n", string(data))
}

func TestSubscriptionPoolInvalid(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("USERPROFILE", home)
	base := filepath.Join(home, ".nullify", "subscriptions", "claude")
	require.NoError(t, os.MkdirAll(filepath.Join(base, "ok"), 0700))
	cases := [][]string{nil, {""}, {"default"}, {"../bad"}, {"ok", "ok"}, {"ok", "missing"}}
	if runtime.GOOS != "windows" {
		require.NoError(t, os.Symlink(filepath.Join(base, "ok"), filepath.Join(base, "alias")))
		require.NoError(t, os.Mkdir(filepath.Join(base, "shared"), 0700))
		require.NoError(t, os.Chmod(filepath.Join(base, "shared"), 0755))
		cases = append(cases, []string{"alias"}, []string{"shared"})
	}
	var pool Pool
	for _, names := range cases {
		_, _, err := pool.Acquire("claude-code", names)
		require.Error(t, err)
	}
	_, _, err := pool.Acquire("antigravity", []string{"ok"})
	require.Error(t, err)
	require.Empty(t, pool.active)
}
