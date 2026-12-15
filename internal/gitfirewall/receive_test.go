package gitfirewall

import (
	"context"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestGitReceiveRecords(t *testing.T) {
	oldID := strings.Repeat("a", 40)
	newID := strings.Repeat("b", 40)
	zero := strings.Repeat("0", 40)
	record := oldID + " " + newID + " refs/heads/feature\n"
	updates, err := ParseReceive([]byte(record + oldID + " " + zero + " refs/tags/release\n"))
	require.NoError(t, err)
	require.Equal(t, []Update{{Old: oldID, New: newID, Ref: "refs/heads/feature"}, {Old: oldID, New: zero, Ref: "refs/tags/release"}}, updates)
	for _, malformed := range []string{"", record + record, strings.TrimSpace(record), record + "\n", zero + " " + zero + " refs/heads/x\n", "HEAD " + record, oldID + " --all refs/heads/test\n", oldID + " " + newID + " refs/heads/../main\n"} {
		_, err := ParseReceive([]byte(malformed))
		require.ErrorIs(t, err, errInput)
	}
}

func TestGitReceiveQuarantine(t *testing.T) {
	source, base, middle, tip := historyFixture(t)
	dir := t.TempDir()
	git := func(args ...string) {
		t.Helper()
		out, err := exec.CommandContext(t.Context(), "git", append([]string{"-C", dir}, args...)...).CombinedOutput()
		require.NoError(t, err, string(out))
	}
	git("init", "-q", "--bare")
	_, err := ReceiverRepository(t.Context(), source)
	require.Error(t, err)
	_, err = ReceiverRepository(t.Context(), dir)
	require.Error(t, err)
	git("config", "--local", "nullify.repository", "https://github.com/acme/team.git")
	git("fetch", "--no-tags", "-q", source, base+":refs/heads/stable")
	t.Setenv("GIT_CONFIG_COUNT", "1")
	t.Setenv("GIT_CONFIG_KEY_0", "nullify.repository")
	t.Setenv("GIT_CONFIG_VALUE_0", "https://github.com/other/fork")
	t.Setenv("GIT_PUSH_OPTION_COUNT", "1")
	t.Setenv("GIT_PUSH_OPTION_0", "approval=invalid")
	repo, err := ReceiverRepository(t.Context(), dir)
	require.NoError(t, err)
	require.Equal(t, "github.com/acme/team", repo)
	p := offPolicy()
	p.Destination, p.Owners, p.Secrets = Block, "github.com/acme", Block
	u := []Update{{Ref: "refs/heads/next", Old: strings.Repeat("0", len(tip)), New: tip}}
	require.True(t, p.EvaluateReceive(t.Context(), dir, repo, u, nil, nil).Blocked)

	objects := filepath.Join(source, ".git", "objects")
	t.Setenv("GIT_OBJECT_DIRECTORY", objects)
	t.Setenv("GIT_QUARANTINE_PATH", objects)
	t.Setenv("GIT_ALTERNATE_OBJECT_DIRECTORIES", filepath.Join(dir, "objects"))
	called := false
	result := p.EvaluateReceive(t.Context(), dir, repo, u, func(_ context.Context, changes []Change) ([]Finding, error) {
		called = true
		require.Len(t, changes, 4)
		require.Equal(t, middle, changes[1].Commit)
		require.Equal(t, "transient\n", string(changes[1].After))
		return nil, nil
	}, nil)
	require.True(t, called)
	require.False(t, result.Blocked)
	git("config", "--local", "--add", "nullify.repository", "https://github.com/acme/duplicate")
	_, err = ReceiverRepository(t.Context(), dir)
	require.Error(t, err)
}
