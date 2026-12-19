package gitfirewall

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

func offPolicy() Policy {
	return Policy{
		Version: 1, Kind: "git-firewall-policy",
		Destination: Off, Signatures: Off, Author: Off, Committer: Off,
		ProtectedRefs: Off, Secrets: Off, CodeVulns: Off, Dependencies: Off, Packages: Off,
		Integrity: Off, Automation: Off, Incomplete: Off, ForcePush: Off, LargeFiles: Off,
	}
}

func TestParseUpdates(t *testing.T) {
	for _, size := range []int{40, 64} {
		hash, zero := strings.Repeat("a", size), strings.Repeat("0", size)
		first := "HEAD " + hash + " refs/heads/topic " + zero + "\n"
		second := "(delete) " + zero + " refs/tags/v1 " + hash + "\n"
		updates, err := ParseUpdates([]byte(first + second))
		require.NoError(t, err)
		require.Len(t, updates, 2)
		require.True(t, updates[0].Create())
		require.True(t, updates[1].Delete())
		for _, invalid := range []string{
			first + first, strings.TrimSpace(first), strings.Replace(first, hash, "--all", 1),
			strings.Replace(first, zero, "deadbeef", 1), strings.Replace(first, "refs/heads/topic", "main", 1),
			first + "\n", strings.Repeat(first, 20000),
		} {
			_, err := ParseUpdates([]byte(invalid))
			require.ErrorIs(t, err, errInput)
		}
	}
}

func historyFixture(t *testing.T) (dir, base, middle, tip string) {
	t.Helper()
	t.Setenv("GIT_CONFIG_GLOBAL", os.DevNull)
	t.Setenv("GIT_CONFIG_NOSYSTEM", "1")
	t.Setenv("GIT_AUTHOR_EMAIL", "user@personal.example")
	t.Setenv("GIT_COMMITTER_EMAIL", "user@work.example")
	dir = t.TempDir()
	git := func(args ...string) string {
		t.Helper()
		prefix := []string{"-C", dir, "-c", "user.name=Tester", "-c", "commit.gpgsign=false"}
		out, err := exec.CommandContext(t.Context(), "git", append(prefix, args...)...).CombinedOutput()
		require.NoError(t, err, string(out))
		return strings.TrimSpace(string(out))
	}
	git("init", "-q")
	git("commit", "--allow-empty", "-qm", "base")
	base = git("rev-parse", "HEAD")
	file := filepath.Join(dir, ".github", "workflows", "build.yml")
	require.NoError(t, os.MkdirAll(filepath.Dir(file), 0700))
	require.NoError(t, os.WriteFile(file, []byte("transient\n"), 0600))
	git("add", "-A")
	git("commit", "-qm", "include file")
	middle = git("rev-parse", "HEAD")
	require.NoError(t, os.Remove(file))
	git("add", "-A")
	git("commit", "-qm", "remove file")
	tip = git("rev-parse", "HEAD")
	require.Empty(t, git("diff", base, tip))
	return dir, base, middle, tip
}

func TestGitHistoryIntermediateChanges(t *testing.T) {
	dir, base, middle, tip := historyFixture(t)
	p := offPolicy()
	p.Author, p.Committer, p.Signatures, p.Automation = Warn, Warn, Warn, Warn
	p.Secrets, p.Domains = Block, "work.example"
	updates := []Update{
		{New: tip, Old: base, Ref: "refs/heads/topic"},
		{New: tip, Old: middle, Ref: "refs/heads/other"},
	}
	called := false
	result := p.Evaluate(t.Context(), dir, "", updates, func(_ context.Context, changes []Change) ([]Finding, error) {
		called = true
		require.Len(t, changes, 4)
		require.Equal(t, tip, changes[0].Commit)
		require.Equal(t, ".github/workflows/build.yml", changes[0].Path)
		require.Equal(t, "transient\n", string(changes[0].Before))
		require.Empty(t, changes[0].NewOID)
		require.Equal(t, middle, changes[1].Commit)
		require.Equal(t, "transient\n", string(changes[1].After))
		require.Empty(t, changes[1].OldOID)
		require.Equal(t, "COMMIT_EDITMSG", changes[3].Path)
		require.Equal(t, "include file\n", string(changes[3].After))
		return []Finding{{"secrets", "credential identified"}}, nil
	}, nil)
	require.True(t, called)
	require.True(t, result.Blocked)
	counts := make(map[string]int)
	for _, f := range result.Findings {
		counts[f.Rule]++
	}
	require.Equal(t, map[string]int{"author": 2, "signatures": 2, "automation": 2, "secrets": 1}, counts)

	r := repository{dir: dir}
	commits, err := r.commits(t.Context(), []Update{{New: tip, Old: strings.Repeat("0", len(tip)), Ref: "refs/heads/topic"}})
	require.NoError(t, err)
	require.Equal(t, []string{tip, middle, base}, commits)
	commits, err = r.commits(t.Context(), []Update{{New: base, Old: tip, Ref: "refs/heads/topic"}})
	require.NoError(t, err)
	require.Empty(t, commits)
}

func TestGitPushIncompleteCoverage(t *testing.T) {
	dir, base, _, tip := historyFixture(t)
	updates := []Update{{New: tip, Old: base, Ref: "refs/heads/topic"}}
	never := func(ctx context.Context, changes []Change) ([]Finding, error) {
		t.Fatal("triage must not run after a blocking rule")
		return nil, nil
	}
	failed := func(ctx context.Context, changes []Change) ([]Finding, error) {
		return nil, errors.New("unsafe detail")
	}
	partial := func(ctx context.Context, changes []Change) ([]Finding, error) {
		return []Finding{{"incomplete", "coverage unavailable"}}, nil
	}
	for _, mode := range []Mode{Off, Monitor, Block} {
		p := offPolicy()
		p.Incomplete, p.Secrets = mode, Block
		bad := []Update{{New: strings.Repeat("f", len(tip)), Old: base, Ref: "refs/heads/topic"}}
		require.True(t, p.Evaluate(t.Context(), dir, "", bad, never, nil).Blocked)
		for _, check := range []Check{nil, partial, failed} {
			result := p.Evaluate(t.Context(), dir, "", updates, check, nil)
			require.True(t, result.Blocked)
			require.NotContains(t, result.Findings[0].Message, "unsafe detail")
		}
		p.Packages = Block
		require.True(t, p.Evaluate(t.Context(), dir, "", updates, never, partial).Blocked)
		p.Automation = Block
		require.True(t, p.Evaluate(t.Context(), dir, "", updates, never, never).Blocked)
		p.Automation, p.Secrets, p.Packages = Off, Monitor, Off
		require.Equal(t, mode == Block, p.Evaluate(t.Context(), dir, "", updates, failed, nil).Blocked)
	}
}

func TestGitPushProtectedDeletions(t *testing.T) {
	p := offPolicy()
	p.ProtectedRefs = Block
	for _, name := range []string{"refs/heads/main", "refs/heads/master", "refs/heads/release/1", "refs/tags/v1"} {
		u := Update{New: strings.Repeat("0", 40), Old: strings.Repeat("1", 40), Ref: name}
		require.True(t, p.Evaluate(t.Context(), "", "", []Update{u}, nil, nil).Blocked)
	}
}

func TestGitTagMessage(t *testing.T) {
	dir, _, _, tip := historyFixture(t)
	git := func(args ...string) string {
		t.Helper()
		out, err := exec.CommandContext(t.Context(), "git", append([]string{"-C", dir, "-c", "user.name=Tester"}, args...)...).CombinedOutput()
		require.NoError(t, err, string(out))
		return strings.TrimSpace(string(out))
	}
	git("tag", "-a", "-m", "annotation content", "v1", tip)
	tag := git("rev-parse", "refs/tags/v1")
	p := offPolicy()
	p.Secrets = Block
	scanned := false
	result := p.Evaluate(t.Context(), dir, "", []Update{{Old: tip, New: tag, Ref: "refs/tags/v1"}}, func(_ context.Context, changes []Change) ([]Finding, error) {
		require.Len(t, changes, 1)
		require.Equal(t, "TAG_EDITMSG", changes[0].Path)
		require.Contains(t, string(changes[0].After), "annotation content")
		scanned = true
		return nil, nil
	}, nil)
	require.False(t, result.Blocked)
	require.True(t, scanned)
}

func TestGitTrustedSignature(t *testing.T) {
	if _, err := exec.LookPath("ssh-keygen"); err != nil {
		t.Skip("OpenSSH is required to create a local test signature")
	}
	dir := t.TempDir()
	t.Setenv("GIT_CONFIG_GLOBAL", filepath.Join(dir, "global"))
	t.Setenv("GIT_CONFIG_NOSYSTEM", "1")
	t.Setenv("GIT_AUTHOR_EMAIL", "user@work.example")
	t.Setenv("GIT_COMMITTER_EMAIL", "user@work.example")
	key := filepath.Join(dir, "test_key")
	signers := filepath.Join(dir, "signers")
	require.NoError(t, exec.CommandContext(t.Context(), "ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", key).Run())
	pub, err := os.ReadFile(key + ".pub")
	require.NoError(t, err)
	require.NoError(t, os.WriteFile(signers, append([]byte("user@work.example "), pub...), 0600))
	git := func(args ...string) string {
		t.Helper()
		out, err := exec.CommandContext(t.Context(), "git", append([]string{"-C", dir}, args...)...).CombinedOutput()
		require.NoError(t, err, string(out))
		return strings.TrimSpace(string(out))
	}
	git("init", "-q")
	git("config", "--global", "gpg.format", "ssh")
	git("config", "--global", "gpg.ssh.allowedSignersFile", signers)
	git("config", "--global", "user.signingkey", key)
	git("config", "--global", "user.name", "Test")
	git("commit", "--allow-empty", "-S", "-qm", "signed")
	tip := git("rev-parse", "HEAD")
	p := offPolicy()
	p.Signatures = Block
	updates := []Update{{New: tip, Old: strings.Repeat("0", len(tip)), Ref: "refs/heads/new"}}
	require.False(t, p.Evaluate(t.Context(), dir, "", updates, nil, nil).Blocked)
	require.NoError(t, os.WriteFile(signers, append([]byte("other@work.example "), pub...), 0600))
	require.True(t, p.Evaluate(t.Context(), dir, "", updates, nil, nil).Blocked)
	require.NoError(t, os.WriteFile(signers, append([]byte("user@work.example "), pub...), 0600))
	git("config", "--local", "gpg.ssh.allowedSignersFile", signers)
	require.True(t, p.Evaluate(t.Context(), dir, "", updates, nil, nil).Blocked)
}

func TestGitContentIdentity(t *testing.T) {
	for _, id := range []string{"e69de29bb2d1d6434b8b29ae775ad8c2e48c5391", "473a0f4c3be8a93681a267e3b1e9a7dcda1185436fe141f7749120a303721813"} {
		if !matchesGitObject("blob", id, nil) || matchesGitObject("blob", id, []byte("different")) || matchesGitObject("commit", id, nil) {
			t.Fatal("invalid Git object identity check")
		}
	}
}

func TestGitHistoryNewBranchExcludesRemoteCommits(t *testing.T) {
	t.Setenv("GIT_CONFIG_GLOBAL", os.DevNull)
	t.Setenv("GIT_CONFIG_NOSYSTEM", "1")
	dir := t.TempDir()
	git := func(args ...string) string {
		t.Helper()
		prefix := []string{"-C", dir, "-c", "user.name=Tester", "-c", "user.email=test@work.example", "-c", "commit.gpgsign=false"}
		out, err := exec.CommandContext(t.Context(), "git", append(prefix, args...)...).CombinedOutput()
		require.NoError(t, err, string(out))
		return strings.TrimSpace(string(out))
	}
	git("init", "-q")
	emptyTree := git("hash-object", "-t", "tree", os.DevNull)
	// Build a chain of 520 commits using git commit-tree (fast, no working tree churn).
	parent := ""
	for i := range 520 {
		args := []string{"commit-tree", emptyTree, "-m", "base"}
		if parent != "" {
			args = append(args, "-p", parent)
		}
		_ = i
		parent = git(args...)
	}
	// Mark commit #520 as already pushed on origin/main.
	git("update-ref", "refs/remotes/origin/main", parent)
	// Create 2 new commits on a feature branch off origin/main.
	feat1 := git("commit-tree", emptyTree, "-p", parent, "-m", "feat 1")
	feat2 := git("commit-tree", emptyTree, "-p", feat1, "-m", "feat 2")

	r := repository{dir: dir}
	commits, err := r.commits(t.Context(), []Update{{
		Old: strings.Repeat("0", len(feat2)),
		New: feat2,
		Ref: "refs/heads/feat/new-branch",
	}})
	require.NoError(t, err)
	require.Equal(t, []string{feat2, feat1}, commits)
}

func TestGitForcePushAndLargeBinaryFileDetection(t *testing.T) {
	t.Setenv("GIT_CONFIG_GLOBAL", os.DevNull)
	t.Setenv("GIT_CONFIG_NOSYSTEM", "1")
	dir := t.TempDir()
	git := func(args ...string) string {
		t.Helper()
		prefix := []string{"-C", dir, "-c", "user.name=Tester", "-c", "user.email=test@work.example", "-c", "commit.gpgsign=false"}
		out, err := exec.CommandContext(t.Context(), "git", append(prefix, args...)...).CombinedOutput()
		require.NoError(t, err, string(out))
		return strings.TrimSpace(string(out))
	}
	git("init", "-q")
	require.NoError(t, os.WriteFile(filepath.Join(dir, "small.txt"), []byte("hello\n"), 0o600))
	git("add", "small.txt")
	git("commit", "-qm", "base")
	base := git("rev-parse", "HEAD")

	require.NoError(t, os.WriteFile(filepath.Join(dir, "a.txt"), []byte("branch a\n"), 0o600))
	git("add", "a.txt")
	git("commit", "-qm", "branch a")
	tipA := git("rev-parse", "HEAD")

	git("checkout", "-q", base)
	require.NoError(t, os.WriteFile(filepath.Join(dir, "b.bin"), []byte{0x7f, 'E', 'L', 'F', 0x00, 0x01}, 0o600))
	require.NoError(t, os.WriteFile(filepath.Join(dir, "large.txt"), []byte(strings.Repeat("x", 128)), 0o600))
	git("add", "b.bin", "large.txt")
	git("commit", "-qm", "diverged with binary and large file")
	tipB := git("rev-parse", "HEAD")

	// Fast-forward push passes forcePush check.
	p := offPolicy()
	p.ForcePush = Block
	ffRes := p.Evaluate(t.Context(), dir, "", []Update{{Old: base, New: tipA, Ref: "refs/heads/topic"}}, nil, nil)
	require.False(t, ffRes.Blocked)

	// Non-fast-forward update (tipA -> tipB) is blocked by forcePush.
	nffRes := p.Evaluate(t.Context(), dir, "", []Update{{Old: tipA, New: tipB, Ref: "refs/heads/topic"}}, nil, nil)
	require.True(t, nffRes.Blocked)
	require.Equal(t, []string{"forcePush"}, nffRes.BlockedRules)

	// Large and binary files detected on push.
	lp := offPolicy()
	lp.LargeFiles = Block
	lp.MaxFileSizeBytes = 64
	largeRes := lp.Evaluate(t.Context(), dir, "", []Update{{Old: base, New: tipB, Ref: "refs/heads/topic"}}, nil, nil)
	require.True(t, largeRes.Blocked)
	require.Equal(t, []string{"largeFiles"}, largeRes.BlockedRules)
	require.Len(t, largeRes.BlockedFindings, 2)

	// Large and binary files detected on staged pre-commit.
	require.NoError(t, os.WriteFile(filepath.Join(dir, "staged.bin"), []byte("bin\x00data"), 0o600))
	git("add", "staged.bin")
	stagedRes := lp.EvaluateStaged(t.Context(), dir, nil, nil)
	require.True(t, stagedRes.Blocked)
	require.Equal(t, []string{"largeFiles"}, stagedRes.BlockedRules)
}
