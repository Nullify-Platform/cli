package gitfirewall

import (
	"cmp"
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
		Integrity: Off, Automation: Off, Incomplete: Off,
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
		{New: tip, Old: base, Ref: "refs/heads/other"},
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
	for _, mode := range []Mode{Off, Audit, Block} {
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
		p.Automation, p.Secrets, p.Packages = Off, Audit, Off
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

func TestUnpublishedCommits(t *testing.T) {
	const merged = "c topic && send topic && old=$(git rev-parse HEAD) && main=$(on main main1) && main=$(on $main main2) && send main $main && " +
		"track main $main && merge $main && "
	const forged = "c secret && track main HEAD && c next"
	tests := []struct {
		name        string
		script      string
		destination string
		want        []string
		wantErr     error
	}{
		{name: "an existing branch leaves out the merged commits of main", script: merged + "c work", want: []string{"work", "merge"}},
		{name: "main moved on the server after the merge", script: merged + "c work && later main main3 $main", want: []string{"work", "merge"}},
		{name: "main was rewritten on the server after the merge", script: merged + "later main other $main~1", want: []string{"merge", "main2"}},
		{name: "a branch was deleted on the server", script: "c gone && track gone HEAD && c next", want: []string{"next", "gone"}},
		{name: "a pull request of a person with no write access", script: merged + "outsider=$(on $main outsider) && hidden refs/pull/1/head $outsider && hidden refs/merge-requests/1/head $outsider && track fix $outsider && merge $outsider",
			want: []string{"merge", "merge", "outsider"}},
		{name: "a HEAD of the server outside its branches", script: "c hidden && hidden refs/pull/1/head HEAD && git -C $server update-ref --no-deref HEAD $(git rev-parse HEAD) && track fix HEAD && c next",
			want: []string{"next", "hidden"}},
		{name: "a tag of the server", script: "c tagged && hidden refs/tags/v1 HEAD && track gone HEAD && c next", want: []string{"next"}},
		{name: "a forged tracking ref hides nothing", script: forged, want: []string{"next", "secret"}},
		{name: "a different server has only a part of the commits", script: merged + "git init -q --bare ../fork.git && server=../fork.git && send main main && send topic $old",
			destination: "ssh://server$ROOT/fork.git", want: []string{"merge", "main2", "main1"}},
		{name: "a rewrite cannot point the check at a different server", script: forged + " && server=../forged.git && git init -q --bare $server && send main HEAD && git config url.file://$ROOT/forged.git.insteadOf ssh://server$ROOT/server.git",
			want: []string{"next", "secret", "base"}},
		{name: "a server that cannot be read", script: merged + "c work", destination: "ssh://server$ROOT/missing.git", want: []string{"work", "merge", "main2", "main1"}},
		{name: "a new branch in a folder leaves out the tracked commits", script: forged, destination: "$ROOT/server.git", want: []string{"next"}},
		{name: "the destination is not known", script: forged, destination: "origin", want: []string{"next", "secret", "base"}},
		{name: "a shallow clone", script: "git fetch -q --depth 1 file://$ROOT/server.git main && git update-ref HEAD FETCH_HEAD && git update-ref -d refs/heads/main && track main FETCH_HEAD && c next",
			want: []string{"next"}},
		{name: "a long history and a server that cannot be read", script: "many", destination: "ssh://server$ROOT/missing.git", wantErr: errRemoteRefs},
	}
	t.Setenv("GIT_SSH_VARIANT", "simple")
	t.Setenv("GIT_SSH_COMMAND", `sh -c 'eval "$1"'`)
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			root := t.TempDir()
			work := filepath.Join(root, "work")
			require.NoError(t, os.Mkdir(work, 0o700))
			ids := strings.Fields(gitScript(t, work, "git init -q -b main --bare ../server.git && git init -q -b main && c base && send main && git symbolic-ref HEAD refs/heads/topic && git update-ref HEAD main\n"+
				tt.script+"\necho $(git rev-parse HEAD) ${old:-0000000000000000000000000000000000000000}"))
			ctx := WithDestination(t.Context(), strings.ReplaceAll(cmp.Or(tt.destination, "ssh://server$ROOT/server.git"), "$ROOT", root))

			commits, err := repository{dir: work}.commits(ctx, []Update{{New: ids[0], Old: ids[1], Ref: "refs/heads/topic"}})

			require.ErrorIs(t, err, tt.wantErr)
			subjects := strings.Fields(gitScript(t, work, "for id in "+strings.Join(commits, " ")+"; do git log -1 --format=%s $id; done"))
			require.ElementsMatch(t, tt.want, subjects)
		})
	}
}

// gitScript runs a shell script in dir. In it, c commits the files of the folder on HEAD, on prints a commit on a
// revision, merge joins a revision to HEAD, many adds 520 commits, send puts a revision on a branch of the server,
// hidden puts a revision on any ref of the server, track sets a remote-tracking ref, and later adds a commit to a server branch that the folder does not have.
func gitScript(t *testing.T, dir, script string) string {
	t.Helper()
	const setup = `set -e
server=../server.git
tree() { git add -A; git write-tree; }
c() { git update-ref HEAD "$(git commit-tree -m "$1" $(git rev-parse -q --verify HEAD | sed 's/^/-p /') "$(tree)")"; }
on() { git commit-tree -m "$2" -p "$1" "$1^{tree}"; }
merge() { git update-ref HEAD "$(git commit-tree -m merge -p HEAD -p "$1" "$(tree)")"; }
many() { for i in $(seq 520); do printf 'commit HEAD\ncommitter t <t@example.com> %s +0000\ndata 4\nbase\n' "$i"; test "$i" != 1 || printf 'from %s\n' "$(git rev-parse HEAD)"; done | git fast-import --quiet; }
send() { git -C $server fetch -q "$PWD" "+$(git rev-parse "${2:-HEAD}"):refs/heads/$1"; }
hidden() { git -C $server fetch -q "$PWD" "+$(git rev-parse "$2"):$1"; }
track() { git update-ref "refs/remotes/origin/$1" "$2"; }
later() { git -C $server update-ref "refs/heads/$1" "$(git -C $server commit-tree -m "$2" -p "$(git rev-parse "$3")" "$(git rev-parse "$3^{tree}")")"; }
`
	cmd := exec.CommandContext(t.Context(), "sh", "-c", setup+script)
	cmd.Dir = dir
	cmd.Env = append(os.Environ(), "ROOT="+filepath.Dir(dir), "GIT_CONFIG_GLOBAL="+os.DevNull, "GIT_CONFIG_NOSYSTEM=1", "GIT_AUTHOR_NAME=t", "GIT_AUTHOR_EMAIL=t@example.com",
		"GIT_COMMITTER_NAME=t", "GIT_COMMITTER_EMAIL=t@example.com")
	out, err := cmd.CombinedOutput()
	require.NoError(t, err, string(out))
	return strings.TrimSpace(string(out))
}

func TestMergeChanges(t *testing.T) {
	const parents = "git init -q -b main && echo topic > shared && echo a > a && c topic && git symbolic-ref HEAD refs/heads/other && echo main > shared && echo b > b && c main && " +
		"other=$(git rev-parse HEAD) && git symbolic-ref HEAD refs/heads/main && "
	tests := []struct {
		name   string
		script string
		want   map[string]string
	}{
		{name: "a merge that takes each file from a parent adds nothing", script: "merge $other", want: map[string]string{}},
		{name: "a conflict resolution is new content", script: "echo resolved > shared && merge $other", want: map[string]string{"shared": "resolved\n"}},
		{name: "a file that only the merge adds is new content", script: "echo extra > extra && merge $other", want: map[string]string{"extra": "extra\n"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			dir := t.TempDir()
			ids := strings.Fields(gitScript(t, dir, parents+tt.script+"\ngit rev-parse HEAD"))
			got := map[string]string{}
			check := func(_ context.Context, changes []Change) ([]Finding, error) {
				for _, c := range changes {
					if c.Commit == ids[0] && c.Path != "COMMIT_EDITMSG" {
						got[c.Path] = string(c.After)
					}
				}
				return nil, nil
			}
			p := offPolicy()
			p.Secrets = Block

			result := p.Evaluate(t.Context(), dir, "", []Update{{New: ids[0], Old: strings.Repeat("0", 40), Ref: "refs/heads/main"}}, check, nil)

			require.Empty(t, result.Findings)
			require.Equal(t, tt.want, got)
		})
	}
}

func TestReceiveLeavesOutAcceptedCommits(t *testing.T) {
	dir := t.TempDir()
	ids := strings.Fields(gitScript(t, dir, "git init -q -b main && c base && topic=$(on HEAD topic) && git update-ref refs/heads/topic $topic && c main && "+
		"git commit-tree -m merge -p $topic -p HEAD HEAD^{tree} && echo $topic"))

	commits, err := repository{dir: dir, receive: true}.commits(t.Context(), []Update{{New: ids[0], Old: ids[1], Ref: "refs/heads/topic"}})

	require.NoError(t, err)
	require.Equal(t, ids[:1], commits)
}
