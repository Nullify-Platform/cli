package gitfirewall

import (
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestStagedChangesOfAMerge(t *testing.T) {
	const setup = `
git init -q -b main
echo base > shared; echo base > edited; git add .; git commit -qm base
git switch -qc feature
echo feature > feature; echo feature > edited; git add .; git commit -qm feature
git switch -q main
echo main > main; echo main > edited; git add .; git commit -qm main
git switch -q feature
`
	tests := map[string]struct {
		script string
		header bool
		want   []string
	}{
		"ordinary commit":                     {script: "echo new > new; git add new", want: []string{"new"}},
		"conflict resolved by hand":           {script: "git merge -q main || true; echo both > edited; git add edited", want: []string{"edited"}},
		"file added to a merge":               {script: "git merge -q main || true; echo both > edited; echo new > new; git add edited new", want: []string{"edited", "new"}},
		"file changed after it was merged":    {script: "git merge -q main || true; git checkout -q --theirs edited; echo changed > main; git add edited main", want: []string{"main"}},
		"conflict resolved to the other side": {script: "git merge -q main || true; git checkout -q --theirs edited; git add edited"},
		"two branches merged together": {
			script: "git branch third main~1; git switch -q third; echo third > third; git add .; git commit -qm third; git switch -q feature; echo main > edited; " +
				"git read-tree main; git update-index --add --cacheinfo 100644,$(git rev-parse third:third),third; git rev-parse main third > .git/MERGE_HEAD; echo new > new; git add new",
			want: []string{"new"},
		},
		"a deletion that comes from the merge":  {script: "git switch -q main; git rm -q shared; git commit -qm rm; git switch -q feature; git merge -q main || true; echo both > edited; git add edited", want: []string{"edited"}},
		"a tag named MERGE_HEAD is not a merge": {script: "git tag MERGE_HEAD main; git read-tree main", want: []string{"edited", "feature", "main"}},
		"a merged commit that is missing":       {script: "echo new > new; git add new; printf '%040d\\n' 7 > .git/MERGE_HEAD", want: []string{"new"}},
		"more merged commits than a push check reads": {
			script: "git switch -q main; many; git switch -q feature; git merge -q main || true; echo both > edited; git add edited",
			want:   []string{"edited", "main"},
		},
		"many merged commits that the push remote does not have": {
			script: "git switch -q main; many; git remote add origin ../o; git remote add upstream ../u; git update-ref refs/remotes/upstream/main main; " +
				"track main main~515; git switch -q feature; git merge -q main || true; echo both > edited; git add edited",
			want: []string{"edited", "main"},
		},
		"many merged commits that a remote has": {
			script: "git switch -q main; many; git remote add origin ../o; track main main; git switch -q feature; git merge -q main || true; echo both > edited; git add edited",
			want:   []string{"edited"},
		},
		"squash keeps every file":            {script: "git merge -q --squash main || true; echo both > edited; git add edited", want: []string{"edited", "main"}},
		"hook of a merge without a conflict": {script: "git read-tree main; echo new > new; git add new", header: true, want: []string{"new"}},
		"the same index with no merge":       {script: "git read-tree main; echo new > new; git add new", want: []string{"edited", "feature", "main", "new"}},
	}
	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			dir := t.TempDir()
			gitScript(t, dir, setup+tt.script)
			t.Setenv(map[bool]string{true: "GITHEAD_" + gitScript(t, dir, "git rev-parse main"), false: "GITHEAD_main"}[tt.header], "main")

			changes, err := repository{dir: dir}.stagedChanges(t.Context())
			require.ErrorIs(t, err, nil)
			var paths []string
			for _, c := range changes {
				paths = append(paths, c.Path)
			}
			require.Equal(t, tt.want, paths)
		})
	}
}

func TestASubmoduleDoesNotHideASecret(t *testing.T) {
	const (
		first  = "git init -q -b main; git update-index --add --cacheinfo 160000,1111111111111111111111111111111111111111,lib; git commit -qm one; "
		bump   = "git update-index --cacheinfo 160000,2222222222222222222222222222222222222222,lib; "
		secret = "echo id = AKIA" + "Z7QX5RTWPLM2VN4K > key; git add key; "
	)
	tests := map[string]struct {
		script  string
		blocked bool
	}{
		"a submodule change":              {script: bump},
		"a submodule change and a secret": {script: bump + secret, blocked: true},
		"a file that becomes a submodule": {script: "echo a > dir; git add dir; git commit -qm dir; git update-index --cacheinfo 160000,3333333333333333333333333333333333333333,dir; "},
	}
	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			dir := t.TempDir()
			gitScript(t, dir, first+tt.script)

			staged := CheckLocalStaged(t.Context(), dir)
			tip := gitScript(t, dir, "git commit -qm two; git rev-parse HEAD")
			pushed := CheckLocalSecrets(t.Context(), dir, []Update{{New: tip, Old: strings.Repeat("0", 40), Ref: "refs/heads/main"}})

			for _, result := range []Decision{staged, pushed} {
				require.Equal(t, tt.blocked, result.Blocked)
				require.Empty(t, result.WarnFindings)
			}
		})
	}
}
