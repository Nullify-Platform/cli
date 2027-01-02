package gitfirewall

import (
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
		"squash keeps every file":             {script: "git merge -q --squash main || true; echo both > edited; git add edited", want: []string{"edited", "main"}},
		"hook of a merge without a conflict":  {script: "git read-tree main; echo new > new; git add new", header: true, want: []string{"new"}},
		"the same index with no merge":        {script: "git read-tree main; echo new > new; git add new", want: []string{"edited", "feature", "main", "new"}},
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
