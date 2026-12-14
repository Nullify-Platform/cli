package checkpoint

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

// change is one agent write: the file and its new content.
type change struct {
	path    string
	content string
}

func TestRestore(t *testing.T) {
	tests := []struct {
		name      string
		initial   map[string]string
		changes   []change
		userEdits map[string]string // written by the user after the agent's changes
		links     map[string]string // symbolic links in the folder, to files in another folder
		relink    string            // a folder replaced by a link to the other folder after the agent's changes
		restoreID string
		force     bool
		wantPaths []string
		wantFiles map[string]string // "" means the file does not exist
		wantErr   error
		wantLeft  int
	}{
		{name: "two edits rewound to the first", initial: map[string]string{"a.go": "v0"},
			changes:   []change{{"a.go", "v1"}, {"b.go", "new"}, {"a.go", "v2"}},
			restoreID: "1", wantPaths: []string{"a.go", "b.go"}, wantFiles: map[string]string{"a.go": "v0", "b.go": ""}},
		{name: "rewind keeps earlier checkpoints", initial: map[string]string{"a.go": "v0"},
			changes:   []change{{"a.go", "v1"}, {"a.go", "v2"}},
			restoreID: "2", wantPaths: []string{"a.go"}, wantFiles: map[string]string{"a.go": "v1"}, wantLeft: 1},
		{name: "file changed by the user is refused", initial: map[string]string{"a.go": "v0"},
			changes: []change{{"a.go", "v1"}}, userEdits: map[string]string{"a.go": "mine"},
			restoreID: "1", wantFiles: map[string]string{"a.go": "mine"}, wantErr: ErrChangedOnDisk, wantLeft: 1},
		{name: "file changed by the user is replaced with force", initial: map[string]string{"a.go": "v0"},
			changes: []change{{"a.go", "v1"}}, userEdits: map[string]string{"a.go": "mine"},
			restoreID: "1", force: true, wantPaths: []string{"a.go"}, wantFiles: map[string]string{"a.go": "v0"}},
		{name: "unknown checkpoint", initial: map[string]string{"a.go": "v0"}, changes: []change{{"a.go", "v1"}},
			restoreID: "9", wantFiles: map[string]string{"a.go": "v1"}, wantErr: ErrUnknownCheckpoint, wantLeft: 1},
		{name: "a link at the old temporary name is not followed", initial: map[string]string{"a.go": "v0"},
			changes: []change{{"a.go", "v1"}}, links: map[string]string{"a.go.nullify-restore": "target"},
			restoreID: "1", wantPaths: []string{"a.go"}, wantFiles: map[string]string{"a.go": "v0"}},
		{name: "a folder replaced by a link is refused, also with force", initial: map[string]string{"src/target": "v0"},
			changes: []change{{"src/target", "v1"}}, relink: "src", restoreID: "1", force: true,
			wantFiles: map[string]string{"src/target": "outside"}, wantErr: ErrLinkedFolder, wantLeft: 1},
		{name: "a new file under a folder replaced by a link is not removed", changes: []change{{"src/target", "new"}},
			relink: "src", restoreID: "1", force: true,
			wantFiles: map[string]string{"src/target": "outside"}, wantErr: ErrLinkedFolder, wantLeft: 1},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			home, dir, outside := t.TempDir(), t.TempDir(), t.TempDir()
			require.NoError(t, os.WriteFile(filepath.Join(outside, "target"), []byte("outside"), 0o644))
			for name, target := range tt.links {
				require.NoError(t, os.Symlink(filepath.Join(outside, target), filepath.Join(dir, name)))
			}
			require.ErrorIs(t, os.MkdirAll(filepath.Join(dir, "src"), 0o755), nil)
			for p, c := range tt.initial {
				require.NoError(t, os.WriteFile(filepath.Join(dir, p), []byte(c), 0o644))
			}
			s, err := Open(home, "session-1")
			require.NoError(t, err)
			for _, c := range tt.changes {
				id, err := s.Save(filepath.Join(dir, c.path), "Update("+c.path+")")
				require.NoError(t, err)
				require.NoError(t, os.WriteFile(filepath.Join(dir, c.path), []byte(c.content), 0o644))
				s.Written(id, []byte(c.content))
			}
			for p, c := range tt.userEdits {
				require.NoError(t, os.WriteFile(filepath.Join(dir, p), []byte(c), 0o644))
			}
			for _, folder := range strings.Fields(tt.relink) {
				require.ErrorIs(t, os.Rename(filepath.Join(dir, folder), filepath.Join(dir, folder+".old")), nil)
				require.ErrorIs(t, os.Symlink(outside, filepath.Join(dir, folder)), nil)
			}

			paths, err := s.Restore(context.Background(), tt.restoreID, tt.force)

			require.ErrorIs(t, err, tt.wantErr)
			var want []string
			for _, p := range tt.wantPaths {
				want = append(want, filepath.Join(dir, p))
			}
			require.Equal(t, want, paths)
			require.Equal(t, tt.wantFiles, readAll(t, dir, tt.wantFiles))
			require.Len(t, s.List(), tt.wantLeft)
			require.Equal(t, map[string]string{"target": "outside"}, readAll(t, outside, map[string]string{"target": ""}))
		})
	}
}

func readAll(t *testing.T, dir string, files map[string]string) map[string]string {
	t.Helper()
	out := map[string]string{}
	for p := range files {
		data, err := os.ReadFile(filepath.Join(dir, p))
		out[p] = string(data)
		require.True(t, err == nil || os.IsNotExist(err))
	}
	return out
}

func TestListAndChanged(t *testing.T) {
	home, dir := t.TempDir(), t.TempDir()
	s, err := Open(home, "s")
	require.NoError(t, err)
	a, b := filepath.Join(dir, "a"), filepath.Join(dir, "b")
	id1, err := s.Save(b, "Create(b)")
	require.NoError(t, err)
	s.Written(id1, []byte("x"))
	id2, err := s.Save(a, "Create(a)")
	require.NoError(t, err)
	s.Written(id2, []byte("y"))
	id3, err := s.Save(a, "never written")
	require.NoError(t, err)
	s.Discard(id3)

	list := s.List()

	require.Equal(t, []string{"2", "1"}, []string{list[0].ID, list[1].ID})
	require.Equal(t, []string{"Create(a)", "Create(b)"}, []string{list[0].Label, list[1].Label})
	require.Equal(t, []string{a, b}, s.Changed())
	info, err := os.Stat(filepath.Join(home, ".nullify", "checkpoints", "s"))
	require.NoError(t, err)
	require.Equal(t, os.FileMode(0o700), info.Mode().Perm())
}

func TestOpenRefusesUnsafeSession(t *testing.T) {
	_, err := Open(t.TempDir(), "../x")

	require.ErrorIs(t, err, ErrInvalidSession)
}

func TestRestoreChecksContentBeforeReplacingTheFile(t *testing.T) {
	s, err := Open(t.TempDir(), "session")
	require.NoError(t, err)
	path := filepath.Join(t.TempDir(), "file")
	require.NoError(t, os.WriteFile(path, []byte("start"), 0o600))
	id, err := s.Save(path, "write")
	require.NoError(t, err)
	require.NoError(t, os.WriteFile(path, []byte("next"), 0o600))
	s.Written(id, []byte("next"))
	require.NoError(t, os.WriteFile(s.find(id).blob, []byte("other"), 0o600))

	restored, err := s.Restore(t.Context(), id, false)

	require.ErrorIs(t, err, ErrNotSaved)
	require.Empty(t, restored)
	data, err := os.ReadFile(path)
	require.NoError(t, err)
	require.Equal(t, "next", string(data))
	require.Len(t, s.List(), 1)
}

func TestRestoreRefusesLargerFile(t *testing.T) {
	s, err := Open(t.TempDir(), "session")
	require.NoError(t, err)
	path := filepath.Join(t.TempDir(), "file")
	id, err := s.Save(path, "write")
	require.NoError(t, err)
	require.NoError(t, os.WriteFile(path, []byte("next"), 0o600))
	s.Written(id, []byte("next"))
	require.NoError(t, os.Truncate(path, maxFileBytes+1))

	restored, err := s.Restore(t.Context(), id, false)

	require.ErrorIs(t, err, ErrChangedOnDisk)
	require.Empty(t, restored)
	info, err := os.Stat(path)
	require.NoError(t, err)
	require.Equal(t, int64(maxFileBytes+1), info.Size())
}

func TestPruneSessions(t *testing.T) {
	home := t.TempDir()
	root := filepath.Join(home, ".nullify", "checkpoints")
	old := time.Now().Add(-sessionAge - time.Hour)
	for _, name := range []string{"keep", "expired"} {
		dir := filepath.Join(root, name)
		require.NoError(t, os.MkdirAll(dir, 0o700))
		require.NoError(t, os.Chtimes(dir, old, old))
	}

	_, err := Open(home, "keep")
	require.NoError(t, err)
	require.NoDirExists(t, filepath.Join(root, "expired"))
	_, err = Open(home, "new")
	require.NoError(t, err)
	require.DirExists(t, filepath.Join(root, "keep"))
	require.NoError(t, os.Chtimes(filepath.Join(root, ".last sweep"), old, old))
	_, err = Open(home, "newer")
	require.NoError(t, err)
	require.NoDirExists(t, filepath.Join(root, "keep"))
	require.DirExists(t, filepath.Join(root, "new"))
}
