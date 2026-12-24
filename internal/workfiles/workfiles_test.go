//go:build !windows

package workfiles

import (
	"bytes"
	"context"
	"encoding/json"
	"maps"
	"os"
	"path"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/nullify-platform/cli/internal/agentwire"
)

const viewer = "viewer-1"

var person = agentwire.Actor{UserID: "user-1", SenderID: viewer, MayWrite: true}

// whole is a write of a file in one part.
func whole(id, path, base, text string) agentwire.FSRequest {
	return agentwire.FSRequest{ID: id, Op: "write", Path: path, BaseSHA: base, Data: []byte(text), Final: true, SHA: hashOf([]byte(text))}
}

// openStream serves dir and returns the replies apart from the notices.
func openStream(t *testing.T, dir string) (*Stream, <-chan agentwire.FSReply, <-chan []string) {
	t.Helper()
	replies, notices := make(chan agentwire.FSReply, 1024), make(chan []string, 64)
	s, err := Open(t.Context(), dir, func(to string, p []byte) {
		if len(p) > agentwire.MaxStreamDataBytes {
			t.Errorf("a reply of %d bytes does not fit a frame", len(p))
		}
		var r agentwire.FSReply
		if err := json.Unmarshal(p, &r); err != nil {
			t.Error(err)
		}
		if r.Changed != nil {
			if to != "" {
				t.Errorf("a notice went to %s only", to)
			}
			notices <- r.Changed
			return
		}
		if to != viewer {
			t.Errorf("a reply went to %q", to)
		}
		replies <- r
	})
	require.NoError(t, err)
	t.Cleanup(func() {
		s.Close()
		s.done.Wait()
	})
	return s, replies, notices
}

func ask(t *testing.T, s *Stream, replies <-chan agentwire.FSReply, reqs ...agentwire.FSRequest) agentwire.FSReply {
	t.Helper()
	for _, r := range reqs {
		raw, err := json.Marshal(r)
		require.NoError(t, err)
		require.NoError(t, s.Input(person, raw))
	}
	select {
	case r := <-replies:
		return r
	case <-time.After(10 * time.Second):
		t.Fatal("no reply")
		return agentwire.FSReply{}
	}
}

func writeTree(t *testing.T, dir string, files map[string]string) {
	t.Helper()
	for name, text := range files {
		p := filepath.Join(dir, name)
		require.NoError(t, os.MkdirAll(filepath.Dir(p), 0o755))
		require.NoError(t, os.WriteFile(p, []byte(text), 0o644))
	}
}

// Nothing outside the working directory is readable, listable or writable,
// whatever the path or the links in the tree.
func TestStreamStaysInTheWorkingDirectory(t *testing.T) {
	base := t.TempDir()
	dir := filepath.Join(base, "repo")
	writeTree(t, base, map[string]string{"secret.txt": "secret", "outside/a.txt": "outside", "repo/in.txt": "in", "repo/sub/deep.txt": "deep"})
	for link, target := range map[string]string{
		"abs": filepath.Join(base, "secret.txt"), "rel": "../secret.txt", "folder": "../outside", "new": "../created.txt",
		"loop": "loop", "good": "sub/deep.txt",
	} {
		require.NoError(t, os.Symlink(target, filepath.Join(dir, link)))
	}
	require.NoError(t, syscall.Mkfifo(filepath.Join(dir, "pipe"), 0o644))

	tests := []struct {
		name string
		req  agentwire.FSRequest
		want string
	}{
		{name: "parent path", req: agentwire.FSRequest{Op: "read", Path: "../secret.txt"}, want: "forbidden"},
		{name: "parent path inside a path", req: agentwire.FSRequest{Op: "read", Path: "sub/../../secret.txt"}, want: "forbidden"},
		{name: "absolute path", req: agentwire.FSRequest{Op: "read", Path: filepath.Join(base, "secret.txt")}, want: "forbidden"},
		{name: "list the parent", req: agentwire.FSRequest{Op: "list", Path: ".."}, want: "forbidden"},
		{name: "read an absolute link out", req: agentwire.FSRequest{Op: "read", Path: "abs"}, want: "forbidden"},
		{name: "read a relative link out", req: agentwire.FSRequest{Op: "read", Path: "rel"}, want: "forbidden"},
		{name: "list a linked folder outside", req: agentwire.FSRequest{Op: "list", Path: "folder"}, want: "forbidden"},
		{name: "read through a linked folder", req: agentwire.FSRequest{Op: "read", Path: "folder/a.txt"}, want: "forbidden"},
		{name: "write an absolute link out", req: whole("", "abs", "", "x"), want: "forbidden"},
		{name: "write a relative link out", req: whole("", "rel", "", "x"), want: "forbidden"},
		{name: "create through a link out", req: whole("", "new", "", "x"), want: "forbidden"},
		{name: "create in a linked folder", req: whole("", "folder/new.txt", "", "x"), want: "forbidden"},
		{name: "name with a NUL", req: agentwire.FSRequest{Op: "read", Path: "in.txt\x00"}, want: "invalid"},
		{name: "link to itself", req: whole("", "loop", "", "x"), want: "invalid"},
		{name: "named pipe", req: agentwire.FSRequest{Op: "read", Path: "pipe"}, want: "invalid"},
		{name: "folder as a file", req: agentwire.FSRequest{Op: "read", Path: "sub"}, want: "invalid"},
		{name: "missing file", req: agentwire.FSRequest{Op: "read", Path: "none"}, want: "not_found"},
		{name: "link inside", req: agentwire.FSRequest{Op: "read", Path: "good"}},
		{name: "file inside", req: agentwire.FSRequest{Op: "read", Path: "sub/deep.txt"}},
	}
	s, replies, _ := openStream(t, dir)
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			tt.req.ID = tt.name
			got := ask(t, s, replies, tt.req)
			require.Equal(t, tt.name, got.ID)
			require.Equal(t, tt.want, got.Error)
		})
	}
	outside, err := os.ReadDir(base)
	require.NoError(t, err)
	require.Len(t, outside, 3)
	secret, err := os.ReadFile(filepath.Join(base, "secret.txt"))
	require.NoError(t, err)
	require.Equal(t, "secret", string(secret))
}

// A folder that turns into a link out of the tree between two requests, or
// during them, never gives a file outside.
func TestStreamStaysInWhileAFolderIsSwapped(t *testing.T) {
	base := t.TempDir()
	dir := filepath.Join(base, "repo")
	writeTree(t, base, map[string]string{"outside/a.txt": "outside", "repo/real/a.txt": "inside"})
	require.NoError(t, os.Symlink("../outside", filepath.Join(dir, "evil")))
	require.NoError(t, os.Symlink("real", filepath.Join(dir, "sub")))

	ctx, stop := context.WithCancel(t.Context())
	swapped := make(chan struct{})
	go func() {
		defer close(swapped)
		for ctx.Err() == nil {
			_ = os.Rename(filepath.Join(dir, "sub"), filepath.Join(dir, "tmp"))
			_ = os.Rename(filepath.Join(dir, "evil"), filepath.Join(dir, "sub"))
			_ = os.Rename(filepath.Join(dir, "sub"), filepath.Join(dir, "evil"))
			_ = os.Rename(filepath.Join(dir, "tmp"), filepath.Join(dir, "sub"))
		}
	}()
	s, replies, _ := openStream(t, dir)
	insideSHA := hashOf([]byte("inside"))
	for range 2000 {
		got := ask(t, s, replies, agentwire.FSRequest{ID: "r", Op: "read", Path: "sub/a.txt"})
		require.NotEqual(t, "outside", string(got.Data))
		ask(t, s, replies, whole("w", "sub/a.txt", insideSHA, "inside"))
	}
	stop()
	<-swapped
	left, err := os.ReadFile(filepath.Join(base, "outside", "a.txt"))
	require.NoError(t, err)
	require.Equal(t, "outside", string(left))
	entries, err := os.ReadDir(filepath.Join(base, "outside"))
	require.NoError(t, err)
	require.Len(t, entries, 1)
}

func TestOpenRefusesALinkAsTheWorkingDirectory(t *testing.T) {
	base := t.TempDir()
	writeTree(t, base, map[string]string{"real/a.txt": "a"})
	require.NoError(t, os.Symlink("real", filepath.Join(base, "link")))
	tests := []struct {
		name    string
		wantErr error
	}{
		{name: "real"},
		{name: "link", wantErr: ErrNotDirectory},
		{name: "missing", wantErr: os.ErrNotExist},
		{name: "real/a.txt", wantErr: ErrNotDirectory},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			_, err := Open(ctx, filepath.Join(base, tt.name), func(string, []byte) {})
			require.ErrorIs(t, err, tt.wantErr)
		})
	}
}

func TestWriteReplacesOnlyTheVersionItWasBasedOn(t *testing.T) {
	old, long := "old", strings.Repeat("x", 2*agentwire.MaxFSDataBytes+7)
	part := func(offset int, text string, final bool) agentwire.FSRequest {
		return agentwire.FSRequest{ID: "w", Op: "write", Path: "a.txt", BaseSHA: hashOf([]byte(old)), Offset: int64(offset), Data: []byte(text), Final: final, SHA: hashOf([]byte(long))}
	}
	at := func(path, base, text string) agentwire.FSRequest { return whole("w", path, base, text) }
	n := agentwire.MaxFSDataBytes
	tests := []struct {
		name     string
		reqs     []agentwire.FSRequest
		acks     []agentwire.FSReply
		want     agentwire.FSReply
		wantFile string
		wantText string
	}{
		{name: "based on the file", reqs: []agentwire.FSRequest{at("a.txt", hashOf([]byte(old)), "new")},
			want: agentwire.FSReply{ID: "w", SHA: hashOf([]byte("new")), Size: 3}, wantFile: "a.txt", wantText: "new"},
		{name: "in parts", reqs: []agentwire.FSRequest{part(0, long[:n], false), part(n, long[n:2*n], false), part(2*n, long[2*n:], true)},
			acks: []agentwire.FSReply{{ID: "w", Offset: int64(n)}, {ID: "w", Offset: int64(2 * n)}},
			want: agentwire.FSReply{ID: "w", SHA: hashOf([]byte(long)), Size: int64(len(long))}, wantFile: "a.txt", wantText: long},
		{name: "based on another version", reqs: []agentwire.FSRequest{at("a.txt", hashOf([]byte("older")), "new")},
			want: agentwire.FSReply{ID: "w", Error: "conflict", SHA: hashOf([]byte(old))}, wantFile: "a.txt", wantText: old},
		{name: "new file over an existing one", reqs: []agentwire.FSRequest{at("a.txt", "", "new")},
			want: agentwire.FSReply{ID: "w", Error: "conflict", SHA: hashOf([]byte(old))}, wantFile: "a.txt", wantText: old},
		{name: "file that the agent deleted", reqs: []agentwire.FSRequest{at("gone.txt", hashOf([]byte("gone")), "new")},
			want: agentwire.FSReply{ID: "w", Error: "conflict"}, wantFile: "a.txt", wantText: old},
		{name: "new file in a new folder", reqs: []agentwire.FSRequest{at("x/y/b.txt", "", "new")},
			want: agentwire.FSReply{ID: "w", SHA: hashOf([]byte("new")), Size: 3}, wantFile: "x/y/b.txt", wantText: "new"},
		{name: "through a link", reqs: []agentwire.FSRequest{at("link", hashOf([]byte(old)), "new")},
			want: agentwire.FSReply{ID: "w", SHA: hashOf([]byte("new")), Size: 3}, wantFile: "a.txt", wantText: "new"},
		{name: "through a link in a linked folder", reqs: []agentwire.FSRequest{at("near/up", hashOf([]byte("deep")), "new")},
			want: agentwire.FSReply{ID: "w", SHA: hashOf([]byte("new")), Size: 3}, wantFile: "sub/x.txt", wantText: "new"},
		{name: "a skipped part, then the parts again from the offset in the reply",
			reqs: []agentwire.FSRequest{part(0, long[:n], false), part(2*n, long[2*n:], true), part(n, long[n:2*n], false), part(2*n, long[2*n:], true)},
			acks: []agentwire.FSReply{{ID: "w", Offset: int64(n)}, {ID: "w", Error: "missing_part", Offset: int64(n)}, {ID: "w", Offset: int64(2 * n)}},
			want: agentwire.FSReply{ID: "w", SHA: hashOf([]byte(long)), Size: int64(len(long))}, wantFile: "a.txt", wantText: long},
		{name: "a part that arrives twice", reqs: []agentwire.FSRequest{part(0, long[:n], false), part(n, long[n:2*n], false), part(n, long[n:2*n], false)},
			acks: []agentwire.FSReply{{ID: "w", Offset: int64(n)}, {ID: "w", Offset: int64(2 * n)}},
			want: agentwire.FSReply{ID: "w", Error: "missing_part", Offset: int64(2 * n)}, wantFile: "a.txt", wantText: old},
		{name: "skipped first part", reqs: []agentwire.FSRequest{part(3, "two", true)},
			want: agentwire.FSReply{ID: "w", Error: "missing_part"}, wantFile: "a.txt", wantText: old},
		{name: "content that is not what the viewer hashed", reqs: []agentwire.FSRequest{part(0, "one", true)},
			want: agentwire.FSReply{ID: "w", Error: "mismatch"}, wantFile: "a.txt", wantText: old},
		{name: "part for another file", reqs: []agentwire.FSRequest{part(0, "one", false), {ID: "w", Op: "write", Path: "b.txt", BaseSHA: hashOf([]byte(old)), Offset: 3, Final: true, SHA: hashOf(nil)}},
			acks: []agentwire.FSReply{{ID: "w", Offset: 3}},
			want: agentwire.FSReply{ID: "w", Error: "invalid"}, wantFile: "a.txt", wantText: old},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			dir := t.TempDir()
			require.NoError(t, os.WriteFile(filepath.Join(dir, "a.txt"), []byte(old), 0o750))
			require.NoError(t, os.Symlink("a.txt", filepath.Join(dir, "link")))
			writeTree(t, dir, map[string]string{"x.txt": "top", "sub/x.txt": "deep", "sub/deep/y.txt": ""})
			require.NoError(t, os.Symlink("sub/deep", filepath.Join(dir, "near")))
			require.NoError(t, os.Symlink("../x.txt", filepath.Join(dir, "sub/deep/up")))
			s, replies, _ := openStream(t, dir)
			last := len(tt.reqs) - 1
			for i, req := range tt.reqs[:last] {
				require.Equal(t, tt.acks[i], ask(t, s, replies, req))
			}
			require.Equal(t, tt.want, ask(t, s, replies, tt.reqs[last]))

			got, err := os.ReadFile(filepath.Join(dir, tt.wantFile))
			require.NoError(t, err)
			require.Equal(t, tt.wantText, string(got))
			info, err := os.Lstat(filepath.Join(dir, "a.txt"))
			require.NoError(t, err)
			require.Equal(t, os.FileMode(0o750), info.Mode())
			link, err := os.Readlink(filepath.Join(dir, "link"))
			require.NoError(t, err)
			require.Equal(t, "a.txt", link)
			left, err := filepath.Glob(filepath.Join(dir, tempPrefix+"*"))
			require.NoError(t, err)
			require.Empty(t, left)
		})
	}
}

func TestReadReturnsOneVersionInParts(t *testing.T) {
	dir := t.TempDir()
	first := bytes.Repeat([]byte("abcdefg"), agentwire.MaxFSDataBytes/5)
	require.NoError(t, os.WriteFile(filepath.Join(dir, "a.bin"), first, 0o644))
	require.NoError(t, os.WriteFile(filepath.Join(dir, "big"), make([]byte, agentwire.MaxFSReadBytes+1), 0o644))
	require.NoError(t, os.WriteFile(filepath.Join(dir, "empty"), nil, 0o644))
	s, replies, _ := openStream(t, dir)

	head := ask(t, s, replies, agentwire.FSRequest{ID: "1", Op: "read", Path: "a.bin"})
	require.NoError(t, os.WriteFile(filepath.Join(dir, "a.bin"), []byte("changed"), 0o644))
	tail := ask(t, s, replies, agentwire.FSRequest{ID: "2", Op: "read", Path: "a.bin", Offset: int64(len(head.Data))})
	require.Equal(t, first, append(head.Data, tail.Data...))
	require.Equal(t, []any{hashOf(first), false, hashOf(first), true}, []any{head.SHA, head.EOF, tail.SHA, tail.EOF})

	tests := []struct {
		name string
		req  agentwire.FSRequest
		want agentwire.FSReply
	}{
		{name: "new version", req: agentwire.FSRequest{ID: "r", Op: "read", Path: "a.bin"}, want: agentwire.FSReply{ID: "r", Data: []byte("changed"), SHA: hashOf([]byte("changed")), Size: 7, EOF: true}},
		{name: "empty file", req: agentwire.FSRequest{ID: "r", Op: "read", Path: "empty"}, want: agentwire.FSReply{ID: "r", SHA: hashOf(nil), EOF: true}},
		{name: "past the end", req: agentwire.FSRequest{ID: "r", Op: "read", Path: "a.bin", Offset: 8}, want: agentwire.FSReply{ID: "r", Error: "invalid"}},
		{name: "over the limit", req: agentwire.FSRequest{ID: "r", Op: "read", Path: "big"}, want: agentwire.FSReply{ID: "r", Error: "too_large"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			require.Equal(t, tt.want, ask(t, s, replies, tt.req))
		})
	}
}

func TestListAndSearchPageThroughTheTree(t *testing.T) {
	dir := t.TempDir()
	files := map[string]string{
		".git/config": "needle", "node_modules/x/i.js": "needle", "bin": "needle\x00", "a/one.go": "first\nNeedle one\n", "a.txt": "a needle",
		"z/last.txt": strings.Repeat("-", 5000) + "needle" + strings.Repeat("-", 5000),
	}
	var wantNames []string
	for i := range 900 {
		name := "f" + strings.Repeat("n", 40) + string(rune('a'+i/26/26)) + string(rune('a'+i/26%26)) + string(rune('a'+i%26))
		files["many/"+name] = "needle needle"
		wantNames = append(wantNames, name)
	}
	writeTree(t, dir, files)
	s, replies, _ := openStream(t, dir)

	var top, many []string
	for _, e := range ask(t, s, replies, agentwire.FSRequest{ID: "l", Op: "list"}).Entries {
		top = append(top, e.Kind+" "+e.Name)
	}
	require.Equal(t, []string{"dir a", "file a.txt", "file bin", "dir many", "dir node_modules", "dir z"}, top)
	pages := 0
	for cursor, more := "", true; more; more = cursor != "" {
		r := ask(t, s, replies, agentwire.FSRequest{ID: "l", Op: "list", Path: "many", Cursor: cursor})
		for _, e := range r.Entries {
			many = append(many, e.Name)
		}
		cursor = r.Cursor
		pages++
	}
	require.Equal(t, wantNames, many)
	require.Greater(t, pages, 1)

	found := map[string]int{}
	for cursor, more := "", true; more; more = cursor != "" {
		r := ask(t, s, replies, agentwire.FSRequest{ID: "s", Op: "search", Query: "nEEdle", Cursor: cursor})
		for _, m := range r.Matches {
			found[m.Path] = m.Line
			require.Contains(t, strings.ToLower(m.Text), "needle")
		}
		cursor = r.Cursor
	}
	require.Len(t, found, 900+3)
	require.Equal(t, []int{2, 1, 1}, []int{found["a/one.go"], found["a.txt"], found["z/last.txt"]})
}

// A name that JSON writes six times as long as it is must not stop a search.
func TestSearchPagesPastLongNames(t *testing.T) {
	dir := t.TempDir()
	long := strings.Repeat("<", 200)
	writeTree(t, dir, map[string]string{
		strings.Repeat(long+"/", 4) + "in.txt": strings.Repeat("needle\n", 20),
		"z.txt":                                "needle",
	})
	s, replies, _ := openStream(t, dir)

	lines := map[string]int{}
	for cursor, more := "", true; more; more = cursor != "" {
		r := ask(t, s, replies, agentwire.FSRequest{ID: "s", Op: "search", Query: "needle", Cursor: cursor})
		for _, m := range r.Matches {
			lines[path.Base(m.Path)]++
		}
		cursor = r.Cursor
	}
	require.Equal(t, map[string]int{"in.txt": 20, "z.txt": 1}, lines)
}

// No request can name a path over the limit, so a search or a watch that goes
// below one only spends the time of its page.
func TestWalkStopsAtPathsTooLongForARequest(t *testing.T) {
	dir := t.TempDir()
	root, err := os.OpenRoot(dir)
	require.NoError(t, err)
	t.Cleanup(func() { _ = root.Close() })
	folder := strings.Repeat("d", 200)
	deep := strings.Repeat(folder+"/", 5) + "deeper"
	require.NoError(t, root.MkdirAll(deep, 0o755))
	require.NoError(t, root.WriteFile(deep+"/"+strings.Repeat("f", 100), []byte("needle"), 0o644))
	require.NoError(t, root.WriteFile("z.txt", []byte("needle"), 0o644))
	s, _, _ := openStream(t, dir)

	names := slices.Sorted(maps.Keys(s.snapshot(t.Context())))

	require.Equal(t, []string{folder, path.Join(folder, folder), path.Join(folder, folder, folder), path.Join(folder, folder, folder, folder),
		path.Join(folder, folder, folder, folder, folder), deep, "z.txt"}, names)
}

func TestStreamNoticesChanges(t *testing.T) {
	tests := []struct {
		name   string
		change func(t *testing.T, dir string)
		want   []string
	}{
		{name: "changed file", want: []string{"a.txt"}, change: func(t *testing.T, dir string) {
			require.NoError(t, os.WriteFile(filepath.Join(dir, "a.txt"), []byte("other"), 0o644))
		}},
		{name: "new file in a new folder", want: []string{"n", "n/b.txt"}, change: func(t *testing.T, dir string) {
			writeTree(t, dir, map[string]string{"node_modules/n/b.txt": "b"})
			require.NoError(t, os.Rename(filepath.Join(dir, "node_modules/n"), filepath.Join(dir, "n")))
		}},
		{name: "deleted file", want: []string{"a.txt"}, change: func(t *testing.T, dir string) {
			require.NoError(t, os.Remove(filepath.Join(dir, "a.txt")))
		}},
		{name: "open file in a folder that is not watched", want: []string{"node_modules/i.js"}, change: func(t *testing.T, dir string) {
			writeTree(t, dir, map[string]string{"node_modules/i.js": "changed", "node_modules/other.js": "changed"})
		}},
		{name: "more than a notice holds", want: []string{""}, change: func(t *testing.T, dir string) {
			files := map[string]string{}
			for i := range noticeMaxPaths + 1 {
				files["node_modules/n/"+strconv.Itoa(i)] = ""
			}
			writeTree(t, dir, files)
			require.NoError(t, os.Rename(filepath.Join(dir, "node_modules/n"), filepath.Join(dir, "n")))
		}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			dir := t.TempDir()
			writeTree(t, dir, map[string]string{"a.txt": "a", "node_modules/i.js": "i", "node_modules/other.js": "o"})
			s, replies, notices := openStream(t, dir)
			ask(t, s, replies, agentwire.FSRequest{ID: "r", Op: "read", Path: "node_modules/i.js"})
			tt.change(t, dir)
			select {
			case got := <-notices:
				require.Equal(t, tt.want, got)
			case <-time.After(15 * time.Second):
				t.Fatal("no notice")
			}
		})
	}
}

// A viewer that sends requests faster than the connection takes the replies
// never blocks the link: Input returns and the requests over the queue get
// the busy error.
func TestInputNeverWaitsForAStuckConnection(t *testing.T) {
	ctx, stop := context.WithCancel(t.Context())
	defer stop()
	release := make(chan struct{})
	replies := make(chan agentwire.FSReply, 1024)
	s, err := Open(ctx, t.TempDir(), func(_ string, p []byte) {
		<-release
		var r agentwire.FSReply
		if err := json.Unmarshal(p, &r); err != nil {
			t.Error(err)
		}
		replies <- r
	})
	require.NoError(t, err)
	for range requestQueue + 10 {
		require.NoError(t, s.Input(person, []byte(`{"id":"l","op":"list"}`)))
	}
	require.ErrorIs(t, s.Input(person, []byte(`{"id":"bad","op":"delete"}`)), agentwire.ErrInvalidMessage)
	close(release)

	codes := map[string]int{}
	for range requestQueue + 11 {
		codes[(<-replies).Error]++
	}
	require.Equal(t, 1, codes[agentwire.FSErrorInvalid])
	require.GreaterOrEqual(t, codes[agentwire.FSErrorBusy], 9)
	s.Close()
	s.done.Wait()
}

// Two viewers of one stream never share a write, and only a person who may
// drive the session writes.
func TestWriteBelongsToTheViewerWhoSendsIt(t *testing.T) {
	const text = "new content"
	part := func(offset int, data string, final bool) agentwire.FSRequest {
		return agentwire.FSRequest{ID: "w", Op: "write", Path: "a.txt", Offset: int64(offset), Data: []byte(data), Final: final, SHA: hashOf([]byte(text))}
	}
	tests := []struct {
		name   string
		second agentwire.Actor
		want   map[string][]string
	}{
		{name: "another viewer with the same request id", second: agentwire.Actor{UserID: "user-2", SenderID: "viewer-2", MayWrite: true},
			want: map[string][]string{viewer: {"", ""}, "viewer-2": {"missing_part"}}},
		{name: "a person who may only look", second: agentwire.Actor{UserID: "user-2", SenderID: "viewer-2"},
			want: map[string][]string{viewer: {"", ""}, "viewer-2": {"forbidden"}}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			dir := t.TempDir()
			type sent struct{ to, code string }
			replies := make(chan sent, 8)
			s, err := Open(t.Context(), dir, func(to string, p []byte) {
				var r agentwire.FSReply
				if err := json.Unmarshal(p, &r); err != nil {
					t.Error(err)
				}
				replies <- sent{to: to, code: r.Error}
			})
			require.NoError(t, err)
			t.Cleanup(s.Close)
			for _, in := range []struct {
				from agentwire.Actor
				req  agentwire.FSRequest
			}{{person, part(0, text[:3], false)}, {tt.second, part(3, "forged", true)}, {person, part(3, text[3:], true)}} {
				raw, err := json.Marshal(in.req)
				require.NoError(t, err)
				require.NoError(t, s.Input(in.from, raw))
			}

			got := map[string][]string{}
			for range 3 {
				r := <-replies
				got[r.to] = append(got[r.to], r.code)
			}
			require.Equal(t, tt.want, got)
			written, err := os.ReadFile(filepath.Join(dir, "a.txt"))
			require.NoError(t, err)
			require.Equal(t, text, string(written))
		})
	}
}
