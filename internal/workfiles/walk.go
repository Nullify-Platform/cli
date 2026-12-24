package workfiles

import (
	"bytes"
	"context"
	"io/fs"
	"os"
	"path"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/nullify-platform/cli/internal/agentwire"
)

const (
	searchPageTime    = 500 * time.Millisecond
	searchPageMatches = 200
	searchFileBytes   = 1 << 20
	searchTextBytes   = 240
	// searchPageBytes is the room for the matches of a page. The cursor of
	// the page takes the rest: JSON can write a byte of a path as six.
	searchPageBytes  = agentwire.MaxStreamDataBytes - replyMargin - 6*agentwire.MaxFSPathBytes
	binaryProbeBytes = 8000

	watchMinInterval = time.Second
	// watchShare keeps the walks of the change notices under one part in
	// watchShare of the time.
	watchShare      = 20
	watchMaxEntries = 20000
	watchMaxRead    = 64
	noticeMaxPaths  = 200
)

// walk calls visit for each file and folder below dir in path order, without
// following symbolic links. It leaves out a path that is too long for a
// request, with all below it. after, the path elements of an entry, skips
// the entries before it. visit returns false to stop.
func (s *Stream) walk(ctx context.Context, dir string, after []string, visit func(name string, info os.FileInfo) bool) bool {
	names, err := s.names(dir)
	if err != nil {
		return true
	}
	for _, base := range names {
		if ctx.Err() != nil {
			return false
		}
		var rest []string
		if len(after) > 0 {
			if base < after[0] {
				continue
			}
			if base == after[0] {
				rest = after[1:]
			}
		}
		name := path.Join(dir, base)
		if len(name) > agentwire.MaxFSPathBytes {
			continue
		}
		info, err := s.root.Lstat(name)
		if err != nil || info.IsDir() && slices.Contains(skippedDirs, base) {
			continue
		}
		if !visit(name, info) {
			return false
		}
		if info.IsDir() && !s.walk(ctx, name, rest, visit) {
			return false
		}
	}
	return true
}

// searchCursor is where a search goes on: after line of the file at name, or
// after the whole file when line is negative.
type searchCursor struct {
	name string
	line int
}

func (c searchCursor) String() string { return strconv.Itoa(c.line) + ":" + c.name }

func parseSearchCursor(raw string) (searchCursor, error) {
	if raw == "" {
		return searchCursor{}, nil
	}
	line, name, ok := strings.Cut(raw, ":")
	n, err := strconv.Atoi(line)
	if !ok || err != nil {
		return searchCursor{}, errInvalid
	}
	name, err = localName(name)
	return searchCursor{name: name, line: n}, err
}

// search returns the lines that hold query in any letter case. A page ends
// after searchPageTime, so a search of a large tree does not hold the reads
// and writes behind it.
func (s *Stream) search(ctx context.Context, query, cursor string) (agentwire.FSReply, error) {
	from, err := parseSearchCursor(cursor)
	if err != nil {
		return agentwire.FSReply{}, err
	}
	var after []string
	if from.name != "" {
		after = strings.Split(from.name, "/")
	}
	want := bytes.ToLower([]byte(query))
	deadline := time.Now().Add(searchPageTime)
	reply := agentwire.FSReply{Matches: []agentwire.FSMatch{}}
	used := 0

	matchesOf := func(name string, info os.FileInfo) bool {
		line := 0
		if name == from.name {
			line = from.line
		}
		if !info.Mode().IsRegular() || info.Size() > searchFileBytes || line < 0 {
			return true
		}
		for n, text := range s.lines(name) {
			if n <= line || !bytes.Contains(bytes.ToLower(text), want) {
				continue
			}
			match := agentwire.FSMatch{Path: name, Line: n, Text: cutText(text, want)}
			size := encodedSize(match)
			if len(reply.Matches) > 0 && (used+size > searchPageBytes || len(reply.Matches) == searchPageMatches) {
				last := reply.Matches[len(reply.Matches)-1]
				reply.Cursor = searchCursor{name: last.Path, line: last.Line}.String()
				return false
			}
			used += size
			reply.Matches = append(reply.Matches, match)
		}
		return true
	}
	s.walk(ctx, ".", after, func(name string, info os.FileInfo) bool {
		if !matchesOf(name, info) {
			return false
		}
		if time.Now().After(deadline) {
			reply.Cursor = searchCursor{name: name, line: -1}.String()
			return false
		}
		return true
	})
	return reply, nil
}

// lines returns the numbered lines of a text file, and none for a binary or
// unreadable file.
func (s *Stream) lines(name string) func(yield func(int, []byte) bool) {
	return func(yield func(int, []byte) bool) {
		c, err := s.load(name)
		if err != nil || bytes.IndexByte(c.data[:min(len(c.data), binaryProbeBytes)], 0) >= 0 {
			return
		}
		n := 0
		for line := range bytes.Lines(c.data) {
			n++
			if !yield(n, bytes.TrimRight(line, "\r\n")) {
				return
			}
		}
	}
}

// cutText returns at most searchTextBytes of a line, with the match in it.
func cutText(line, want []byte) string {
	if len(line) > searchTextBytes {
		at := max(0, bytes.Index(bytes.ToLower(line), want))
		start := min(max(0, at-searchTextBytes/4), len(line)-searchTextBytes)
		line = line[start : start+searchTextBytes]
	}
	return strings.ToValidUTF8(string(line), "")
}

// fileState tells two versions of a file apart.
type fileState struct {
	size    int64
	changed time.Time
	mode    fs.FileMode
}

func stateOf(info os.FileInfo) fileState {
	if info.IsDir() {
		return fileState{mode: fs.ModeDir}
	}
	return fileState{size: info.Size(), changed: info.ModTime(), mode: info.Mode()}
}

// watchedFiles are the files that a viewer read. Their changes are noticed
// also where the walk does not go.
type watchedFiles struct {
	mu    sync.Mutex
	names []string
	state map[string]fileState
}

func (w *watchedFiles) add(name string, info os.FileInfo) {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.state == nil {
		w.state = map[string]fileState{}
	}
	if _, known := w.state[name]; !known {
		w.names = append(w.names, name)
		if len(w.names) > watchMaxRead {
			delete(w.state, w.names[0])
			w.names = w.names[1:]
		}
	}
	w.state[name] = stateOf(info)
}

// changed returns the files outside walked that changed since the last call
// or their last read. A file that is gone is reported once.
func (w *watchedFiles) changed(walked map[string]fileState, stat func(name string) (os.FileInfo, error)) []string {
	w.mu.Lock()
	defer w.mu.Unlock()
	var out []string
	w.names = slices.DeleteFunc(w.names, func(name string) bool {
		if _, ok := walked[name]; ok {
			return false
		}
		info, err := stat(name)
		if err != nil {
			delete(w.state, name)
			out = append(out, name)
			return true
		}
		if now := stateOf(info); now != w.state[name] {
			w.state[name] = now
			out = append(out, name)
		}
		return false
	})
	return out
}

// watch sends the paths that changed. It polls: a kernel watch on each
// folder of a large tree can go over the limit of the sandbox. It closes
// ready after the first walk, so a change after the first reply is always
// noticed.
func (s *Stream) watch(ctx context.Context, ready chan<- struct{}) {
	started := time.Now()
	before := s.snapshot(ctx)
	close(ready)
	for {
		wait := time.NewTimer(max(watchMinInterval, watchShare*time.Since(started)))
		select {
		case <-ctx.Done():
			wait.Stop()
			return
		case <-wait.C:
		}

		started = time.Now()
		now := s.snapshot(ctx)
		if ctx.Err() != nil {
			return
		}
		s.notify(append(changes(before, now), s.watched.changed(now, s.root.Stat)...))
		before = now
	}
}

func (s *Stream) snapshot(ctx context.Context) map[string]fileState {
	out := map[string]fileState{}
	s.walk(ctx, ".", nil, func(name string, info os.FileInfo) bool {
		out[name] = stateOf(info)
		return len(out) < watchMaxEntries
	})
	return out
}

func changes(before, now map[string]fileState) []string {
	var out []string
	for name, state := range now {
		if old, ok := before[name]; !ok || old != state {
			out = append(out, name)
		}
	}
	for name := range before {
		if _, ok := now[name]; !ok {
			out = append(out, name)
		}
	}
	slices.Sort(out)
	return out
}

// notify sends one notice, or the notice that more changed than it holds.
func (s *Stream) notify(changed []string) {
	if len(changed) == 0 {
		return
	}
	used := 0
	for _, name := range changed {
		used += encodedSize(name)
	}
	if len(changed) > noticeMaxPaths || used > agentwire.MaxStreamDataBytes-replyMargin {
		changed = []string{""}
	}
	s.send("", agentwire.FSReply{Changed: changed})
}
