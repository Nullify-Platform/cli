// Package workfiles serves the files of a working directory over the fs
// stream of an agent session: list, read, write, search and change notices.
// Every access goes through an os.Root, so neither a path, a symbolic link
// nor a change to a folder during a request reaches a file outside the
// directory.
package workfiles

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"syscall"
	"unicode/utf8"

	"github.com/nullify-platform/cli/internal/agentwire"
)

// ErrNotDirectory means the working directory is not a folder, or is a
// symbolic link.
var ErrNotDirectory = errors.New("the working directory is not a folder")

const (
	requestQueue = 64
	maxRefused   = 64
	// replyMargin is the room that a page of entries, matches or changes
	// leaves in a frame for the other fields of the reply.
	replyMargin = 2 * 1024
	tempPrefix  = ".nullify-write-"
)

// skippedDirs are the folders that a search and the change notices leave out.
var skippedDirs = []string{".git", "node_modules"}

// request is one request of the viewer to, or no request when its ID is empty.
type request struct {
	agentwire.FSRequest
	to       string
	mayWrite bool
}

type refusal struct {
	agentwire.FSReply
	to string
}

// Stream is one open fs stream.
type Stream struct {
	root   *os.Root
	emit   func(to string, p []byte)
	cancel context.CancelFunc
	done   sync.WaitGroup

	requests chan request
	mu       sync.Mutex
	refused  []refusal

	// The fields below belong to the worker.
	last    *content
	pending []*partial

	watched watchedFiles
}

// Open serves dir. emit gets each reply with the viewer that asked for it, and
// each notice with an empty viewer, which is for all of them. It may block
// until ctx ends or the reply is queued. The stream runs until Close.
func Open(ctx context.Context, dir string, emit func(to string, p []byte)) (*Stream, error) {
	named, err := os.Lstat(dir)
	if err != nil {
		return nil, fmt.Errorf("open the working directory: %w", err)
	}
	if !named.IsDir() {
		return nil, fmt.Errorf("%w: %s", ErrNotDirectory, dir)
	}
	root, err := os.OpenRoot(dir)
	if err != nil {
		return nil, fmt.Errorf("open the working directory: %w", err)
	}
	opened, err := root.Stat(".")
	if err != nil {
		_ = root.Close()
		return nil, fmt.Errorf("open the working directory: %w", err)
	}
	if !os.SameFile(named, opened) {
		_ = root.Close()
		return nil, fmt.Errorf("%w: %s", ErrNotDirectory, dir)
	}

	ctx, cancel := context.WithCancel(ctx)
	s := &Stream{root: root, emit: emit, cancel: cancel, requests: make(chan request, requestQueue)}
	ready := make(chan struct{})
	s.done.Add(2)
	go func() {
		defer s.done.Done()
		s.watch(ctx, ready)
	}()
	go func() {
		defer s.done.Done()
		s.serve(ctx, ready)
	}()
	go func() {
		s.done.Wait()
		_ = root.Close()
	}()
	return s, nil
}

// Input takes one request of a viewer. It never waits: a request over the
// queue gets the busy error.
func (s *Stream) Input(from agentwire.Actor, p []byte) error {
	req, err := agentwire.DecodeFSRequest(p)
	if err != nil {
		s.refuse(from.SenderID, agentwire.FSReply{ID: req.ID, Error: agentwire.FSErrorInvalid})
		return err
	}
	select {
	case s.requests <- request{FSRequest: req, to: from.SenderID, mayWrite: from.MayWrite}:
	default:
		s.refuse(from.SenderID, agentwire.FSReply{ID: req.ID, Error: agentwire.FSErrorBusy})
	}
	return nil
}

// Resize does nothing: files have no size on a screen.
func (s *Stream) Resize(int, int) error { return nil }

// Close stops the stream.
func (s *Stream) Close() { s.cancel() }

// refuse keeps a reply for the worker to send, so Input never waits for the
// connection.
func (s *Stream) refuse(to string, r agentwire.FSReply) {
	s.mu.Lock()
	if r.ID != "" && len(s.refused) < maxRefused {
		s.refused = append(s.refused, refusal{FSReply: r, to: to})
	}
	s.mu.Unlock()
	select {
	case s.requests <- request{}:
	default:
	}
}

func (s *Stream) serve(ctx context.Context, ready <-chan struct{}) {
	select {
	case <-ctx.Done():
		return
	case <-ready:
	}
	for {
		select {
		case <-ctx.Done():
			return
		case req := <-s.requests:
			s.mu.Lock()
			refused := s.refused
			s.refused = nil
			s.mu.Unlock()
			for _, r := range refused {
				s.send(r.to, r.FSReply)
			}
			if req.ID == "" {
				continue
			}
			s.send(req.to, s.answer(ctx, req))
		}
	}
}

func (s *Stream) send(to string, r agentwire.FSReply) {
	raw, err := json.Marshal(r)
	if err != nil {
		return
	}
	s.emit(to, raw)
}

func (s *Stream) answer(ctx context.Context, req request) agentwire.FSReply {
	name, err := localName(req.Path)
	if err != nil {
		return failure(req.ID, err)
	}
	var reply agentwire.FSReply
	switch req.Op {
	case agentwire.FSList:
		reply, err = s.list(name, req.Cursor)
	case agentwire.FSRead:
		reply, err = s.read(name, req.Offset)
	case agentwire.FSWrite:
		reply, err = s.write(name, req)
	case agentwire.FSSearch:
		reply, err = s.search(ctx, req.Query, req.Cursor)
	}
	if err != nil {
		return failure(req.ID, err)
	}
	reply.ID = req.ID
	return reply
}

// fsError is a refusal with its code on the wire.
type fsError struct{ code string }

func (e fsError) Error() string { return "files: " + e.code }

var (
	errForbidden = fsError{agentwire.FSErrorForbidden}
	errInvalid   = fsError{agentwire.FSErrorInvalid}
	errTooLarge  = fsError{agentwire.FSErrorTooLarge}
)

func failure(id string, err error) agentwire.FSReply {
	var known fsError
	code := agentwire.FSErrorFailed
	switch {
	case errors.As(err, &known):
		code = known.code
	case errors.Is(err, fs.ErrNotExist):
		code = agentwire.FSErrorNotFound
	case errors.Is(err, fs.ErrPermission), escapes(err):
		code = agentwire.FSErrorForbidden
	case errors.Is(err, syscall.ENOTDIR), errors.Is(err, syscall.EISDIR):
		code = agentwire.FSErrorInvalid
	}
	return agentwire.FSReply{ID: id, Error: code}
}

// escapes reports whether an os.Root refused a path that leaves it. The
// error has no exported value.
func escapes(err error) bool {
	var pe *fs.PathError
	return errors.As(err, &pe) && strings.Contains(pe.Err.Error(), "escapes from parent")
}

// localName returns the path of a request in the form that the root takes.
func localName(p string) (string, error) {
	if strings.ContainsRune(p, 0) {
		return "", errInvalid
	}
	if p == "" {
		return ".", nil
	}
	if path.IsAbs(p) || !filepath.IsLocal(filepath.FromSlash(p)) {
		return "", errForbidden
	}
	return path.Clean(p), nil
}

// open opens a file or a folder and never waits for a named pipe.
func (s *Stream) open(name string) (*os.File, os.FileInfo, error) {
	f, err := s.root.OpenFile(name, os.O_RDONLY|syscall.O_NONBLOCK, 0)
	if err != nil {
		return nil, nil, err
	}
	info, err := f.Stat()
	if err != nil {
		_ = f.Close()
		return nil, nil, err
	}
	return f, info, nil
}

// names returns the sorted entry names of a folder, without the temporary
// files of a write.
func (s *Stream) names(dir string) ([]string, error) {
	f, info, err := s.open(dir)
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }()
	if !info.IsDir() {
		return nil, errInvalid
	}
	names, err := f.Readdirnames(-1)
	if err != nil {
		return nil, err
	}
	names = slices.DeleteFunc(names, func(n string) bool { return strings.HasPrefix(n, tempPrefix) || !utf8.ValidString(n) })
	slices.Sort(names)
	return names, nil
}

func (s *Stream) list(dir, cursor string) (agentwire.FSReply, error) {
	names, err := s.names(dir)
	if err != nil {
		return agentwire.FSReply{}, err
	}
	reply := agentwire.FSReply{Entries: []agentwire.FSEntry{}}
	used := 0
	for _, name := range names {
		if name <= cursor && cursor != "" || name == ".git" {
			continue
		}
		info, err := s.root.Lstat(path.Join(dir, name))
		if err != nil {
			continue
		}
		entry := agentwire.FSEntry{Name: name, Kind: kindOf(info.Mode()), Size: info.Size()}
		if entry.Kind != agentwire.FSKindFile {
			entry.Size = 0
		}
		size := encodedSize(entry)
		if used+size > agentwire.MaxStreamDataBytes-replyMargin {
			reply.Cursor = reply.Entries[len(reply.Entries)-1].Name
			break
		}
		used += size
		reply.Entries = append(reply.Entries, entry)
	}
	return reply, nil
}

func kindOf(m fs.FileMode) string {
	switch {
	case m.IsRegular():
		return agentwire.FSKindFile
	case m.IsDir():
		return agentwire.FSKindDir
	case m&fs.ModeSymlink != 0:
		return agentwire.FSKindSymlink
	}
	return agentwire.FSKindOther
}

// encodedSize is the size of v in a JSON list.
func encodedSize(v any) int {
	raw, err := json.Marshal(v)
	if err != nil {
		return agentwire.MaxStreamDataBytes
	}
	return len(raw) + 1
}

// content is a file as it was read once.
type content struct {
	name string
	info os.FileInfo
	data []byte
	sha  string
}

// load reads a whole regular file of at most agentwire.MaxFSReadBytes.
func (s *Stream) load(name string) (*content, error) {
	f, info, err := s.open(name)
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }()
	if !info.Mode().IsRegular() {
		return nil, errInvalid
	}
	data, err := io.ReadAll(io.LimitReader(f, agentwire.MaxFSReadBytes+1))
	if err != nil {
		return nil, err
	}
	if len(data) > agentwire.MaxFSReadBytes {
		return nil, errTooLarge
	}
	return &content{name: name, info: info, data: data, sha: hashOf(data)}, nil
}

// read returns one part of a file. A read from the start loads the file, and
// the parts after it come from the same content, so a file that changes
// meanwhile never gives a mix of two versions.
func (s *Stream) read(name string, offset int64) (agentwire.FSReply, error) {
	if offset == 0 || s.last == nil || s.last.name != name {
		c, err := s.load(name)
		if err != nil {
			return agentwire.FSReply{}, err
		}
		s.last = c
		s.watched.add(name, c.info)
	}
	c := s.last
	size := int64(len(c.data))
	if offset > size {
		return agentwire.FSReply{}, errInvalid
	}
	end := min(offset+agentwire.MaxFSDataBytes, size)
	eof := end == size
	reply := agentwire.FSReply{Data: c.data[offset:end], SHA: c.sha, Offset: offset, Size: size, EOF: eof}
	if eof {
		s.last = nil
	}
	return reply, nil
}
