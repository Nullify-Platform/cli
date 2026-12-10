// Package checkpoint saves the content of each file before the agent writes or edits it, so the user can rewind
// the agent's changes. Checkpoints live under ~/.nullify/checkpoints/<session>/.
package checkpoint

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"sync"
	"time"
)

const (
	// maxFileBytes is the largest prior content that a checkpoint saves.
	maxFileBytes = 10 << 20
	// maxSessionBytes bounds the saved content of one session. The oldest checkpoints are dropped first.
	maxSessionBytes = 200 << 20
	// maxCheckpoints bounds the checkpoints of one session.
	maxCheckpoints = 500
	// sessionAge is how long the checkpoints of an old session are kept.
	sessionAge = 14 * 24 * time.Hour
)

var (
	// ErrUnknownCheckpoint is returned for a checkpoint ID that the store does not hold.
	ErrUnknownCheckpoint = errors.New("unknown checkpoint")
	// ErrChangedOnDisk is returned by Restore when a file changed after the agent wrote it. The error is a
	// *ConflictError that names the files.
	ErrChangedOnDisk = errors.New("files changed after the agent wrote them")
	// ErrNotSaved is returned when a checkpoint has no saved content for a file, because the file was too large.
	ErrNotSaved = errors.New("the content before the change was not saved")
	// ErrInvalidSession is returned for a session name that is not safe as a folder name.
	ErrInvalidSession = errors.New("invalid session name")
	// ErrLinkedFolder is returned by Restore, also with force, when a folder of a file became a symbolic link after
	// the checkpoint, so a restore would write or remove a file in another place.
	ErrLinkedFolder = errors.New("a folder of the file became a symbolic link after the checkpoint")
)

// ConflictError names the files that changed on disk after the agent wrote them.
type ConflictError struct {
	Paths []string
}

func (e *ConflictError) Error() string {
	return fmt.Sprintf("%s: %v; restore with force to replace them", ErrChangedOnDisk, e.Paths)
}

func (e *ConflictError) Unwrap() error { return ErrChangedOnDisk }

// Checkpoint is the state before one agent change.
type Checkpoint struct {
	ID    string
	Time  time.Time
	Label string
	Paths []string
}

// entry is one saved file.
type entry struct {
	checkpoint Checkpoint
	path       string
	existed    bool
	saved      bool // the prior content is in blob
	blob       string
	size       int64
	mode       fs.FileMode
	// links are the folders of path that were symbolic links at the checkpoint, with their targets.
	links map[string]string
	// after is the hash of the content that the agent wrote. written is false until the write is done.
	after   [32]byte
	written bool
}

// Store holds the checkpoints of one session. It is safe for concurrent use.
type Store struct {
	dir string

	mu      sync.Mutex
	entries []*entry
	next    int
	bytes   int64
}

var sessionName = regexp.MustCompile(`^[A-Za-z0-9._-]{1,128}$`)

// Open returns the store of session under home/.nullify/checkpoints. It removes the checkpoints of sessions that
// are older than 14 days.
func Open(home, session string) (*Store, error) {
	if !sessionName.MatchString(session) || session == "." || session == ".." {
		return nil, fmt.Errorf("%w %q", ErrInvalidSession, session)
	}
	root := filepath.Join(home, ".nullify", "checkpoints")
	if err := os.MkdirAll(root, 0o700); err != nil {
		return nil, fmt.Errorf("create %s: %w", root, err)
	}
	if err := pruneSessions(root, session); err != nil {
		return nil, err
	}
	dir := filepath.Join(root, session)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, fmt.Errorf("create %s: %w", dir, err)
	}
	if err := os.Chmod(dir, 0o700); err != nil {
		return nil, err
	}
	return &Store{dir: dir}, nil
}

func pruneSessions(root, keep string) error {
	list, err := os.ReadDir(root)
	if err != nil {
		return fmt.Errorf("read %s: %w", root, err)
	}
	for _, d := range list {
		info, err := d.Info()
		if err != nil || !d.IsDir() || d.Name() == keep || time.Since(info.ModTime()) < sessionAge {
			continue
		}
		if err := os.RemoveAll(filepath.Join(root, d.Name())); err != nil {
			return fmt.Errorf("remove old checkpoints %s: %w", d.Name(), err)
		}
	}
	return nil
}

// Save records the content of path before the agent changes it, and returns the checkpoint ID. A file that does not
// exist is recorded as such, so a restore removes it. Call Written after the change.
func (s *Store) Save(path, label string) (string, error) {
	path = filepath.Clean(path)
	s.mu.Lock()
	defer s.mu.Unlock()

	s.next++
	id := strconv.Itoa(s.next)
	e := &entry{checkpoint: Checkpoint{ID: id, Time: time.Now(), Label: label, Paths: []string{path}}, path: path}
	links, err := folderLinks(path)
	if err != nil {
		return "", fmt.Errorf("save a checkpoint of %s: %w", path, err)
	}
	e.links = links
	info, err := os.Stat(path)
	switch {
	case errors.Is(err, fs.ErrNotExist):
	case err != nil:
		return "", fmt.Errorf("save a checkpoint of %s: %w", path, err)
	case !info.Mode().IsRegular():
		return "", fmt.Errorf("save a checkpoint of %s: not a regular file", path)
	default:
		e.existed, e.mode, e.size = true, info.Mode().Perm(), info.Size()
		if info.Size() <= maxFileBytes {
			data, err := os.ReadFile(path)
			if err != nil {
				return "", fmt.Errorf("save a checkpoint of %s: %w", path, err)
			}
			e.blob = filepath.Join(s.dir, id+".blob")
			if err := os.WriteFile(e.blob, data, 0o600); err != nil {
				return "", fmt.Errorf("save a checkpoint of %s: %w", path, err)
			}
			e.saved, e.size = true, int64(len(data))
			s.bytes += e.size
		}
	}
	s.entries = append(s.entries, e)
	s.prune()
	return id, nil
}

// Written records the content that the agent wrote for the checkpoint id, so that Restore can tell whether the file
// changed after the agent's write.
func (s *Store) Written(id string, data []byte) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if e := s.find(id); e != nil {
		e.after, e.written = sha256.Sum256(data), true
	}
}

// Discard removes checkpoint id, after the write that it was for did not happen.
func (s *Store) Discard(id string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for i, e := range s.entries {
		if e.checkpoint.ID == id {
			s.remove(e)
			s.entries = append(s.entries[:i], s.entries[i+1:]...)
			return
		}
	}
}

// prune drops the oldest checkpoints while the session is over its limits. The caller holds s.mu.
func (s *Store) prune() {
	for len(s.entries) > 1 && (len(s.entries) > maxCheckpoints || s.bytes > maxSessionBytes) {
		s.remove(s.entries[0])
		s.entries = s.entries[1:]
	}
}

func (s *Store) remove(e *entry) {
	if e.saved {
		_ = os.Remove(e.blob)
		s.bytes -= e.size
	}
}

func (s *Store) find(id string) *entry {
	for _, e := range s.entries {
		if e.checkpoint.ID == id {
			return e
		}
	}
	return nil
}

// List returns the checkpoints, newest first.
func (s *Store) List() []Checkpoint {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]Checkpoint, 0, len(s.entries))
	for i := len(s.entries) - 1; i >= 0; i-- {
		if s.entries[i].written {
			out = append(out, s.entries[i].checkpoint)
		}
	}
	return out
}

// Changed returns the files that the agent changed in this session, sorted.
func (s *Store) Changed() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	seen := map[string]bool{}
	var out []string
	for _, e := range s.entries {
		if e.written && !seen[e.path] {
			seen[e.path] = true
			out = append(out, e.path)
		}
	}
	sort.Strings(out)
	return out
}

// Restore puts every file that the agent changed at and after checkpoint id back to its content before that
// checkpoint, and removes those checkpoints. It returns the restored paths. When a file changed on disk after the
// agent's last write, Restore changes nothing and returns a *ConflictError, unless force is set.
func (s *Store) Restore(ctx context.Context, id string, force bool) ([]string, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	start := -1
	for i, e := range s.entries {
		if e.checkpoint.ID == id && e.written {
			start = i
			break
		}
	}
	if start < 0 {
		return nil, fmt.Errorf("%w %q", ErrUnknownCheckpoint, id)
	}

	// The first entry of each path holds its state before the checkpoint; the last holds the agent's last write.
	first, last := map[string]*entry{}, map[string]*entry{}
	var paths []string
	for _, e := range s.entries[start:] {
		if !e.written {
			continue
		}
		if _, ok := first[e.path]; !ok {
			first[e.path] = e
			paths = append(paths, e.path)
		}
		last[e.path] = e
	}
	sort.Strings(paths)

	var conflicts []string
	for _, p := range paths {
		if err := checkFolders(first[p]); err != nil {
			return nil, err
		}
		if !first[p].saved && first[p].existed {
			return nil, fmt.Errorf("%w for %s (%d bytes is over the limit of %d bytes)", ErrNotSaved, p, first[p].size, maxFileBytes)
		}
		data, err := os.ReadFile(p)
		if err != nil || sha256.Sum256(data) != last[p].after {
			conflicts = append(conflicts, p)
		}
	}
	if len(conflicts) > 0 && !force {
		return nil, &ConflictError{Paths: conflicts}
	}

	var restored []string
	for _, p := range paths {
		if err := ctx.Err(); err != nil {
			return restored, err
		}
		if err := restoreFile(first[p]); err != nil {
			return restored, fmt.Errorf("restore %s: %w", p, err)
		}
		restored = append(restored, p)
	}
	for _, e := range s.entries[start:] {
		s.remove(e)
	}
	s.entries = s.entries[:start]
	return restored, nil
}

// irregularTarget is the target of an irregular folder whose target os.Readlink cannot read.
const irregularTarget = "(a reparse point with no target)"

// folderLinks returns the folders of path that are symbolic links, Windows junctions or other irregular folders, with
// their targets. A folder that does not exist is not a link.
func folderLinks(path string) (map[string]string, error) {
	out := map[string]string{}
	for dir := filepath.Dir(path); ; dir = filepath.Dir(dir) {
		info, err := os.Lstat(dir)
		switch {
		case errors.Is(err, fs.ErrNotExist):
		case err != nil:
			return nil, err
		case info.Mode()&fs.ModeSymlink != 0:
			target, err := os.Readlink(dir)
			if err != nil {
				return nil, err
			}
			out[dir] = target
		case info.Mode()&fs.ModeIrregular != 0:
			// Since Go 1.23 a Windows junction reports ModeIrregular, not ModeSymlink. Other reparse points, such
			// as a OneDrive folder, are irregular too and have no target that os.Readlink reads; they count as a link
			// with an unknown target, which a restore accepts only when the folder was the same at the checkpoint.
			target, err := os.Readlink(dir)
			if err != nil {
				target = irregularTarget
			}
			out[dir] = target
		}
		if filepath.Dir(dir) == dir {
			return out, nil
		}
	}
}

// checkFolders returns ErrLinkedFolder, with the link, when a folder of the file of e is a symbolic link now that was
// not the same link at the checkpoint.
func checkFolders(e *entry) error {
	links, err := folderLinks(e.path)
	if err != nil {
		return fmt.Errorf("restore %s: %w", e.path, err)
	}
	dirs := make([]string, 0, len(links))
	for dir := range links {
		dirs = append(dirs, dir)
	}
	sort.Strings(dirs)
	for _, dir := range dirs {
		if target, ok := e.links[dir]; !ok || target != links[dir] {
			return fmt.Errorf("%w: restore %s: %s links to %s", ErrLinkedFolder, e.path, dir, links[dir])
		}
	}
	return nil
}

func restoreFile(e *entry) error {
	if !e.existed {
		err := os.Remove(e.path)
		if errors.Is(err, fs.ErrNotExist) {
			return nil
		}
		return err
	}
	data, err := os.ReadFile(e.blob)
	if err != nil {
		return err
	}
	f, err := os.CreateTemp(filepath.Dir(e.path), "."+filepath.Base(e.path)+".nullify-restore-*")
	if err != nil {
		return err
	}
	tmp := f.Name()
	_, err = f.Write(data)
	if err == nil {
		err = f.Chmod(e.mode)
	}
	if closeErr := f.Close(); err == nil {
		err = closeErr
	}
	if err == nil {
		err = os.Rename(tmp, e.path)
	}
	if err != nil {
		_ = os.Remove(tmp)
		return err
	}
	return nil
}
