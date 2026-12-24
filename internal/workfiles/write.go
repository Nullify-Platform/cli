package workfiles

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"slices"
	"strings"

	"github.com/nullify-platform/cli/internal/agentwire"
)

const (
	// maxPartials is how many writes may be under way on a stream. The
	// oldest is dropped for a new one.
	maxPartials     = 4
	maxLinkHops     = 10
	newFileMode     = 0o644
	newFolderMode   = 0o755
	tempRandomBytes = 8
)

// partial is a write whose last part has not arrived.
type partial struct {
	id      string
	from    string
	name    string
	baseSHA string
	data    []byte
}

func hashOf(data []byte) string {
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}

// write takes one part of a write and applies the write on the last one. A
// part out of order leaves the parts before it in place, so the viewer goes on
// from the offset in the reply.
func (s *Stream) write(name string, req request) (agentwire.FSReply, error) {
	if !req.mayWrite {
		return agentwire.FSReply{}, errForbidden
	}
	i := slices.IndexFunc(s.pending, func(p *partial) bool { return p.id == req.ID && p.from == req.to })
	if req.Offset == 0 {
		if i >= 0 {
			s.pending = slices.Delete(s.pending, i, i+1)
		}
		if len(s.pending) == maxPartials {
			s.pending = slices.Delete(s.pending, 0, 1)
		}
		s.pending = append(s.pending, &partial{id: req.ID, from: req.to, name: name, baseSHA: req.BaseSHA})
		i = len(s.pending) - 1
	}
	if i < 0 {
		return agentwire.FSReply{Error: agentwire.FSErrorMissingPart}, nil
	}
	p := s.pending[i]
	drop := func() { s.pending = slices.Delete(s.pending, i, i+1) }

	switch {
	case p.name != name || p.baseSHA != req.BaseSHA:
		drop()
		return agentwire.FSReply{}, errInvalid
	case int64(len(p.data)) != req.Offset:
		return agentwire.FSReply{Error: agentwire.FSErrorMissingPart, Offset: int64(len(p.data))}, nil
	case len(p.data)+len(req.Data) > agentwire.MaxFSWriteBytes:
		drop()
		return agentwire.FSReply{}, errTooLarge
	}
	p.data = append(p.data, req.Data...)
	if !req.Final {
		return agentwire.FSReply{Offset: int64(len(p.data))}, nil
	}

	drop()
	if hashOf(p.data) != req.SHA {
		return agentwire.FSReply{Error: agentwire.FSErrorMismatch}, nil
	}
	return s.replace(p)
}

// replace puts the content of a write in place of the file it was based on,
// as one rename, or refuses it with the hash of the current file.
func (s *Stream) replace(p *partial) (agentwire.FSReply, error) {
	name, err := s.followLinks(p.name)
	if err != nil {
		return agentwire.FSReply{}, err
	}
	old, current, err := s.current(name)
	if err != nil {
		return agentwire.FSReply{}, err
	}
	if current != p.baseSHA {
		return agentwire.FSReply{Error: agentwire.FSErrorConflict, SHA: current}, nil
	}

	dir := path.Dir(name)
	mode := fs.FileMode(newFileMode)
	if old != nil {
		mode = old.Mode().Perm()
	} else if err := s.root.MkdirAll(dir, newFolderMode); err != nil {
		return agentwire.FSReply{}, err
	}
	temp, err := s.writeTemp(dir, p.data, mode)
	if err != nil {
		return agentwire.FSReply{}, err
	}
	defer func() { _ = s.root.Remove(temp) }()

	if p.baseSHA == "" {
		// A link never replaces a file that appeared meanwhile.
		err = s.root.Link(temp, name)
		if errors.Is(err, fs.ErrExist) {
			return s.conflict(name)
		}
	} else {
		if _, again, err := s.current(name); err != nil || again != p.baseSHA {
			return agentwire.FSReply{Error: agentwire.FSErrorConflict, SHA: again}, err
		}
		err = s.root.Rename(temp, name)
	}
	if err != nil {
		return agentwire.FSReply{}, err
	}
	return agentwire.FSReply{SHA: hashOf(p.data), Size: int64(len(p.data))}, nil
}

func (s *Stream) conflict(name string) (agentwire.FSReply, error) {
	_, sha, err := s.current(name)
	return agentwire.FSReply{Error: agentwire.FSErrorConflict, SHA: sha}, err
}

// current returns the file at name and its hash, or no file and an empty
// hash when there is none.
func (s *Stream) current(name string) (os.FileInfo, string, error) {
	c, err := s.load(name)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, "", nil
	}
	if err != nil {
		return nil, "", err
	}
	return c.info, c.sha, nil
}

// followLinks returns the file that name leads to, with each link of its path
// resolved, so a write changes the target of a symbolic link and keeps the
// link.
func (s *Stream) followLinks(name string) (string, error) {
	resolved, rest, links := ".", strings.Split(name, "/"), 0
	for len(rest) > 0 {
		part := rest[0]
		rest = rest[1:]
		next := path.Join(resolved, part)
		if !filepath.IsLocal(filepath.FromSlash(next)) {
			return "", errForbidden
		}
		info, err := s.root.Lstat(next)
		if errors.Is(err, fs.ErrNotExist) {
			return path.Join(append([]string{next}, rest...)...), nil
		}
		if err != nil {
			return "", err
		}
		if info.Mode()&fs.ModeSymlink == 0 {
			resolved = next
			continue
		}

		if links++; links > maxLinkHops {
			return "", errInvalid
		}
		target, err := s.root.Readlink(next)
		if err != nil {
			return "", err
		}
		if filepath.IsAbs(target) {
			return "", errForbidden
		}
		rest = append(strings.Split(filepath.ToSlash(target), "/"), rest...)
	}
	return resolved, nil
}

func (s *Stream) writeTemp(dir string, data []byte, mode fs.FileMode) (string, error) {
	random := make([]byte, tempRandomBytes)
	if _, err := rand.Read(random); err != nil {
		return "", err
	}
	name := path.Join(dir, tempPrefix+hex.EncodeToString(random))
	f, err := s.root.OpenFile(name, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return "", err
	}
	_, err = f.Write(data)
	err = errors.Join(err, f.Chmod(mode), f.Close())
	if err != nil {
		_ = s.root.Remove(name)
		return "", err
	}
	return name, nil
}
