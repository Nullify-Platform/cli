package selfhostedtools

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
)

// pathAbsent is the digest of a path that does not exist.
const pathAbsent = "absent"

// pathDigests returns the content digest of each local path argument of
// args, by parameter name.
func pathDigests(a Action, args Args) (map[string]string, error) {
	digests := map[string]string{}
	for _, p := range a.AllParams() {
		if p.Path != LocalPath {
			continue
		}
		value, ok := args[p.Name].(string)
		if !ok {
			continue
		}
		digest, err := pathDigest(value)
		if err != nil {
			return nil, fmt.Errorf("%w: %q: %w", ErrInvalidArgs, p.Name, err)
		}
		digests[p.Name] = digest
	}
	return digests, nil
}

// pathDigest returns a SHA-256 of the content of a file, or of every entry
// of a folder: the relative path, the type and the content of each file and
// the target of each link. It does not follow links. A path that does not
// exist gives pathAbsent.
func pathDigest(path string) (string, error) {
	info, err := os.Lstat(path)
	if errors.Is(err, fs.ErrNotExist) {
		return pathAbsent, nil
	}
	if err != nil {
		return "", err
	}

	h := sha256.New()
	if !info.IsDir() {
		if err := writeEntry(h, path, ".", info.Mode()); err != nil {
			return "", err
		}
		return hex.EncodeToString(h.Sum(nil)), nil
	}
	err = filepath.WalkDir(path, func(p string, entry fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		rel, err := filepath.Rel(path, p)
		if err != nil {
			return err
		}
		return writeEntry(h, p, filepath.ToSlash(rel), entry.Type())
	})
	if err != nil {
		return "", err
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

// writeEntry writes the name, the type and the content of one entry to h.
func writeEntry(h io.Writer, path, name string, mode fs.FileMode) error {
	_, _ = fmt.Fprintf(h, "%q %s\n", name, mode.Type())
	switch {
	case mode.Type() == fs.ModeSymlink:
		target, err := os.Readlink(path)
		if err != nil {
			return err
		}
		_, _ = fmt.Fprintf(h, "%q\n", target)
	case mode.IsRegular():
		f, err := os.Open(path)
		if err != nil {
			return err
		}
		defer f.Close()
		sum := sha256.New()
		if _, err := io.Copy(sum, f); err != nil {
			return fmt.Errorf("read %s: %w", path, err)
		}
		_, _ = fmt.Fprintf(h, "%x\n", sum.Sum(nil))
	}
	return nil
}
