package permissions

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
)

// isPathSeparator reports whether r separates the parts of a path.
func isPathSeparator(r rune) bool {
	return r == '/' || r == filepath.Separator
}

// ResolvePath returns the absolute path p with symbolic links resolved. It reads p as the kernel does: a ".." after
// a symbolic link goes to the parent of the link target, not back to the folder that holds the link. For a path that
// does not exist yet, it resolves the deepest part that exists and adds the rest. A broken or looping link gives
// ErrUnresolvablePath.
func ResolvePath(p string) (string, error) {
	r, err := filepath.EvalSymlinks(p)
	if err == nil {
		return r, nil
	}
	if !errors.Is(err, fs.ErrNotExist) {
		return "", fmt.Errorf("%w: %s: %w", ErrUnresolvablePath, p, err)
	}
	parent, last, ok := splitLastElem(p)
	if !ok {
		return "", fmt.Errorf("%w: %s: %w", ErrUnresolvablePath, p, err)
	}
	if _, lerr := os.Lstat(joinUncleaned(parent, last)); lerr == nil {
		return "", fmt.Errorf("%w: %s is a broken symbolic link", ErrUnresolvablePath, p)
	}
	rp, err := ResolvePath(parent)
	if err != nil {
		return "", err
	}
	return filepath.Join(rp, last), nil
}

// splitLastElem splits p into the text before its last element and that element, with no cleaning, so that a ".."
// in the text before stays where the kernel reads it. The parent has no separator at the end, because a path that
// ends with a separator makes Lstat follow a link. ok is false for a path with no parent, such as "/".
func splitLastElem(p string) (parent, last string, ok bool) {
	vol := filepath.VolumeName(p)
	rest := strings.TrimRightFunc(p[len(vol):], isPathSeparator)
	i := strings.LastIndexFunc(rest, isPathSeparator)
	switch {
	case rest == "":
		return "", "", false
	case i < 0 && vol == "":
		return ".", rest, true
	case i < 0:
		return "", "", false
	}
	parent = strings.TrimRightFunc(rest[:i+1], isPathSeparator)
	if parent == "" {
		parent = rest[:i+1]
	}
	return vol + parent, rest[i+1:], true
}

// joinUncleaned joins dir and a relative path v with no cleaning, so that ResolvePath reads every ".." of v after
// the links before it.
func joinUncleaned(dir, v string) string {
	if strings.HasSuffix(dir, "/") || strings.HasSuffix(dir, string(filepath.Separator)) {
		return dir + v
	}
	return dir + string(filepath.Separator) + v
}
