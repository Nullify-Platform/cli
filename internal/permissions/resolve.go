package permissions

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
)

// ResolvePath returns the absolute path p with symbolic links resolved. For a path that does not exist yet, it
// resolves the deepest folder that exists and adds the rest. A broken or looping link gives ErrUnresolvablePath.
func ResolvePath(p string) (string, error) {
	p = filepath.Clean(p)
	r, err := filepath.EvalSymlinks(p)
	if err == nil {
		return r, nil
	}
	if !errors.Is(err, fs.ErrNotExist) {
		return "", fmt.Errorf("%w: %s: %w", ErrUnresolvablePath, p, err)
	}
	if _, lerr := os.Lstat(p); lerr == nil {
		return "", fmt.Errorf("%w: %s is a broken symbolic link", ErrUnresolvablePath, p)
	}
	parent := filepath.Dir(p)
	if parent == p {
		return "", fmt.Errorf("%w: %s: %w", ErrUnresolvablePath, p, err)
	}
	rp, err := ResolvePath(parent)
	if err != nil {
		return "", err
	}
	return filepath.Join(rp, filepath.Base(p)), nil
}
