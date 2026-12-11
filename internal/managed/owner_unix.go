//go:build !windows

package managed

import (
	"fmt"
	"io/fs"
	"syscall"
)

// checkOwner returns an error that wraps ErrUnsafe when root does not own path, or when a group or other users can
// write it.
func checkOwner(path string, info fs.FileInfo) error {
	st, ok := info.Sys().(*syscall.Stat_t)
	if !ok {
		return fmt.Errorf("%w: the owner of %s cannot be read", ErrUnsafe, path)
	}
	if st.Uid != 0 {
		return fmt.Errorf("%w: it is owned by user id %d, not root", ErrUnsafe, st.Uid)
	}
	if info.Mode().Perm()&0o022 != 0 {
		return fmt.Errorf("%w: its group or other users can write it (mode %04o)", ErrUnsafe, info.Mode().Perm())
	}
	return nil
}
