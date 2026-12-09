//go:build unix

package lib

import (
	"os"
	"syscall"
)

// openNoWait opens a file to read with O_NONBLOCK, so that opening a named pipe does not wait for a writer, and with
// O_NOFOLLOW when follow is false, so that a symbolic link is refused.
func openNoWait(path string, follow bool) (*os.File, error) {
	flags := os.O_RDONLY | syscall.O_NONBLOCK
	if !follow {
		flags |= syscall.O_NOFOLLOW
	}
	return os.OpenFile(path, flags, 0)
}
