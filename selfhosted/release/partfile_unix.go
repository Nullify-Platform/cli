//go:build !windows

package release

import (
	"os"

	"golang.org/x/sys/unix"
)

// lockFile takes the exclusive lock of file, or fails at once when another process has it. The lock ends when
// the file closes.
func lockFile(file *os.File) error {
	return unix.Flock(int(file.Fd()), unix.LOCK_EX|unix.LOCK_NB)
}

// freeBytes returns the space that this user can write in the file system of dir.
func freeBytes(dir string) (uint64, error) {
	var stat unix.Statfs_t
	if err := unix.Statfs(dir, &stat); err != nil {
		return 0, err
	}
	return uint64(stat.Bavail) * uint64(stat.Bsize), nil //nolint:unconvert // the field types differ between Linux and macOS
}
