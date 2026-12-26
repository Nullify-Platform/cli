//go:build !windows

package release

import (
	"errors"
	"os"
	"syscall"

	"golang.org/x/sys/unix"
)

// lockFile takes the exclusive lock of file, or fails at once when another process has it. The lock ends when
// the file closes.
func lockFile(file *os.File) error {
	err := unix.Flock(int(file.Fd()), unix.LOCK_EX|unix.LOCK_NB)
	if errors.Is(err, unix.EWOULDBLOCK) {
		return ErrDownloadInUse
	}
	return err
}

// openNoFollow makes an open fail when the last element of the name is a symbolic link.
const openNoFollow = unix.O_NOFOLLOW

// ownFile reports whether this user or the owner of dir owns the file, and it has no other name. A network or
// removable drive can give every file the owner of its mount.
func ownFile(dir string, info os.FileInfo) bool {
	stat, ok := info.Sys().(*syscall.Stat_t)
	if !ok || stat.Nlink != 1 {
		return false
	}
	if int(stat.Uid) == os.Geteuid() {
		return true
	}
	parent, err := os.Stat(dir)
	if err != nil {
		return false
	}
	owner, ok := parent.Sys().(*syscall.Stat_t)
	return ok && owner.Uid == stat.Uid
}

// FreeBytes returns the space that this user can write in the file system of dir.
func FreeBytes(dir string) (uint64, error) {
	var stat unix.Statfs_t
	if err := unix.Statfs(dir, &stat); err != nil {
		return 0, err
	}
	return uint64(stat.Bavail) * uint64(stat.Bsize), nil //nolint:unconvert // the field types differ between Linux and macOS
}

// IsDiskFull reports whether err is a write to a full disk.
func IsDiskFull(err error) bool { return errors.Is(err, unix.ENOSPC) }
