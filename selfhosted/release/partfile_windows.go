package release

import (
	"os"

	"golang.org/x/sys/windows"
)

// lockFile takes the exclusive lock of file, or fails at once when another process has it. The lock ends when
// the file closes. It covers one byte far after the data, so it does not stop reads of the file.
func lockFile(file *os.File) error {
	return windows.LockFileEx(windows.Handle(file.Fd()), windows.LOCKFILE_EXCLUSIVE_LOCK|windows.LOCKFILE_FAIL_IMMEDIATELY, 0, 1, 0,
		&windows.Overlapped{OffsetHigh: 0x7fffffff})
}

// freeBytes returns the space that this user can write in the volume of dir.
func freeBytes(dir string) (uint64, error) {
	name, err := windows.UTF16PtrFromString(dir)
	if err != nil {
		return 0, err
	}
	var free uint64
	err = windows.GetDiskFreeSpaceEx(name, &free, nil, nil)
	return free, err
}
