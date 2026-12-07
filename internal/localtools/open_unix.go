//go:build !windows

package localtools

import "syscall"

const (
	// openNoWait makes an open of a pipe or device return at once. A regular file is read the same with it.
	openNoWait = syscall.O_NONBLOCK
	// openNoLink makes an open refuse a symbolic link as the last part of the path.
	openNoLink = syscall.O_NOFOLLOW
)
