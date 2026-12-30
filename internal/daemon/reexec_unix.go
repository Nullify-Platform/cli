//go:build !windows

package daemon

import (
	"os"
	"syscall"
)

// Reexec starts exe in the place of this process, with the same arguments and
// pid, so a service manager sees no end of the daemon.
func Reexec(exe string) error { return syscall.Exec(exe, os.Args, os.Environ()) }
