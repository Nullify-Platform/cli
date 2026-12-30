//go:build windows

package daemon

import (
	"os"
	"os/exec"
)

// Reexec starts exe with the arguments of this process. Windows cannot replace
// a process, so this one must end after it.
func Reexec(exe string) error {
	cmd := exec.Command(exe, os.Args[1:]...)
	cmd.Stdout, cmd.Stderr = os.Stdout, os.Stderr
	configureDetachedDaemon(cmd)
	return cmd.Start()
}
