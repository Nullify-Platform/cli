package daemon

import (
	"fmt"
	"os"

	"golang.org/x/sys/unix"
)

// processStart names the start of the process pid. A process that ended has
// none, also when its parent has not collected it yet.
func processStart(pid int) (string, error) {
	p, err := unix.SysctlKinfoProc("kern.proc.pid", pid)
	if err != nil {
		return "", err
	}
	if p.Proc.P_pid != int32(pid) || p.Proc.P_stat == procZombie {
		return "", os.ErrProcessDone
	}
	return fmt.Sprintf("%d.%06d", p.Proc.P_starttime.Sec, p.Proc.P_starttime.Usec), nil
}
