package daemon

import "golang.org/x/sys/unix"

// adoptOrphans makes this process the parent of the orphans of its
// descendants, so a command that detaches stays in the process tree of the
// session.
func adoptOrphans() {
	_ = unix.Prctl(unix.PR_SET_CHILD_SUBREAPER, 1, 0, 0, 0)
}
