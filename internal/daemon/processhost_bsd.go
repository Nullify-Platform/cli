//go:build !linux && !windows

package daemon

// adoptOrphans does nothing: this system has no subreaper, so a command
// that detaches leaves the process tree of the session.
func adoptOrphans() {}
