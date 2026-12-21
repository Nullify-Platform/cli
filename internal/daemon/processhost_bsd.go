//go:build !linux && !windows && !darwin

package daemon

// adoptOrphans does nothing: this system has no subreaper, so a command
// that detaches leaves the process tree of the session.
func adoptOrphans() {}

// treeTracker does nothing on this system.
type treeTracker struct{}

func newTreeTracker() *treeTracker { return &treeTracker{} }

func (*treeTracker) track(int) {}

func (*treeTracker) run(<-chan struct{}) {}

func (*treeTracker) kill() (int, []error) { return 0, nil }
