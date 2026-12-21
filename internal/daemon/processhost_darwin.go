package daemon

import (
	"sync"
	"syscall"
	"time"

	"golang.org/x/sys/unix"
)

// adoptOrphans does nothing: macOS has no subreaper, so a process that
// starts its own session and loses its parent moves under launchd. The tree
// tracker finds it.
func adoptOrphans() {}

const (
	// trackInterval is the longest time between two looks at the process
	// tree. A fork of a tracked process makes the tracker look at once.
	trackInterval = 50 * time.Millisecond
	// procZombie is the state of a process that ended and that its parent
	// has not collected yet.
	procZombie = 5
)

// treeTracker remembers each command of the host and each process that was
// under one, with its start time, so that the host can stop a process that
// left its tree. It looks at the tree when a tracked process forks and at
// least every trackInterval. A process that starts its own session and
// loses its parent before the tracker looks is not found. The processes
// that the host starts for itself, such as ps, are not tracked.
type treeTracker struct {
	mu   sync.Mutex
	kq   int
	seen map[int32]unix.Timeval
}

func newTreeTracker() *treeTracker {
	kq, err := unix.Kqueue()
	if err != nil {
		kq = -1
	}
	return &treeTracker{kq: kq, seen: map[int32]unix.Timeval{}}
}

// track adds the command pid to the tracked processes.
func (t *treeTracker) track(pid int) {
	p, err := unix.SysctlKinfoProc("kern.proc.pid", pid)
	if err != nil || p.Proc.P_pid != int32(pid) {
		return
	}
	t.mu.Lock()
	t.seen[int32(pid)] = p.Proc.P_starttime
	t.mu.Unlock()
	t.watch(int32(pid))
}

// run looks at the process tree until stop closes.
func (t *treeTracker) run(stop <-chan struct{}) {
	events := make([]unix.Kevent_t, 16)
	wait := unix.NsecToTimespec(trackInterval.Nanoseconds())
	for {
		select {
		case <-stop:
			return
		default:
		}
		t.look()
		if t.kq < 0 {
			time.Sleep(trackInterval)
			continue
		}
		_, _ = unix.Kevent(t.kq, nil, events, &wait)
	}
}

// watch asks the kernel to wake the tracker when pid forks.
func (t *treeTracker) watch(pid int32) {
	if t.kq < 0 {
		return
	}
	change := []unix.Kevent_t{{Ident: uint64(pid), Filter: unix.EVFILT_PROC, Flags: unix.EV_ADD | unix.EV_CLEAR, Fflags: unix.NOTE_FORK}}
	_, _ = unix.Kevent(t.kq, change, nil, nil)
}

// look adds each process under a tracked process that still runs to the
// tracked processes.
func (t *treeTracker) look() {
	procs, err := unix.SysctlKinfoProcSlice("kern.proc.all")
	if err != nil {
		return
	}
	children := map[int32][]int32{}
	started := map[int32]unix.Timeval{}
	for _, p := range procs {
		children[p.Eproc.Ppid] = append(children[p.Eproc.Ppid], p.Proc.P_pid)
		started[p.Proc.P_pid] = p.Proc.P_starttime
	}

	t.mu.Lock()
	defer t.mu.Unlock()
	var queue []int32
	for pid, start := range t.seen {
		if started[pid] == start {
			queue = append(queue, pid)
		}
	}
	for i := 0; i < len(queue); i++ {
		for _, child := range children[queue[i]] {
			if _, ok := t.seen[child]; ok {
				continue
			}
			t.seen[child] = started[child]
			t.watch(child)
			queue = append(queue, child)
		}
	}
}

// kill stops each tracked process that still runs, and reports whether it
// found one.
func (t *treeTracker) kill() bool {
	t.look()
	t.mu.Lock()
	defer t.mu.Unlock()
	found := false
	for pid, start := range t.seen {
		p, err := unix.SysctlKinfoProc("kern.proc.pid", int(pid))
		if err != nil || p.Proc.P_pid != pid || p.Proc.P_starttime != start || p.Proc.P_stat == procZombie {
			delete(t.seen, pid)
			continue
		}
		_ = syscall.Kill(int(pid), syscall.SIGKILL)
		found = true
	}
	return found
}
