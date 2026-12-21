package daemon

import (
	"errors"
	"fmt"
	"os"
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
	// trackInterval is the time between two looks at the process tree
	// after the tree changed. A fork of a tracked process makes the tracker
	// look at once.
	trackInterval = 50 * time.Millisecond
	// trackMaxInterval is the longest time between two looks while a
	// tracked process runs and the tree does not change.
	trackMaxInterval = time.Second
	// procZombie is the state of a process that ended and that its parent
	// has not collected yet.
	procZombie = 5
)

// treeTracker remembers each command of the host and each process that was
// under one, with its start time, so that the host can stop a process that
// left its tree. While a tracked process runs, it looks at the tree when a
// tracked process forks, and else at an interval that grows from
// trackInterval to trackMaxInterval while the tree does not change. While
// none runs, it waits for the next command. A process that starts its own
// session and loses its parent before the tracker looks is not found. The
// processes that the host starts for itself, such as ps, are not tracked.
type treeTracker struct {
	mu     sync.Mutex
	kq     int
	seen   map[int32]unix.Timeval
	signal func(pid int, sig syscall.Signal) error
}

func newTreeTracker() *treeTracker {
	kq, err := unix.Kqueue()
	if err == nil {
		wake := []unix.Kevent_t{{Ident: 0, Filter: unix.EVFILT_USER, Flags: unix.EV_ADD | unix.EV_CLEAR}}
		if _, err = unix.Kevent(kq, wake, nil, nil); err != nil {
			_ = unix.Close(kq)
		}
	}
	if err != nil {
		kq = -1
	}
	return &treeTracker{kq: kq, seen: map[int32]unix.Timeval{}, signal: syscall.Kill}
}

// track adds the command pid to the tracked processes.
func (t *treeTracker) track(pid int) {
	if pid <= 1 || pid == os.Getpid() {
		return
	}
	p, err := unix.SysctlKinfoProc("kern.proc.pid", pid)
	if err != nil || p.Proc.P_pid != int32(pid) {
		return
	}
	t.mu.Lock()
	t.seen[int32(pid)] = p.Proc.P_starttime
	t.mu.Unlock()
	t.watch(int32(pid))
	t.wake()
}

// run looks at the process tree until stop closes.
func (t *treeTracker) run(stop <-chan struct{}) {
	go func() {
		<-stop
		t.wake()
	}()
	events := make([]unix.Kevent_t, 16)
	interval := trackInterval
	for {
		select {
		case <-stop:
			return
		default:
		}
		changed, live := t.look()
		interval = min(2*interval, trackMaxInterval)
		if changed {
			interval = trackInterval
		}
		t.wait(events, live, interval)
	}
}

// wait blocks until a tracked process forks or exits, track or stop wakes
// the tracker, or, while live, interval passes.
func (t *treeTracker) wait(events []unix.Kevent_t, live bool, interval time.Duration) {
	if t.kq < 0 {
		time.Sleep(interval)
		return
	}
	var timeout *unix.Timespec
	if live {
		ts := unix.NsecToTimespec(interval.Nanoseconds())
		timeout = &ts
	}
	_, _ = unix.Kevent(t.kq, nil, events, timeout)
}

// wake makes run look at the tree at once.
func (t *treeTracker) wake() {
	if t.kq < 0 {
		return
	}
	trigger := []unix.Kevent_t{{Ident: 0, Filter: unix.EVFILT_USER, Fflags: unix.NOTE_TRIGGER}}
	_, _ = unix.Kevent(t.kq, trigger, nil, nil)
}

// watch asks the kernel to wake the tracker when pid forks or exits.
func (t *treeTracker) watch(pid int32) {
	if t.kq < 0 {
		return
	}
	change := []unix.Kevent_t{{Ident: uint64(pid), Filter: unix.EVFILT_PROC, Flags: unix.EV_ADD | unix.EV_CLEAR, Fflags: unix.NOTE_FORK | unix.NOTE_EXIT}}
	_, _ = unix.Kevent(t.kq, change, nil, nil)
}

// look forgets each tracked process that ended, also one whose pid a new
// process uses now, and adds each process under a tracked process that
// still runs. It reports whether the tracked processes changed and whether
// one still runs. It does not read the process table while none is
// tracked.
func (t *treeTracker) look() (changed, live bool) {
	t.mu.Lock()
	tracked := len(t.seen)
	t.mu.Unlock()
	if tracked == 0 {
		return false, false
	}
	procs, err := unix.SysctlKinfoProcSlice("kern.proc.all")
	if err != nil {
		return false, true
	}
	children := map[int32][]int32{}
	started := map[int32]unix.Timeval{}
	for _, p := range procs {
		if p.Proc.P_stat == procZombie {
			continue
		}
		children[p.Eproc.Ppid] = append(children[p.Eproc.Ppid], p.Proc.P_pid)
		started[p.Proc.P_pid] = p.Proc.P_starttime
	}

	t.mu.Lock()
	defer t.mu.Unlock()
	self := int32(os.Getpid())
	var queue []int32
	for pid, start := range t.seen {
		if pid <= 1 || pid == self {
			delete(t.seen, pid)
			changed = true
			continue
		}
		if now, ok := started[pid]; !ok || now != start {
			delete(t.seen, pid)
			changed = true
			continue
		}
		queue = append(queue, pid)
	}
	for i := 0; i < len(queue); i++ {
		for _, child := range children[queue[i]] {
			if child <= 1 || child == self {
				continue
			}
			if start, ok := t.seen[child]; ok && start == started[child] {
				continue
			}
			t.seen[child] = started[child]
			t.watch(child)
			queue = append(queue, child)
			changed = true
		}
	}
	return changed, len(t.seen) > 0
}

// kill stops each tracked process that still runs. It returns the number
// of processes that it signalled and an error for each process that it may
// not stop, which it then forgets, so that each is reported once.
func (t *treeTracker) kill() (int, []error) {
	t.look()
	t.mu.Lock()
	defer t.mu.Unlock()
	self := int32(os.Getpid())
	sig := t.signal
	if sig == nil {
		sig = syscall.Kill
	}
	killed := 0
	var failed []error
	for pid, start := range t.seen {
		if pid <= 1 || pid == self {
			delete(t.seen, pid)
			continue
		}
		p, err := unix.SysctlKinfoProc("kern.proc.pid", int(pid))
		if err != nil || p.Proc.P_pid != pid || p.Proc.P_starttime != start || p.Proc.P_stat == procZombie {
			delete(t.seen, pid)
			continue
		}
		switch err := sig(int(pid), syscall.SIGKILL); {
		case err == nil:
			killed++
		case errors.Is(err, syscall.ESRCH):
			delete(t.seen, pid)
		default:
			delete(t.seen, pid)
			failed = append(failed, fmt.Errorf("stop process %d: %w", pid, err))
		}
	}
	return killed, failed
}
