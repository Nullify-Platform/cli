package daemon

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"strings"
	"sync"
	"time"
)

const agentMaxStderr = 16 << 10

// agentRun is the process of a driver that speaks with its agent on stdin and
// stdout.
type agentRun struct {
	proc   *agentProcess
	stderr capped
	// read is closed when all of stderr was read.
	read chan struct{}

	waited sync.Once
	err    error

	mu      sync.Mutex
	stopped bool
	exited  bool
}

// startAgentRun starts the program of an agent and collects its errors.
func startAgentRun(self []string, spec processSpec) (*agentRun, error) {
	proc, err := startAgentProcess(self, spec)
	if err != nil {
		return nil, fmt.Errorf("start %s: %w; check its installation", spec.argv[0], err)
	}
	run := &agentRun{proc: proc, stderr: capped{buf: &bytes.Buffer{}, max: agentMaxStderr}, read: make(chan struct{})}
	go func() {
		defer close(run.read)
		_, _ = io.Copy(&run.stderr, proc.stderr)
	}()
	return run, nil
}

// PID is the pid of the agent while it runs, and 0 once Wait collected its
// exit, because the system can then give the pid to another process.
func (a *agentRun) PID() int {
	if a == nil {
		return 0
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.exited {
		return 0
	}
	return a.proc.pid
}

// Wait returns when the agent ended, with an error unless Stop ended it.
func (a *agentRun) Wait() error {
	a.waited.Do(func() {
		_, err := a.proc.Wait()
		<-a.read
		a.mu.Lock()
		stopped := a.stopped
		a.exited = true
		a.mu.Unlock()
		if err != nil && !stopped {
			a.err = errors.Join(err, a.said())
		}
	})
	return a.err
}

// said returns what the agent wrote to stderr, or nil.
func (a *agentRun) said() error {
	a.stderr.mu.Lock()
	defer a.stderr.mu.Unlock()
	if text := strings.TrimSpace(a.stderr.buf.String()); text != "" {
		return errors.New(text)
	}
	return nil
}

// Stop ends the agent. Without force the agent first gets the end of its input
// and closed can report that it ended.
func (a *agentRun) Stop(force bool, closed <-chan struct{}) error {
	if a == nil {
		return nil
	}
	a.mu.Lock()
	a.stopped = true
	exited := a.exited
	a.mu.Unlock()
	if exited {
		return nil
	}
	_ = a.proc.stdin.Close()
	if !force {
		select {
		case <-closed:
		case <-time.After(200 * time.Millisecond):
			_ = terminateProcessGroup(a.proc.pid, false, defaultStopGrace)
		}
	}
	a.proc.Kill()
	return nil
}
