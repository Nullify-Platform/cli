//go:build !windows

package daemon

import (
	"fmt"
	"os"
	"os/exec"
	"sync"
	"syscall"
)

// launch runs the program under a process host of its own. The host ends with
// the daemon, and ends the whole process tree of the program with it.
func (p *agentProcess) launch(self []string, files []*os.File) error {
	path, err := exec.LookPath(p.spec.argv[0])
	if err != nil {
		return err
	}
	host := newProcessHost(self)
	sock, err := host.ensure()
	if err != nil {
		host.Stop()
		return err
	}

	req := processRequest{Argv: append([]string{path}, p.spec.argv[1:]...), Dir: p.spec.dir, Env: p.spec.env, Terminal: p.terminal != nil}
	conn, exit, pid, err := startInProcessHost(sock, req, int(files[0].Fd()), int(files[1].Fd()), int(files[2].Fd()))
	if err != nil {
		host.Stop()
		return err
	}
	p.pid = pid
	p.stop = sync.OnceFunc(func() {
		_ = conn.Close()
		host.Stop()
	})
	p.wait = func() (int, error) {
		var end processReply
		err := exit.Decode(&end)
		p.stop()
		host.Wait()
		switch {
		case err != nil || !end.Ended:
			return 1, fmt.Errorf("%w: its process host stopped", errAgentExit)
		case end.Signal != 0:
			return -1, fmt.Errorf("%w: %s", errAgentExit, syscall.Signal(end.Signal))
		case end.Exit != 0:
			return end.Exit, fmt.Errorf("%w: exit status %d", errAgentExit, end.Exit)
		}
		return 0, nil
	}
	return nil
}
