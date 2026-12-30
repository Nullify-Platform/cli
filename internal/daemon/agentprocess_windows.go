//go:build windows

package daemon

import (
	"errors"
	"fmt"
	"os"
	"os/exec"
	"sync"
)

// launch runs the program directly, because Windows runs no process host.
func (p *agentProcess) launch(_ []string, files []*os.File) error {
	cmd := exec.Command(p.spec.argv[0], p.spec.argv[1:]...)
	cmd.Dir, cmd.Env = p.spec.dir, p.spec.env
	cmd.Stdin, cmd.Stdout, cmd.Stderr = files[0], files[1], files[2]
	if err := cmd.Start(); err != nil {
		return err
	}

	p.pid = cmd.Process.Pid
	p.stop = sync.OnceFunc(func() { _ = cmd.Process.Kill() })
	p.wait = func() (int, error) {
		err := cmd.Wait()
		var exit *exec.ExitError
		switch {
		case errors.As(err, &exit):
			return exit.ExitCode(), fmt.Errorf("%w: %w", errAgentExit, err)
		case err != nil:
			return 1, fmt.Errorf("%w: %w", errAgentExit, err)
		}
		return 0, nil
	}
	return nil
}
