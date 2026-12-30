package daemon

import (
	"errors"
	"fmt"
	"io"
	"os"
)

// errNoProcessHost means this system runs no process host.
var errNoProcessHost = errors.New("the process host does not run on Windows")

// ServeProcessHost returns an error: Windows runs no process host.
func ServeProcessHost(string, io.Reader, io.Writer) error { return errNoProcessHost }

// RunInProcessHost returns 126: Windows runs no process host.
func RunInProcessHost(string, []string) int {
	fmt.Fprintln(os.Stderr, "nullify:", errNoProcessHost)
	return 126
}

// processHost does not run on Windows, where the shell tool is not
// declared: commands start directly.
type processHost struct{}

func newProcessHost([]string) *processHost { return &processHost{} }

// Wait returns at once: this system has no process host.
func (h *processHost) Wait() {}

// Wrap returns the command unchanged.
func (h *processHost) Wrap(path string, args []string) (string, []string, error) {
	return path, args, nil
}

// PID is 0: there is no host process.
func (h *processHost) PID() int { return 0 }

// Stop does nothing.
func (h *processHost) Stop() {}
