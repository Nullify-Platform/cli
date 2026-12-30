package daemon

import (
	"errors"
	"fmt"
	"io"
	"os"
	"time"
)

// outputDrain is how long the last output of an agent may take after the agent
// and all that it started ended.
const outputDrain = 5 * time.Second

// errAgentExit means that the program of a session ended with an error.
var errAgentExit = errors.New("the agent process failed")

// The size of a terminal until a person opens it.
const (
	terminalCols = 80
	terminalRows = 24
)

// processSpec is the program of a session.
type processSpec struct {
	argv []string
	dir  string
	env  []string
	// terminal gives the program a terminal of cols by rows, where the system
	// has one.
	terminal   bool
	cols, rows uint16
}

// agentProcess is the running program of a session. The session owns all that
// the program starts: nothing of it runs on after the program, the session or
// the daemon ends.
type agentProcess struct {
	spec processSpec
	pid  int
	// terminal is nil for a program with pipes, and stderr is nil for a program
	// with a terminal.
	terminal       *os.File
	stdin          io.WriteCloser
	stdout, stderr io.ReadCloser

	wait func() (int, error)
	stop func()
}

// startAgentProcess starts the program of spec. self is the command that runs
// `nullify daemon`.
func startAgentProcess(self []string, spec processSpec) (*agentProcess, error) {
	p := &agentProcess{spec: spec}
	var child []*os.File
	defer func() { closeFiles(child) }()

	if spec.terminal {
		if master, slave, err := openPTY(spec.cols, spec.rows); err == nil {
			p.terminal, p.stdin, p.stdout = master, master, master
			child = []*os.File{slave, slave, slave}
		}
	}
	if p.terminal == nil {
		in, stdin, err := os.Pipe()
		if err != nil {
			return nil, fmt.Errorf("create the input of the agent: %w", err)
		}
		child, p.stdin = append(child, in), stdin
		for _, output := range []*io.ReadCloser{&p.stdout, &p.stderr} {
			r, w, err := os.Pipe()
			if err != nil {
				p.closeOutput()
				return nil, fmt.Errorf("create the output of the agent: %w", err)
			}
			child, *output = append(child, w), r
		}
	}

	if err := p.launch(self, child); err != nil {
		p.closeOutput()
		return nil, err
	}
	return p, nil
}

func closeFiles(files []*os.File) {
	for _, f := range files {
		_ = f.Close()
	}
}

func (p *agentProcess) closeOutput() {
	for _, f := range []io.Closer{p.stdin, p.stdout, p.stderr} {
		if f != nil {
			_ = f.Close()
		}
	}
}

// Wait returns when the program ended, with its exit code. It then ends all that
// the program started, which also ends the output.
func (p *agentProcess) Wait() (int, error) {
	code, err := p.wait()
	p.stop()
	time.AfterFunc(outputDrain, p.closeOutput)
	return code, err
}

// Kill ends the program and all that it started.
func (p *agentProcess) Kill() { p.stop() }
