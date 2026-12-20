package daemon

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"strings"
	"sync"

	"github.com/nullify-platform/cli/internal/agentbackend/streamparse"
	"github.com/nullify-platform/cli/internal/agentwire"
)

const printMaxOutput = 16 << 20

// printDriver runs Cursor or Antigravity one print-mode turn per message and
// resumes the provider session on later turns. These CLIs ask no approvals in
// print mode, so the driver raises no requests.
type printDriver struct {
	agent   string
	workDir string
	env     []string

	r       Report
	prompts chan string
	ctx     context.Context
	cancel  context.CancelFunc
	done    chan struct{}

	mu        sync.Mutex
	sessionID string
	pid       int
	err       error
}

func (s *Server) newPrintDriver(req CreateSessionRequest, _ string) (Driver, error) {
	return newPrintTurns(req.Agent, req.WorkDir, buildSessionEnv(os.Environ(), req.Env)), nil
}

func newPrintTurns(agent, workDir string, env []string) *printDriver {
	return &printDriver{agent: agent, workDir: workDir, env: env, prompts: make(chan string, 16), done: make(chan struct{})}
}

func (d *printDriver) Start(_ context.Context, r Report) error {
	d.r = r
	d.ctx, d.cancel = context.WithCancel(context.Background())
	go d.loop()
	return nil
}

func (d *printDriver) Send(ctx context.Context, text string) error {
	select {
	case d.prompts <- text:
		return nil
	case <-d.done:
		return fmt.Errorf("%w: the %s session has ended", ErrInvalidAction, d.agent)
	case <-ctx.Done():
		return ctx.Err()
	}
}

// PID is the process of the turn that runs, or 0 between turns.
func (d *printDriver) PID() int {
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.pid
}

func (d *printDriver) Wait() error {
	<-d.done
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.err
}

func (d *printDriver) Stop(force bool) error {
	d.cancel()
	d.mu.Lock()
	pid := d.pid
	d.mu.Unlock()
	if pid == 0 {
		return nil
	}
	return terminateProcessGroup(pid, force, defaultStopGrace)
}

func (d *printDriver) loop() {
	defer close(d.done)
	for {
		select {
		case <-d.ctx.Done():
			return
		case prompt := <-d.prompts:
			if err := d.turn(prompt); err != nil {
				if d.ctx.Err() == nil {
					d.mu.Lock()
					d.err = err
					d.mu.Unlock()
					d.r.Output("\n[" + err.Error() + "]\n")
				}
				return
			}
		}
	}
}

// printArgs returns the print-mode command line of one turn.
func printArgs(agent, workDir, resume, prompt string) ([]string, error) {
	switch agent {
	case "cursor-agent":
		args := []string{"cursor-agent", "--print", "--output-format", "stream-json", "--workspace", workDir}
		if resume != "" {
			args = append(args, "--resume", resume)
		}
		return args, nil
	case "antigravity":
		bin := "antigravity"
		if _, err := exec.LookPath(bin); err != nil {
			bin = "agy"
		}
		args := []string{bin, "--output-format", "stream-json"}
		if resume != "" {
			args = append(args, "--conversation", resume)
		}
		return append(args, "--print="+prompt), nil
	}
	return nil, fmt.Errorf("%w: %s has no print mode", ErrInvalidAction, agent)
}

func (d *printDriver) turn(prompt string) error {
	d.r.Update(agentwire.SessionUpdate{SessionUpdate: agentwire.UpdateUserMessage, Content: &agentwire.ContentBlock{Type: "text", Text: prompt}})
	d.r.Output("\n> " + prompt + "\n")

	d.mu.Lock()
	resume := d.sessionID
	d.mu.Unlock()
	argv, err := printArgs(d.agent, d.workDir, resume, prompt)
	if err != nil {
		return err
	}
	cmd := exec.Command(argv[0], argv[1:]...)
	cmd.Dir = d.workDir
	cmd.Env = d.env
	cmd.Stdin = strings.NewReader(prompt)
	var stderr bytes.Buffer
	cmd.Stderr = &capped{buf: &stderr, max: codexMaxOutput}
	configureProcessGroup(cmd)
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		return fmt.Errorf("%s stdout: %w", d.agent, err)
	}
	if err := cmd.Start(); err != nil {
		return fmt.Errorf("start %s: %w; check its installation and login", d.agent, err)
	}
	d.mu.Lock()
	d.pid = cmd.Process.Pid
	d.mu.Unlock()

	parser := streamparse.New(d.agent, d.update)
	parseErr := feedLines(io.LimitReader(stdout, printMaxOutput), parser)
	if n, _ := io.Copy(io.Discard, stdout); n > 0 {
		parseErr = errors.Join(parseErr, fmt.Errorf("%s output exceeds 16 MiB", d.agent))
	}
	waitErr := cmd.Wait()
	d.mu.Lock()
	d.pid = 0
	d.mu.Unlock()
	if d.ctx.Err() != nil {
		return d.ctx.Err()
	}
	if waitErr != nil {
		return fmt.Errorf("%s failed: %w: %s", d.agent, waitErr, strings.TrimSpace(stderr.String()))
	}
	if parseErr != nil {
		return parseErr
	}
	res, err := parser.Finalize()
	if err != nil {
		return err
	}

	d.mu.Lock()
	if res.SessionID != "" {
		d.sessionID = res.SessionID
	}
	d.mu.Unlock()
	d.r.Output("\n")
	return nil
}

// feedLines gives each line of r to the parser and keeps the first parse
// error. It reads r to the end, so that the process can finish.
func feedLines(r io.Reader, parser streamparse.Parser) error {
	var first error
	br := bufio.NewReaderSize(r, 64<<10)
	for {
		line, err := br.ReadString('\n')
		if line != "" && first == nil {
			first = parser.FeedLine(strings.TrimRight(line, "\r\n"))
		}
		if errors.Is(err, io.EOF) {
			return first
		}
		if err != nil {
			return errors.Join(first, err)
		}
	}
}

func (d *printDriver) update(u streamparse.StreamUpdate) {
	for _, au := range streamparse.UpdatesFromStream(u) {
		d.r.Update(au)
	}
	switch {
	case u.TextDelta != "":
		d.r.Output(u.TextDelta)
	case u.Tool != nil && !u.Tool.Done:
		d.r.Output("\n$ " + u.Tool.Name + "\n")
	}
}
