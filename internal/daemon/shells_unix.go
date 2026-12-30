//go:build !windows

package daemon

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/nullify-platform/cli/internal/agentlink"
	"github.com/nullify-platform/cli/internal/agentwire"
)

const (
	shellsSupported = true

	shellCols       = 80
	shellRows       = 24
	shellReadBytes  = 16 << 10
	shellInputQueue = 64
	// shellScrollback is the output that a person sees who opens a running
	// shell again.
	shellScrollback = 64 << 10
	// shellHangup is how long a shell may take to exit after SIGHUP.
	shellHangup = 2 * time.Second
	// shellDrain is how long the last output of a shell may take after it
	// exited. A job that it left running can keep the terminal open.
	shellDrain = 200 * time.Millisecond
	// shellFirstFrame is how long a view waits for the first frame of its
	// person before it shows output. Output that comes before the person
	// joined the stream reaches no one.
	shellFirstFrame = 2 * time.Second
)

var (
	errShellsClosed = errors.New("the session of this shell ended")
	errShellBusy    = errors.New("the shell does not read its input")
)

// shellKey names a shell of a session: shell n of one person.
type shellKey struct{ userID, n string }

// shells runs the shells that people open in the working directory of a
// session. They run under one process host, so nothing that a shell started
// is left when the session ends.
type shells struct {
	dir  string
	env  []string
	host *processHost

	mu      sync.Mutex
	running map[shellKey]*shell
	closed  bool
}

func newShells(self []string, dir string, env []string) *shells {
	return &shells{dir: dir, env: env, host: newProcessHost(self), running: map[shellKey]*shell{}}
}

// PID returns the pid that every shell runs under, or 0 while there is none.
func (s *shells) PID() int { return s.host.PID() }

// Open attaches to a running shell, or starts it within the caps.
func (s *shells) Open(key shellKey, emit func([]byte), ended func()) (agentlink.StreamSource, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return nil, errShellsClosed
	}
	if sh, ok := s.running[key]; ok {
		return sh.attach(emit, ended), nil
	}

	mine := 0
	for k := range s.running {
		if k.userID == key.userID {
			mine++
		}
	}
	if mine >= agentwire.MaxShellsPerPerson || len(s.running) >= agentwire.MaxShellsPerSession {
		return nil, fmt.Errorf("%w: %d shells of this person and %d of this session run", agentlink.ErrTooManyStreams, mine, len(s.running))
	}

	sh, err := s.start()
	if err != nil {
		return nil, err
	}
	s.running[key] = sh
	source := sh.attach(emit, ended)
	go sh.write()
	go sh.read()
	go func() {
		sh.wait()
		s.mu.Lock()
		delete(s.running, key)
		s.mu.Unlock()
		sh.finish()
	}()
	return source, nil
}

// List returns the running shells of a person, by number.
func (s *shells) List(userID string) []agentwire.ShellTab {
	s.mu.Lock()
	defer s.mu.Unlock()
	tabs := []agentwire.ShellTab{}
	for key, sh := range s.running {
		if key.userID == userID {
			sh.mu.Lock()
			tabs = append(tabs, agentwire.ShellTab{Target: key.n, Title: sh.title, StartedAt: sh.started})
			sh.mu.Unlock()
		}
	}
	slices.SortFunc(tabs, func(a, b agentwire.ShellTab) int { return strings.Compare(a.Target, b.Target) })
	return tabs
}

// End ends a shell and all that it started. It does nothing when the shell does
// not run.
func (s *shells) End(key shellKey) {
	s.mu.Lock()
	sh := s.running[key]
	s.mu.Unlock()
	if sh != nil {
		sh.end()
	}
}

// Close stops every shell and all that they started, and refuses new ones.
func (s *shells) Close() {
	s.mu.Lock()
	s.closed = true
	s.host.Stop()
	s.mu.Unlock()
	s.host.Wait()
}

func (s *shells) start() (*shell, error) {
	sock, err := s.host.ensure()
	if err != nil {
		return nil, err
	}
	master, slave, err := openPTY(shellCols, shellRows)
	if err != nil {
		return nil, fmt.Errorf("open a terminal for the shell: %w", err)
	}
	defer func() { _ = slave.Close() }()

	fd := int(slave.Fd())
	conn, exit, _, err := startInProcessHost(sock, processRequest{Argv: []string{shellPath()}, Dir: s.dir, Env: s.env, Terminal: true}, fd, fd, fd)
	if err != nil {
		_ = master.Close()
		return nil, err
	}
	return &shell{title: filepath.Base(shellPath()), started: time.Now().UTC(), master: master, conn: conn, exit: exit, input: make(chan []byte, shellInputQueue), drained: make(chan struct{}), done: make(chan struct{}), views: map[*shellView]struct{}{}}, nil
}

func shellPath() string {
	for _, p := range []string{os.Getenv("SHELL"), "/bin/bash"} {
		if info, err := os.Stat(p); p != "" && err == nil && info.Mode().IsRegular() && info.Mode()&0o111 != 0 {
			return p
		}
	}
	return "/bin/sh"
}

// shell is one running shell and the streams that show it.
type shell struct {
	master *os.File
	conn   *net.UnixConn
	// exit gives the report of the process host that the shell exited.
	exit   *json.Decoder
	input  chan []byte
	hangup sync.Once
	// drained is closed when the terminal has no more output, and done when
	// the shell is over.
	drained chan struct{}
	done    chan struct{}

	started time.Time

	mu     sync.Mutex
	title  string
	recent []byte
	views  map[*shellView]struct{}
	// seen is true once a view showed the output.
	seen bool
}

// shellView is one stream of a shell. It shows output from the first frame
// of its person on, or after shellFirstFrame.
type shellView struct {
	sh    *shell
	emit  func([]byte)
	ended func()
	shown bool
}

// terminalQueries are the sequences that a terminal answers as input. The
// output that a person sees again must not type old answers into the shell.
var terminalQueries = regexp.MustCompile(`\x1b\[[?>=]?[0-9;]*(?:[cnx]|\$p)|\x1b\][0-9;]*;\?(?:\x07|\x1b\\)|\x1bP[$+]q[^\x1b]*\x1b\\|\x1bZ`)

var _ agentlink.EndableSource = (*shellView)(nil)

// maxTitleSequence is the longest title sequence that lastTitle finds when it
// comes in more than one read.
const maxTitleSequence = 512

// titleSequence is the sequence with which a program names its terminal.
var titleSequence = regexp.MustCompile(`\x1b\][02];([^\x07\x1b]*)(?:\x07|\x1b\\)`)

// lastTitle returns the last title that the output sets, or "".
func lastTitle(out []byte) string {
	all := titleSequence.FindAllSubmatch(out, -1)
	if len(all) == 0 {
		return ""
	}
	return strings.ToValidUTF8(string(all[len(all)-1][1]), "")
}

func (sh *shell) attach(emit func([]byte), ended func()) *shellView {
	v := &shellView{sh: sh, emit: emit, ended: ended}
	sh.mu.Lock()
	defer sh.mu.Unlock()
	sh.views[v] = struct{}{}
	select {
	case <-sh.done:
		sh.finishView(v)
	default:
		time.AfterFunc(shellFirstFrame, v.show)
	}
	return v
}

// show starts the output of a view with the recent output.
func (v *shellView) show() {
	v.sh.mu.Lock()
	defer v.sh.mu.Unlock()
	v.sh.show(v)
}

func (sh *shell) show(v *shellView) {
	if _, open := sh.views[v]; !open || v.shown {
		return
	}
	v.shown = true
	recent := sh.recent
	if sh.seen {
		recent = terminalQueries.ReplaceAll(recent, nil)
	}
	sh.seen = true
	if len(recent) > 0 {
		v.emit(recent)
	}
}

// finishView tells a view that the shell is over, after the last output.
func (sh *shell) finishView(v *shellView) {
	sh.show(v)
	delete(sh.views, v)
	v.ended()
}

// wait returns when the shell exited, or the process host dropped it, and its
// last output was read.
func (sh *shell) wait() {
	var end processReply
	_ = sh.exit.Decode(&end)
	select {
	case <-sh.drained:
	case <-time.After(shellDrain):
	}
}

// read copies the output to every view until the terminal closes.
func (sh *shell) read() {
	defer close(sh.drained)
	buf := make([]byte, shellReadBytes)
	for {
		n, err := sh.master.Read(buf)
		if n > 0 {
			sh.mu.Lock()
			sh.recent = append(sh.recent, buf[:n]...)
			sh.recent = sh.recent[max(0, len(sh.recent)-shellScrollback):]
			if title := lastTitle(sh.recent[max(0, len(sh.recent)-n-maxTitleSequence):]); title != "" {
				sh.title = title
			}
			for v := range sh.views {
				if v.shown {
					v.emit(buf[:n])
				}
			}
			sh.mu.Unlock()
		}
		if err != nil {
			return
		}
	}
}

// finish frees the shell and tells its views. Closing the connection makes
// the process host kill what is left in the process group of the shell.
func (sh *shell) finish() {
	sh.mu.Lock()
	defer sh.mu.Unlock()
	close(sh.done)
	_ = sh.master.Close()
	_ = sh.conn.Close()
	for v := range sh.views {
		sh.finishView(v)
	}
}

// write passes input on. A program that does not read its terminal fills the
// queue, and never blocks the agent link.
func (sh *shell) write() {
	for {
		select {
		case <-sh.done:
			return
		case p := <-sh.input:
			if _, err := sh.master.Write(p); err != nil {
				return
			}
		}
	}
}

// Input types into the shell.
func (v *shellView) Input(_ agentwire.Actor, p []byte) error {
	v.show()
	select {
	case v.sh.input <- p:
		return nil
	case <-v.sh.done:
		return io.ErrClosedPipe
	default:
		return errShellBusy
	}
}

// Resize sets the terminal size.
func (v *shellView) Resize(cols, rows int) error {
	if err := checkTerminalSize(cols, rows); err != nil {
		return err
	}
	if err := resizePTY(v.sh.master, uint16(cols), uint16(rows)); err != nil {
		return err
	}
	v.show()
	return nil
}

// Close stops the output of this view. The shell runs on.
func (v *shellView) Close() {
	v.sh.mu.Lock()
	defer v.sh.mu.Unlock()
	delete(v.sh.views, v)
}

// End ends the shell.
func (v *shellView) End() { v.sh.end() }

// end hangs the shell up, and kills it when it does not exit in shellHangup.
func (sh *shell) end() {
	sh.hangup.Do(func() {
		_ = json.NewEncoder(sh.conn).Encode(processSignal{Signal: int(syscall.SIGHUP)})
		go func() {
			select {
			case <-sh.done:
			case <-time.After(shellHangup):
				_ = sh.conn.Close()
			}
		}()
	})
}
