//go:build !windows

package daemon

import (
	"bufio"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"net"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"slices"
	"sync"
	"syscall"
	"time"

	"golang.org/x/sys/unix"

	"github.com/nullify-platform/cli/internal/procports"
)

// errProcessHostEnded means the process host of a session stopped, so it
// starts no more commands.
var errProcessHostEnded = errors.New("the process host of this session ended")

// errCommandNotStarted means the process host could not start a command.
var errCommandNotStarted = errors.New("start the command")

const (
	processHostReady    = "ready"
	processHostStartup  = 10 * time.Second
	processHostEnd      = 10 * time.Second
	maxProcessRequest   = 16 << 20
	processRequestFiles = 3
	maxStopRounds       = 50
	stopRoundPause      = 20 * time.Millisecond
)

// processHost runs the shell commands of one in-process agent session under
// one child process. The session's process tree then has one root, so the
// ports that its commands listen on and the browsers that they start are
// found from one pid. The host starts on the first command.
type processHost struct {
	self []string

	mu     sync.Mutex
	cmd    *exec.Cmd
	stdin  io.Closer
	sock   string
	exited bool
	// ended closes when the process of the host ended.
	ended chan struct{}
}

// newProcessHost returns a process host. self is the command that runs
// `nullify daemon`.
func newProcessHost(self []string) *processHost {
	return &processHost{self: self}
}

// Wrap returns the command that runs path with args under the host.
func (h *processHost) Wrap(path string, args []string) (string, []string, error) {
	sock, err := h.ensure()
	if err != nil {
		return "", nil, err
	}
	argv := append(slices.Clone(h.self), "process-run", sock, "--", path)
	if len(args) > 1 {
		argv = append(argv, args[1:]...)
	}
	return argv[0], argv, nil
}

// PID returns the pid of the host while it runs, else 0.
func (h *processHost) PID() int {
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.cmd == nil || h.exited {
		return 0
	}
	return h.cmd.Process.Pid
}

// Stop ends the host and every command that it runs.
func (h *processHost) Stop() {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.exited = true
	if h.stdin != nil {
		_ = h.stdin.Close()
	}
}

// Wait returns when the host ended, and with it all that it ran. Call it after
// Stop.
func (h *processHost) Wait() {
	h.mu.Lock()
	ended := h.ended
	h.mu.Unlock()
	if ended == nil {
		return
	}
	select {
	case <-ended:
	case <-time.After(processHostEnd):
		fmt.Fprintf(os.Stderr, "nullify: a process host did not end in %s\n", processHostEnd)
	}
}

func (h *processHost) ensure() (string, error) {
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.exited {
		return "", errProcessHostEnded
	}
	if h.cmd != nil {
		return h.sock, nil
	}

	dir, err := os.MkdirTemp("", "nullify-host-")
	if err != nil {
		return "", fmt.Errorf("create the process host folder: %w", err)
	}
	sock := filepath.Join(dir, "s")
	cmd := exec.Command(h.self[0], append(slices.Clone(h.self[1:]), "process-host", sock)...)
	cmd.Stderr = os.Stderr
	stdin, err := cmd.StdinPipe()
	if err != nil {
		_ = os.RemoveAll(dir)
		return "", err
	}
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		_ = os.RemoveAll(dir)
		return "", err
	}
	if err := cmd.Start(); err != nil {
		_ = os.RemoveAll(dir)
		return "", fmt.Errorf("start the process host: %w", err)
	}
	ended := make(chan struct{})
	h.ended = ended
	go func() {
		defer close(ended)
		_ = cmd.Wait()
		h.mu.Lock()
		if h.cmd == cmd {
			h.exited = true
		}
		h.mu.Unlock()
		_ = os.RemoveAll(dir)
	}()

	ready := make(chan bool, 1)
	go func() {
		line, _ := bufio.NewReader(stdout).ReadString('\n')
		ready <- line == processHostReady+"\n"
	}()
	select {
	case ok := <-ready:
		if !ok {
			_ = stdin.Close()
			return "", errors.New("the process host did not start")
		}
	case <-time.After(processHostStartup):
		_ = cmd.Process.Kill()
		return "", fmt.Errorf("the process host did not start in %s", processHostStartup)
	}
	h.cmd, h.stdin, h.sock = cmd, stdin, sock
	return sock, nil
}

// processRequest asks the host to start a command. The command's stdin,
// stdout and stderr come with it as file descriptors. Terminal makes stdin,
// a terminal, the controlling terminal of the command.
type processRequest struct {
	Argv     []string `json:"argv"`
	Dir      string   `json:"dir"`
	Env      []string `json:"env"`
	Terminal bool     `json:"terminal,omitempty"`
}

// processReply is the start, and later the end, of a command.
type processReply struct {
	PID    int    `json:"pid,omitempty"`
	Error  string `json:"error,omitempty"`
	Exit   int    `json:"exit"`
	Signal int    `json:"signal,omitempty"`
	Ended  bool   `json:"ended,omitempty"`
}

// processSignal passes a signal from the caller to the command.
type processSignal struct {
	Signal int `json:"signal"`
}

// hostServer starts commands and collects their exit.
type hostServer struct {
	mu       sync.Mutex
	children map[int]chan syscall.WaitStatus
	groups   map[int]bool
	// tree remembers the processes that were under the host, where the
	// system can move a process that detaches out of the host's tree.
	tree *treeTracker
	// descendants lists the processes under a pid, and signal sends a
	// signal to a pid, or to a process group for a negative pid.
	descendants func(pid int) ([]int, error)
	signal      func(pid int, sig syscall.Signal) error
}

// ServeProcessHost runs the process host of a session: it starts each
// command that RunInProcessHost sends on the socket at sock, as its own
// child. It writes "ready" to ready when it listens, and it stops every
// command and returns when parent reaches its end, which is when the
// daemon stops the session or exits.
func ServeProcessHost(sock string, parent io.Reader, ready io.Writer) error {
	adoptOrphans()
	s := &hostServer{children: map[int]chan syscall.WaitStatus{}, groups: map[int]bool{}, tree: newTreeTracker(),
		descendants: procports.Descendants, signal: syscall.Kill}
	sigs := make(chan os.Signal, 1)
	signal.Notify(sigs, syscall.SIGCHLD)
	go s.reap(sigs)
	tracking := make(chan struct{})
	go s.tree.run(tracking)

	ln, err := net.Listen("unix", sock)
	if err != nil {
		return fmt.Errorf("listen on the process host socket: %w", err)
	}
	if _, err := fmt.Fprintln(ready, processHostReady); err != nil {
		_ = ln.Close()
		return err
	}
	go func() {
		_, _ = io.Copy(io.Discard, parent)
		_ = ln.Close()
	}()
	for {
		conn, err := ln.Accept()
		if err != nil {
			break
		}
		go s.serve(conn.(*net.UnixConn))
	}
	close(tracking)
	s.stopAll()
	return nil
}

// reap collects the exit of every child, also of an orphan that the host
// adopted, and passes the exit of a command to its connection.
func (s *hostServer) reap(sigs <-chan os.Signal) {
	for range sigs {
		for {
			var ws syscall.WaitStatus
			pid, err := syscall.Wait4(-1, &ws, syscall.WNOHANG, nil)
			if pid <= 0 || err != nil {
				break
			}
			s.mu.Lock()
			if ch, ok := s.children[pid]; ok {
				ch <- ws
				delete(s.children, pid)
			}
			s.mu.Unlock()
		}
	}
}

// stopAll stops every command and every process under the host, also a
// command that moved to its own group or session, and each process that
// the tree tracker saw under the host and that still runs. It kills again
// until none is left, so a process that forks while it is killed also
// stops. A process that it may not stop is reported once on stderr, and the
// stop does not wait for it.
func (s *hostServer) stopAll() {
	s.mu.Lock()
	for pgid := range s.groups {
		if pgid > 1 {
			_ = s.signal(-pgid, syscall.SIGKILL)
		}
	}
	s.mu.Unlock()
	denied := map[int]bool{}
	self := os.Getpid()
	for range maxStopRounds {
		pids, err := s.descendants(self)
		left := 0
		for _, pid := range pids {
			if pid <= 1 || pid == self || denied[pid] {
				continue
			}
			if err := s.signal(pid, syscall.SIGKILL); errors.Is(err, syscall.EPERM) {
				denied[pid] = true
				fmt.Fprintf(os.Stderr, "nullify: the process host may not stop process %d: %v\n", pid, err)
				continue
			}
			left++
		}
		killed, failed := s.tree.kill()
		for _, err := range failed {
			fmt.Fprintf(os.Stderr, "nullify: the process host may not %v\n", err)
		}
		if (err != nil || left == 0) && killed == 0 {
			return
		}
		time.Sleep(stopRoundPause)
	}
}

// under returns the start of each process under pid, by its id.
func (s *hostServer) under(pid int) map[int]string {
	starts := map[int]string{}
	pids, err := s.descendants(pid)
	if err != nil {
		fmt.Fprintf(os.Stderr, "nullify: look for the processes of a terminal: %v\n", err)
	}
	for _, p := range pids {
		if start, err := processStart(p); err == nil {
			starts[p] = start
		}
	}
	return starts
}

// endTerminal stops what the terminal command pid left: each process of its
// terminal session, so also a job in the background, each process that was
// under it when it was told to end, and all that is under one of them. A
// process that started its own session and left the command before, like a
// daemon does, goes on until the host ends.
func (s *hostServer) endTerminal(pid int, before map[int]string) {
	self := os.Getpid()
	frozen := map[int]bool{}
	for range maxStopRounds {
		left := map[int]bool{}
		for p, start := range before {
			now, err := processStart(p)
			left[p] = err == nil && now == start
		}
		for _, root := range []int{self, 1} {
			for p := range s.under(root) {
				sid, err := unix.Getsid(p)
				left[p] = left[p] || err == nil && sid == pid
			}
		}
		maps.DeleteFunc(left, func(p int, ours bool) bool { return !ours || p <= 1 || p == self })
		for _, p := range slices.Collect(maps.Keys(left)) {
			for child := range s.under(p) {
				left[child] = true
			}
		}
		if len(left) == 0 {
			return
		}

		fresh := false
		for p := range left {
			if !frozen[p] {
				_ = s.signal(p, syscall.SIGSTOP)
				frozen[p], fresh = true, true
			}
		}
		if fresh {
			continue
		}
		for p := range left {
			_ = s.signal(p, syscall.SIGKILL)
		}
		time.Sleep(stopRoundPause)
	}
}

func (s *hostServer) serve(conn *net.UnixConn) {
	defer func() { _ = conn.Close() }()
	enc := json.NewEncoder(conn)

	req, files, err := readProcessRequest(conn)
	if err != nil {
		_ = enc.Encode(processReply{Error: err.Error()})
		return
	}
	exited := make(chan syscall.WaitStatus, 1)
	s.mu.Lock()
	p, err := os.StartProcess(req.Argv[0], req.Argv, &os.ProcAttr{Dir: req.Dir, Env: req.Env, Files: files, Sys: &syscall.SysProcAttr{Setsid: true, Setctty: req.Terminal}})
	if err == nil {
		s.children[p.Pid] = exited
		s.groups[p.Pid] = true
	}
	s.mu.Unlock()
	if err == nil {
		s.tree.track(p.Pid)
	}
	for _, f := range files {
		_ = f.Close()
	}
	if err != nil {
		_ = enc.Encode(processReply{Error: err.Error()})
		return
	}
	pid := p.Pid
	_ = p.Release()
	var before map[int]string
	defer func() {
		if req.Terminal {
			s.mu.Lock()
			left := before
			s.mu.Unlock()
			s.endTerminal(pid, left)
		}
		_ = syscall.Kill(-pid, syscall.SIGKILL)
		s.mu.Lock()
		delete(s.groups, pid)
		s.mu.Unlock()
	}()
	if err := enc.Encode(processReply{PID: pid}); err != nil {
		return
	}

	callerGone := make(chan struct{})
	go func() {
		defer close(callerGone)
		dec := json.NewDecoder(conn)
		for {
			var m processSignal
			if dec.Decode(&m) != nil {
				return
			}
			if req.Terminal && syscall.Signal(m.Signal) == syscall.SIGHUP {
				left := s.under(pid)
				s.mu.Lock()
				before = left
				s.mu.Unlock()
			}
			_ = syscall.Kill(-pid, syscall.Signal(m.Signal))
		}
	}()
	select {
	case ws := <-exited:
		end := processReply{Ended: true, Exit: ws.ExitStatus()}
		if ws.Signaled() {
			end.Signal = int(ws.Signal())
		}
		if enc.Encode(end) == nil {
			<-callerGone
		}
	case <-callerGone:
	}
}

// readProcessRequest reads a request and the three files that come with it.
func readProcessRequest(conn *net.UnixConn) (processRequest, []*os.File, error) {
	head := make([]byte, 4)
	oob := make([]byte, syscall.CmsgSpace(processRequestFiles*4))
	n, oobn, _, _, err := conn.ReadMsgUnix(head, oob)
	if err != nil {
		return processRequest{}, nil, fmt.Errorf("read the command request: %w", err)
	}
	files, err := requestFiles(oob[:oobn])
	if err != nil {
		return processRequest{}, nil, err
	}
	if _, err := io.ReadFull(conn, head[n:]); err != nil {
		closeFiles(files)
		return processRequest{}, nil, fmt.Errorf("read the command request: %w", err)
	}
	size := binary.BigEndian.Uint32(head)
	if size > maxProcessRequest {
		closeFiles(files)
		return processRequest{}, nil, fmt.Errorf("the command request is over %d bytes", maxProcessRequest)
	}
	body := make([]byte, size)
	if _, err := io.ReadFull(conn, body); err != nil {
		closeFiles(files)
		return processRequest{}, nil, fmt.Errorf("read the command request: %w", err)
	}
	var req processRequest
	if err := json.Unmarshal(body, &req); err != nil || len(req.Argv) == 0 {
		closeFiles(files)
		return processRequest{}, nil, errors.New("the command request is not valid")
	}
	return req, files, nil
}

func requestFiles(oob []byte) ([]*os.File, error) {
	msgs, err := syscall.ParseSocketControlMessage(oob)
	if err != nil {
		return nil, fmt.Errorf("read the command files: %w", err)
	}
	var fds []int
	for _, m := range msgs {
		got, err := syscall.ParseUnixRights(&m)
		if err != nil {
			return nil, fmt.Errorf("read the command files: %w", err)
		}
		fds = append(fds, got...)
	}
	files := make([]*os.File, 0, len(fds))
	for _, fd := range fds {
		files = append(files, os.NewFile(uintptr(fd), "command-file"))
	}
	if len(files) != processRequestFiles {
		closeFiles(files)
		return nil, fmt.Errorf("the command request has %d files, not %d", len(files), processRequestFiles)
	}
	return files, nil
}

// startInProcessHost asks the process host at sock to start a command with
// files as its stdin, stdout and stderr. The command ends when the connection
// closes. It returns the pid of the command, and the decoder gives the
// processReply of its end.
func startInProcessHost(sock string, req processRequest, files ...int) (*net.UnixConn, *json.Decoder, int, error) {
	body, err := json.Marshal(req)
	if err != nil {
		return nil, nil, 0, fmt.Errorf("encode the command: %w", err)
	}
	conn, err := net.Dial("unix", sock)
	if err != nil {
		return nil, nil, 0, fmt.Errorf("reach the process host of this session: %w", err)
	}
	uc := conn.(*net.UnixConn)
	head := binary.BigEndian.AppendUint32(nil, uint32(len(body)))
	_, _, err = uc.WriteMsgUnix(head, syscall.UnixRights(files...), nil)
	if err == nil {
		_, err = uc.Write(body)
	}
	if err != nil {
		_ = uc.Close()
		return nil, nil, 0, fmt.Errorf("send the command to the process host: %w", err)
	}

	dec := json.NewDecoder(uc)
	var started processReply
	if err := dec.Decode(&started); err != nil {
		_ = uc.Close()
		return nil, nil, 0, fmt.Errorf("%w: %w", errCommandNotStarted, err)
	}
	if started.Error != "" {
		_ = uc.Close()
		return nil, nil, 0, fmt.Errorf("%w: %s", errCommandNotStarted, started.Error)
	}
	return uc, dec, started.PID, nil
}

// RunInProcessHost asks the process host at sock to run argv with the
// stdin, stdout, stderr, folder and environment of this process. It passes
// on the signals that it gets and returns the exit code of the command. When
// a signal ended the command, it ends this process with the same signal.
func RunInProcessHost(sock string, argv []string) int {
	dir, err := os.Getwd()
	if err != nil {
		fmt.Fprintf(os.Stderr, "nullify: find the command folder: %v\n", err)
		return 126
	}
	uc, dec, _, err := startInProcessHost(sock, processRequest{Argv: argv, Dir: dir, Env: os.Environ()}, 0, 1, 2)
	if errors.Is(err, errCommandNotStarted) {
		fmt.Fprintf(os.Stderr, "nullify: %v\n", err)
		return 127
	}
	if err != nil {
		fmt.Fprintf(os.Stderr, "nullify: %v\n", err)
		return 126
	}
	defer func() { _ = uc.Close() }()

	sigs := make(chan os.Signal, 4)
	signal.Notify(sigs, syscall.SIGTERM, syscall.SIGINT, syscall.SIGHUP, syscall.SIGQUIT)
	go func() {
		enc := json.NewEncoder(uc)
		for sig := range sigs {
			_ = enc.Encode(processSignal{Signal: int(sig.(syscall.Signal))})
		}
	}()

	var end processReply
	if err := dec.Decode(&end); err != nil || !end.Ended {
		fmt.Fprintln(os.Stderr, "nullify: the process host of this session stopped")
		return 1
	}
	if end.Signal != 0 {
		sig := syscall.Signal(end.Signal)
		signal.Reset(sig)
		_ = syscall.Kill(os.Getpid(), sig)
		time.Sleep(time.Second)
		return 128 + end.Signal
	}
	return end.Exit
}
