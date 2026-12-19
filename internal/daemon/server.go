package daemon

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/nullify-platform/cli/internal/gitsafe"
	"github.com/oklog/ulid/v2"
)

const (
	defaultStopGrace     = 2 * time.Second
	subscriberBufferSize = 512
)

// DefaultBaseDir returns ~/.nullify/daemon.
func DefaultBaseDir() (string, error) {
	home, err := os.UserHomeDir()
	if err != nil {
		return "", fmt.Errorf("resolve home directory: %w", err)
	}
	return filepath.Join(home, ".nullify", "daemon"), nil
}

// SocketPath returns the Unix socket path inside baseDir.
func SocketPath(baseDir string) string {
	return filepath.Join(baseDir, "daemon.sock")
}

// PIDPath returns the PID file path inside baseDir.
func PIDPath(baseDir string) string {
	return filepath.Join(baseDir, "daemon.pid")
}

// ServerOptions configures a daemon server instance.
type ServerOptions struct {
	BaseDir      string
	SocketPath   string
	RingCapacity int
}

// DaemonStatus describes the liveness and state of a local daemon.
type DaemonStatus struct {
	Running    bool   `json:"running"`
	PID        int    `json:"pid,omitempty"`
	SocketPath string `json:"socketPath"`
	BaseDir    string `json:"baseDir"`
	Epoch      string `json:"epoch,omitempty"`
	Sessions   int    `json:"sessions,omitempty"`
}

type subscriber struct {
	ch       chan JournalEvent
	overflow atomic.Bool
}

type managedSession struct {
	mu            sync.Mutex
	journal       *Journal
	cmd           *exec.Cmd
	stdin         io.WriteCloser
	pid           int
	stopRequested bool
	done          chan struct{}
	subs          map[*subscriber]struct{}
}

func (s *managedSession) addSubscriber() *subscriber {
	sub := &subscriber{ch: make(chan JournalEvent, subscriberBufferSize)}
	s.mu.Lock()
	if s.subs == nil {
		s.subs = make(map[*subscriber]struct{})
	}
	s.subs[sub] = struct{}{}
	s.mu.Unlock()
	return sub
}

func (s *managedSession) removeSubscriber(sub *subscriber) {
	s.mu.Lock()
	if _, ok := s.subs[sub]; ok {
		delete(s.subs, sub)
		close(sub.ch)
	}
	s.mu.Unlock()
}

func (s *managedSession) appendAndBroadcast(ev JournalEvent) (JournalEvent, error) {
	s.mu.Lock()
	recorded, err := s.journal.Append(ev)
	if err != nil {
		s.mu.Unlock()
		return JournalEvent{}, err
	}
	for sub := range s.subs {
		select {
		case sub.ch <- recorded:
		default:
			sub.overflow.Store(true)
			delete(s.subs, sub)
			close(sub.ch)
		}
	}
	s.mu.Unlock()
	return recorded, nil
}

// Server listens on a local Unix socket and supervises concurrent agent sessions.
type Server struct {
	baseDir    string
	socketPath string
	pidPath    string
	ringCap    int
	epoch      string

	mu       sync.RWMutex
	sessions map[string]*managedSession
	conns    map[net.Conn]struct{}
	listener net.Listener
	closed   bool
	quit     chan struct{}
	wg       sync.WaitGroup
}

// NewServer creates a daemon server configured for opts.
func NewServer(opts ServerOptions) (*Server, error) {
	baseDir := opts.BaseDir
	if baseDir == "" {
		var err error
		baseDir, err = DefaultBaseDir()
		if err != nil {
			return nil, err
		}
	}
	sockPath := opts.SocketPath
	if sockPath == "" {
		sockPath = SocketPath(baseDir)
	}
	ringCap := opts.RingCapacity
	if ringCap <= 0 {
		ringCap = defaultRingCapacity
	}

	if err := os.MkdirAll(filepath.Join(baseDir, "sessions"), journalDirPerm); err != nil {
		return nil, fmt.Errorf("create daemon base dir: %w", err)
	}
	if err := os.Chmod(baseDir, journalDirPerm); err != nil {
		return nil, fmt.Errorf("chmod daemon base dir: %w", err)
	}

	return &Server{
		baseDir:    baseDir,
		socketPath: sockPath,
		pidPath:    PIDPath(baseDir),
		ringCap:    ringCap,
		epoch:      ulid.Make().String(),
		sessions:   make(map[string]*managedSession),
		conns:      make(map[net.Conn]struct{}),
		quit:       make(chan struct{}),
	}, nil
}

// Epoch returns the unique epoch identifier for this daemon run.
func (s *Server) Epoch() string {
	return s.epoch
}

// SocketPath returns the active Unix domain socket path.
func (s *Server) SocketPath() string {
	return s.socketPath
}

// BaseDir returns the daemon state directory.
func (s *Server) BaseDir() string {
	return s.baseDir
}

// Start opens existing journals, binds the Unix socket, writes daemon.pid, and
// begins accepting client connections until Stop is called.
func (s *Server) Start() error {
	if err := s.loadExistingSessions(); err != nil {
		return err
	}

	if err := s.prepareSocket(); err != nil {
		return err
	}

	ln, err := net.Listen("unix", s.socketPath)
	if err != nil {
		return fmt.Errorf("listen unix %s: %w", s.socketPath, err)
	}
	if err := os.Chmod(s.socketPath, 0o600); err != nil {
		_ = ln.Close()
		return fmt.Errorf("chmod socket: %w", err)
	}

	if err := writeFileAtomic(s.pidPath, []byte(strconv.Itoa(os.Getpid())+"\n"), 0o600); err != nil {
		_ = ln.Close()
		return fmt.Errorf("write daemon pid: %w", err)
	}

	s.mu.Lock()
	s.listener = ln
	s.mu.Unlock()

	s.wg.Add(1)
	go s.acceptLoop(ln)

	return nil
}

// Serve runs Start and blocks until ctx is canceled, then stops the daemon cleanly.
func (s *Server) Serve(ctx context.Context) error {
	if err := s.Start(); err != nil {
		return err
	}
	<-ctx.Done()
	return s.Stop()
}

// Stop closes the listener, terminates running session processes, waits for all
// tracked goroutines, and removes socket and PID files.
func (s *Server) Stop() error {
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		return nil
	}
	s.closed = true
	close(s.quit)
	ln := s.listener
	conns := make([]net.Conn, 0, len(s.conns))
	for c := range s.conns {
		conns = append(conns, c)
	}
	sessions := make([]*managedSession, 0, len(s.sessions))
	for _, sess := range s.sessions {
		sessions = append(sessions, sess)
	}
	s.mu.Unlock()

	if ln != nil {
		_ = ln.Close()
	}
	for _, c := range conns {
		_ = c.Close()
	}
	for _, sess := range sessions {
		sess.mu.Lock()
		pid := sess.pid
		sess.stopRequested = true
		sess.mu.Unlock()
		if pid > 0 {
			_ = terminateProcessGroup(pid, false, defaultStopGrace)
		}
	}

	s.wg.Wait()

	for _, sess := range sessions {
		_ = sess.journal.Close()
	}

	_ = os.Remove(s.socketPath)
	_ = os.Remove(s.pidPath)
	return nil
}

func (s *Server) prepareSocket() error {
	sockDir := filepath.Dir(s.socketPath)
	if err := os.MkdirAll(sockDir, journalDirPerm); err != nil {
		return fmt.Errorf("create socket directory: %w", err)
	}
	if err := os.Chmod(sockDir, journalDirPerm); err != nil {
		return fmt.Errorf("chmod socket directory: %w", err)
	}

	if _, err := os.Lstat(s.socketPath); errors.Is(err, os.ErrNotExist) {
		return nil
	}
	conn, err := net.DialTimeout("unix", s.socketPath, 500*time.Millisecond)
	if err == nil {
		_ = conn.Close()
		return fmt.Errorf("daemon already listening on %s", s.socketPath)
	}
	if err := os.Remove(s.socketPath); err != nil && !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("remove stale socket: %w", err)
	}
	return nil
}

func (s *Server) loadExistingSessions() error {
	sessionsDir := filepath.Join(s.baseDir, "sessions")
	entries, err := os.ReadDir(sessionsDir)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("read sessions directory: %w", err)
	}

	for _, entry := range entries {
		if !entry.IsDir() || !ValidSessionID(entry.Name()) {
			continue
		}
		j, err := OpenJournal(s.baseDir, entry.Name(), s.epoch, s.ringCap)
		if err != nil {
			continue
		}
		info := j.Info()
		if info.ID == "" {
			info.ID = entry.Name()
			info.Name = entry.Name()
			_ = j.InitState(info)
		}

		sess := &managedSession{
			journal: j,
			pid:     info.PID,
			done:    make(chan struct{}),
			subs:    make(map[*subscriber]struct{}),
		}

		if isActiveStatus(info.Status) && !isProcessAlive(info.PID) {
			_ = j.UpdateInfo(func(si *SessionInfo) {
				si.Status = StatusStopped
				si.PID = 0
			})
			_, _ = sess.appendAndBroadcast(JournalEvent{
				Kind:   EventKindStatus,
				Status: StatusStopped,
				Data:   "session exited while daemon was offline",
			})
			close(sess.done)
		} else if !isActiveStatus(info.Status) {
			close(sess.done)
		}

		s.mu.Lock()
		s.sessions[entry.Name()] = sess
		s.mu.Unlock()
	}

	return nil
}

func isActiveStatus(status string) bool {
	switch status {
	case StatusRunning, StatusWaitingApproval, StatusPaused:
		return true
	default:
		return false
	}
}

func (s *Server) acceptLoop(ln net.Listener) {
	defer s.wg.Done()
	for {
		conn, err := ln.Accept()
		if err != nil {
			select {
			case <-s.quit:
				return
			default:
				if errors.Is(err, net.ErrClosed) {
					return
				}
				continue
			}
		}

		s.mu.Lock()
		if s.closed {
			s.mu.Unlock()
			_ = conn.Close()
			return
		}
		s.conns[conn] = struct{}{}
		s.wg.Add(1)
		s.mu.Unlock()

		go s.handleConn(conn)
	}
}

func (s *Server) handleConn(conn net.Conn) {
	defer s.wg.Done()
	defer func() {
		s.mu.Lock()
		delete(s.conns, conn)
		s.mu.Unlock()
		_ = conn.Close()
	}()

	reader := NewReader(conn, MaxLine)
	writer := NewWriter(conn)

	var (
		subMu       sync.Mutex
		attachments = make(map[string]*attachedStream)
	)
	detachAll := func() {
		subMu.Lock()
		for sid, att := range attachments {
			att.cancel()
			delete(attachments, sid)
		}
		subMu.Unlock()
	}
	defer detachAll()

	for {
		env, err := reader.Next()
		if err != nil {
			return
		}
		if env.V != 0 && env.V != ProtocolVersion {
			_ = writer.Write(NewError(env.ID, "version_mismatch", ErrVersionMismatch.Error()))
			continue
		}

		switch env.Type {
		case TypeHello:
			resp, _ := NewOK(env.ID, HelloResponse{
				Protocol:  ProtocolName,
				DaemonPID: os.Getpid(),
				Epoch:     s.epoch,
			})
			_ = writer.Write(resp)

		case TypePing:
			_ = writer.Write(Envelope{V: ProtocolVersion, ID: env.ID, Type: TypePong})

		case TypePong:

		case MethodSessionCreate:
			var req CreateSessionRequest
			if err := env.DecodePayload(&req); err != nil {
				_ = writer.Write(NewError(env.ID, "bad_request", err.Error()))
				continue
			}
			info, err := s.CreateSession(req)
			if err != nil {
				_ = writer.Write(NewError(env.ID, errorCodeFor(err), err.Error()))
				continue
			}
			resp, _ := NewOK(env.ID, info)
			_ = writer.Write(resp)

		case MethodSessionList:
			resp, _ := NewOK(env.ID, ListSessionsResponse{Sessions: s.ListSessions()})
			_ = writer.Write(resp)

		case MethodSessionGet:
			info, err := s.GetSession(env.SessionID)
			if err != nil {
				_ = writer.Write(NewError(env.ID, errorCodeFor(err), err.Error()))
				continue
			}
			resp, _ := NewOK(env.ID, info)
			_ = writer.Write(resp)

		case MethodSessionAttach:
			var req AttachRequest
			if err := env.DecodePayload(&req); err != nil {
				_ = writer.Write(NewError(env.ID, "bad_request", err.Error()))
				continue
			}
			sess, err := s.lookupSession(env.SessionID)
			if err != nil {
				_ = writer.Write(NewError(env.ID, errorCodeFor(err), err.Error()))
				continue
			}

			subMu.Lock()
			if prev, ok := attachments[env.SessionID]; ok {
				prev.cancel()
				delete(attachments, env.SessionID)
			}
			subMu.Unlock()

			sub := sess.addSubscriber()
			cursor := Cursor{Epoch: req.SinceEpoch, Seq: req.SinceSeq}
			resumeAfter, replayEvents, err := sess.journal.Replay(cursor)
			if err != nil {
				sess.removeSubscriber(sub)
				_ = writer.Write(NewError(env.ID, "internal", err.Error()))
				continue
			}

			info := sess.journal.Info()
			ack, _ := NewOK(env.ID, AttachResponse{
				Session:      info,
				ResumeAfter:  resumeAfter,
				CurrentEpoch: s.epoch,
				LastSeq:      info.LastSeq,
			})
			if err := writer.Write(ack); err != nil {
				sess.removeSubscriber(sub)
				return
			}

			lastSent := resumeAfter
			for _, ev := range replayEvents {
				evEnv, err := NewEventEnvelope(env.SessionID, ev)
				if err != nil {
					continue
				}
				if err := writer.Write(evEnv); err != nil {
					sess.removeSubscriber(sub)
					return
				}
				if ev.Seq > lastSent {
					lastSent = ev.Seq
				}
			}

			if err := writer.Write(Envelope{
				V:         ProtocolVersion,
				Type:      TypeReplayDone,
				SessionID: env.SessionID,
				Epoch:     s.epoch,
				Seq:       lastSent,
			}); err != nil {
				sess.removeSubscriber(sub)
				return
			}

			streamCtx, streamCancel := context.WithCancel(context.Background())
			att := &attachedStream{cancel: streamCancel}
			subMu.Lock()
			attachments[env.SessionID] = att
			subMu.Unlock()

			s.wg.Add(1)
			go func(sid string, last uint64) {
				defer s.wg.Done()
				defer sess.removeSubscriber(sub)
				for {
					select {
					case <-s.quit:
						return
					case <-streamCtx.Done():
						return
					case ev, ok := <-sub.ch:
						if !ok {
							if sub.overflow.Load() {
								_ = writer.Write(Envelope{
									V:         ProtocolVersion,
									Type:      TypeError,
									SessionID: sid,
									Error: &WireError{
										Code:    "slow_consumer",
										Message: "event stream overflowed; reconnect to replay from cursor",
									},
								})
								_ = conn.Close()
							}
							return
						}
						if ev.Seq <= last {
							continue
						}
						evEnv, err := NewEventEnvelope(sid, ev)
						if err != nil {
							continue
						}
						if err := writer.Write(evEnv); err != nil {
							return
						}
						last = ev.Seq
					}
				}
			}(env.SessionID, lastSent)

		case MethodSessionDetach:
			subMu.Lock()
			if att, ok := attachments[env.SessionID]; ok {
				att.cancel()
				delete(attachments, env.SessionID)
			}
			subMu.Unlock()
			resp, _ := NewOK(env.ID, map[string]bool{"detached": true})
			_ = writer.Write(resp)

		case MethodSessionSend:
			var req SendRequest
			if err := env.DecodePayload(&req); err != nil {
				_ = writer.Write(NewError(env.ID, "bad_request", err.Error()))
				continue
			}
			if err := s.SendInput(env.SessionID, req.Content); err != nil {
				_ = writer.Write(NewError(env.ID, errorCodeFor(err), err.Error()))
				continue
			}
			resp, _ := NewOK(env.ID, map[string]bool{"sent": true})
			_ = writer.Write(resp)

		case MethodSessionSteer:
			var req SteerRequest
			if err := env.DecodePayload(&req); err != nil {
				_ = writer.Write(NewError(env.ID, "bad_request", err.Error()))
				continue
			}
			if err := s.SteerSession(env.SessionID, req.Content); err != nil {
				_ = writer.Write(NewError(env.ID, errorCodeFor(err), err.Error()))
				continue
			}
			resp, _ := NewOK(env.ID, map[string]bool{"steered": true})
			_ = writer.Write(resp)

		case MethodSessionApprove:
			var req ApproveRequest
			if err := env.DecodePayload(&req); err != nil {
				_ = writer.Write(NewError(env.ID, "bad_request", err.Error()))
				continue
			}
			if err := s.ApproveSession(env.SessionID, req); err != nil {
				_ = writer.Write(NewError(env.ID, errorCodeFor(err), err.Error()))
				continue
			}
			resp, _ := NewOK(env.ID, map[string]bool{"recorded": true})
			_ = writer.Write(resp)

		case MethodSessionPause:
			if err := s.PauseSession(env.SessionID); err != nil {
				_ = writer.Write(NewError(env.ID, errorCodeFor(err), err.Error()))
				continue
			}
			resp, _ := NewOK(env.ID, map[string]string{"status": StatusPaused})
			_ = writer.Write(resp)

		case MethodSessionResume:
			if err := s.ResumeSession(env.SessionID); err != nil {
				_ = writer.Write(NewError(env.ID, errorCodeFor(err), err.Error()))
				continue
			}
			resp, _ := NewOK(env.ID, map[string]string{"status": StatusRunning})
			_ = writer.Write(resp)

		case MethodSessionStop:
			var req StopRequest
			_ = env.DecodePayload(&req)
			if err := s.StopSession(env.SessionID, req.Force); err != nil {
				_ = writer.Write(NewError(env.ID, errorCodeFor(err), err.Error()))
				continue
			}
			resp, _ := NewOK(env.ID, map[string]string{"status": StatusStopped})
			_ = writer.Write(resp)

		case MethodSessionDiff:
			diffResp, err := s.SessionDiff(env.SessionID)
			if err != nil {
				_ = writer.Write(NewError(env.ID, errorCodeFor(err), err.Error()))
				continue
			}
			resp, _ := NewOK(env.ID, diffResp)
			_ = writer.Write(resp)

		default:
			_ = writer.Write(NewError(env.ID, "unknown_method", fmt.Sprintf("unknown method %q", env.Type)))
		}
	}
}

type attachedStream struct {
	cancel context.CancelFunc
}

// CreateSession launches a new managed process and registers its durable journal.
func (s *Server) CreateSession(req CreateSessionRequest) (SessionInfo, error) {
	id := strings.TrimSpace(req.ID)
	if id == "" {
		if ValidSessionID(strings.TrimSpace(req.Name)) {
			id = strings.TrimSpace(req.Name)
		} else {
			id = "sess-" + strings.ToLower(ulid.Make().String())
		}
	}
	if !ValidSessionID(id) {
		return SessionInfo{}, fmt.Errorf("%w: %q", ErrInvalidSessionID, id)
	}

	name := strings.TrimSpace(req.Name)
	if name == "" {
		name = id
	}

	workDir := strings.TrimSpace(req.WorkDir)
	if workDir == "" {
		var err error
		workDir, err = os.Getwd()
		if err != nil {
			workDir = "."
		}
	}
	absDir, err := filepath.Abs(workDir)
	if err == nil {
		workDir = absDir
	}
	stat, err := os.Stat(workDir)
	if err != nil || !stat.IsDir() {
		return SessionInfo{}, fmt.Errorf("working directory %q does not exist", workDir)
	}

	program, args, agentLabel, err := resolveAgentCommand(req)
	if err != nil {
		return SessionInfo{}, err
	}

	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		return SessionInfo{}, ErrServerClosed
	}
	if existing, ok := s.sessions[id]; ok {
		info := existing.journal.Info()
		if isActiveStatus(info.Status) {
			s.mu.Unlock()
			return SessionInfo{}, fmt.Errorf("%w: %s", ErrSessionExists, id)
		}
	}
	s.mu.Unlock()

	j, err := OpenJournal(s.baseDir, id, s.epoch, s.ringCap)
	if err != nil {
		return SessionInfo{}, err
	}

	cmd := exec.Command(program, args...)
	cmd.Dir = workDir
	configureProcessGroup(cmd)
	cmd.Env = buildSessionEnv(os.Environ(), req.ViaGateway, req.Env)

	stdinPipe, err := cmd.StdinPipe()
	if err != nil {
		_ = j.Close()
		return SessionInfo{}, fmt.Errorf("create stdin pipe: %w", err)
	}
	stdoutPipe, err := cmd.StdoutPipe()
	if err != nil {
		_ = stdinPipe.Close()
		_ = j.Close()
		return SessionInfo{}, fmt.Errorf("create stdout pipe: %w", err)
	}
	stderrPipe, err := cmd.StderrPipe()
	if err != nil {
		_ = stdinPipe.Close()
		_ = j.Close()
		return SessionInfo{}, fmt.Errorf("create stderr pipe: %w", err)
	}

	if err := cmd.Start(); err != nil {
		_ = stdinPipe.Close()
		_ = j.Close()
		return SessionInfo{}, fmt.Errorf("start session process %q: %w", program, err)
	}

	now := time.Now().UTC()
	info := SessionInfo{
		ID:         id,
		Name:       name,
		Agent:      agentLabel,
		Status:     StatusRunning,
		WorkDir:    workDir,
		Epoch:      s.epoch,
		PID:        cmd.Process.Pid,
		CreatedAt:  now,
		UpdatedAt:  now,
		ViaGateway: req.ViaGateway,
	}
	if err := j.InitState(info); err != nil {
		_ = terminateProcessGroup(cmd.Process.Pid, true, 0)
		_ = cmd.Wait()
		_ = j.Close()
		return SessionInfo{}, err
	}

	sess := &managedSession{
		journal: j,
		cmd:     cmd,
		stdin:   stdinPipe,
		pid:     cmd.Process.Pid,
		done:    make(chan struct{}),
		subs:    make(map[*subscriber]struct{}),
	}

	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		_ = stdinPipe.Close()
		_ = stdoutPipe.Close()
		_ = stderrPipe.Close()
		_ = terminateProcessGroup(cmd.Process.Pid, true, 0)
		_ = cmd.Wait()
		_ = j.Close()
		return SessionInfo{}, ErrServerClosed
	}
	if existing, ok := s.sessions[id]; ok && isActiveStatus(existing.journal.Info().Status) {
		s.mu.Unlock()
		_ = stdinPipe.Close()
		_ = stdoutPipe.Close()
		_ = stderrPipe.Close()
		_ = terminateProcessGroup(cmd.Process.Pid, true, 0)
		_ = cmd.Wait()
		_ = j.Close()
		return SessionInfo{}, fmt.Errorf("%w: %s", ErrSessionExists, id)
	}
	s.sessions[id] = sess
	s.wg.Add(1)
	s.mu.Unlock()

	_, _ = sess.appendAndBroadcast(JournalEvent{
		Kind:   EventKindStatus,
		Status: StatusRunning,
		Data:   fmt.Sprintf("started %s (pid %d)", agentLabel, cmd.Process.Pid),
	})

	go s.superviseSession(sess, stdoutPipe, stderrPipe)

	if req.Prompt != "" {
		_ = s.SendInput(id, req.Prompt)
	}

	return sess.journal.Info(), nil
}

func buildSessionEnv(base []string, viaGateway bool, overrides map[string]string) []string {
	merged := make(map[string]string, len(overrides)+1)
	if viaGateway {
		merged["NULLIFY_AI_GATEWAY"] = "1"
	}
	for k, v := range overrides {
		if k != "" {
			merged[k] = v
		}
	}

	out := make([]string, 0, len(base)+len(merged))
	seen := make(map[string]int, len(base))
	for _, entry := range base {
		k, _, ok := strings.Cut(entry, "=")
		if !ok || k == "" {
			continue
		}
		if strings.HasPrefix(strings.ToUpper(k), "NULLIFY_") {
			continue
		}
		if _, replaced := merged[k]; replaced {
			continue
		}
		if idx, dup := seen[k]; dup {
			out[idx] = entry
			continue
		}
		seen[k] = len(out)
		out = append(out, entry)
	}

	keys := make([]string, 0, len(merged))
	for k := range merged {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		out = append(out, k+"="+merged[k])
	}
	return out
}

func resolveAgentCommand(req CreateSessionRequest) (string, []string, string, error) {
	if strings.TrimSpace(req.Command) != "" {
		label := strings.TrimSpace(req.Agent)
		if label == "" {
			label = "custom"
		}
		return req.Command, req.Args, label, nil
	}

	agent := strings.TrimSpace(req.Agent)
	if agent == "" {
		agent = "claude-code"
	}

	switch agent {
	case "claude-code":
		return "claude", req.Args, agent, nil
	case "codex":
		return "codex", req.Args, agent, nil
	case "cursor-agent":
		return "cursor-agent", req.Args, agent, nil
	case "antigravity":
		if _, err := exec.LookPath("agy"); err == nil {
			return "agy", req.Args, agent, nil
		}
		return "antigravity", req.Args, agent, nil
	case "gateway":
		args := append([]string{"chat"}, req.Args...)
		return "nullify", args, agent, nil
	case "shell":
		shell := os.Getenv("SHELL")
		if shell == "" {
			shell = "/bin/sh"
		}
		return shell, req.Args, agent, nil
	default:
		return "", nil, "", fmt.Errorf("%w: unknown agent %q", ErrInvalidAction, agent)
	}
}

func (s *Server) superviseSession(sess *managedSession, stdout, stderr io.ReadCloser) {
	defer s.wg.Done()
	defer close(sess.done)

	var ioWG sync.WaitGroup
	ioWG.Add(2)
	go func() {
		defer ioWG.Done()
		streamPipe(stdout, EventKindStdout, "stdout", sess)
	}()
	go func() {
		defer ioWG.Done()
		streamPipe(stderr, EventKindStderr, "stderr", sess)
	}()

	ioWG.Wait()
	waitErr := sess.cmd.Wait()

	exitCode := 0
	if waitErr != nil {
		var exitErr *exec.ExitError
		if errors.As(waitErr, &exitErr) {
			exitCode = exitErr.ExitCode()
		} else {
			exitCode = 1
		}
	}

	sess.mu.Lock()
	wasStopped := sess.stopRequested
	if sess.stdin != nil {
		_ = sess.stdin.Close()
		sess.stdin = nil
	}
	sess.pid = 0
	sess.mu.Unlock()

	finalStatus := StatusCompleted
	if wasStopped {
		finalStatus = StatusStopped
	} else if waitErr != nil {
		finalStatus = StatusFailed
	}

	codeCopy := exitCode
	_ = sess.journal.UpdateInfo(func(si *SessionInfo) {
		si.Status = finalStatus
		si.PID = 0
		si.ExitCode = &codeCopy
	})
	_, _ = sess.appendAndBroadcast(JournalEvent{
		Kind:     EventKindExit,
		Status:   finalStatus,
		ExitCode: &codeCopy,
		Data:     fmt.Sprintf("exited with code %d", exitCode),
	})
}

func streamPipe(r io.ReadCloser, kind, stream string, sess *managedSession) {
	defer func() { _ = r.Close() }()
	br := bufio.NewReaderSize(r, 16<<10)
	buf := make([]byte, 4096)
	for {
		n, err := br.Read(buf)
		if n > 0 {
			chunk := string(buf[:n])
			_, _ = sess.appendAndBroadcast(JournalEvent{
				Kind:   kind,
				Stream: stream,
				Data:   chunk,
			})
		}
		if err != nil {
			return
		}
	}
}

// ListSessions returns metadata for all known sessions sorted by creation time descending.
func (s *Server) ListSessions() []SessionInfo {
	s.mu.RLock()
	out := make([]SessionInfo, 0, len(s.sessions))
	for _, sess := range s.sessions {
		out = append(out, sess.journal.Info())
	}
	s.mu.RUnlock()

	sort.Slice(out, func(i, j int) bool {
		if out[i].CreatedAt.Equal(out[j].CreatedAt) {
			return out[i].ID < out[j].ID
		}
		return out[i].CreatedAt.After(out[j].CreatedAt)
	})
	return out
}

// GetSession returns metadata for one session.
func (s *Server) GetSession(id string) (SessionInfo, error) {
	sess, err := s.lookupSession(id)
	if err != nil {
		return SessionInfo{}, err
	}
	return sess.journal.Info(), nil
}

// SendInput writes content to a running session's stdin and logs an input event.
func (s *Server) SendInput(id, content string) error {
	sess, err := s.lookupSession(id)
	if err != nil {
		return err
	}
	if err := writeSessionStdin(sess, content); err != nil {
		return err
	}
	_, err = sess.appendAndBroadcast(JournalEvent{
		Kind: EventKindInput,
		Data: content,
	})
	return err
}

// SteerSession writes a steering instruction to a running session's stdin and logs a steer event.
func (s *Server) SteerSession(id, content string) error {
	sess, err := s.lookupSession(id)
	if err != nil {
		return err
	}
	if err := writeSessionStdin(sess, content); err != nil {
		return err
	}
	_, err = sess.appendAndBroadcast(JournalEvent{
		Kind: EventKindSteer,
		Data: content,
	})
	return err
}

func writeSessionStdin(sess *managedSession, content string) error {
	sess.mu.Lock()
	stdin := sess.stdin
	info := sess.journal.Info()
	sess.mu.Unlock()

	if !isActiveStatus(info.Status) || stdin == nil {
		return fmt.Errorf("%w: session %s is %s", ErrInvalidAction, info.ID, info.Status)
	}
	data := content
	if !strings.HasSuffix(data, "\n") {
		data += "\n"
	}
	if _, err := io.WriteString(stdin, data); err != nil {
		return fmt.Errorf("write session stdin: %w", err)
	}
	return nil
}

// ApproveSession records an approval or denial decision and resumes the session if waiting.
func (s *Server) ApproveSession(id string, req ApproveRequest) error {
	sess, err := s.lookupSession(id)
	if err != nil {
		return err
	}
	decision := strings.ToLower(strings.TrimSpace(req.Decision))
	if decision != "approved" && decision != "denied" {
		return fmt.Errorf("%w: decision must be approved or denied", ErrInvalidAction)
	}

	_ = sess.journal.UpdateInfo(func(si *SessionInfo) {
		si.PendingApproval = nil
		if si.Status == StatusWaitingApproval {
			si.Status = StatusRunning
		}
	})

	sess.mu.Lock()
	stdin := sess.stdin
	sess.mu.Unlock()
	if stdin != nil {
		reply := "n\n"
		if decision == "approved" {
			reply = "y\n"
		}
		_, _ = io.WriteString(stdin, reply)
	}

	_, err = sess.appendAndBroadcast(JournalEvent{
		Kind:       EventKindApprovalResponse,
		ApprovalID: req.ApprovalID,
		Decision:   decision,
		Reason:     req.Reason,
		Status:     sess.journal.Info().Status,
	})
	return err
}

// PauseSession suspends the session process group via SIGSTOP.
func (s *Server) PauseSession(id string) error {
	sess, err := s.lookupSession(id)
	if err != nil {
		return err
	}
	sess.mu.Lock()
	pid := sess.pid
	sess.mu.Unlock()
	if pid <= 0 {
		return fmt.Errorf("%w: session %s is not running", ErrInvalidAction, id)
	}
	if err := pauseProcessGroup(pid); err != nil {
		return fmt.Errorf("pause session %s: %w", id, err)
	}
	_ = sess.journal.UpdateInfo(func(si *SessionInfo) {
		si.Status = StatusPaused
	})
	_, err = sess.appendAndBroadcast(JournalEvent{
		Kind:   EventKindStatus,
		Status: StatusPaused,
		Data:   "paused",
	})
	return err
}

// ResumeSession resumes a paused session process group via SIGCONT.
func (s *Server) ResumeSession(id string) error {
	sess, err := s.lookupSession(id)
	if err != nil {
		return err
	}
	sess.mu.Lock()
	pid := sess.pid
	sess.mu.Unlock()
	if pid <= 0 {
		return fmt.Errorf("%w: session %s is not running", ErrInvalidAction, id)
	}
	if err := resumeProcessGroup(pid); err != nil {
		return fmt.Errorf("resume session %s: %w", id, err)
	}
	_ = sess.journal.UpdateInfo(func(si *SessionInfo) {
		si.Status = StatusRunning
	})
	_, err = sess.appendAndBroadcast(JournalEvent{
		Kind:   EventKindStatus,
		Status: StatusRunning,
		Data:   "resumed",
	})
	return err
}

// StopSession terminates a running session process group and waits for it to exit.
func (s *Server) StopSession(id string, force bool) error {
	sess, err := s.lookupSession(id)
	if err != nil {
		return err
	}
	sess.mu.Lock()
	pid := sess.pid
	sess.stopRequested = true
	done := sess.done
	sess.mu.Unlock()

	if pid <= 0 {
		_ = sess.journal.UpdateInfo(func(si *SessionInfo) {
			if isActiveStatus(si.Status) {
				si.Status = StatusStopped
			}
		})
		return nil
	}

	if err := terminateProcessGroup(pid, force, defaultStopGrace); err != nil {
		return fmt.Errorf("stop session %s: %w", id, err)
	}
	select {
	case <-done:
	case <-time.After(3 * time.Second):
	}
	return nil
}

// SessionDiff returns git diff output for a session's working directory.
func (s *Server) SessionDiff(id string) (DiffResponse, error) {
	sess, err := s.lookupSession(id)
	if err != nil {
		return DiffResponse{}, err
	}
	workDir := sess.journal.Info().WorkDir

	diffCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	safeOpts, err := gitsafe.Options(diffCtx, workDir)
	if err != nil {
		return DiffResponse{}, fmt.Errorf("git diff in %s: %w", workDir, err)
	}

	runDiff := func(extra ...string) (string, string, error) {
		args := append([]string{"-C", workDir}, safeOpts...)
		args = append(args, "diff", "--no-ext-diff", "--no-textconv")
		args = append(args, extra...)
		cmd := exec.CommandContext(diffCtx, "git", args...)
		cmd.Env = append(os.Environ(), gitsafe.Env...)
		var stdout, stderr bytes.Buffer
		cmd.Stdout = &stdout
		cmd.Stderr = &stderr
		runErr := cmd.Run()
		return stdout.String(), stderr.String(), runErr
	}

	diffOut, _, err := runDiff("HEAD")
	if err != nil {
		var stderrStr string
		diffOut, stderrStr, err = runDiff()
		if err != nil {
			return DiffResponse{}, fmt.Errorf("git diff in %s: %w: %s", workDir, err, strings.TrimSpace(stderrStr))
		}
	}

	return DiffResponse{
		WorkDir: workDir,
		Diff:    diffOut,
	}, nil
}

func (s *Server) lookupSession(id string) (*managedSession, error) {
	if !ValidSessionID(id) {
		return nil, fmt.Errorf("%w: %q", ErrInvalidSessionID, id)
	}
	s.mu.RLock()
	sess, ok := s.sessions[id]
	s.mu.RUnlock()
	if !ok {
		return nil, fmt.Errorf("%w: %s", ErrSessionNotFound, id)
	}
	return sess, nil
}

func errorCodeFor(err error) string {
	switch {
	case errors.Is(err, ErrSessionNotFound):
		return "not_found"
	case errors.Is(err, ErrSessionExists):
		return "already_exists"
	case errors.Is(err, ErrInvalidSessionID):
		return "invalid_id"
	case errors.Is(err, ErrInvalidAction):
		return "invalid_action"
	case errors.Is(err, ErrUnsupportedPlatform):
		return "unsupported_platform"
	case errors.Is(err, ErrServerClosed):
		return "server_closed"
	default:
		return "internal"
	}
}

// CheckStatus probes the local daemon socket and PID file.
func CheckStatus(ctx context.Context, baseDir string) (DaemonStatus, error) {
	if baseDir == "" {
		var err error
		baseDir, err = DefaultBaseDir()
		if err != nil {
			return DaemonStatus{}, err
		}
	}
	sockPath := SocketPath(baseDir)
	st := DaemonStatus{
		SocketPath: sockPath,
		BaseDir:    baseDir,
	}

	if raw, err := os.ReadFile(PIDPath(baseDir)); err == nil {
		if pid, pErr := strconv.Atoi(strings.TrimSpace(string(raw))); pErr == nil && pid > 0 {
			st.PID = pid
		}
	}

	c := NewLocalClient(sockPath, baseDir)
	hello, err := c.Hello(ctx)
	if err != nil {
		return st, nil
	}
	st.Running = true
	st.PID = hello.DaemonPID
	st.Epoch = hello.Epoch
	if sessions, lErr := c.ListSessions(ctx); lErr == nil {
		st.Sessions = len(sessions)
	}
	return st, nil
}

// StopLocalDaemon sends SIGTERM to the local daemon PID and waits briefly for shutdown.
func StopLocalDaemon(ctx context.Context, baseDir string) error {
	if baseDir == "" {
		var err error
		baseDir, err = DefaultBaseDir()
		if err != nil {
			return err
		}
	}
	raw, err := os.ReadFile(PIDPath(baseDir))
	if errors.Is(err, os.ErrNotExist) {
		return ErrDaemonNotRunning
	}
	if err != nil {
		return fmt.Errorf("read daemon pid: %w", err)
	}
	pid, err := strconv.Atoi(strings.TrimSpace(string(raw)))
	if err != nil || pid <= 0 {
		return ErrDaemonNotRunning
	}

	if err := signalDaemonStop(pid); err != nil {
		return err
	}

	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		if !isProcessAlive(pid) {
			return nil
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(50 * time.Millisecond):
		}
	}
	return nil
}

// StartBackground spawns a detached `nullify daemon serve` process and waits
// until the Unix socket accepts connections.
func StartBackground(ctx context.Context, binPath, baseDir string) (DaemonStatus, error) {
	if baseDir == "" {
		var err error
		baseDir, err = DefaultBaseDir()
		if err != nil {
			return DaemonStatus{}, err
		}
	}
	if status, err := CheckStatus(ctx, baseDir); err == nil && status.Running {
		return status, nil
	}

	if binPath == "" {
		var err error
		binPath, err = os.Executable()
		if err != nil {
			return DaemonStatus{}, fmt.Errorf("resolve executable path: %w", err)
		}
	}

	if err := os.MkdirAll(baseDir, journalDirPerm); err != nil {
		return DaemonStatus{}, fmt.Errorf("create daemon dir: %w", err)
	}

	logFile, err := os.OpenFile(filepath.Join(baseDir, "daemon.log"), os.O_CREATE|os.O_WRONLY|os.O_APPEND, journalFilePerm)
	if err != nil {
		return DaemonStatus{}, fmt.Errorf("open daemon log: %w", err)
	}
	defer func() { _ = logFile.Close() }()

	cmd := exec.Command(binPath, "daemon", "serve", "--dir", baseDir)
	cmd.Stdout = logFile
	cmd.Stderr = logFile
	cmd.Stdin = nil
	configureDetachedDaemon(cmd)

	if err := cmd.Start(); err != nil {
		return DaemonStatus{}, fmt.Errorf("start background daemon: %w", err)
	}
	_ = cmd.Process.Release()

	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		if status, err := CheckStatus(ctx, baseDir); err == nil && status.Running {
			return status, nil
		}
		select {
		case <-ctx.Done():
			return DaemonStatus{}, ctx.Err()
		case <-time.After(50 * time.Millisecond):
		}
	}
	return DaemonStatus{}, fmt.Errorf("daemon did not become ready on %s", SocketPath(baseDir))
}
