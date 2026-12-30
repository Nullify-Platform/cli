package daemon

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
	"unicode/utf8"

	"github.com/nullify-platform/cli/internal/agentlink"
	"github.com/nullify-platform/cli/internal/agentwire"
	"github.com/nullify-platform/cli/internal/gatewayclient"
	"github.com/nullify-platform/cli/internal/gitsafe"
	"github.com/nullify-platform/cli/internal/providerhome"
	"github.com/oklog/ulid/v2"
)

const (
	defaultStopGrace     = 2 * time.Second
	subscriberBufferSize = 2048
	defaultMaxSessions   = 64
	maxDiffWireBytes     = MaxLine - 16*1024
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
	MaxSessions  int
	NullifyBin   string
	// Logf receives daemon errors that have no caller to return to.
	Logf func(string)
	// Agents holds the settings of the owner of this machine. It is nil in a
	// sandbox guest.
	Agents *agentlink.Store
	// NullifyAgent starts the in-process Nullify agent for "nullify" sessions.
	NullifyAgent NullifyAgentFactory
	// Self is the command that runs `nullify daemon`, for the process host
	// of in-process agent sessions. The default is this executable.
	Self []string
	// ResourceCheck overrides host disk/memory admission checks (for tests).
	ResourceCheck func(dir string) error
	// ChromeProfile selects a persistent Chrome profile for agent browsers.
	ChromeProfile string
	// GatewayUpstream configures per-session Unix socket proxies so every
	// spawned agent process can call the Nullify CLI / API / MCP without
	// reading ~/.nullify/credentials.json directly.
	GatewayUpstream *GatewayUpstream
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
	proc          *agentProcess
	stdin         io.WriteCloser
	ptyMaster     *os.File
	pid           int
	stopRequested bool
	done          chan struct{}
	subs          map[*subscriber]struct{}

	acp                 *Journal
	drv                 Driver
	hooks               *processHooks
	answerers           map[string]Answerer
	taps                map[int]tap
	nextTap             int
	shells              *shells
	gwProxy             *sessionGatewayProxy
	releaseSubscription func()

	turnMu sync.Mutex
	// saying is set while the last update is a message of the agent that can go on.
	saying bool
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
	baseDir     string
	socketPath  string
	pidPath     string
	ringCap     int
	maxSessions int
	nullifyBin  string
	epoch       string
	logger      func(string)
	links       *LinkSupervisor
	agents      *agentlink.Store
	// restart says why the daemon must start again, or is empty. restartNow
	// does not wait for the sessions, and restarting refuses new ones.
	restart                string
	restartNow, restarting bool
	// exe is the binary that a restart starts, or empty.
	exe             string
	nullifyAI       NullifyAgentFactory
	browser         *guestBrowser
	browsers        sync.Map
	guest           *guestSlot
	self            []string
	onChange        func(string)
	resourceCheck   func(dir string) error
	chromeProfile   string
	gatewayUpstream *GatewayUpstream
	subscriptions   providerhome.Pool

	mu       sync.RWMutex
	sessions map[string]*managedSession
	creating map[string]struct{}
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
	maxSessions := opts.MaxSessions
	if maxSessions <= 0 {
		maxSessions = defaultMaxSessions
	}

	if err := os.MkdirAll(filepath.Join(baseDir, "sessions"), journalDirPerm); err != nil {
		return nil, fmt.Errorf("create daemon base dir: %w", err)
	}
	if !isSharedSystemDir(baseDir) {
		if err := os.Chmod(baseDir, journalDirPerm); err != nil {
			return nil, fmt.Errorf("chmod daemon base dir: %w", err)
		}
	}

	self := opts.Self
	if len(self) == 0 {
		exe, err := os.Executable()
		if err != nil {
			return nil, fmt.Errorf("find the nullify executable: %w", err)
		}
		self = []string{exe, "daemon"}
	}

	return &Server{
		baseDir:         baseDir,
		socketPath:      sockPath,
		pidPath:         PIDPath(baseDir),
		ringCap:         ringCap,
		maxSessions:     maxSessions,
		nullifyBin:      strings.TrimSpace(opts.NullifyBin),
		epoch:           ulid.Make().String(),
		logger:          opts.Logf,
		agents:          opts.Agents,
		nullifyAI:       opts.NullifyAgent,
		self:            self,
		resourceCheck:   opts.ResourceCheck,
		chromeProfile:   strings.TrimSpace(opts.ChromeProfile),
		gatewayUpstream: opts.GatewayUpstream,
		sessions:        make(map[string]*managedSession),
		creating:        make(map[string]struct{}),
		conns:           make(map[net.Conn]struct{}),
		quit:            make(chan struct{}),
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

// SessionIDs returns the sorted IDs of all sessions currently tracked by the daemon.
func (s *Server) SessionIDs() []string {
	s.mu.RLock()
	ids := make([]string, 0, len(s.sessions))
	for id := range s.sessions {
		ids = append(ids, id)
	}
	s.mu.RUnlock()
	sort.Strings(ids)
	return ids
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
		drv := sess.drv
		sess.stopRequested = true
		sess.mu.Unlock()
		if drv != nil {
			_ = drv.Stop(false)
			continue
		}
		if pid > 0 {
			_ = terminateProcessGroup(pid, false, defaultStopGrace)
		}
	}

	s.wg.Wait()

	for _, sess := range sessions {
		if sess.gwProxy != nil {
			sess.gwProxy.Close()
		}
		_ = sess.journal.Close()
		if sess.acp != nil {
			_ = sess.acp.Close()
		}
	}

	s.closeHookSocket()
	_ = os.Remove(s.socketPath)
	_ = os.Remove(s.pidPath)
	return nil
}

func (s *Server) prepareSocket() error {
	sockDir := filepath.Dir(s.socketPath)
	if err := os.MkdirAll(sockDir, journalDirPerm); err != nil {
		return fmt.Errorf("create socket directory: %w", err)
	}
	if !isSharedSystemDir(sockDir) {
		if err := os.Chmod(sockDir, journalDirPerm); err != nil {
			return fmt.Errorf("chmod socket directory: %w", err)
		}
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

// daemonEnded says why a session of an earlier daemon run is over.
const daemonEnded = "the session ended when the daemon stopped"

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
		if info.AwaitsMessage != nil {
			_ = j.UpdateInfo(func(si *SessionInfo) { si.AwaitsMessage = nil })
		}

		acp, err := OpenJournal(s.acpDir(), entry.Name(), s.epoch, s.ringCap)
		if err != nil {
			_ = j.Close()
			continue
		}
		sess := &managedSession{
			journal: j,
			acp:     acp,
			done:    make(chan struct{}),
			subs:    make(map[*subscriber]struct{}),
		}
		s.dropOrphanRequests(sess)

		outlived := isActiveStatus(info.Status) && outlived(info)
		if outlived {
			sess.pid = info.PID
			s.wg.Go(func() { s.watchOutlived(sess) })
		} else if isActiveStatus(info.Status) {
			_ = j.UpdateInfo(func(si *SessionInfo) {
				si.Status = StatusStopped
				si.PID = 0
			})
			_, _ = sess.appendAndBroadcast(JournalEvent{
				Kind:   EventKindStatus,
				Status: StatusStopped,
				Data:   daemonEnded,
			})
			s.recordStatus(sess, StatusStopped, daemonEnded)
		}
		if !outlived {
			close(sess.done)
		}

		s.mu.Lock()
		s.sessions[entry.Name()] = sess
		s.mu.Unlock()
		if outlived {
			s.noteSession(info.ID, outlivedNote)
		}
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

	if peerUIDSupported {
		uid, err := peerUID(conn)
		if err != nil || uid != os.Getuid() {
			return
		}
	}

	reader := NewReader(conn, MaxLine)
	writer := NewWriter(conn)

	writeReply := func(id string, env Envelope) bool {
		if err := writer.Write(env); err != nil {
			if errors.Is(err, ErrLineTooLong) {
				return writer.Write(NewError(id, "response_too_large", "response exceeds maximum wire frame size")) == nil
			}
			return false
		}
		return true
	}
	writeOK := func(id string, payload any) bool {
		resp, err := NewOK(id, payload)
		if err != nil {
			return writer.Write(NewError(id, "encode_error", err.Error())) == nil
		}
		return writeReply(id, resp)
	}
	writeErr := func(id, code, msg string) bool {
		return writeReply(id, NewError(id, code, msg))
	}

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
			if !writeErr(env.ID, "version_mismatch", ErrVersionMismatch.Error()) {
				return
			}
			continue
		}

		switch env.Type {
		case TypeHello:
			if !writeOK(env.ID, HelloResponse{
				Protocol:  ProtocolName,
				DaemonPID: os.Getpid(),
				Epoch:     s.epoch,
			}) {
				return
			}

		case TypePing:
			if !writeReply(env.ID, Envelope{V: ProtocolVersion, ID: env.ID, Type: TypePong}) {
				return
			}

		case TypePong:

		case MethodSessionCreate:
			var req CreateSessionRequest
			if err := env.DecodePayload(&req); err != nil {
				if !writeErr(env.ID, "bad_request", err.Error()) {
					return
				}
				continue
			}
			info, err := s.CreateSession(req)
			if err != nil {
				if !writeErr(env.ID, errorCodeFor(err), err.Error()) {
					return
				}
				continue
			}
			if !writeOK(env.ID, info) {
				return
			}

		case MethodSessionList:
			if !writeOK(env.ID, ListSessionsResponse{Sessions: s.ListSessions()}) {
				return
			}

		case MethodDaemonRestart:
			var req RestartRequest
			if err := env.DecodePayload(&req); err != nil {
				if !writeErr(env.ID, "bad_request", err.Error()) {
					return
				}
				continue
			}
			res, err := s.RequestRestart(context.Background(), req)
			if err != nil {
				if !writeErr(env.ID, "restart_failed", err.Error()) {
					return
				}
				continue
			}
			if !writeOK(env.ID, res) {
				return
			}

		case MethodAgentStatus:
			if !writeOK(env.ID, s.AgentStatus()) {
				return
			}

		case MethodSessionGet:
			info, err := s.GetSession(env.SessionID)
			if err != nil {
				if !writeErr(env.ID, errorCodeFor(err), err.Error()) {
					return
				}
				continue
			}
			if !writeOK(env.ID, info) {
				return
			}

		case MethodSessionAttach:
			var req AttachRequest
			if err := env.DecodePayload(&req); err != nil {
				if !writeErr(env.ID, "bad_request", err.Error()) {
					return
				}
				continue
			}
			sess, err := s.lookupSession(env.SessionID)
			if err != nil {
				if !writeErr(env.ID, errorCodeFor(err), err.Error()) {
					return
				}
				continue
			}

			subMu.Lock()
			if prev, ok := attachments[env.SessionID]; ok {
				prev.cancel()
				delete(attachments, env.SessionID)
			}
			subMu.Unlock()

			// Replay from journal BEFORE adding a live subscriber so disk replay
			// never overflows the subscriber buffer while live events arrive.
			cursor := Cursor{Epoch: req.SinceEpoch, Seq: req.SinceSeq}
			resumeAfter, replayEvents, err := sess.journal.Replay(cursor)
			if err != nil {
				if !writeErr(env.ID, "internal", err.Error()) {
					return
				}
				continue
			}

			info := sess.journal.Info()
			if !writeOK(env.ID, AttachResponse{
				Session:      info,
				ResumeAfter:  resumeAfter,
				CurrentEpoch: s.epoch,
				LastSeq:      info.LastSeq,
			}) {
				return
			}

			lastSent := resumeAfter
			for _, ev := range replayEvents {
				evEnv, err := NewEventEnvelope(env.SessionID, ev)
				if err != nil {
					continue
				}
				if err := writer.Write(evEnv); err != nil {
					return
				}
				if ev.Seq > lastSent {
					lastSent = ev.Seq
				}
			}

			sub := sess.addSubscriber()
			gapEvents, err := sess.journal.ReplayAfterSeq(lastSent)
			if err != nil {
				sess.removeSubscriber(sub)
				return
			}
			for _, ev := range gapEvents {
				if ev.Seq <= lastSent {
					continue
				}
				evEnv, err := NewEventEnvelope(env.SessionID, ev)
				if err != nil {
					continue
				}
				if err := writer.Write(evEnv); err != nil {
					sess.removeSubscriber(sub)
					return
				}
				lastSent = ev.Seq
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
			if !writeOK(env.ID, map[string]bool{"detached": true}) {
				return
			}

		case MethodSessionSend:
			var req SendRequest
			if err := env.DecodePayload(&req); err != nil {
				if !writeErr(env.ID, "bad_request", err.Error()) {
					return
				}
				continue
			}
			if err := s.sendFromMachine(env.SessionID, req.Content); err != nil {
				if !writeErr(env.ID, errorCodeFor(err), err.Error()) {
					return
				}
				continue
			}
			if !writeOK(env.ID, map[string]bool{"sent": true}) {
				return
			}

		case MethodSessionSteer:
			var req SteerRequest
			if err := env.DecodePayload(&req); err != nil {
				if !writeErr(env.ID, "bad_request", err.Error()) {
					return
				}
				continue
			}
			if err := s.SteerSession(env.SessionID, req.Content); err != nil {
				if !writeErr(env.ID, errorCodeFor(err), err.Error()) {
					return
				}
				continue
			}
			if !writeOK(env.ID, map[string]bool{"steered": true}) {
				return
			}

		case MethodSessionApprove:
			var req ApproveRequest
			if err := env.DecodePayload(&req); err != nil {
				if !writeErr(env.ID, "bad_request", err.Error()) {
					return
				}
				continue
			}
			if err := s.ApproveSession(env.SessionID, req); err != nil {
				if !writeErr(env.ID, errorCodeFor(err), err.Error()) {
					return
				}
				continue
			}
			if !writeOK(env.ID, map[string]bool{"recorded": true}) {
				return
			}

		case MethodSessionPause:
			if err := s.PauseSession(env.SessionID); err != nil {
				if !writeErr(env.ID, errorCodeFor(err), err.Error()) {
					return
				}
				continue
			}
			if !writeOK(env.ID, map[string]string{"status": StatusPaused}) {
				return
			}

		case MethodSessionResume:
			if err := s.ResumeSession(env.SessionID); err != nil {
				if !writeErr(env.ID, errorCodeFor(err), err.Error()) {
					return
				}
				continue
			}
			if !writeOK(env.ID, map[string]string{"status": StatusRunning}) {
				return
			}

		case MethodSessionStop:
			var req StopRequest
			_ = env.DecodePayload(&req)
			if err := s.StopSession(env.SessionID, req.Force); err != nil {
				if !writeErr(env.ID, errorCodeFor(err), err.Error()) {
					return
				}
				continue
			}
			if !writeOK(env.ID, map[string]string{"status": StatusStopped}) {
				return
			}

		case MethodSessionResize:
			var req ResizeRequest
			if err := env.DecodePayload(&req); err != nil {
				if !writeErr(env.ID, "bad_request", err.Error()) {
					return
				}
				continue
			}
			if err := s.ResizeSession(env.SessionID, req.Cols, req.Rows); err != nil {
				if !writeErr(env.ID, errorCodeFor(err), err.Error()) {
					return
				}
				continue
			}
			if !writeOK(env.ID, map[string]bool{"resized": true}) {
				return
			}

		case MethodSessionSignal:
			var req SignalRequest
			if err := env.DecodePayload(&req); err != nil {
				if !writeErr(env.ID, "bad_request", err.Error()) {
					return
				}
				continue
			}
			if err := s.SignalSession(env.SessionID, req.Signal); err != nil {
				if !writeErr(env.ID, errorCodeFor(err), err.Error()) {
					return
				}
				continue
			}
			if !writeOK(env.ID, map[string]bool{"signaled": true}) {
				return
			}

		case MethodSessionDiff:
			diffResp, err := s.SessionDiff(env.SessionID)
			if err != nil {
				if !writeErr(env.ID, errorCodeFor(err), err.Error()) {
					return
				}
				continue
			}
			if !writeOK(env.ID, diffResp) {
				return
			}

		default:
			if !writeErr(env.ID, "unknown_method", fmt.Sprintf("unknown method %q", env.Type)) {
				return
			}
		}
	}
}

type attachedStream struct {
	cancel context.CancelFunc
}

// CreateSession launches a new managed session and registers its durable
// journals: a terminal process, or a driver for a headless backend.
func (s *Server) CreateSession(req CreateSessionRequest) (SessionInfo, error) {
	if req.Agent = strings.TrimSpace(req.Agent); req.Agent == "" && req.Command == "" {
		req.Agent = defaultAgent
	}
	approvalsNote, err := s.approvals(&req)
	if err != nil {
		return SessionInfo{}, err
	}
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

	workDir := expandLeadingTilde(strings.TrimSpace(req.WorkDir))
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
	req.WorkDir = workDir

	if err := s.admitResources(workDir); err != nil {
		return SessionInfo{}, err
	}

	var (
		program    string
		args       []string
		agentLabel = strings.TrimSpace(req.Agent)
	)
	if strings.TrimSpace(req.Command) == "" && agentLabel == AgentNullify {
		if s.nullifyAI == nil {
			return SessionInfo{}, fmt.Errorf("%w: this daemon cannot open the Nullify agent; run `nullify auth login` and restart the daemon", ErrInvalidAction)
		}
	} else {
		program, args, agentLabel, err = s.resolveAgentCommand(req)
		if err != nil {
			return SessionInfo{}, err
		}
	}

	if err := s.reserveSession(id); err != nil {
		return SessionInfo{}, err
	}
	var (
		journalRef          atomic.Pointer[Journal]
		gwProxy             *sessionGatewayProxy
		hooks               *processHooks
		committed           bool
		releaseSubscription func()
	)
	defer func() {
		if !committed {
			if releaseSubscription != nil {
				releaseSubscription()
			}
			s.stopSessionBrowser(id)
			if hooks != nil && hooks.Close != nil {
				hooks.Close()
			}
			if gwProxy != nil {
				gwProxy.Close()
			}
			s.mu.Lock()
			delete(s.creating, id)
			s.mu.Unlock()
		}
	}()

	if req.subscriptionPool != nil {
		home, release, err := s.subscriptions.Acquire(agentLabel, req.subscriptionPool)
		if err != nil {
			return SessionInfo{}, err
		}
		releaseSubscription = release
		req.subscriptionHome = home
	}

	if s.gatewayUpstream != nil {
		sessionDir := filepath.Join(s.baseDir, "sessions", id)
		gwProxy, err = startSessionGatewayProxy(sessionDir, s.gatewayUpstream, func() (string, string) {
			if j := journalRef.Load(); j != nil {
				info := j.Info()
				return info.RemoteID, info.LinkInstance
			}
			return req.RemoteID, req.LinkInstance
		})
		if err != nil {
			return SessionInfo{}, fmt.Errorf("start session gateway proxy: %w", err)
		}
		if gwProxy != nil {
			req.Env = mergeEnv(req.Env, map[string]string{
				gatewayclient.EnvSocket: gwProxy.SocketPath(),
			})
		}
	}

	if s.guest == nil && s.browser == nil && req.Command == "" && slices.Contains(AgentBackends, agentLabel) {
		s.mu.RLock()
		links := s.links
		s.mu.RUnlock()
		if links != nil {
			if chrome, ok := links.cdp.(*agentlink.ChromeLauncher); ok && chrome.Path != "" {
				browser, err := s.startBrowser(chrome.Path, id, "", false)
				if err != nil {
					s.logf("browser tools unavailable for %s: %v", id, err)
				} else {
					s.browsers.Store(id, browser)
				}
			}
		}
	}

	drv, err := s.driverFor(req, id)
	if err != nil {
		return SessionInfo{}, err
	}

	j, err := OpenJournal(s.baseDir, id, s.epoch, s.ringCap)
	if err != nil {
		return SessionInfo{}, err
	}
	journalRef.Store(j)
	acp, err := OpenJournal(s.acpDir(), id, s.epoch, s.ringCap)
	if err != nil {
		_ = j.Close()
		return SessionInfo{}, err
	}
	closeJournals := func() {
		_ = j.Close()
		_ = acp.Close()
	}

	now := time.Now().UTC()
	info := SessionInfo{
		SkipPermissions: req.SkipPermissions,
		ShellOwner:      req.shellOwner,
		ID:              id,
		Name:            name,
		Agent:           agentLabel,
		Status:          StatusRunning,
		WorkDir:         workDir,
		Epoch:           s.epoch,
		CreatedAt:       now,
		UpdatedAt:       now,
		ViaGateway:      req.ViaGateway,
		RemoteID:        req.RemoteID,
		Title:           req.Title,
		Mode:            req.Mode,
		Model:           req.Model,
		OriginKind:      req.OriginKind,
		OriginID:        req.OriginID,
		TokenSource:     tokenSourceFor(req),
		LinkInstance:    req.LinkInstance,
		Custom:          strings.TrimSpace(req.Command) != "",
	}
	sess := &managedSession{
		journal:             j,
		acp:                 acp,
		drv:                 drv,
		gwProxy:             gwProxy,
		releaseSubscription: releaseSubscription,
		done:                make(chan struct{}),
		subs:                make(map[*subscriber]struct{}),
	}

	if drv != nil {
		if err := j.InitState(info); err != nil {
			closeJournals()
			return SessionInfo{}, err
		}
		if err := drv.Start(context.Background(), reporter{s: s, sess: sess}); err != nil {
			closeJournals()
			return SessionInfo{}, fmt.Errorf("start %s session: %w", agentLabel, err)
		}
		sess.pid = drv.PID()
		_ = j.UpdateInfo(func(si *SessionInfo) { si.setPID(sess.pid) })
		if err := s.commitSession(id, sess); err != nil {
			_ = drv.Stop(true)
			closeJournals()
			return SessionInfo{}, err
		}
		committed = true
		s.announceStart(sess, fmt.Sprintf("started %s", agentLabel))
		go s.superviseDriver(sess)
		if approvalsNote != "" {
			s.noteSession(id, approvalsNote)
		}
		if req.Prompt == "" {
			reporter{s: s, sess: sess}.Turn(func() bool { return true })
		}
		s.sendFirstPrompt(sess, req.Prompt)
		return sess.journal.Info(), nil
	}

	hooks, err = s.hooksFor(agentLabel, id, workDir, req.Prompt)
	if err != nil {
		closeJournals()
		return SessionInfo{}, err
	}
	if hooks != nil {
		args = hooks.addTo(args, req.Args)
		req.PTY = true
		req.Env = mergeEnv(req.Env, hooks.Env)
		sess.hooks = hooks
	}

	baseEnv := os.Environ()
	if !req.ViaGateway && s.guest == nil && strings.TrimSpace(req.Command) == "" {
		home, herr := req.providerHome(agentLabel)
		if herr != nil {
			closeJournals()
			return SessionInfo{}, herr
		}
		if home.Dir != "" {
			if _, explicit := req.Env[home.Key]; !explicit {
				req.Env = mergeEnv(req.Env, map[string]string{home.Key: home.Dir})
			}
			if home.Named {
				baseEnv = stripProviderKeys(baseEnv, agentLabel, req.subscriptionHome.Named)
			}
		}
	}

	if req.Cols == 0 || req.Rows == 0 {
		req.Cols, req.Rows = terminalCols, terminalRows
	}
	s.claudeResized(id, req.Cols, req.Rows)
	proc, err := startAgentProcess(s.self, processSpec{
		argv: append([]string{program}, args...), dir: workDir, env: buildSessionEnv(baseEnv, req.Env),
		terminal: req.PTY, cols: req.Cols, rows: req.Rows,
	})
	if err != nil {
		closeJournals()
		return SessionInfo{}, fmt.Errorf("start session process %q: %w", program, err)
	}
	abandon := func() {
		proc.Kill()
		_, _ = proc.Wait()
		closeJournals()
	}
	info.setPID(proc.pid)
	if err := j.InitState(info); err != nil {
		abandon()
		return SessionInfo{}, err
	}
	sess.proc, sess.stdin, sess.ptyMaster, sess.pid = proc, proc.stdin, proc.terminal, proc.pid
	if err := s.commitSession(id, sess); err != nil {
		abandon()
		return SessionInfo{}, err
	}
	committed = true

	if hooks != nil && hooks.Attach != nil {
		hooks.Attach(reporter{s: s, sess: sess})
	}
	s.announceStart(sess, fmt.Sprintf("started %s (pid %d)", agentLabel, proc.pid))

	if approvalsNote != "" {
		s.noteSession(id, approvalsNote)
	}

	go s.superviseSession(sess)

	if hooks != nil && hooks.Prompt {
		_, _ = sess.appendAndBroadcast(JournalEvent{Kind: EventKindInput, Data: req.Prompt})
	} else {
		s.sendFirstPrompt(sess, req.Prompt)
	}
	if hooks != nil && !info.Custom {
		go s.checkClaudeVersion(id, proc.spec.env)
	}
	return sess.journal.Info(), nil
}

// sendFirstPrompt gives a new session its first message. The session shows a
// message that did not reach the agent.
func (s *Server) sendFirstPrompt(sess *managedSession, prompt string) {
	if prompt == "" {
		return
	}
	id := sess.journal.Info().ID
	if err := s.SendInput(id, prompt); err != nil {
		s.logf("send first prompt to %s: %v", id, err)
		s.noteSession(id, "The first message did not reach the agent: "+err.Error())
	}
}

// noteSession shows a note in the session id, on this machine and in Nullify.
func (s *Server) noteSession(id, text string) {
	sess, err := s.lookupSession(id)
	if err != nil {
		s.logf("session %s: %s", id, text)
		return
	}
	if _, err := sess.appendAndBroadcast(JournalEvent{Kind: EventKindStatus, Status: ReasonNotice, Data: text}); err != nil {
		s.logf("journal a note of %s: %v", id, err)
	}
	reporter{s: s, sess: sess}.Update(agentwire.SessionUpdate{
		SessionUpdate: agentwire.UpdateAgentMessage,
		Content:       &agentwire.ContentBlock{Type: "text", Text: text},
		Meta:          &agentwire.UpdateMeta{Nullify: agentwire.UpdateNullify{Reason: ReasonNotice}},
	})
}

// sendFromMachine sends content of the person at this machine: the answer to a
// question in the terminal of Claude, else a message.
func (s *Server) sendFromMachine(id, content string) error {
	answered, err := s.answerInTerminal(id, content)
	if err != nil {
		return err
	}
	if !answered {
		return s.SendInput(id, content)
	}
	sess, err := s.lookupSession(id)
	if err != nil {
		return err
	}
	_, err = sess.appendAndBroadcast(JournalEvent{Kind: EventKindInput, Data: content})
	return err
}

// reserveSession checks the session limit and marks id as being created.
func (s *Server) reserveSession(id string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return ErrServerClosed
	}
	if s.restarting {
		return ErrRestarting
	}
	if s.guest != nil {
		if err := s.guest.take(id); err != nil {
			return err
		}
	}
	if _, exists := s.sessions[id]; exists {
		return fmt.Errorf("%w: %s", ErrSessionExists, id)
	}
	if _, inFlight := s.creating[id]; inFlight {
		return fmt.Errorf("%w: %s", ErrSessionExists, id)
	}
	activeCount := 0
	for _, existing := range s.sessions {
		if isActiveStatus(existing.journal.Info().Status) {
			activeCount++
		}
	}
	if activeCount+len(s.creating) >= s.maxSessions {
		return fmt.Errorf("%w: limit %d", ErrTooManySessions, s.maxSessions)
	}
	s.creating[id] = struct{}{}
	return nil
}

// commitSession registers a started session and counts its supervisor.
func (s *Server) commitSession(id string, sess *managedSession) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return ErrServerClosed
	}
	delete(s.creating, id)
	s.sessions[id] = sess
	s.wg.Add(1)
	return nil
}

func (s *Server) announceStart(sess *managedSession, text string) {
	_, _ = sess.appendAndBroadcast(JournalEvent{
		Kind:   EventKindStatus,
		Status: StatusRunning,
		Data:   text,
	})
	s.recordStatus(sess, StatusRunning, text)
}

func (s *Server) acpDir() string {
	return filepath.Join(s.baseDir, "acp")
}

// dropOrphanRequests closes the requests of a session that a previous daemon
// run raised: their backend is gone, so no answer can reach it.
func (s *Server) dropOrphanRequests(sess *managedSession) {
	for _, req := range sess.journal.Info().Requests {
		s.closeRequest(sess, req.RequestID, agentlink.AnswerValue{}, "", "")
	}
}

func tokenSourceFor(req CreateSessionRequest) string {
	if req.ViaGateway || req.Agent == AgentNullify {
		return agentwire.TokenSourceNullify
	}
	return agentwire.TokenSourceCustomer
}

func mergeEnv(base, extra map[string]string) map[string]string {
	out := make(map[string]string, len(base)+len(extra))
	for k, v := range base {
		out[k] = v
	}
	for k, v := range extra {
		out[k] = v
	}
	return out
}

func expandLeadingTilde(p string) string {
	if p != "~" && !strings.HasPrefix(p, "~/") {
		return p
	}
	home, err := os.UserHomeDir()
	if err != nil || home == "" {
		return p
	}
	if p == "~" {
		return home
	}
	return filepath.Join(home, p[2:])
}

func buildSessionEnv(base []string, overrides map[string]string) []string {
	merged := make(map[string]string, len(overrides))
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

func (s *Server) resolveNullifyBin() string {
	if s.nullifyBin != "" {
		return s.nullifyBin
	}
	if p, err := exec.LookPath("nullify"); err == nil && p != "" {
		return p
	}
	return "nullify"
}

func (s *Server) admitResources(workDir string) error {
	if s.resourceCheck != nil {
		return s.resourceCheck(workDir)
	}
	if err := checkHostResources(s.baseDir); err != nil {
		return err
	}
	if workDir != "" && workDir != s.baseDir {
		if err := checkHostResources(workDir); err != nil {
			return err
		}
	}
	return nil
}

func (req CreateSessionRequest) providerHome(agent string) (providerhome.Home, error) {
	if req.subscriptionHome.Named {
		return req.subscriptionHome, nil
	}
	return providerhome.Resolve(agent)
}

func stripProviderKeys(env []string, agent string, pooled bool) []string {
	drop := map[string]bool{}
	if pooled {
		for _, key := range []string{"ANTHROPIC_API_KEY", "ANTHROPIC_AUTH_TOKEN", "ANTHROPIC_BASE_URL", "CLAUDE_CODE_OAUTH_TOKEN", "OPENAI_API_KEY", "CODEX_API_KEY", "OPENAI_BASE_URL", "CLAUDE_CONFIG_DIR", "CODEX_HOME"} {
			drop[key] = true
		}
	}
	switch agent {
	case "claude-code":
		drop["ANTHROPIC_API_KEY"] = true
		drop["CLAUDE_CODE_OAUTH_TOKEN"] = true
	case "codex":
		drop["OPENAI_API_KEY"] = true
	case "antigravity":
		drop["ANTIGRAVITY_API_KEY"] = true
		drop["GEMINI_API_KEY"] = true
		drop["GOOGLE_API_KEY"] = true
	default:
		return env
	}
	out := make([]string, 0, len(env))
	for _, entry := range env {
		k, _, _ := strings.Cut(entry, "=")
		if drop[k] {
			continue
		}
		out = append(out, entry)
	}
	return out
}

func (s *Server) wrapViaGateway(viaGateway bool, agent string, argv []string) []string {
	if !viaGateway || len(argv) == 0 {
		return argv
	}
	wrapped := make([]string, 0, 6+len(argv))
	wrapped = append(wrapped, s.resolveNullifyBin(), "gateway", "exec", "--provider", gatewayProviderForAgent(agent), "--")
	wrapped = append(wrapped, argv...)
	return wrapped
}

func gatewayProviderForAgent(agent string) string {
	switch agent {
	case "claude-code":
		return "anthropic"
	case "codex":
		return "openai"
	default:
		return "all"
	}
}

func (s *Server) resolveAgentCommand(req CreateSessionRequest) (string, []string, string, error) {
	nullifyBin := s.resolveNullifyBin()
	var program string
	var args []string
	var label string

	if strings.TrimSpace(req.Command) != "" {
		label = strings.TrimSpace(req.Agent)
		if label == "" {
			label = "custom"
		}
		program = req.Command
		args = append([]string(nil), req.Args...)
	} else {
		agent := req.Agent
		label = agent

		switch agent {
		case "claude-code":
			program = "claude"
		case "codex", "cursor-agent", "devin":
			program = agent
		case "antigravity":
			program = antigravityBin()
		case "gateway":
			return nullifyBin, append([]string{"chat", "--backend", "gateway"}, req.Args...), agent, nil
		case "shell":
			shell := os.Getenv("SHELL")
			if shell == "" {
				shell = "/bin/sh"
			}
			program = shell
		default:
			return "", nil, "", fmt.Errorf("%w: unknown agent %q", ErrInvalidAction, agent)
		}
		if req.SkipPermissions {
			args = append(args, skipFlags[agent]...)
		}
		if req.mustAsk {
			args = append(args, askFlags[agent]...)
		}
		if model := strings.TrimSpace(req.Model); model != "" && slices.Contains(AgentBackends, agent) {
			args = append(args, "--model", model)
		}
		args = append(args, req.Args...)
	}

	if req.ViaGateway {
		wrapped := s.wrapViaGateway(true, label, append([]string{program}, args...))
		return wrapped[0], wrapped[1:], label, nil
	}
	return program, args, label, nil
}

func (s *Server) superviseSession(sess *managedSession) {
	defer s.wg.Done()
	defer close(sess.done)

	stdoutTail := newTailBuffer(failureTailMaxBytes)
	stderrTail := newTailBuffer(failureTailMaxBytes)

	var ioWG sync.WaitGroup
	ioWG.Go(func() { streamPipe(sess.proc.stdout, EventKindStdout, "stdout", sess, sess.hooks, stdoutTail) })
	if sess.proc.stderr != nil {
		ioWG.Go(func() { streamPipe(sess.proc.stderr, EventKindStderr, "stderr", sess, nil, stderrTail) })
	}
	exitCode, waitErr := sess.proc.Wait()
	ioWG.Wait()

	sess.mu.Lock()
	wasStopped := sess.stopRequested
	if sess.stdin != nil {
		_ = sess.stdin.Close()
		sess.stdin = nil
	}
	sess.ptyMaster = nil
	sess.pid = 0
	sess.mu.Unlock()

	finalStatus := StatusCompleted
	reason := fmt.Sprintf("exited with code %d", exitCode)
	if wasStopped {
		finalStatus = StatusStopped
	} else if waitErr != nil {
		finalStatus = StatusFailed
		reason = formatProcessFailureReason(exitCode, stderrTail.String(), stdoutTail.String())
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
		Data:     reason,
	})
	s.endSession(sess, finalStatus, reason)
}

// superviseDriver waits for a driver session to end and records its status.
func (s *Server) superviseDriver(sess *managedSession) {
	defer s.wg.Done()
	defer close(sess.done)

	waitErr := sess.drv.Wait()

	sess.mu.Lock()
	wasStopped := sess.stopRequested
	sess.pid = 0
	sess.mu.Unlock()

	finalStatus := StatusCompleted
	reason := "finished"
	switch {
	case wasStopped:
		finalStatus, reason = StatusStopped, "stopped"
	case waitErr != nil:
		finalStatus, reason = StatusFailed, sanitizeFailureReason(waitErr.Error())
	}
	_ = sess.journal.UpdateInfo(func(si *SessionInfo) {
		si.Status = finalStatus
		si.PID = 0
	})
	_, _ = sess.appendAndBroadcast(JournalEvent{Kind: EventKindExit, Status: finalStatus, Data: reason})
	s.endSession(sess, finalStatus, reason)
}

// endSession withdraws the open requests of an ended session and records its
// final status for the agent link.
func (s *Server) endSession(sess *managedSession, status, reason string) {
	if sess.releaseSubscription != nil {
		sess.releaseSubscription()
	}
	s.stopSessionBrowser(sess.journal.Info().ID)
	for _, req := range sess.journal.Info().Requests {
		s.closeRequest(sess, req.RequestID, agentlink.AnswerValue{}, "", "")
	}
	if sess.hooks != nil && sess.hooks.Close != nil {
		sess.hooks.Close()
	}
	if sess.gwProxy != nil {
		sess.gwProxy.Close()
	}
	s.recordStatus(sess, status, reason)
}

func streamPipe(r io.ReadCloser, kind, stream string, sess *managedSession, hooks *processHooks, tail *tailBuffer) {
	defer func() { _ = r.Close() }()
	br := bufio.NewReaderSize(r, 16<<10)
	buf := make([]byte, 4096)
	for {
		n, err := br.Read(buf)
		if n > 0 {
			if hooks != nil && hooks.Output != nil {
				hooks.Output(buf[:n])
			}
			tail.Write(buf[:n])
			sess.teeOutput(buf[:n])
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

// SendInput writes content to a running session's stdin, or gives it to the
// session's driver, and logs an input event.
func (s *Server) SendInput(id, content string) error { return s.sendMessage(id, content, "") }

// sendMessage sends content to the agent of a session. A model that is not empty
// applies from this message on, and an agent that cannot change it returns a
// ModelRefused.
func (s *Server) sendMessage(id, content, model string) error {
	sess, err := s.lookupSession(id)
	if err != nil {
		return err
	}
	if sess.drv != nil {
		info := sess.journal.Info()
		if !isActiveStatus(info.Status) {
			return fmt.Errorf("%w: session %s is %s", ErrInvalidAction, id, info.Status)
		}
		if err := sess.drv.Send(context.Background(), content, model); err != nil {
			return fmt.Errorf("send to session %s: %w", id, err)
		}
		if model != "" {
			if err := sess.journal.UpdateInfo(func(si *SessionInfo) { si.Model = model }); err != nil {
				s.logf("save the model of %s: %v", id, err)
			}
		}
		_, err = sess.appendAndBroadcast(JournalEvent{Kind: EventKindInput, Data: content})
		return err
	}
	if model != "" {
		return ModelRefused("This agent keeps the model that it started with. Start a new session to use another model.")
	}
	if delivered, err := s.claudeDeliver(id, content); err != nil {
		return err
	} else if delivered {
		_, err = sess.appendAndBroadcast(JournalEvent{Kind: EventKindInput, Data: content})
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
	if sess.drv != nil || sess.hooks != nil {
		return s.SendInput(id, content)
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

// ApproveSession answers an open request from the terminal: /approve gives
// allow_once and /deny gives reject_once to the backend.
func (s *Server) ApproveSession(id string, req ApproveRequest) error {
	value, err := answerFromDecision(req.Decision)
	if err != nil {
		return err
	}
	return s.AnswerRequest(context.Background(), id, req.ApprovalID, value, agentwire.ViaHost, "")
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
	s.recordStatus(sess, StatusPaused, "paused")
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
		if len(si.Requests) > 0 {
			si.Status = StatusWaitingApproval
		}
	})
	_, err = sess.appendAndBroadcast(JournalEvent{
		Kind:   EventKindStatus,
		Status: StatusRunning,
		Data:   "resumed",
	})
	s.recordStatus(sess, StatusRunning, "resumed")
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
	drv := sess.drv
	sess.stopRequested = true
	done := sess.done
	sess.mu.Unlock()

	if drv != nil {
		if err := drv.Stop(force); err != nil {
			return fmt.Errorf("stop session %s: %w", id, err)
		}
		select {
		case <-done:
		case <-time.After(3 * time.Second):
		}
		return nil
	}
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

// ResizeSession updates the PTY window size for a PTY-backed running session.
func (s *Server) ResizeSession(id string, cols, rows uint16) error {
	sess, err := s.lookupSession(id)
	if err != nil {
		return err
	}
	if cols == 0 || rows == 0 {
		return fmt.Errorf("%w: cols and rows must be > 0", ErrInvalidAction)
	}
	sess.mu.Lock()
	master := sess.ptyMaster
	sess.mu.Unlock()
	if master == nil {
		return fmt.Errorf("%w: session %s is not attached to a PTY", ErrInvalidAction, id)
	}
	s.claudeResized(id, cols, rows)
	return resizePTY(master, cols, rows)
}

// SignalSession delivers a POSIX signal (for example SIGINT or SIGTERM) to the
// running session process group.
func (s *Server) SignalSession(id, sigName string) error {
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
	return sendProcessGroupSignal(pid, sigName)
}

// SessionDiff returns git diff output for a session's working directory,
// truncated safely below MaxLine so the wire response always fits in one frame.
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

	return capDiffResponse(workDir, diffOut, maxDiffWireBytes), nil
}

func capDiffResponse(workDir, diffOut string, maxWire int) DiffResponse {
	resp := DiffResponse{WorkDir: workDir, Diff: diffOut}
	if raw, err := json.Marshal(resp); err == nil && len(raw) <= maxWire {
		return resp
	}

	origLen := len(diffOut)
	limit := min(origLen, maxWire)
	for limit > 0 {
		for limit > 0 && !utf8.RuneStart(diffOut[limit]) {
			limit--
		}
		omitted := origLen - limit
		candidate := DiffResponse{
			WorkDir:   workDir,
			Diff:      fmt.Sprintf("%s\n... [diff truncated: %d bytes omitted]\n", diffOut[:limit], omitted),
			Truncated: true,
		}
		if raw, err := json.Marshal(candidate); err == nil && len(raw) <= maxWire {
			return candidate
		}
		step := max(limit/8, 4096)
		if step >= limit {
			limit = 0
		} else {
			limit -= step
		}
	}
	return DiffResponse{
		WorkDir:   workDir,
		Diff:      fmt.Sprintf("... [diff truncated: %d bytes omitted]\n", origLen),
		Truncated: true,
	}
}

func isSharedSystemDir(dir string) bool {
	cleaned := filepath.Clean(dir)
	resolved := cleaned
	if eval, err := filepath.EvalSymlinks(cleaned); err == nil {
		resolved = filepath.Clean(eval)
	}
	sysTmp := filepath.Clean(os.TempDir())
	sysTmpResolved := sysTmp
	if eval, err := filepath.EvalSymlinks(sysTmp); err == nil {
		sysTmpResolved = filepath.Clean(eval)
	}

	for _, candidate := range []string{cleaned, resolved} {
		switch candidate {
		case "/", "/tmp", "/private/tmp", "/var/tmp", "/private/var/tmp", "/run", "/var/run", "/dev/shm", sysTmp, sysTmpResolved:
			return true
		}
	}
	return false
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
	case errors.Is(err, ErrTooManySessions):
		return "too_many_sessions"
	case errors.Is(err, ErrResourceSaturated):
		return "resource_saturated"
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
