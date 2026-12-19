package daemon

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

const (
	defaultInitialBackoff  = 1 * time.Second
	defaultMaxBackoff      = 20 * time.Second
	defaultHealthyDuration = 15 * time.Second
)

// CursorStore persists per-host, per-session resume cursors locally.
type CursorStore struct {
	baseDir string
}

// NewCursorStore creates a cursor cache under <baseDir>/cache/.
func NewCursorStore(baseDir string) (*CursorStore, error) {
	if baseDir == "" {
		var err error
		baseDir, err = DefaultBaseDir()
		if err != nil {
			return nil, err
		}
	}
	return &CursorStore{baseDir: baseDir}, nil
}

// CursorPath returns the local file path for a host and session cursor.
func (cs *CursorStore) CursorPath(hostKey, sessionID string) string {
	sum := sha256.Sum256([]byte(hostKey))
	hostHash := hex.EncodeToString(sum[:8])
	return filepath.Join(cs.baseDir, "cache", hostHash, sessionID+".cursor")
}

// Load reads the last persisted cursor, returning the zero cursor if none exists.
func (cs *CursorStore) Load(hostKey, sessionID string) (Cursor, error) {
	if cs == nil || !ValidSessionID(sessionID) {
		return Cursor{}, nil
	}
	data, err := os.ReadFile(cs.CursorPath(hostKey, sessionID))
	if errors.Is(err, os.ErrNotExist) {
		return Cursor{}, nil
	}
	if err != nil {
		return Cursor{}, fmt.Errorf("read cursor cache: %w", err)
	}
	return ParseCursor(strings.TrimSpace(string(data)))
}

// Save atomically persists cursor to disk with 0600 permissions.
func (cs *CursorStore) Save(hostKey, sessionID string, cursor Cursor) error {
	if cs == nil || !ValidSessionID(sessionID) {
		return nil
	}
	return writeFileAtomic(cs.CursorPath(hostKey, sessionID), []byte(cursor.String()+"\n"), journalFilePerm)
}

// Transport dials an NDJSON stream to a local or remote daemon.
type Transport interface {
	Dial(ctx context.Context) (io.ReadWriteCloser, error)
	HostKey() string
}

// LocalSocketTransport connects directly to a local Unix domain socket.
type LocalSocketTransport struct {
	SocketPath string
}

// Dial opens the local Unix domain socket.
func (t LocalSocketTransport) Dial(ctx context.Context) (io.ReadWriteCloser, error) {
	var d net.Dialer
	conn, err := d.DialContext(ctx, "unix", t.SocketPath)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrDaemonNotRunning, err)
	}
	return conn, nil
}

// HostKey identifies the local host in the cursor cache.
func (t LocalSocketTransport) HostKey() string {
	return "local:" + t.SocketPath
}

// SSHStdioTransport invokes `nullify daemon serve --stdio` over OpenSSH with
// noninteractive keepalive options.
type SSHStdioTransport struct {
	Destination string
	RemoteBin   string
	BaseDir     string
}

// SSHArgs returns the OpenSSH arguments used to start the remote stdio bridge.
func (t SSHStdioTransport) SSHArgs() []string {
	remoteBin := strings.TrimSpace(t.RemoteBin)
	if remoteBin == "" {
		remoteBin = "nullify"
	}
	remoteCmd := shellQuote(remoteBin) + " daemon serve --stdio"
	if strings.TrimSpace(t.BaseDir) != "" {
		remoteCmd += " --dir " + shellQuote(t.BaseDir)
	}

	return []string{
		"-T",
		"-o", "BatchMode=yes",
		"-o", "ControlMaster=no",
		"-o", "ControlPath=none",
		"-o", "ForwardAgent=no",
		"-o", "ServerAliveInterval=10",
		"-o", "ServerAliveCountMax=3",
		"-o", "ConnectTimeout=10",
		"--",
		t.Destination,
		remoteCmd,
	}
}

// Dial starts the SSH child process and exposes its stdin/stdout as a stream.
func (t SSHStdioTransport) Dial(ctx context.Context) (io.ReadWriteCloser, error) {
	cmd := exec.CommandContext(ctx, "ssh", t.SSHArgs()...)
	stdin, err := cmd.StdinPipe()
	if err != nil {
		return nil, fmt.Errorf("ssh stdin pipe: %w", err)
	}
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		_ = stdin.Close()
		return nil, fmt.Errorf("ssh stdout pipe: %w", err)
	}
	if err := cmd.Start(); err != nil {
		_ = stdin.Close()
		return nil, fmt.Errorf("start ssh transport: %w", err)
	}
	return &processStream{cmd: cmd, r: stdout, w: stdin}, nil
}

// HostKey returns a stable identifier for this SSH target.
func (t SSHStdioTransport) HostKey() string {
	return "ssh:" + t.Destination
}

func shellQuote(s string) string {
	return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'"
}

type processStream struct {
	cmd       *exec.Cmd
	r         io.ReadCloser
	w         io.WriteCloser
	closeOnce sync.Once
}

func (p *processStream) Read(b []byte) (int, error) {
	return p.r.Read(b)
}

func (p *processStream) Write(b []byte) (int, error) {
	return p.w.Write(b)
}

func (p *processStream) Close() error {
	var firstErr error
	p.closeOnce.Do(func() {
		if err := p.w.Close(); err != nil && firstErr == nil {
			firstErr = err
		}
		if err := p.r.Close(); err != nil && firstErr == nil {
			firstErr = err
		}
		if p.cmd.Process != nil {
			_ = p.cmd.Process.Kill()
		}
		_ = p.cmd.Wait()
	})
	return firstErr
}

// Client speaks nullify-daemon/1 over any Transport and maintains local cursors.
type Client struct {
	Transport         Transport
	Cursors           *CursorStore
	HeartbeatInterval time.Duration
	HeartbeatTimeout  time.Duration
	InitialBackoff    time.Duration
	MaxBackoff        time.Duration
	HealthyThreshold  time.Duration
	Now               func() time.Time
	Sleep             func(context.Context, time.Duration) error

	reqSeq atomic.Uint64
}

// NewLocalClient returns a client connected to a local Unix socket.
func NewLocalClient(socketPath, baseDir string) *Client {
	cs, _ := NewCursorStore(baseDir)
	return &Client{
		Transport: LocalSocketTransport{SocketPath: socketPath},
		Cursors:   cs,
	}
}

// NewSSHClient returns a client connected to a remote host over SSH stdio.
func NewSSHClient(destination, remoteBin, localBaseDir string) *Client {
	cs, _ := NewCursorStore(localBaseDir)
	return &Client{
		Transport: SSHStdioTransport{
			Destination: destination,
			RemoteBin:   remoteBin,
		},
		Cursors: cs,
	}
}

func (c *Client) nextID() string {
	return fmt.Sprintf("req-%d", c.reqSeq.Add(1))
}

func (c *Client) now() time.Time {
	if c.Now != nil {
		return c.Now()
	}
	return time.Now()
}

func (c *Client) sleep(ctx context.Context, d time.Duration) error {
	if c.Sleep != nil {
		return c.Sleep(ctx, d)
	}
	timer := time.NewTimer(d)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-timer.C:
		return nil
	}
}

func (c *Client) dialAndHandshake(ctx context.Context) (io.ReadWriteCloser, *Reader, *Writer, HelloResponse, error) {
	stream, err := c.Transport.Dial(ctx)
	if err != nil {
		return nil, nil, nil, HelloResponse{}, err
	}

	done := make(chan struct{})
	watcherDone := make(chan struct{})
	go func() {
		defer close(watcherDone)
		select {
		case <-ctx.Done():
			_ = stream.Close()
		case <-done:
		}
	}()
	stopWatcher := func() {
		close(done)
		<-watcherDone
	}

	fail := func(cause error) (io.ReadWriteCloser, *Reader, *Writer, HelloResponse, error) {
		_ = stream.Close()
		stopWatcher()
		if ctx.Err() != nil {
			return nil, nil, nil, HelloResponse{}, ctx.Err()
		}
		return nil, nil, nil, HelloResponse{}, cause
	}

	reader := NewReader(stream, MaxLine)
	writer := NewWriter(stream)

	helloID := c.nextID()
	helloEnv, err := NewRequest(helloID, TypeHello, "", HelloRequest{
		Protocol: ProtocolName,
		Client:   "nullify-cli",
	})
	if err != nil {
		return fail(err)
	}
	if err := writer.WriteContext(ctx, helloEnv); err != nil {
		return fail(err)
	}

	resp, err := reader.SkipPreamble([]byte(`{"v":`))
	if err != nil {
		return fail(err)
	}
	if resp.V != ProtocolVersion {
		return fail(ErrVersionMismatch)
	}
	if resp.Type == TypeError && resp.Error != nil {
		return fail(resp.Error)
	}

	var hello HelloResponse
	if err := resp.DecodePayload(&hello); err != nil {
		return fail(err)
	}

	stopWatcher()
	if err := ctx.Err(); err != nil {
		_ = stream.Close()
		return nil, nil, nil, HelloResponse{}, err
	}
	return stream, reader, writer, hello, nil
}

func (c *Client) callUnary(ctx context.Context, method, sessionID string, reqPayload, respDst any) error {
	stream, reader, writer, _, err := c.dialAndHandshake(ctx)
	if err != nil {
		return err
	}
	defer func() { _ = stream.Close() }()

	done := make(chan struct{})
	watcherDone := make(chan struct{})
	go func() {
		defer close(watcherDone)
		select {
		case <-ctx.Done():
			_ = stream.Close()
		case <-done:
		}
	}()
	defer func() {
		close(done)
		<-watcherDone
	}()

	reqID := c.nextID()
	env, err := NewRequest(reqID, method, sessionID, reqPayload)
	if err != nil {
		return err
	}
	if err := writer.WriteContext(ctx, env); err != nil {
		return err
	}

	for {
		reply, err := reader.Next()
		if err != nil {
			if ctx.Err() != nil {
				return ctx.Err()
			}
			return err
		}
		if reply.Type == TypePing {
			_ = writer.WriteContext(ctx, Envelope{V: ProtocolVersion, ID: reply.ID, Type: TypePong})
			continue
		}
		if reply.Type == TypePong {
			continue
		}
		if reply.ID != reqID {
			continue
		}
		if reply.Type == TypeError {
			if reply.Error != nil {
				return reply.Error
			}
			return errors.New("daemon returned error")
		}
		if respDst != nil {
			return reply.DecodePayload(respDst)
		}
		return nil
	}
}

// Hello verifies daemon reachability and returns daemon metadata.
func (c *Client) Hello(ctx context.Context) (HelloResponse, error) {
	stream, _, _, hello, err := c.dialAndHandshake(ctx)
	if err != nil {
		return HelloResponse{}, err
	}
	_ = stream.Close()
	return hello, nil
}

// CreateSession creates and starts a new session on the daemon.
func (c *Client) CreateSession(ctx context.Context, req CreateSessionRequest) (SessionInfo, error) {
	var info SessionInfo
	err := c.callUnary(ctx, MethodSessionCreate, req.ID, req, &info)
	return info, err
}

// ListSessions retrieves all sessions managed by the daemon.
func (c *Client) ListSessions(ctx context.Context) ([]SessionInfo, error) {
	var resp ListSessionsResponse
	if err := c.callUnary(ctx, MethodSessionList, "", nil, &resp); err != nil {
		return nil, err
	}
	return resp.Sessions, nil
}

// GetSession retrieves metadata for one session.
func (c *Client) GetSession(ctx context.Context, sessionID string) (SessionInfo, error) {
	var info SessionInfo
	err := c.callUnary(ctx, MethodSessionGet, sessionID, nil, &info)
	return info, err
}

// SendInput sends input text to a running session.
func (c *Client) SendInput(ctx context.Context, sessionID, content string) error {
	return c.callUnary(ctx, MethodSessionSend, sessionID, SendRequest{Content: content}, nil)
}

// SteerSession sends a steering instruction to a running session.
func (c *Client) SteerSession(ctx context.Context, sessionID, content string) error {
	return c.callUnary(ctx, MethodSessionSteer, sessionID, SteerRequest{Content: content}, nil)
}

// ApproveSession submits an approval or denial decision to a session.
func (c *Client) ApproveSession(ctx context.Context, sessionID string, req ApproveRequest) error {
	return c.callUnary(ctx, MethodSessionApprove, sessionID, req, nil)
}

// PauseSession suspends a running session.
func (c *Client) PauseSession(ctx context.Context, sessionID string) error {
	return c.callUnary(ctx, MethodSessionPause, sessionID, nil, nil)
}

// ResumeSession resumes a paused session.
func (c *Client) ResumeSession(ctx context.Context, sessionID string) error {
	return c.callUnary(ctx, MethodSessionResume, sessionID, nil, nil)
}

// StopSession terminates a running session.
func (c *Client) StopSession(ctx context.Context, sessionID string, force bool) error {
	return c.callUnary(ctx, MethodSessionStop, sessionID, StopRequest{Force: force}, nil)
}

// SessionDiff fetches git diff output from a session's working directory.
func (c *Client) SessionDiff(ctx context.Context, sessionID string) (DiffResponse, error) {
	var resp DiffResponse
	err := c.callUnary(ctx, MethodSessionDiff, sessionID, nil, &resp)
	return resp, err
}

// QueuedCommand represents a prompt, steer, or approval buffered while offline.
type QueuedCommand struct {
	Method  string
	Payload json.RawMessage
}

// AttachCallbacks receives events and lifecycle notifications during a resilient attach loop.
type AttachCallbacks struct {
	InitialCursor *Cursor
	StopOnExit    bool
	OnAttached    func(AttachResponse)
	OnRollback    func(resumeAfter uint64)
	OnReplayDone  func(lastSeq uint64)
	OnEvent       func(JournalEvent)
	OnDisconnect  func(err error, retryIn time.Duration)
}

// AttachSession manages an automatically reconnecting session stream with
// offline command buffering and local cursor persistence.
type AttachSession struct {
	client    *Client
	sessionID string
	callbacks AttachCallbacks

	mu          sync.Mutex
	cursor      Cursor
	pending     []QueuedCommand
	activeWrite *Writer
	flushNotify chan struct{}
}

// NewAttachSession creates a resilient stream controller for sessionID.
func (c *Client) NewAttachSession(sessionID string, cb AttachCallbacks) *AttachSession {
	as := &AttachSession{
		client:      c,
		sessionID:   sessionID,
		callbacks:   cb,
		flushNotify: make(chan struct{}, 1),
	}
	if cb.InitialCursor != nil {
		as.cursor = *cb.InitialCursor
	} else if c.Cursors != nil {
		if loaded, err := c.Cursors.Load(c.Transport.HostKey(), sessionID); err == nil {
			as.cursor = loaded
		}
	}
	return as
}

// Cursor returns the latest confirmed cursor received from the daemon.
func (a *AttachSession) Cursor() Cursor {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.cursor
}

// QueueSend queues input for immediate delivery or replay upon reconnect.
func (a *AttachSession) QueueSend(content string) error {
	return a.enqueue(MethodSessionSend, SendRequest{Content: content})
}

// QueueSteer queues a steering instruction for immediate delivery or replay upon reconnect.
func (a *AttachSession) QueueSteer(content string) error {
	return a.enqueue(MethodSessionSteer, SteerRequest{Content: content})
}

// QueueApprove queues an approval decision for immediate delivery or replay upon reconnect.
func (a *AttachSession) QueueApprove(req ApproveRequest) error {
	return a.enqueue(MethodSessionApprove, req)
}

func (a *AttachSession) enqueue(method string, payload any) error {
	raw, err := marshalPayload(payload)
	if err != nil {
		return err
	}
	a.mu.Lock()
	a.pending = append(a.pending, QueuedCommand{Method: method, Payload: raw})
	a.mu.Unlock()
	select {
	case a.flushNotify <- struct{}{}:
	default:
	}
	return nil
}

func (a *AttachSession) flushPending(ctx context.Context, writer *Writer) error {
	for {
		a.mu.Lock()
		if len(a.pending) == 0 {
			a.mu.Unlock()
			return nil
		}
		cmd := a.pending[0]
		a.mu.Unlock()

		env := Envelope{
			V:         ProtocolVersion,
			ID:        a.client.nextID(),
			Type:      cmd.Method,
			SessionID: a.sessionID,
			Payload:   cmd.Payload,
		}
		if err := writer.WriteContext(ctx, env); err != nil {
			return err
		}

		a.mu.Lock()
		if len(a.pending) > 0 {
			a.pending = a.pending[1:]
		}
		a.mu.Unlock()
	}
}

// Run maintains the attach stream across disconnects until ctx is canceled or
// the session exits (when StopOnExit is true).
func (a *AttachSession) Run(ctx context.Context) error {
	initialBackoff := a.client.InitialBackoff
	if initialBackoff <= 0 {
		initialBackoff = defaultInitialBackoff
	}
	maxBackoff := a.client.MaxBackoff
	if maxBackoff <= 0 {
		maxBackoff = defaultMaxBackoff
	}
	healthyThreshold := a.client.HealthyThreshold
	if healthyThreshold <= 0 {
		healthyThreshold = defaultHealthyDuration
	}

	delay := initialBackoff
	for {
		if ctx.Err() != nil {
			return ctx.Err()
		}

		connectedAt, exited, err := a.runOnce(ctx)
		if exited {
			return nil
		}
		if ctx.Err() != nil {
			return ctx.Err()
		}

		if !connectedAt.IsZero() && a.client.now().Sub(connectedAt) >= healthyThreshold {
			delay = initialBackoff
		}

		if a.callbacks.OnDisconnect != nil {
			a.callbacks.OnDisconnect(err, delay)
		}
		if sleepErr := a.client.sleep(ctx, delay); sleepErr != nil {
			return sleepErr
		}
		delay = min(delay*2, maxBackoff)
	}
}

func (a *AttachSession) runOnce(ctx context.Context) (time.Time, bool, error) {
	stream, reader, writer, _, err := a.client.dialAndHandshake(ctx)
	if err != nil {
		return time.Time{}, false, err
	}
	defer func() { _ = stream.Close() }()

	connCtx, cancel := context.WithCancel(ctx)
	var bgWG sync.WaitGroup
	defer func() {
		cancel()
		_ = stream.Close()
		bgWG.Wait()
	}()

	bgWG.Add(1)
	go func() {
		defer bgWG.Done()
		<-connCtx.Done()
		_ = stream.Close()
	}()

	a.mu.Lock()
	cur := a.cursor
	a.mu.Unlock()

	attachID := a.client.nextID()
	attachEnv, err := NewRequest(attachID, MethodSessionAttach, a.sessionID, AttachRequest{
		SinceEpoch: cur.Epoch,
		SinceSeq:   cur.Seq,
	})
	if err != nil {
		return time.Time{}, false, err
	}
	if err := writer.WriteContext(connCtx, attachEnv); err != nil {
		return time.Time{}, false, err
	}

	// Wait for attach acknowledgement.
	var ack AttachResponse
	for {
		env, err := reader.Next()
		if err != nil {
			return time.Time{}, false, err
		}
		if env.Type == TypePing {
			_ = writer.WriteContext(connCtx, Envelope{V: ProtocolVersion, ID: env.ID, Type: TypePong})
			continue
		}
		if env.Type == TypePong {
			continue
		}
		if env.ID != attachID {
			continue
		}
		if env.Type == TypeError {
			if env.Error != nil {
				return time.Time{}, false, env.Error
			}
			return time.Time{}, false, errors.New("attach failed")
		}
		if err := env.DecodePayload(&ack); err != nil {
			return time.Time{}, false, err
		}
		break
	}

	connectedAt := a.client.now()

	a.mu.Lock()
	prevSeq := a.cursor.Seq
	if ack.ResumeAfter < prevSeq {
		a.cursor = Cursor{Epoch: ack.CurrentEpoch, Seq: ack.ResumeAfter}
		if a.client.Cursors != nil {
			_ = a.client.Cursors.Save(a.client.Transport.HostKey(), a.sessionID, a.cursor)
		}
	}
	a.activeWrite = writer
	a.mu.Unlock()
	defer func() {
		a.mu.Lock()
		a.activeWrite = nil
		a.mu.Unlock()
	}()

	if ack.ResumeAfter < prevSeq && a.callbacks.OnRollback != nil {
		a.callbacks.OnRollback(ack.ResumeAfter)
	}
	if a.callbacks.OnAttached != nil {
		a.callbacks.OnAttached(ack)
	}

	// Flush offline commands queued before or during reconnect.
	if err := a.flushPending(connCtx, writer); err != nil {
		return connectedAt, false, err
	}

	hbInterval := a.client.HeartbeatInterval
	if hbInterval <= 0 {
		hbInterval = DefaultHeartbeatInterval
	}
	hbTimeout := a.client.HeartbeatTimeout
	if hbTimeout <= 0 {
		hbTimeout = DefaultHeartbeatTimeout
	}

	var lastInbound atomic.Int64
	lastInbound.Store(a.client.now().UnixNano())

	bgErr := make(chan error, 2)

	// Flush loop for commands submitted while attached.
	bgWG.Add(1)
	go func() {
		defer bgWG.Done()
		for {
			select {
			case <-connCtx.Done():
				return
			case <-a.flushNotify:
				if err := a.flushPending(connCtx, writer); err != nil {
					bgErr <- err
					cancel()
					return
				}
			}
		}
	}()

	// Heartbeat loop.
	bgWG.Add(1)
	go func() {
		defer bgWG.Done()
		ticker := time.NewTicker(hbInterval)
		defer ticker.Stop()
		for {
			select {
			case <-connCtx.Done():
				return
			case <-ticker.C:
				last := time.Unix(0, lastInbound.Load())
				if a.client.now().Sub(last) > hbTimeout {
					bgErr <- ErrHeartbeatTimeout
					cancel()
					return
				}
				if err := writer.WriteContext(connCtx, Envelope{
					V:    ProtocolVersion,
					Type: TypePing,
				}); err != nil {
					bgErr <- err
					cancel()
					return
				}
			}
		}
	}()

	for {
		env, err := reader.Next()
		if err != nil {
			select {
			case bErr := <-bgErr:
				return connectedAt, false, bErr
			default:
				return connectedAt, false, err
			}
		}
		lastInbound.Store(a.client.now().UnixNano())

		switch env.Type {
		case TypePing:
			_ = writer.WriteContext(connCtx, Envelope{V: ProtocolVersion, ID: env.ID, Type: TypePong})
		case TypePong, TypeOK:
		case TypeError:
			if env.Error != nil {
				return connectedAt, false, env.Error
			}
			return connectedAt, false, errors.New("daemon stream error")
		case TypeReplayDone:
			if a.callbacks.OnReplayDone != nil {
				a.callbacks.OnReplayDone(env.Seq)
			}
			if a.callbacks.StopOnExit && !isActiveStatus(ack.Session.Status) {
				return connectedAt, true, nil
			}
		case TypeEvent:
			var ev JournalEvent
			if err := env.DecodePayload(&ev); err != nil {
				continue
			}
			a.mu.Lock()
			dup := a.cursor.Epoch == ev.Epoch && ev.Seq <= a.cursor.Seq
			if !dup {
				a.cursor = Cursor{Epoch: ev.Epoch, Seq: ev.Seq}
				if a.client.Cursors != nil {
					_ = a.client.Cursors.Save(a.client.Transport.HostKey(), a.sessionID, a.cursor)
				}
			}
			a.mu.Unlock()
			if dup {
				continue
			}
			if a.callbacks.OnEvent != nil {
				a.callbacks.OnEvent(ev)
			}
			if a.callbacks.StopOnExit && ev.Kind == EventKindExit {
				return connectedAt, true, nil
			}
		}
	}
}
