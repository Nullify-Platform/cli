package chat

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"math/rand/v2"
	"net/http"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/coder/websocket"
	"go.uber.org/zap/zapcore"

	"github.com/nullify-platform/cli/internal/broadcast"
	"github.com/nullify-platform/cli/internal/logger"
)

const (
	// maxOutboundBytes is the largest action the client sends. The server accepts 128 KB.
	maxOutboundBytes = 120 * 1000
	// recentIDCount is how many frame ids the client keeps to drop replayed frames.
	recentIDCount = 4096
)

// TokenFuncs adapts two functions to a broadcast.TokenSource.
type TokenFuncs struct {
	Get   func(ctx context.Context) (string, error)
	Fresh func(ctx context.Context) (string, error)
}

// Token calls Get.
func (f TokenFuncs) Token(ctx context.Context) (string, error) { return f.Get(ctx) }

// Refresh calls Fresh.
func (f TokenFuncs) Refresh(ctx context.Context) (string, error) { return f.Fresh(ctx) }

// Config configures a Session.
type Config struct {
	// URL is the broadcast websocket URL, see broadcast.URL.
	URL string
	// Origin is the Origin header.
	Origin string
	// UserAgent is the User-Agent header.
	UserAgent string
	// Tenant is the tenant of the chat.
	Tenant Tenant
	// ChatID is the chat to subscribe to.
	ChatID string
	// Tokens gives the token for each dial.
	Tokens broadcast.TokenSource
	// HTTPClient makes the handshake request. It must not add a bearer header.
	HTTPClient *http.Client
	// PingInterval is the time between keep-alive pings.
	PingInterval time.Duration
	// MaxSocketAge is the age after which SendMessage opens a new connection first. The server closes connections
	// after two hours.
	MaxSocketAge time.Duration
	// DialTimeout is the longest wait for one websocket handshake. A server that accepts the connection but never
	// answers the upgrade would otherwise hang the dial.
	DialTimeout time.Duration
	// AckTimeout is the longest wait for the subscription acknowledgement.
	AckTimeout time.Duration
	// BackoffBase and BackoffCap bound the full-jitter reconnect backoff.
	BackoffBase time.Duration
	BackoffCap  time.Duration
	// MaxAttempts is the number of reconnect attempts before the session gives up.
	MaxAttempts int
	// Now returns the current time.
	Now func() time.Time
}

// DefaultConfig returns the production settings. The caller sets URL, Tenant, ChatID and Tokens.
func DefaultConfig() Config {
	return Config{
		Origin:       broadcast.DefaultOrigin,
		HTTPClient:   &http.Client{},
		PingInterval: 20 * time.Second,
		MaxSocketAge: time.Hour + 45*time.Minute,
		DialTimeout:  30 * time.Second,
		AckTimeout:   30 * time.Second,
		BackoffBase:  time.Second,
		BackoffCap:   30 * time.Second,
		MaxAttempts:  6,
		Now:          time.Now,
	}
}

// Event is one event from a Session.
type Event interface {
	isEvent()
}

// Connected reports that the session is subscribed. Resumed is set after a reconnect. Planned is set when the
// session reconnected on purpose before a send, so no frame was lost.
type Connected struct {
	Resumed bool
	Planned bool
	// Replayed means the subscription resumed from the last received cursor.
	Replayed bool
}

// Reconnecting reports a reconnect attempt after the connection dropped.
type Reconnecting struct {
	Attempt int
	Max     int
	Err     error
}

// FrameEvent carries one chat frame.
type FrameEvent struct {
	Frame Frame
}

// Fatal reports that the session stopped. The session sends no more events.
type Fatal struct {
	Err error
}

// ClockSkew reports that the local clock differs from the server clock by more than maxClockOffset, so the session
// could not correct local tool call deadlines for it. A session reports it once.
type ClockSkew struct {
	Offset time.Duration
}

// ClockSkewNotice is the line shown for ClockSkew.
const ClockSkewNotice = "This computer's clock differs from Nullify's by more than 10 minutes, so local actions may not run. " +
	"Set the clock to the correct time."

func (Connected) isEvent()    {}
func (Reconnecting) isEvent() {}
func (FrameEvent) isEvent()   {}
func (Fatal) isEvent()        {}
func (ClockSkew) isEvent()    {}

// Session is a subscription to one chat over the broadcast websocket. It reconnects after errors and resumes from
// the last replay cursor.
type Session struct {
	cfg    Config
	log    *logger.Logger
	debug  bool
	events chan Event
	quit   chan struct{}
	wg     sync.WaitGroup
	seen   *recentIDs
	// clockOffset is the server clock minus the local clock, in nanoseconds, from the last handshake.
	clockOffset atomic.Int64
	// clockMeasured is set once a handshake gave a valid clock offset.
	clockMeasured atomic.Bool
	skewSent      atomic.Bool

	mu          sync.Mutex
	conn        *broadcast.Conn
	ready       chan struct{}
	isReady     bool
	terminalErr error
	connectedAt time.Time
	cursor      string
	planned     bool
	closed      bool
}

// Open dials the chat websocket, subscribes to cfg.ChatID and waits for the acknowledgement. A refused handshake
// returns ErrHandshakeRefused and a refused subscription returns ErrChatRefused. At debug level, the logger of ctx
// gets the connection, every frame and every sent action, without tokens, cookies or message text.
func Open(ctx context.Context, cfg Config) (*Session, error) {
	log := logger.L(ctx)
	s := &Session{
		cfg:    cfg,
		log:    log,
		debug:  log.Core().Enabled(zapcore.DebugLevel),
		events: make(chan Event, 256),
		quit:   make(chan struct{}),
		seen:   newRecentIDs(recentIDCount),
		ready:  make(chan struct{}),
	}

	conn, err := s.connect(ctx, false)
	if err != nil {
		return nil, err
	}
	s.markReady(conn)

	s.wg.Add(1)
	go s.supervise(conn)
	return s, nil
}

// Events returns the session events. The channel closes after Close.
func (s *Session) Events() <-chan Event {
	return s.events
}

// ChatID returns the chat of the session.
func (s *Session) ChatID() string {
	return s.cfg.ChatID
}

// SendMessage sends one user message. When the connection is older than MaxSocketAge it reconnects first.
func (s *Session) SendMessage(ctx context.Context, m Message) error {
	s.reconnectIfOld()

	return s.send(ctx, sendMessageAction{
		Action:            "sendMessage",
		ChatID:            s.cfg.ChatID,
		RequestID:         m.RequestID,
		Message:           m.Text,
		ExtraSystemPrompt: m.ExtraSystemPrompt,
		OwnerProvider:     s.cfg.Tenant.Owner,
		ApprovalsEnabled:  true,
		LocalTools:        m.LocalTools,
		LocalRepository:   m.LocalRepository,
		Mode:              m.Mode,
		ModelID:           m.ModelID,
	})
}

// CancelTurn asks the server to stop turn requestID.
func (s *Session) CancelTurn(ctx context.Context, requestID string) error {
	return s.send(ctx, controlAction{Action: "cancelTurn", ChatID: s.cfg.ChatID, TenantID: s.cfg.Tenant.ID, RequestID: requestID})
}

// Approve approves a pending server action.
func (s *Session) Approve(ctx context.Context, actionID string) error {
	return s.send(ctx, controlAction{Action: "approveAction", ChatID: s.cfg.ChatID, TenantID: s.cfg.Tenant.ID, ActionID: actionID})
}

// Deny denies a pending server action.
func (s *Session) Deny(ctx context.Context, actionID string) error {
	return s.send(ctx, controlAction{Action: "denyAction", ChatID: s.cfg.ChatID, TenantID: s.cfg.Tenant.ID, ActionID: actionID})
}

// Reconnect drops the connection and connects again, for a connection that stopped delivering frames. The session
// reports Reconnecting and then Connected with Resumed set, as after a dropped connection. Reconnect does not block:
// the connection closes on its own goroutine.
func (s *Session) Reconnect() {
	s.mu.Lock()
	defer s.mu.Unlock()

	if s.closed || !s.isReady {
		return
	}
	s.markNotReadyLocked()
	conn := s.conn
	s.wg.Add(1)
	go func() {
		defer s.wg.Done()
		_ = conn.CloseNow()
	}()
}

// Close closes the connection, stops every goroutine of the session and closes the events channel.
func (s *Session) Close() {
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		return
	}
	s.closed = true
	close(s.quit)
	conn := s.conn
	s.mu.Unlock()

	if conn != nil {
		_ = conn.Close(websocket.StatusNormalClosure, "")
	}
	s.wg.Wait()
	close(s.events)
}

// send writes action as JSON. It does not escape <, > and &, which would take six bytes each of the size limit.
func (s *Session) send(ctx context.Context, action any) error {
	var buf bytes.Buffer
	encoder := json.NewEncoder(&buf)
	encoder.SetEscapeHTML(false)
	if err := encoder.Encode(action); err != nil {
		return fmt.Errorf("encode action: %w", err)
	}
	payload := bytes.TrimSuffix(buf.Bytes(), []byte("\n"))
	if len(payload) > maxOutboundBytes {
		return fmt.Errorf("%w (%d bytes, limit %d)", ErrMessageTooLarge, len(payload), maxOutboundBytes)
	}
	s.logAction(action, len(payload))

	conn, err := s.waitReady(ctx)
	if err != nil {
		return err
	}
	return conn.Send(ctx, payload)
}

func (s *Session) waitReady(ctx context.Context) (*broadcast.Conn, error) {
	for {
		s.mu.Lock()
		if s.closed {
			s.mu.Unlock()
			return nil, ErrClosed
		}
		if err := s.terminalErr; err != nil {
			s.mu.Unlock()
			return nil, err
		}
		ready, conn, isReady := s.ready, s.conn, s.isReady
		s.mu.Unlock()

		if isReady {
			return conn, nil
		}
		select {
		case <-ready:
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-s.quit:
			return nil, ErrClosed
		}
	}
}

func (s *Session) reconnectIfOld() {
	s.mu.Lock()
	if !s.isReady || s.cfg.MaxSocketAge <= 0 || s.cfg.Now().Sub(s.connectedAt) < s.cfg.MaxSocketAge {
		s.mu.Unlock()
		return
	}
	s.planned = true
	s.markNotReadyLocked()
	conn := s.conn
	s.mu.Unlock()

	_ = conn.Close(websocket.StatusNormalClosure, "")
}

// markReady makes conn the connection of the session. It returns false when the session is closed, and the caller
// then closes conn.
func (s *Session) markReady(conn *broadcast.Conn) bool {
	s.mu.Lock()
	defer s.mu.Unlock()

	if s.closed {
		return false
	}
	s.conn = conn
	s.connectedAt = s.cfg.Now()
	if !s.isReady {
		close(s.ready)
		s.isReady = true
	}
	return true
}

func (s *Session) markNotReadyLocked() {
	if s.isReady {
		s.ready = make(chan struct{})
		s.isReady = false
	}
}

func (s *Session) fail(err error) {
	s.mu.Lock()
	s.terminalErr = err
	close(s.ready)
	s.mu.Unlock()

	s.emit(Fatal{Err: err})
}

// supervise serves the connection and reconnects after it fails, until the session closes or gives up.
func (s *Session) supervise(conn *broadcast.Conn) {
	defer s.wg.Done()

	lateFailures := 0
	for {
		err := s.serve(conn)

		s.mu.Lock()
		closed, planned, replay := s.closed, s.planned, s.cursor != ""
		s.planned = false
		s.markNotReadyLocked()
		s.mu.Unlock()
		if closed {
			return
		}
		if isFatal(err) {
			s.fail(err)
			return
		}

		if errors.Is(err, errSubscribeFailed) {
			lateFailures++
		} else {
			lateFailures = 0
		}
		next, err := s.reconnect(err, planned, max(0, lateFailures-1))
		if err != nil {
			s.fail(err)
			return
		}
		if next == nil {
			return
		}
		if !s.markReady(next) {
			_ = next.CloseNow()
			return
		}
		s.emit(Connected{Resumed: true, Planned: planned, Replayed: replay})
		conn = next
	}
}

// reconnect dials again until a connection is subscribed, the attempts run out or the session closes. It returns a
// nil connection and a nil error when the session closes.
func (s *Session) reconnect(cause error, planned bool, attempt int) (*broadcast.Conn, error) {
	ctx, cancel := s.untilClosed()
	defer cancel()

	if planned {
		conn, err := s.connect(ctx, true)
		if err == nil {
			return conn, nil
		}
		cause = err
	}

	for attempt < s.cfg.MaxAttempts {
		attempt++
		s.emit(Reconnecting{Attempt: attempt, Max: s.cfg.MaxAttempts, Err: cause})

		timer := time.NewTimer(s.backoff(attempt))
		select {
		case <-timer.C:
		case <-s.quit:
			timer.Stop()
			return nil, nil
		}

		conn, err := s.connect(ctx, true)
		if err == nil {
			return conn, nil
		}
		if ctx.Err() != nil {
			return nil, nil
		}
		if isFatal(err) {
			return nil, err
		}
		cause = err
	}
	return nil, fmt.Errorf("%w after %d attempts: %w", ErrReconnectsExhausted, attempt, cause)
}

// untilClosed returns a context that ends when the session closes.
func (s *Session) untilClosed() (context.Context, context.CancelFunc) {
	ctx, cancel := context.WithCancel(context.Background())
	go func() {
		select {
		case <-s.quit:
			cancel()
		case <-ctx.Done():
		}
	}()
	return ctx, cancel
}

func (s *Session) backoff(attempt int) time.Duration {
	ceiling := s.cfg.BackoffBase << (attempt - 1)
	if ceiling <= 0 || ceiling > s.cfg.BackoffCap {
		ceiling = s.cfg.BackoffCap
	}
	if ceiling <= 0 {
		return 0
	}
	return rand.N(ceiling) + 1
}

func isFatal(err error) bool {
	return errors.Is(err, ErrHandshakeRefused) || errors.Is(err, ErrChatRefused) || errors.Is(err, ErrProtocolVersion)
}

// connect dials, subscribes and reads until the subscription is acknowledged. Chat frames read before the
// acknowledgement are delivered as events.
func (s *Session) connect(ctx context.Context, resume bool) (*broadcast.Conn, error) {
	conn, err := s.dial(ctx)
	if err != nil {
		return nil, err
	}

	subscribe := broadcast.Subscription{RunKind: "chat", RunID: s.cfg.ChatID, StartAtLatest: true}
	s.mu.Lock()
	if resume && s.cursor != "" {
		subscribe.SinceID, subscribe.StartAtLatest = s.cursor, false
	}
	s.mu.Unlock()
	s.log.Debug("chat wire: subscribe", logger.String("chatId", s.cfg.ChatID), logger.String("sinceId", subscribe.SinceID))

	ackCtx, cancel := context.WithTimeout(ctx, s.cfg.AckTimeout)
	defer cancel()

	if err := conn.Subscribe(ackCtx, subscribe); err != nil {
		_ = conn.CloseNow()
		return nil, err
	}

	for {
		_, data, err := conn.Read(ackCtx)
		if err != nil {
			_ = conn.CloseNow()
			return nil, fmt.Errorf("wait for subscription: %w", err)
		}

		frame, ok, err := s.decode(data, subscribe.StartAtLatest)
		if err != nil {
			_ = conn.CloseNow()
			return nil, err
		}
		if !ok {
			continue
		}
		if _, ack := frame.(SubscriptionCursorFrame); ack {
			return conn, nil
		}
		if resume {
			s.emit(FrameEvent{Frame: frame})
			continue
		}
		select {
		case s.events <- FrameEvent{Frame: frame}:
		case <-ackCtx.Done():
			_ = conn.CloseNow()
			return nil, fmt.Errorf("deliver frame before subscription: %w", ackCtx.Err())
		case <-s.quit:
			_ = conn.CloseNow()
			return nil, ErrClosed
		}
	}
}

func subscribeError(f SubscriptionErrorFrame) error {
	if f.Code == "not_found" {
		return ErrChatRefused
	}
	return fmt.Errorf("%w: %s: %s", errSubscribeFailed, f.Code, SafeLine(f.Message))
}

func (s *Session) dial(ctx context.Context) (*broadcast.Conn, error) {
	dialer := broadcast.Dialer{
		URL: s.cfg.URL, Origin: s.cfg.Origin, UserAgent: s.cfg.UserAgent, Tokens: s.cfg.Tokens,
		HTTPClient: s.cfg.HTTPClient, Timeout: s.cfg.DialTimeout, Log: s.log,
	}
	conn, err := dialer.Dial(ctx)
	if errors.Is(err, broadcast.ErrRefused) {
		return nil, fmt.Errorf("%w (%w)", ErrHandshakeRefused, err)
	}
	if err != nil {
		return nil, err
	}
	s.measureClock(conn.Header.Get("Date"))
	return conn, nil
}

// ClockOffset returns how far the server clock is ahead of the local clock, from the Date header of the last
// handshake. Local tool call deadlines are in server time, so the client adds the offset to its own time before it
// compares them. It is zero when the server sent no valid Date header.
func (s *Session) ClockOffset() time.Duration {
	return time.Duration(s.clockOffset.Load())
}

// ClockMeasured reports whether a handshake gave a valid clock offset, so that ClockOffset gives server time.
func (s *Session) ClockMeasured() bool {
	return s.clockMeasured.Load()
}

// maxClockOffset is the largest clock offset the session accepts. The session keeps the offset it had instead of a
// larger one, which can come from a wrong Date header, and reports ClockSkew once.
const maxClockOffset = 10 * time.Minute

// measureClock stores the clock offset from the Date header of a successful handshake. The header counts whole
// seconds, so the server time is taken as the middle of that second. An invalid header or an offset over
// maxClockOffset keeps the previous offset; the first offset over maxClockOffset sends ClockSkew.
func (s *Session) measureClock(date string) {
	at, err := http.ParseTime(date)
	if err != nil {
		return
	}
	offset := at.Add(500 * time.Millisecond).Sub(s.cfg.Now())
	if offset.Abs() > maxClockOffset {
		if s.skewSent.CompareAndSwap(false, true) {
			s.emit(ClockSkew{Offset: offset})
		}
		return
	}
	s.clockOffset.Store(int64(offset))
	s.clockMeasured.Store(true)
}

// serve reads frames until the connection fails or the session closes. It pings the server while it runs.
func (s *Session) serve(conn *broadcast.Conn) error {
	defer conn.KeepAlive(s.cfg.PingInterval)()

	for {
		_, data, err := conn.Read(context.Background())
		if err != nil {
			_ = conn.CloseNow()
			return fmt.Errorf("read: %w", err)
		}

		frame, ok, err := s.decode(data, false)
		if err != nil {
			_ = conn.CloseNow()
			return err
		}
		if !ok {
			continue
		}
		if _, ack := frame.(SubscriptionCursorFrame); ack {
			continue
		}
		s.emit(FrameEvent{Frame: frame})
	}
}

// decode returns the frame in data. ok is false for frames of other topics and for replayed frames.
// An acknowledgement sets the initial cursor only for startAtLatest. On replay it can precede unreceived frames.
func (s *Session) decode(data []byte, startAtLatest bool) (Frame, bool, error) {
	var env Envelope
	if err := json.Unmarshal(data, &env); err != nil {
		s.log.Debug("chat wire: unreadable frame", logger.Int("bytes", len(data)))
		return nil, false, nil
	}
	s.logFrame(env, len(data))
	if env.Topic != "chat#"+s.cfg.ChatID {
		return nil, false, nil
	}
	if env.ID != "" && !s.seen.add(env.ID) {
		return nil, false, nil
	}

	frame, err := Decode(env)
	if err != nil {
		if errors.Is(err, ErrProtocolVersion) {
			return nil, false, err
		}
		return nil, false, nil
	}

	switch f := frame.(type) {
	case SubscriptionErrorFrame:
		return nil, false, subscribeError(f)
	case SubscriptionCursorFrame:
		if !startAtLatest {
			return frame, true, nil
		}
	}
	if isReplayCursor(env.Cursor) {
		s.mu.Lock()
		if env.Cursor > s.cursor {
			s.cursor = env.Cursor
		}
		s.mu.Unlock()
	}
	return frame, true, nil
}

func isReplayCursor(cursor string) bool {
	digits, ok := strings.CutPrefix(cursor, "v1:")
	if !ok || len(digits) != 20 {
		return false
	}
	for _, r := range digits {
		if r < '0' || r > '9' {
			return false
		}
	}
	return true
}

func (s *Session) emit(ev Event) {
	select {
	case s.events <- ev:
	case <-s.quit:
	}
}

// frameIDs are the fields of a frame body that the debug log shows.
type frameIDs struct {
	RequestID       string `json:"requestId"`
	ActionID        string `json:"actionId"`
	CancelRequestID string `json:"cancelRequestId"`
	CallID          string `json:"callId"`
	Status          string `json:"status"`
}

// logFrame writes one received frame to the debug log: its type, topic, id, cursor, status, ids and size. It never
// writes the body, which can hold reply text, file contents and command lines.
func (s *Session) logFrame(env Envelope, size int) {
	if !s.debug {
		return
	}
	var ids frameIDs
	_ = json.Unmarshal(env.Data, &ids)
	s.log.Debug("chat wire: frame",
		logger.String("type", env.Type),
		logger.String("topic", env.Topic),
		logger.String("id", env.ID),
		logger.String("cursor", env.Cursor),
		logger.String("status", ids.Status),
		logger.String("requestId", ids.RequestID),
		logger.String("actionId", ids.ActionID),
		logger.String("cancelRequestId", ids.CancelRequestID),
		logger.String("callId", ids.CallID),
		logger.Int("bytes", size),
	)
}

// logAction writes one sent action to the debug log: its name and ids, and the sizes of the message parts. It never
// writes message text.
func (s *Session) logAction(action any, size int) {
	if !s.debug {
		return
	}
	switch a := action.(type) {
	case sendMessageAction:
		repo := ""
		if a.LocalRepository != nil {
			repo = a.LocalRepository.Remote
		}
		s.log.Debug("chat wire: send",
			logger.String("action", a.Action),
			logger.String("chatId", a.ChatID),
			logger.String("requestId", a.RequestID),
			logger.Int("messageBytes", len(a.Message)),
			logger.Int("extraPromptBytes", len(a.ExtraSystemPrompt)),
			logger.Int("localTools", len(a.LocalTools)),
			logger.String("localRepository", repo),
			logger.String("mode", a.Mode),
			logger.Int("bytes", size),
		)
	case controlAction:
		s.log.Debug("chat wire: send",
			logger.String("action", a.Action),
			logger.String("chatId", a.ChatID),
			logger.String("requestId", a.RequestID),
			logger.String("actionId", a.ActionID),
		)
	}
}
