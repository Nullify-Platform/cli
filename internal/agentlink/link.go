package agentlink

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"math/rand/v2"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/coder/websocket"
	"github.com/nullify-platform/cli/internal/agentwire"
	"github.com/nullify-platform/cli/internal/instance"
	"github.com/nullify-platform/cli/internal/statefile"
	"github.com/oklog/ulid/v2"
)

// Link phases reported by State.
const (
	PhaseConnecting  = "connecting"
	PhaseConnected   = "connected"
	PhaseBackoff     = "backoff"
	PhaseUnsupported = "unsupported"
	PhaseRevoked     = "revoked"
	PhaseExpired     = "expired"
	PhaseStopped     = "stopped"
)

const (
	defaultBackoffBase      = time.Second
	defaultBackoffCap       = 30 * time.Second
	defaultHelloTimeout     = 10 * time.Second
	defaultUnsupportedRetry = time.Hour
	defaultPingInterval     = 10 * time.Second
	defaultPongTimeout      = 10 * time.Second
	defaultMaxConnAge       = 105 * time.Minute
	defaultHandoverRetry    = time.Minute
	writeTimeout            = 10 * time.Second
	stopWriteTimeout        = time.Second // of a write once its connection stops
	readLimit               = 256 << 10
	pumpInterval            = 2 * time.Second
	eventAckTimeout         = 15 * time.Second
	maxEventResends         = 4
	commandQueue            = 256
	typesKept               = 256
	renewInterval           = 5 * time.Minute
	maxLinkStateBytes       = 2 << 20
	// handledKeep is how long the link remembers a command it handled, so a
	// command that Nullify sends again within its lifetime runs once.
	handledKeep = agentwire.CommandExpiry + commandSkew
	// handledMax bounds the remembered commands.
	handledMax = 8192
	// commandSkew is how far in the future a command may be stamped. Clocks
	// of virtual machines can drift by minutes after a sleep.
	commandSkew = 5 * time.Minute
)

// errNoHelloOK means the server took the connection but never answered
// hello: it does not speak the agent link.
var errNoHelloOK = errors.New("the server did not answer hello")

// State is what the link reports to `nullify agent status` and Desktop.
type State struct {
	Phase       string     `json:"phase"`
	Instance    string     `json:"instance"`
	HostID      string     `json:"hostId"`
	Kind        string     `json:"kind"`
	SyncLevel   string     `json:"syncLevel,omitempty"`
	ConnectedAt *time.Time `json:"connectedAt,omitempty"`
	LastError   string     `json:"lastError,omitempty"`
	LastErrorAt *time.Time `json:"lastErrorAt,omitempty"`
}

// Options configures a Link.
type Options struct {
	Creds Auth
	Local Local
	// Config returns the host owner's agent config on each use.
	Config func() (Config, error)
	Logf   func(string)
	// URL returns the broadcast socket URL for a link token. The default is
	// wss://<api>/broadcast with the tenant of the token.
	URL        func(instanceKey string, t LinkToken) string
	HTTPClient *http.Client
	// CDP starts a headless browser for cdp and port streams; nil means the
	// host has none.
	CDP CDPLauncher
	Now func() time.Time

	BackoffBase      time.Duration
	BackoffCap       time.Duration
	HelloTimeout     time.Duration
	Heartbeat        time.Duration
	UnsupportedRetry time.Duration
	PingInterval     time.Duration
	PongTimeout      time.Duration
	MaxConnAge       time.Duration
	// StatePath persists sinceID and handled controlIds across daemon restarts.
	StatePath string
}

// Link is the outbound agent link of one enrolment.
type Link struct {
	opts Options
	wake chan struct{}

	saveMu       sync.Mutex
	mu           sync.Mutex
	state        State
	sinceID      string
	handled      map[string]*handledCommand
	order        []string
	sentRequests map[string]bool
	syncLevel    string
	locals       map[string]string

	// life ends when Run returns.
	life context.Context
	e    Enrolment
	live liveConn
	// last is the newest connection that went live. Run alone uses it.
	last     *conn
	grace    *time.Timer
	acks     ackLog
	token    LinkToken
	streams  *streamMux
	commands chan pushFrame
}

// handledCommand is a command that the link runs or ran. ack is nil while
// it runs.
type handledCommand struct {
	ack *agentwire.CommandAck
	at  time.Time
}

type persistedLinkState struct {
	SinceID string                    `json:"sinceId,omitempty"`
	Handled []persistedHandledCommand `json:"handled,omitempty"`
}

type persistedHandledCommand struct {
	ControlID string               `json:"controlId"`
	Ack       agentwire.CommandAck `json:"ack"`
	At        time.Time            `json:"at"`
}

// New returns a link for opts with defaults filled in.
func New(opts Options) *Link {
	if opts.Now == nil {
		opts.Now = time.Now
	}
	if opts.BackoffBase <= 0 {
		opts.BackoffBase = defaultBackoffBase
	}
	if opts.BackoffCap <= 0 {
		opts.BackoffCap = defaultBackoffCap
	}
	if opts.HelloTimeout <= 0 {
		opts.HelloTimeout = defaultHelloTimeout
	}
	if opts.Heartbeat <= 0 {
		opts.Heartbeat = agentwire.HeartbeatInterval
	}
	if opts.UnsupportedRetry <= 0 {
		opts.UnsupportedRetry = defaultUnsupportedRetry
	}
	if opts.PingInterval <= 0 {
		opts.PingInterval = defaultPingInterval
	}
	if opts.PongTimeout <= 0 {
		opts.PongTimeout = defaultPongTimeout
	}
	if opts.MaxConnAge <= 0 {
		opts.MaxConnAge = defaultMaxConnAge
	}
	if opts.URL == nil {
		opts.URL = BroadcastURL
	}
	if opts.HTTPClient == nil {
		opts.HTTPClient = &http.Client{}
	}
	if opts.Config == nil {
		opts.Config = func() (Config, error) { return Config{}, nil }
	}
	e := opts.Creds.Enrolment()
	l := &Link{
		opts:         opts,
		wake:         make(chan struct{}, 1),
		state:        State{Phase: PhaseConnecting, Instance: e.Instance, HostID: e.HostID, Kind: e.Kind},
		handled:      map[string]*handledCommand{},
		sentRequests: map[string]bool{},
		locals:       map[string]string{},
		life:         context.Background(),
		e:            e,
		live:         liveConn{changed: make(chan struct{})},
		commands:     make(chan pushFrame, commandQueue),
	}
	l.streams = newStreamMux(l)
	if opts.Local != nil {
		for _, s := range opts.Local.Sessions() {
			if s.RemoteID == "" {
				continue
			}
			for _, rc := range s.Cancels {
				l.sentRequests[s.RemoteID+"/"+rc.RequestID] = true
			}
		}
	}
	l.loadState()
	return l
}

func (l *Link) markRequestSent(key string) {
	l.mu.Lock()
	l.sentRequests[key] = true
	l.mu.Unlock()
}

func (l *Link) wasRequestSent(key string) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.sentRequests[key]
}

func (l *Link) forgetRequestSent(key string) {
	l.mu.Lock()
	delete(l.sentRequests, key)
	l.mu.Unlock()
}

func (l *Link) loadState() {
	if l.opts.StatePath == "" {
		return
	}
	raw, err := statefile.Read(l.opts.StatePath, maxLinkStateBytes)
	if errors.Is(err, os.ErrNotExist) {
		return
	}
	if err != nil {
		l.logf("agent link: read state %s: %v", l.opts.StatePath, err)
		return
	}
	var st persistedLinkState
	if err := json.Unmarshal(raw, &st); err != nil {
		l.logf("agent link: decode state %s: %v", l.opts.StatePath, err)
		return
	}
	now := l.opts.Now()
	l.mu.Lock()
	defer l.mu.Unlock()
	l.sinceID = st.SinceID
	for _, entry := range st.Handled {
		if entry.ControlID == "" || now.Sub(entry.At) > handledKeep {
			continue
		}
		if _, dup := l.handled[entry.ControlID]; dup {
			continue
		}
		ack := entry.Ack
		l.handled[entry.ControlID] = &handledCommand{ack: &ack, at: entry.At}
		l.order = append(l.order, entry.ControlID)
		if len(l.order) > handledMax {
			delete(l.handled, l.order[0])
			l.order = l.order[1:]
		}
	}
}

func (l *Link) saveState() {
	if l.opts.StatePath == "" {
		return
	}
	now := l.opts.Now()
	l.mu.Lock()
	st := persistedLinkState{SinceID: l.sinceID}
	for _, id := range l.order {
		h := l.handled[id]
		if h == nil || h.ack == nil || now.Sub(h.at) > handledKeep {
			continue
		}
		st.Handled = append(st.Handled, persistedHandledCommand{ControlID: id, Ack: *h.ack, At: h.at})
	}
	l.mu.Unlock()

	raw, err := json.Marshal(st)
	if err != nil {
		l.logf("agent link: encode state: %v", err)
		return
	}
	l.saveMu.Lock()
	defer l.saveMu.Unlock()
	if err := os.MkdirAll(filepath.Dir(l.opts.StatePath), dirPerm); err != nil {
		l.logf("agent link: create state dir: %v", err)
		return
	}
	if err := statefile.Replace(l.opts.StatePath, raw, maxLinkStateBytes); err != nil {
		l.logf("agent link: save state %s: %v", l.opts.StatePath, err)
	}
}

// BroadcastURL is the broadcast socket of an instance.
func BroadcastURL(instanceKey string, t LinkToken) string {
	u := "wss://" + strings.TrimPrefix(instance.BaseURL(instanceKey), "https://") + "/broadcast"
	if t.TenantID != "" {
		u += "?tenantId=" + url.QueryEscape(t.TenantID)
	}
	return u
}

// Wake asks the link to send new session data now.
func (l *Link) Wake() {
	select {
	case l.wake <- struct{}{}:
	default:
	}
}

// State returns the current link state.
func (l *Link) State() State {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.state
}

func (l *Link) setPhase(phase string, err error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.state.Phase = phase
	if phase == PhaseConnected {
		now := l.opts.Now()
		l.state.ConnectedAt = &now
	}
	if err != nil {
		now := l.opts.Now()
		l.state.LastError = err.Error()
		l.state.LastErrorAt = &now
	}
}

func (l *Link) logf(format string, args ...any) {
	if l.opts.Logf != nil {
		l.opts.Logf(fmt.Sprintf(format, args...))
	}
}

func (l *Link) renewLoop(ctx context.Context) {
	t := time.NewTicker(renewInterval)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			if err := l.opts.Creds.MaybeRenew(ctx); err != nil {
				l.logf("agent link: %v", err)
			}
		}
	}
}

// fullJitter is a random wait in [0, min(cap, base*2^attempt)], at least base.
func fullJitter(base, maxWait time.Duration, attempt int) time.Duration {
	ceiling := base << min(attempt, 16)
	if ceiling <= 0 || ceiling > maxWait {
		ceiling = maxWait
	}
	return max(base, time.Duration(rand.Int64N(int64(ceiling)+1)))
}

func sleep(ctx context.Context, d time.Duration) bool {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return false
	case <-t.C:
		return true
	}
}

// flight is an events message that waits for its ack. raw goes out again when
// the ack is late.
type flight struct {
	envID   string
	raw     []byte
	from    int64
	sentAt  time.Time
	resends int
}

type pendingKind int

const (
	pendingEvents pendingKind = iota + 1
	pendingCancel
	pendingRequest
	pendingOpen
	pendingStatus
)

type pendingRef struct {
	kind      pendingKind
	remoteID  string
	localID   string
	requestID string
}

// conn is one live agent link connection.
type conn struct {
	l  *Link
	ws *websocket.Conn
	e  Enrolment

	// life ends when the connection starts to stop.
	life context.Context
	end  context.CancelFunc
	// reading ends when the connection closes.
	reading context.Context
	shut    context.CancelFunc
	writeMu sync.Mutex
	readErr chan error
	pingErr chan error
	// aliveAt is the start of the last ping that Nullify answered, in unix
	// nanoseconds: what the link sent before it arrived.
	aliveAt atomic.Int64
	// lostAt is the time from which Nullify may not have got what this
	// connection sent, in unix nanoseconds. It is set when the link leaves it.
	lostAt atomic.Int64

	mu            sync.Mutex
	limits        agentwire.LinkLimits
	sent          map[string]int64
	sentEpoch     map[string]string
	inflight      map[string]flight
	inflightBytes int
	pending       map[string]pendingRef
	sentTerminal  map[string]string
	opening       map[string]string
	sentRequests  map[string]string
	sentCancels   map[string]string
	// sentTypes names the type of each recent message, for the log of a refusal.
	sentTypes  map[string]string
	typesOrder []string
	// refused holds the sessions that hello named and Nullify did not take:
	// deleted in Nullify, or on another enrolment of this machine.
	refused map[string]bool
	// reported holds what the last heartbeat said (reportOf).
	reported map[string]string
	acked    chan struct{}
	helloOK  chan agentwire.HelloOK
}

func newConn(l *Link, ws *websocket.Conn, e Enrolment) *conn {
	c := &conn{
		l:            l,
		ws:           ws,
		e:            e,
		sent:         map[string]int64{},
		sentEpoch:    map[string]string{},
		inflight:     map[string]flight{},
		pending:      map[string]pendingRef{},
		sentTerminal: map[string]string{},
		opening:      map[string]string{},
		sentRequests: map[string]string{},
		sentCancels:  map[string]string{},
		sentTypes:    map[string]string{},
		refused:      map[string]bool{},
		acked:        make(chan struct{}, 1),
		helloOK:      make(chan agentwire.HelloOK, 1),
		readErr:      make(chan error, 1),
		pingErr:      make(chan error, 1),
	}
	c.life, c.end = context.WithCancel(context.Background())
	c.reading, c.shut = context.WithCancel(context.Background())
	c.aliveAt.Store(time.Now().UnixNano())
	return c
}

func (l *Link) currentConfig() Config {
	cfg, err := l.opts.Config()
	if err != nil {
		return Config{}
	}
	return cfg
}

func (c *conn) isRefused(remoteID string) bool {
	if remoteID == "" {
		return false
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.refused[remoteID]
}

func (c *conn) markRefusedLocked(remoteID string) {
	if remoteID == "" {
		return
	}
	c.refused[remoteID] = true
	c.clearBatchLocked(remoteID)
}

func (c *conn) clearBatchLocked(remoteID string) {
	if batch, ok := c.inflight[remoteID]; ok {
		c.inflightBytes -= len(batch.raw)
		delete(c.pending, batch.envID)
		delete(c.inflight, remoteID)
	}
}

// forgetRequest drops a request that got its answer.
func (c *conn) forgetRequest(key string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	delete(c.pending, c.sentRequests[key])
	delete(c.sentRequests, key)
}

func (c *conn) takePending(envID string) (pendingRef, bool) {
	if envID == "" {
		return pendingRef{}, false
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	ref, ok := c.pending[envID]
	delete(c.pending, envID)
	return ref, ok
}

func (c *conn) pingLoop(ctx context.Context) error {
	t := time.NewTicker(c.l.opts.PingInterval)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return nil
		case <-t.C:
			sentAt := time.Now().UnixNano()
			pctx, cancel := context.WithTimeout(ctx, c.l.opts.PongTimeout)
			err := c.ws.Ping(pctx)
			cancel()
			if err != nil {
				if ctx.Err() != nil {
					return nil
				}
				return fmt.Errorf("agent link ping failed: %w", err)
			}
			c.aliveAt.Store(sentAt)
		}
	}
}

// send writes one message, or nothing when ctx ends before its turn. A write
// that started runs to its end: a WebSocket write whose context is canceled
// closes the connection, which every session of the host shares. Once the
// connection stops, a write has stopWriteTimeout left: enough for the last
// frames of a healthy link, while a stuck one does not hold the stop.
func (c *conn) send(ctx context.Context, raw []byte) error {
	c.writeMu.Lock()
	defer c.writeMu.Unlock()
	if err := ctx.Err(); err != nil {
		return fmt.Errorf("write agent link: %w", err)
	}

	wctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), writeTimeout)
	defer cancel()
	stop := context.AfterFunc(c.life, func() {
		sleep(wctx, stopWriteTimeout)
		cancel()
	})
	defer stop()
	if err := writeMessage(wctx, c.ws, raw); err != nil {
		return fmt.Errorf("write agent link: %w", err)
	}
	return nil
}

// writeMessage writes raw as one message. Nullify refuses a WebSocket frame
// over MaxFrameBytes, so a longer message goes out in fragments.
func writeMessage(ctx context.Context, ws *websocket.Conn, raw []byte) error {
	if len(raw) <= agentwire.MaxFrameBytes {
		return ws.Write(ctx, websocket.MessageText, raw)
	}

	w, err := ws.Writer(ctx, websocket.MessageText)
	if err != nil {
		return err
	}
	for part := range slices.Chunk(raw, agentwire.MaxFrameBytes) {
		if _, err := w.Write(part); err != nil {
			return err
		}
	}
	return w.Close()
}

func encodeEnvelope(sessionID string, body agentwire.Body) (string, []byte, error) {
	id := ulid.Make().String()
	env, err := agentwire.NewEnvelope(id, sessionID, body)
	if err != nil {
		return "", nil, err
	}
	raw, err := env.Encode()
	if err != nil {
		return "", nil, err
	}
	return id, raw, nil
}

func (c *conn) sendEnvelope(ctx context.Context, sessionID string, body agentwire.Body) (string, int, error) {
	id, raw, err := encodeEnvelope(sessionID, body)
	if err != nil {
		return "", 0, err
	}
	c.noteType(id, body.MessageType())
	return id, len(raw), c.send(ctx, raw)
}

// noteType remembers the type of a sent message.
func (c *conn) noteType(id, typ string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.sentTypes[id] = typ
	c.typesOrder = append(c.typesOrder, id)
	if len(c.typesOrder) > typesKept {
		delete(c.sentTypes, c.typesOrder[0])
		c.typesOrder = c.typesOrder[1:]
	}
}

// describe names the message that an error of Nullify is about.
func (c *conn) describe(id string) string {
	c.mu.Lock()
	defer c.mu.Unlock()
	ref := c.pending[id]
	out := cmp.Or(c.sentTypes[id], "unknown message") + " " + cmp.Or(id, "without an id")
	if ref.remoteID != "" {
		out += " of session " + ref.remoteID
	}
	if ref.requestID != "" {
		out += ", request " + ref.requestID
	}
	return out
}

func (c *conn) hello(ctx context.Context) error {
	h := agentwire.Hello{Protocol: agentwire.Protocol, Host: c.l.opts.Local.HostInfo(), Sessions: []agentwire.HelloSession{}}
	c.mu.Lock()
	for _, s := range c.l.opts.Local.Sessions() {
		if s.RemoteID == "" {
			continue
		}
		cur := helloCursor(c.l.opts.Local, s)
		if cur.Epoch == "" {
			continue
		}
		c.refused[s.RemoteID] = true
		h.Sessions = append(h.Sessions, agentwire.HelloSession{SessionID: s.RemoteID, Epoch: cur.Epoch, LastSeq: cur.Seq})
	}
	c.mu.Unlock()
	_, _, err := c.sendEnvelope(ctx, "", h)
	return err
}

// helloCursor names the epoch to resume a session from: the epoch of the last
// acked event, else the epoch of the first journaled event. Seq is the last
// journaled sequence.
func helloCursor(local Local, s Session) agentwire.Cursor {
	epoch := s.Acked.Epoch
	if epoch == "" {
		first, err := local.Items(s.LocalID, agentwire.Cursor{}, 1)
		if err != nil || len(first) == 0 {
			return agentwire.Cursor{}
		}
		epoch = first[0].Epoch
	}
	last := max(s.LastSeq, s.Acked.Seq)
	return agentwire.Cursor{Epoch: epoch, Seq: last}
}

func (c *conn) applyHelloOK(ok agentwire.HelloOK) error {
	if ok.HostID != c.e.HostID {
		return fmt.Errorf("hello.ok names host %s, this machine is %s", ok.HostID, c.e.HostID)
	}
	cfg, err := c.l.opts.Config()
	if err != nil {
		return err
	}
	c.mu.Lock()
	c.limits = ok.Limits
	c.mu.Unlock()
	c.l.mu.Lock()
	c.l.syncLevel = effectiveSync(ok.Limits.SyncLevel, cfg.SyncLevel)
	c.l.state.SyncLevel = c.l.syncLevel
	c.l.mu.Unlock()

	local := map[string]Session{}
	c.mu.Lock()
	for _, s := range c.l.opts.Local.Sessions() {
		if s.RemoteID != "" {
			local[s.RemoteID] = s
			c.l.setLocal(s.RemoteID, s.LocalID)
			c.sent[s.RemoteID] = s.Acked.Seq
			c.sentEpoch[s.RemoteID] = s.Acked.Epoch
		}
	}
	var toAck []struct {
		localID string
		cur     agentwire.Cursor
	}
	for _, a := range ok.Sessions {
		delete(c.refused, a.SessionID)
		s, found := local[a.SessionID]
		if !found {
			continue
		}
		c.sent[a.SessionID] = a.AckedSeq
		c.sentEpoch[a.SessionID] = a.Epoch
		toAck = append(toAck, struct {
			localID string
			cur     agentwire.Cursor
		}{localID: s.LocalID, cur: agentwire.Cursor{Epoch: a.Epoch, Seq: a.AckedSeq}})
	}
	c.mu.Unlock()
	for _, item := range toAck {
		if err := c.l.opts.Local.Acked(item.localID, item.cur); err != nil {
			c.l.logf("agent link: save cursor of %s: %v", item.localID, err)
		}
	}
	return nil
}

func (c *conn) subscribe(ctx context.Context) error {
	c.l.mu.Lock()
	since := c.l.sinceID
	c.l.mu.Unlock()
	raw, err := json.Marshal(subscribe{Action: "subscribe", RunKind: RunKindAgentHost, RunID: c.e.HostID, SinceID: since})
	if err != nil {
		return err
	}
	return c.send(ctx, raw)
}

// heartbeat reports the status and the capabilities of each session.
func (c *conn) heartbeat(ctx context.Context) error {
	return c.sendHeartbeat(ctx, c.liveSessions())
}

func (c *conn) sendHeartbeat(ctx context.Context, live []agentwire.HeartbeatSession) error {
	hb := agentwire.Heartbeat{Sessions: live}
	if reporter, ok := c.l.opts.Local.(interface {
		SubscriptionCapacity(context.Context) []agentwire.SubscriptionCapacity
	}); ok {
		hb.Subscriptions = reporter.SubscriptionCapacity(ctx)
	}
	if _, _, err := c.sendEnvelope(ctx, "", hb); err != nil {
		return err
	}
	c.reported = reportOf(live)
	return nil
}

// reportChanges sends a heartbeat at once when a session is not as in the last
// heartbeat, so a person does not wait a heartbeat interval for the terminal of
// a new session or for the end of an answer.
func (c *conn) reportChanges(ctx context.Context) error {
	live := c.liveSessions()
	if maps.Equal(reportOf(live), c.reported) {
		return nil
	}
	return c.sendHeartbeat(ctx, live)
}

// liveSessions leaves out the sessions that Nullify refused at hello: a
// server refuses the whole heartbeat, and drops the link, for one of them.
func (c *conn) liveSessions() []agentwire.HeartbeatSession {
	live := []agentwire.HeartbeatSession{}
	for _, s := range c.l.opts.Local.Sessions() {
		if s.RemoteID != "" && s.Status != "" && !c.isRefused(s.RemoteID) {
			live = append(live, agentwire.HeartbeatSession{SessionID: s.RemoteID, Status: s.Status, Capabilities: c.capabilities(s), SkipPermissions: &s.SkipPermissions, AwaitsMessage: s.AwaitsMessage})
		}
	}
	return live
}

// reportOf maps each session that offers something to its list and to whether
// its agent waits for a message.
func reportOf(sessions []agentwire.HeartbeatSession) map[string]string {
	out := map[string]string{}
	for _, s := range sessions {
		if len(s.Capabilities) > 0 {
			awaits := s.AwaitsMessage != nil && *s.AwaitsMessage
			out[s.SessionID] = fmt.Sprintf("%s %t", strings.Join(s.Capabilities, ","), awaits)
		}
	}
	return out
}

// capabilities returns what the host offers for s now: the optional commands
// and the streams. A host that sends metadata only refuses every stream.
func (c *conn) capabilities(s Session) []string {
	out := []string{}
	if agentwire.IsTerminalStatus(s.Status) {
		return out
	}
	if s.Pausable {
		out = append(out, agentwire.CommandPause)
	}
	out = append(out, agentwire.CommandTakeover)
	if c.l.metadataOnly() {
		return out
	}
	if s.Terminal {
		out = append(out, agentwire.StreamPTY)
	}
	if s.Workspace && c.e.Kind == KindSandbox {
		out = append(out, agentwire.StreamShell, agentwire.StreamFS)
	} else if s.MachineShell && s.ShellOwner != "" && (c.e.Kind == KindServer || (c.e.Kind == KindLaptop && c.e.OwnerUserID == s.ShellOwner)) {
		out = append(out, agentwire.StreamShell)
	}
	if browsers := c.l.opts.CDP; browsers != nil {
		if s.Browser {
			out = append(out, agentwire.StreamCDP, agentwire.StreamBrowser)
		}
		if s.Processes && browsers.CanOpenPort() {
			out = append(out, agentwire.StreamPort)
		}
	}
	if slices.Contains(out, agentwire.StreamShell) || slices.Contains(out, agentwire.StreamBrowser) {
		out = append(out, agentwire.StreamTabs)
	}
	if s.Model {
		out = append(out, agentwire.CapabilityModel)
	}
	return out
}

func (c *conn) maxUnacked() (int, int) {
	c.mu.Lock()
	defer c.mu.Unlock()
	items, bytes := agentwire.MaxUnackedItems, agentwire.MaxUnackedBytes
	if c.limits.MaxUnackedItems > 0 {
		items = min(items, c.limits.MaxUnackedItems)
	}
	if c.limits.MaxUnackedBytes > 0 {
		bytes = min(bytes, c.limits.MaxUnackedBytes)
	}
	return items, bytes
}

func (l *Link) metadataOnly() bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.syncLevel != agentwire.SyncFull
}

// pump sends what the host has that Nullify lacks: session opens, requests,
// request cancels and journaled events, within the backpressure caps.
func (c *conn) pump(ctx context.Context) error {
	if err := c.resendEvents(ctx); err != nil {
		return err
	}
	for _, s := range c.l.opts.Local.Sessions() {
		if err := c.pumpSession(ctx, s); err != nil {
			return err
		}
	}
	return nil
}

// resendEvents sends each events message again whose ack is late. Nullify
// stores an event once, so a copy is safe. A session whose messages get no ack
// at all ends the connection.
func (c *conn) resendEvents(ctx context.Context) error {
	now := c.l.opts.Now()
	var late [][]byte
	c.mu.Lock()
	for remote, batch := range c.inflight {
		if now.Sub(batch.sentAt) < eventAckTimeout {
			continue
		}
		if batch.resends >= maxEventResends {
			c.mu.Unlock()
			return fmt.Errorf("agent link: no acknowledgement of the events of %s after %d tries", remote, maxEventResends+1)
		}
		batch.resends, batch.sentAt = batch.resends+1, now
		c.inflight[remote] = batch
		late = append(late, batch.raw)
	}
	c.mu.Unlock()
	for _, raw := range late {
		if err := c.send(ctx, raw); err != nil {
			return err
		}
	}
	return nil
}

func (c *conn) pumpSession(ctx context.Context, s Session) error {
	if s.Denied || c.isRefused(s.RemoteID) {
		return nil
	}
	if s.RemoteID == "" {
		return c.open(ctx, s)
	}
	c.l.setLocal(s.RemoteID, s.LocalID)
	c.mu.Lock()
	if _, ok := c.sent[s.RemoteID]; !ok {
		c.sent[s.RemoteID] = s.Acked.Seq
		c.sentEpoch[s.RemoteID] = s.Acked.Epoch
	}
	c.mu.Unlock()

	for _, r := range s.Requests {
		key := s.RemoteID + "/" + r.RequestID
		c.mu.Lock()
		_, done := c.sentRequests[key]
		c.mu.Unlock()
		if done {
			continue
		}
		if c.l.metadataOnly() {
			r = stripRequest(r)
		}
		envID, raw, err := encodeEnvelope(s.RemoteID, r)
		if err != nil {
			c.l.logf("ERROR agent link: request %s of session %s cannot go to Nullify, answer it on this machine: %v", r.RequestID, s.LocalID, err)
			c.mu.Lock()
			c.sentRequests[key] = ""
			c.mu.Unlock()
			continue
		}
		c.l.markRequestSent(key)
		c.noteType(envID, r.MessageType())
		c.mu.Lock()
		c.sentRequests[key] = envID
		c.pending[envID] = pendingRef{kind: pendingRequest, remoteID: s.RemoteID, localID: s.LocalID, requestID: r.RequestID}
		c.mu.Unlock()
		if err := c.send(ctx, raw); err != nil {
			return err
		}
	}
	for _, rc := range s.Cancels {
		key := s.RemoteID + "/" + rc.RequestID
		c.mu.Lock()
		_, done := c.sentCancels[key]
		c.mu.Unlock()
		if done {
			continue
		}
		if !c.l.wasRequestSent(key) {
			if !slices.ContainsFunc(c.l.opts.Local.Sessions(), func(current Session) bool {
				return current.LocalID == s.LocalID && slices.ContainsFunc(current.Cancels, func(other agentwire.RequestCancel) bool { return other.RequestID == rc.RequestID })
			}) {
				continue
			}
			if err := c.l.opts.Local.CancelSent(s.LocalID, rc.RequestID); err != nil {
				c.l.logf("agent link: drop local-only cancel %s: %v", rc.RequestID, err)
			}
			continue
		}
		envID, raw, err := encodeEnvelope(s.RemoteID, rc)
		if err != nil {
			return err
		}
		c.noteType(envID, rc.MessageType())
		c.mu.Lock()
		c.sentCancels[key] = envID
		c.pending[envID] = pendingRef{kind: pendingCancel, remoteID: s.RemoteID, localID: s.LocalID, requestID: rc.RequestID}
		c.mu.Unlock()
		if err := c.send(ctx, raw); err != nil {
			return err
		}
	}
	if err := c.pumpEvents(ctx, s); err != nil {
		return err
	}
	return c.ensureTerminalReported(ctx, s)
}

func (c *conn) ensureTerminalReported(ctx context.Context, s Session) error {
	if !agentwire.IsTerminalStatus(s.Status) || c.isRefused(s.RemoteID) {
		return nil
	}
	c.mu.Lock()
	alreadySent := c.sentTerminal[s.RemoteID] == s.Status
	allSent := c.sent[s.RemoteID] >= s.LastSeq
	_, inflight := c.inflight[s.RemoteID]
	c.mu.Unlock()
	if alreadySent || !allSent || inflight {
		return nil
	}
	envID, _, err := c.sendEnvelope(ctx, s.RemoteID, agentwire.SessionStatus{Status: s.Status})
	if err != nil {
		return err
	}
	c.mu.Lock()
	c.sentTerminal[s.RemoteID] = s.Status
	c.pending[envID] = pendingRef{kind: pendingStatus, remoteID: s.RemoteID, localID: s.LocalID}
	c.mu.Unlock()
	if tr, ok := c.l.opts.Local.(TerminalReporter); ok {
		if err := tr.TerminalReported(s.LocalID, s.Status); err != nil {
			c.l.logf("agent link: record terminal status of %s: %v", s.LocalID, err)
		}
	}
	return nil
}

func (c *conn) open(ctx context.Context, s Session) error {
	c.mu.Lock()
	_, pending := c.opening[s.LocalID]
	c.mu.Unlock()
	if pending {
		return nil
	}
	o := s.Open
	if c.l.metadataOnly() {
		o = stripOpen(o)
	}
	envID, _, err := c.sendEnvelope(ctx, "", o)
	if err != nil {
		return err
	}
	c.mu.Lock()
	c.opening[s.LocalID] = envID
	c.pending[envID] = pendingRef{kind: pendingOpen, localID: s.LocalID}
	c.mu.Unlock()
	return nil
}

func (c *conn) pumpEvents(ctx context.Context, s Session) error {
	maxItems, maxBytes := c.maxUnacked()
	c.mu.Lock()
	_, waiting := c.inflight[s.RemoteID]
	blocked := waiting || c.refused[s.RemoteID] || c.inflightBytes >= maxBytes
	after := agentwire.Cursor{Epoch: c.sentEpoch[s.RemoteID], Seq: c.sent[s.RemoteID]}
	c.mu.Unlock()
	if blocked {
		return nil
	}
	items, err := c.l.opts.Local.Items(s.LocalID, after, min(maxItems, agentwire.MaxBatchItems))
	if err != nil {
		return fmt.Errorf("read events of %s: %w", s.LocalID, err)
	}
	if len(items) == 0 {
		return nil
	}
	envID, batch, raw, err := c.buildBatch(s.RemoteID, items)
	if err != nil {
		return err
	}

	sentAt := c.l.opts.Now()
	c.noteType(envID, batch.MessageType())
	c.mu.Lock()
	if c.refused[s.RemoteID] || (c.inflightBytes > 0 && c.inflightBytes+len(raw) > maxBytes) {
		c.mu.Unlock()
		return nil
	}
	c.inflight[s.RemoteID] = flight{envID: envID, raw: raw, from: batch.FromSeq, sentAt: sentAt}
	c.inflightBytes += len(raw)
	c.sent[s.RemoteID] = batch.Items[len(batch.Items)-1].Seq
	c.sentEpoch[s.RemoteID] = batch.Epoch
	c.pending[envID] = pendingRef{kind: pendingEvents, remoteID: s.RemoteID, localID: s.LocalID}
	c.mu.Unlock()
	if err := c.send(ctx, raw); err != nil {
		return err
	}
	for _, it := range batch.Items {
		if err := c.reportTerminal(ctx, s.LocalID, s.RemoteID, it); err != nil {
			return err
		}
	}
	return nil
}

// buildBatch makes one events message from consecutive items of one epoch
// that fits MaxMessageBytes. If a single item still exceeds MaxMessageBytes
// after stripping, it is progressively summarized so the loop always terminates.
func (c *conn) buildBatch(remoteID string, items []Item) (string, agentwire.Events, []byte, error) {
	metadata := c.l.metadataOnly()
	epoch := items[0].Epoch
	batch := agentwire.Events{Epoch: epoch, FromSeq: items[0].Seq}
	for _, it := range items {
		if it.Epoch != epoch {
			break
		}
		ev := it.EventItem
		if metadata {
			ev = stripItem(ev)
		}
		batch.Items = append(batch.Items, ev)
	}
	singleStage := 0
	for len(batch.Items) > 0 {
		id := ulid.Make().String()
		env, err := agentwire.NewEnvelope(id, remoteID, batch)
		if err != nil {
			if !errors.Is(err, agentwire.ErrTooLarge) {
				return "", batch, nil, err
			}
		} else {
			raw, encErr := env.Encode()
			if encErr == nil {
				return id, batch, raw, nil
			}
			err = encErr
		}
		if !errors.Is(err, agentwire.ErrTooLarge) {
			return "", batch, nil, err
		}
		if len(batch.Items) > 1 {
			batch.Items = batch.Items[:len(batch.Items)/2]
			continue
		}
		switch singleStage {
		case 0:
			batch.Items[0] = stripItem(batch.Items[0])
		case 1:
			batch.Items[0].Payload = summarizeOversizedPayload(batch.Items[0])
		case 2:
			batch.Items[0].Payload = json.RawMessage(`{}`)
		default:
			return "", batch, nil, fmt.Errorf("no event of %s fits one message", remoteID)
		}
		singleStage++
	}
	return "", batch, nil, fmt.Errorf("no event of %s fits one message", remoteID)
}

func summarizeOversizedPayload(it agentwire.EventItem) json.RawMessage {
	switch it.Type {
	case agentwire.EventSessionUpdate:
		var u agentwire.SessionUpdate
		if json.Unmarshal(it.Payload, &u) == nil {
			summary := agentwire.SessionUpdate{
				SessionUpdate: u.SessionUpdate,
				ToolCallID:    u.ToolCallID,
				Kind:          u.Kind,
				Status:        u.Status,
				CurrentModeID: u.CurrentModeID,
				Meta:          &agentwire.UpdateMeta{Nullify: agentwire.UpdateNullify{Truncated: true}},
			}
			if raw, err := json.Marshal(summary); err == nil {
				return raw
			}
		}
	case agentwire.EventStatus:
		var st agentwire.SessionStatus
		if json.Unmarshal(it.Payload, &st) == nil && st.Status != "" {
			if raw, err := json.Marshal(agentwire.SessionStatus{Status: st.Status, Reason: "truncated"}); err == nil {
				return raw
			}
		}
	}
	return json.RawMessage(`{"truncated":true}`)
}

func (c *conn) reportTerminal(ctx context.Context, localID, remoteID string, it agentwire.EventItem) error {
	if it.Type != agentwire.EventStatus {
		return nil
	}
	var st agentwire.SessionStatus
	if json.Unmarshal(it.Payload, &st) != nil || !agentwire.IsTerminalStatus(st.Status) {
		return nil
	}
	envID, _, err := c.sendEnvelope(ctx, remoteID, st)
	if err != nil {
		return err
	}
	c.mu.Lock()
	c.sentTerminal[remoteID] = st.Status
	c.pending[envID] = pendingRef{kind: pendingStatus, remoteID: remoteID, localID: localID}
	c.mu.Unlock()
	if tr, ok := c.l.opts.Local.(TerminalReporter); ok {
		if err := tr.TerminalReported(localID, st.Status); err != nil {
			c.l.logf("agent link: record terminal status of %s: %v", localID, err)
		}
	}
	return nil
}

// readLoop decodes every frame from the server.
func (c *conn) readLoop(ctx context.Context) error {
	for {
		_, raw, err := c.ws.Read(ctx)
		if err != nil {
			return fmt.Errorf("read agent link: %w", err)
		}
		var probe struct {
			Action string `json:"action"`
			Topic  string `json:"topic"`
		}
		if err := json.Unmarshal(raw, &probe); err != nil {
			c.l.logf("agent link: drop frame that is not JSON: %v", err)
			continue
		}
		switch {
		case probe.Action == agentwire.ActionAgent:
			if err := c.reply(raw); err != nil {
				return err
			}
		case probe.Action == agentwire.ActionStream:
			f, err := agentwire.DecodeStreamFrame(raw)
			if err != nil {
				c.l.logf("agent link: drop stream frame: %v", err)
				continue
			}
			c.l.streams.handle(f)
		case probe.Topic != "":
			if err := c.push(raw); err != nil {
				return err
			}
		}
	}
}

// reply handles a synchronous reply on the connection.
func (c *conn) reply(raw []byte) error {
	var env agentwire.Envelope
	if err := json.Unmarshal(raw, &env); err != nil {
		return fmt.Errorf("decode agent reply: %w", err)
	}
	switch env.Type {
	case agentwire.TypeHelloOK:
		ok, err := decodeBody[agentwire.HelloOK](env)
		if err != nil {
			return err
		}
		select {
		case c.helloOK <- ok:
		default:
		}
	case agentwire.TypeAck:
		a, err := decodeBody[agentwire.Ack](env)
		if err != nil {
			return err
		}
		return c.ack(a)
	case agentwire.TypeSessionOpened:
		o, err := decodeBody[agentwire.SessionOpened](env)
		if err != nil {
			return err
		}
		c.mu.Lock()
		if envID, ok := c.opening[o.LocalID]; ok {
			delete(c.pending, envID)
			delete(c.opening, o.LocalID)
		}
		c.sent[o.SessionID] = 0
		c.mu.Unlock()
		c.l.setLocal(o.SessionID, o.LocalID)
		if err := c.l.opts.Local.Opened(o.LocalID, o.SessionID); err != nil {
			c.l.logf("agent link: record session %s: %v", o.LocalID, err)
		}
		c.l.Wake()
	case agentwire.TypeSessionDenied:
		d, err := decodeBody[agentwire.SessionDenied](env)
		if err != nil {
			return err
		}
		c.mu.Lock()
		if envID, ok := c.opening[d.LocalID]; ok {
			delete(c.pending, envID)
			delete(c.opening, d.LocalID)
		}
		c.mu.Unlock()
		c.l.logf("agent link: Nullify did not record session %s: %s %s", d.LocalID, d.Reason, d.Message)
		if err := c.l.opts.Local.Denied(d.LocalID, d.Reason, d.Message); err != nil {
			c.l.logf("agent link: record denial of %s: %v", d.LocalID, err)
		}
	case agentwire.TypeRequestAck:
		a, err := decodeBody[agentwire.RequestAck](env)
		if err != nil {
			return err
		}
		key := a.SessionID + "/" + a.RequestID
		c.l.markRequestSent(key)
		c.mu.Lock()
		if envID := c.sentRequests[key]; envID != "" {
			delete(c.pending, envID)
		}
		c.mu.Unlock()
		if local := c.l.localOf(a.SessionID); local != "" {
			if err := c.l.opts.Local.RequestAcked(local, a.RequestID); err != nil {
				c.l.logf("agent link: record ack of request %s: %v", a.RequestID, err)
			}
		}
	case agentwire.TypeRequestCancelAck:
		a, err := decodeBody[agentwire.RequestCancelAck](env)
		if err != nil {
			return err
		}
		key := a.SessionID + "/" + a.RequestID
		c.mu.Lock()
		envID := c.sentCancels[key]
		delete(c.pending, envID)
		c.mu.Unlock()
		if envID == "" {
			return nil
		}
		if local := c.l.localOf(a.SessionID); local != "" {
			if err := c.l.opts.Local.CancelSent(local, a.RequestID); err != nil {
				return fmt.Errorf("record cancel of %s: %w", a.RequestID, err)
			}
		}
		c.l.forgetRequestSent(key)
		c.mu.Lock()
		delete(c.sentRequests, key)
		delete(c.sentCancels, key)
		c.mu.Unlock()
	case agentwire.TypeCommand, agentwire.TypeAnswer, agentwire.TypeSessionStart, agentwire.TypeStreamOpen:
		return c.queue(pushFrame{V: env.V, Type: env.Type, Topic: HostTopic(c.e.HostID), Data: raw})
	case agentwire.TypeError:
		e, err := decodeBody[agentwire.Error](env)
		if err != nil {
			return err
		}
		named := c.describe(e.RefID)
		switch e.Code {
		case agentwire.ErrorCodeRevoked:
			return fmt.Errorf("%w: %s", ErrRevoked, e.Message)
		case agentwire.ErrorCodeUnsupportedVersion:
			return fmt.Errorf("%w: %s", ErrUnsupportedVersion, e.Message)
		case agentwire.ErrorCodeUnauthorized:
			return fmt.Errorf("nullify refused this host: %s", e.Message)
		case agentwire.ErrorCodeNotFound, "gone":
			c.handleRefError(e)
		default:
			c.mu.Lock()
			pending := c.pending[e.RefID]
			c.mu.Unlock()
			if pending.kind == pendingEvents && e.Code != agentwire.ErrorCodeInvalid {
				c.l.logf("agent link: Nullify did not store %s (%s: %s); it goes out again", c.describe(e.RefID), e.Code, e.Message)
				return nil
			}
			if e.Code == agentwire.ErrorCodeInvalid {
				c.l.logf("ERROR agent link: Nullify refused %s: %s: %s", c.describe(e.RefID), e.Code, e.Message)
				c.handleRefError(e)
				return nil
			}
		}
		if e.Code == agentwire.ErrorCodeRateLimited {
			wait := c.l.streams.rateLimited(c.l.opts.Now())
			c.l.logf("agent link: over a stream rate limit; streams wait %s", wait)
			return nil
		}
		c.l.logf("agent link: server error %s: %s (%s)", e.Code, e.Message, named)
	default:
		c.l.logf("agent link: ignore reply %q", env.Type)
	}
	return nil
}

func (c *conn) handleRefError(e agentwire.Error) {
	ref, ok := c.takePending(e.RefID)
	if !ok {
		return
	}
	isGone := e.Code == agentwire.ErrorCodeNotFound || e.Code == "gone"
	switch ref.kind {
	case pendingEvents:
		c.mu.Lock()
		c.markRefusedLocked(ref.remoteID)
		c.mu.Unlock()
		select {
		case c.acked <- struct{}{}:
		default:
		}
	case pendingCancel:
		if ref.remoteID != "" && ref.requestID != "" {
			c.l.forgetRequestSent(ref.remoteID + "/" + ref.requestID)
		}
		if ref.localID != "" && ref.requestID != "" {
			if err := c.l.opts.Local.CancelSent(ref.localID, ref.requestID); err != nil {
				c.l.logf("agent link: drop dead cancel %s: %v", ref.requestID, err)
			}
		}
	case pendingRequest:
		if isGone {
			c.mu.Lock()
			c.markRefusedLocked(ref.remoteID)
			c.mu.Unlock()
		}
	case pendingOpen:
		if ref.localID != "" {
			c.mu.Lock()
			delete(c.opening, ref.localID)
			c.mu.Unlock()
		}
	case pendingStatus:
		if isGone {
			c.mu.Lock()
			c.markRefusedLocked(ref.remoteID)
			c.mu.Unlock()
		}
	}
}

// ack records that Nullify stored the events of a session up to a.Seq. When
// Nullify misses events before the batch, the ack names the last one that it
// holds, and the host goes on from there. The ack of a batch that went out
// again can come after the next batch started, and says nothing new.
func (c *conn) ack(a agentwire.Ack) error {
	c.mu.Lock()
	batch, ok := c.inflight[a.SessionID]
	if !ok || a.Seq == batch.from-1 {
		c.mu.Unlock()
		return nil
	}
	if a.Epoch != c.sentEpoch[a.SessionID] || a.Seq > c.sent[a.SessionID] {
		c.mu.Unlock()
		return fmt.Errorf("agent link: event cursor mismatch for %s at %d", a.SessionID, a.Seq)
	}
	c.sent[a.SessionID] = a.Seq
	c.clearBatchLocked(a.SessionID)
	c.mu.Unlock()

	if local := c.l.localOf(a.SessionID); local != "" {
		if err := c.l.opts.Local.Acked(local, agentwire.Cursor{Epoch: a.Epoch, Seq: a.Seq}); err != nil {
			c.l.logf("agent link: save cursor of %s: %v", local, err)
		}
	}
	select {
	case c.acked <- struct{}{}:
	default:
	}
	return nil
}

// push queues a row of the host topic for the command worker.
func (c *conn) push(raw []byte) error {
	var p pushFrame
	if err := json.Unmarshal(raw, &p); err != nil {
		return fmt.Errorf("decode host topic frame: %w", err)
	}
	if p.Topic != HostTopic(c.e.HostID) {
		c.l.logf("agent link: drop frame for topic %q", p.Topic)
		return nil
	}
	return c.queue(p)
}

// queue hands a server-to-host message to the command worker.
func (c *conn) queue(p pushFrame) error {
	select {
	case c.l.commands <- p:
		return nil
	default:
		return errors.New("command queue is full; reconnecting to replay from the cursor")
	}
}

// commandLoop runs what Nullify asks for, in order, on whichever connection it
// came. A command that comes on two connections runs once.
func (l *Link) commandLoop(ctx context.Context) {
	if _, err := l.live.wait(ctx); err != nil {
		return
	}
	for {
		select {
		case <-ctx.Done():
			return
		case p := <-l.commands:
			l.handlePush(ctx, p)
			if p.ID == "" {
				continue
			}
			l.mu.Lock()
			l.sinceID = max(l.sinceID, p.ID)
			l.mu.Unlock()
			l.saveState()
		}
	}
}

func (l *Link) handlePush(ctx context.Context, p pushFrame) {
	env := agentwire.Envelope{Action: agentwire.ActionAgent, V: agentwire.Version, Type: p.Type, ID: p.ID, Body: p.Data}
	var inner agentwire.Envelope
	if json.Unmarshal(p.Data, &inner) == nil && inner.Action == agentwire.ActionAgent {
		env = inner
	}
	switch env.Type {
	case agentwire.TypeCommand:
		cmd, err := decodeBody[agentwire.Command](env)
		if err != nil {
			l.refuse(ctx, env, err)
			return
		}
		l.command(ctx, cmd)
	case agentwire.TypeAnswer:
		a, err := decodeBody[agentwire.Answer](env)
		if err != nil {
			l.refuse(ctx, env, err)
			return
		}
		l.answer(ctx, a)
	case agentwire.TypeSessionStart:
		s, err := decodeBody[agentwire.SessionStart](env)
		if err != nil {
			l.refuse(ctx, env, err)
			return
		}
		l.start(ctx, s)
	case agentwire.TypeStreamOpen:
		o, err := decodeBody[agentwire.StreamOpen](env)
		if err != nil {
			l.refuse(ctx, env, err)
			return
		}
		l.streams.open(ctx, o)
	default:
		l.refuse(ctx, env, fmt.Errorf("%w: %q", agentwire.ErrUnknownType, env.Type))
	}
}

// localOf returns the local id of a session, or "" for one that this host does
// not run.
func (l *Link) localOf(remoteID string) string {
	l.mu.Lock()
	local := l.locals[remoteID]
	l.mu.Unlock()
	if local != "" {
		return local
	}
	for _, s := range l.opts.Local.Sessions() {
		if s.RemoteID == remoteID {
			l.setLocal(remoteID, s.LocalID)
			return s.LocalID
		}
	}
	return ""
}

func (l *Link) setLocal(remoteID, localID string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.locals[remoteID] = localID
}

func (l *Link) command(ctx context.Context, cmd agentwire.Command) {
	if !l.reserve(ctx, cmd.ControlID) {
		return
	}
	code := ""
	local := l.localOf(cmd.SessionID)
	now := l.opts.Now()
	switch {
	case cmd.Expired(now):
		code = AckExpired
	case cmd.IssuedAt.After(now.Add(commandSkew)):
		l.logf("agent link: refuse command %s: it is stamped %s in the future; check the clock of this host", cmd.ControlID, cmd.IssuedAt.Sub(now).Round(time.Second))
		code = agentwire.ErrorCodeInvalid
	case local == "":
		code = AckNotFound
	case cmd.Kind == agentwire.CommandAnswer:
		code = AckUnsupported
	case cmd.Kind == actMessage && l.e.Kind == KindLaptop && cmd.Actor.UserID != l.e.OwnerUserID && !slices.ContainsFunc(l.opts.Local.Sessions(), func(s Session) bool {
		return s.LocalID == local && s.RemoteID == cmd.SessionID && !s.SkipPermissions
	}):
		code = AckUnauthorized
	default:
		code = authorize(l.e, l.currentConfig(), cmd.Kind, cmd.Actor)
	}
	reason := ""
	if code == "" {
		code, reason = l.opts.Local.Command(ctx, local, cmd)
	}
	ack := agentwire.CommandAck{ControlID: cmd.ControlID, SessionID: cmd.SessionID, OK: code == "", Error: code, Reason: truncateReason(reason)}
	l.remember(ack)
	l.sendAck(ctx, ack)
	l.Wake()
}

func (l *Link) answer(ctx context.Context, a agentwire.Answer) {
	local := l.localOf(a.SessionID)
	if local == "" {
		l.logf("agent link: answer %s names unknown session %s", a.RequestID, a.SessionID)
		return
	}
	if code := authorize(l.e, l.currentConfig(), actAnswer, agentwire.Actor{UserID: a.By}); code != "" {
		l.logf("agent link: refuse answer %s: %s", a.RequestID, code)
		return
	}
	if err := l.opts.Local.Answer(ctx, local, a); err != nil {
		l.logf("agent link: answer %s: %v", a.RequestID, err)
	}
	key := a.SessionID + "/" + a.RequestID
	l.forgetRequestSent(key)
	if c := l.live.current(); c != nil {
		c.forgetRequest(key)
	}
	l.Wake()
}

func (l *Link) start(ctx context.Context, s agentwire.SessionStart) {
	controlID := s.AckID()
	if !l.reserve(ctx, controlID) {
		return
	}
	code := authorize(l.e, l.currentConfig(), actStart, s.Actor)
	if code == "" {
		var local string
		local, code = l.opts.Local.Start(ctx, s)
		if code == "" {
			l.setLocal(s.SessionID, local)
		}
	}
	ack := agentwire.CommandAck{ControlID: controlID, SessionID: s.SessionID, OK: code == "", Error: code}
	if code == AckUnsupported {
		ack.Reason = fmt.Sprintf("the agent %q is not installed on this host", s.Backend)
	}
	l.remember(ack)
	l.sendAck(ctx, ack)
	l.Wake()
}

// refuse acks a message of the host topic that this CLI cannot decode, so
// Nullify tells the person instead of waiting: with the error code
// unsupported for a type or a value that a newer Nullify sent, and invalid
// for a message that breaks the protocol. An answer has no controlId, so its
// ack names the action item. A message with no session id or nothing to name
// in the ack is only logged.
func (l *Link) refuse(ctx context.Context, env agentwire.Envelope, cause error) {
	var ref struct {
		SessionID    string `json:"sessionId"`
		ControlID    string `json:"controlId"`
		ActionItemID string `json:"actionItemId"`
	}
	_ = json.Unmarshal(env.Body, &ref)
	controlID := cmp.Or(ref.ControlID, ref.ActionItemID)
	if env.Type == agentwire.TypeSessionStart {
		controlID = cmp.Or(ref.ControlID, ref.SessionID)
	}
	if ref.SessionID == "" || controlID == "" {
		l.logf("agent link: drop %s: %v", env.Type, cause)
		return
	}
	if !l.reserve(ctx, controlID) {
		return
	}

	code, reason := agentwire.ErrorCodeInvalid, strings.TrimPrefix(cause.Error(), agentwire.ErrInvalidMessage.Error()+": ")
	if errors.Is(cause, agentwire.ErrUnsupported) {
		code = agentwire.ErrorCodeUnsupported
		advice := "update the nullify CLI on this host: "
		if l.e.Kind == KindSandbox {
			advice = "the nullify CLI in this sandbox does not support it: "
		}
		reason = advice + strings.TrimPrefix(cause.Error(), agentwire.ErrUnsupported.Error()+": ")
	}
	l.logf("agent link: refuse %s %s of session %s: %s", env.Type, controlID, ref.SessionID, reason)
	ack := agentwire.CommandAck{ControlID: controlID, SessionID: ref.SessionID, Error: code, Reason: truncateReason(reason)}
	l.remember(ack)
	l.sendAck(ctx, ack)
}

const maxAckReasonBytes = 200

func truncateReason(reason string) string {
	if len(reason) <= maxAckReasonBytes {
		return reason
	}
	return strings.ToValidUTF8(reason[:maxAckReasonBytes], "")
}

// reserve claims a controlId before its command runs. It returns false
// when the link already ran the command, after it sends the ack again, or
// while the command still runs, whose own ack answers Nullify.
func (l *Link) reserve(ctx context.Context, controlID string) bool {
	prev, running, fresh := l.claim(controlID)
	switch {
	case fresh:
		return true
	case running:
		l.logf("agent link: command %s already runs; drop the copy", controlID)
	default:
		l.sendAck(ctx, prev)
	}
	return false
}

func (l *Link) claim(controlID string) (ack agentwire.CommandAck, running, fresh bool) {
	l.mu.Lock()
	defer l.mu.Unlock()
	now := l.opts.Now()
	for len(l.order) > 0 {
		h := l.handled[l.order[0]]
		if h != nil && h.ack == nil && len(l.order) <= handledMax {
			break
		}
		if h != nil && now.Sub(h.at) <= handledKeep && len(l.order) <= handledMax {
			break
		}
		delete(l.handled, l.order[0])
		l.order = l.order[1:]
	}
	if h, ok := l.handled[controlID]; ok {
		if h.ack == nil {
			return agentwire.CommandAck{}, true, false
		}
		return *h.ack, false, false
	}
	l.handled[controlID] = &handledCommand{at: now}
	l.order = append(l.order, controlID)
	return agentwire.CommandAck{}, false, true
}

func (l *Link) remember(ack agentwire.CommandAck) {
	l.mu.Lock()
	h, ok := l.handled[ack.ControlID]
	if !ok {
		h = &handledCommand{}
		l.handled[ack.ControlID] = h
		l.order = append(l.order, ack.ControlID)
	}
	h.ack, h.at = &ack, l.opts.Now()
	l.mu.Unlock()
	l.saveState()
}
