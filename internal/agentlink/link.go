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
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/coder/websocket"
	"github.com/nullify-platform/cli/internal/agentwire"
	"github.com/nullify-platform/cli/internal/instance"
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
	writeTimeout            = 10 * time.Second
	stopWriteTimeout        = time.Second // of a write once its connection stops
	readLimit               = 256 << 10
	pumpInterval            = 2 * time.Second
	renewInterval           = 5 * time.Minute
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
}

// Link is the outbound agent link of one enrolment.
type Link struct {
	opts Options
	wake chan struct{}

	mu      sync.Mutex
	state   State
	sinceID string
	handled map[string]*handledCommand
	order   []string
}

// handledCommand is a command that the link runs or ran. ack is nil while
// it runs.
type handledCommand struct {
	ack *agentwire.CommandAck
	at  time.Time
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
	return &Link{
		opts:    opts,
		wake:    make(chan struct{}, 1),
		state:   State{Phase: PhaseConnecting, Instance: e.Instance, HostID: e.HostID, Kind: e.Kind},
		handled: map[string]*handledCommand{},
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

// Run keeps the link up until ctx ends. It returns ErrRevoked or ErrExpired
// when Nullify refuses the host for good; local sessions keep running.
func (l *Link) Run(ctx context.Context) error {
	go l.renewLoop(ctx)

	attempt := 0
	for {
		connected, err := l.connect(ctx)
		if ctx.Err() != nil {
			l.setPhase(PhaseStopped, nil)
			return nil
		}
		switch {
		case errors.Is(err, ErrRevoked):
			l.setPhase(PhaseRevoked, err)
			l.logf("agent link stopped: %v", err)
			return ErrRevoked
		case errors.Is(err, ErrExpired):
			l.setPhase(PhaseExpired, err)
			l.logf("agent link stopped: %v", err)
			return ErrExpired
		case errors.Is(err, ErrUnsupported) || errors.Is(err, errNoHelloOK) || errors.Is(err, ErrUnsupportedVersion):
			reason := ErrUnsupported
			if errors.Is(err, ErrUnsupportedVersion) {
				reason = ErrUnsupportedVersion
			}
			l.setPhase(PhaseUnsupported, reason)
			l.logf("agent link: %v; local sessions keep running, next check in %s", reason, l.opts.UnsupportedRetry)
			if !sleep(ctx, l.opts.UnsupportedRetry) {
				l.setPhase(PhaseStopped, nil)
				return nil
			}
			attempt = 0
			continue
		}
		if connected {
			attempt = 0
		}
		wait := fullJitter(l.opts.BackoffBase, l.opts.BackoffCap, attempt)
		l.setPhase(PhaseBackoff, err)
		l.logf("agent link dropped: %v; reconnecting in %s", err, wait.Round(time.Millisecond))
		attempt++
		if !sleep(ctx, wait) {
			l.setPhase(PhaseStopped, nil)
			return nil
		}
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

// connect runs one connection. connected reports whether hello succeeded.
func (l *Link) connect(ctx context.Context) (bool, error) {
	l.setPhase(PhaseConnecting, nil)
	tok, err := l.opts.Creds.LinkToken(ctx)
	if tok.Token == "" && err != nil {
		return false, err
	}
	if err != nil {
		l.logf("agent link: %v", err)
	}

	e := l.opts.Creds.Enrolment()
	header := http.Header{}
	if tok.Token != "" {
		header.Set("Authorization", "Bearer "+tok.Token)
	}
	dialCtx, cancel := context.WithTimeout(ctx, 30*time.Second)
	ws, _, err := websocket.Dial(dialCtx, l.opts.URL(e.Instance, tok), &websocket.DialOptions{
		HTTPClient: l.opts.HTTPClient,
		HTTPHeader: header,
	})
	cancel()
	if err != nil {
		return false, fmt.Errorf("dial agent link: %w", err)
	}
	ws.SetReadLimit(readLimit)
	defer func() { _ = ws.CloseNow() }()

	c := newConn(l, ws, e)
	return c.run(ctx)
}

type flight struct {
	seq   int64
	bytes int
}

// conn is one live agent link connection.
type conn struct {
	l  *Link
	ws *websocket.Conn
	e  Enrolment

	// life ends when the connection starts to stop. run sets it.
	life    context.Context
	writeMu sync.Mutex

	mu            sync.Mutex
	limits        agentwire.LinkLimits
	syncLevel     string
	sent          map[string]int64
	inflight      map[string][]flight
	inflightBytes int
	opening       map[string]string
	sentRequests  map[string]bool
	sentCancels   map[string]bool
	remoteToLocal map[string]string
	// refused holds the sessions that hello named and Nullify did not take:
	// deleted in Nullify, or on another enrolment of this machine.
	refused map[string]bool
	// reported holds the capabilities of the last heartbeat (capabilitiesOf).
	reported map[string]string
	streams  *streamMux
	acked    chan struct{}
	helloOK  chan agentwire.HelloOK
	commands chan pushFrame
}

func newConn(l *Link, ws *websocket.Conn, e Enrolment) *conn {
	c := &conn{
		l:             l,
		ws:            ws,
		e:             e,
		sent:          map[string]int64{},
		inflight:      map[string][]flight{},
		opening:       map[string]string{},
		sentRequests:  map[string]bool{},
		sentCancels:   map[string]bool{},
		remoteToLocal: map[string]string{},
		refused:       map[string]bool{},
		acked:         make(chan struct{}, 1),
		helloOK:       make(chan agentwire.HelloOK, 1),
		commands:      make(chan pushFrame, 64),
	}
	c.streams = newStreamMux(c)
	return c
}

func (c *conn) run(ctx context.Context) (bool, error) {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	c.life = ctx
	defer c.streams.closeAll()

	readErr := make(chan error, 1)
	go func() { readErr <- c.readLoop(ctx) }()

	if err := c.hello(ctx); err != nil {
		return false, err
	}
	var ok agentwire.HelloOK
	timer := time.NewTimer(c.l.opts.HelloTimeout)
	select {
	case ok = <-c.helloOK:
		timer.Stop()
	case err := <-readErr:
		timer.Stop()
		return false, fmt.Errorf("read hello reply: %w", err)
	case <-timer.C:
		return false, errNoHelloOK
	case <-ctx.Done():
		timer.Stop()
		return false, ctx.Err()
	}
	if err := c.applyHelloOK(ok); err != nil {
		return false, err
	}
	if err := c.subscribe(ctx); err != nil {
		return true, err
	}
	c.l.setPhase(PhaseConnected, nil)
	c.l.logf("agent link connected as host %s (sync %s)", c.e.HostID, c.syncLevel)

	commandsDone := make(chan struct{})
	go func() {
		defer close(commandsDone)
		c.commandLoop(ctx)
	}()
	defer func() {
		cancel()
		<-commandsDone
	}()

	heartbeat := time.NewTicker(c.l.opts.Heartbeat)
	defer heartbeat.Stop()
	pump := time.NewTicker(pumpInterval)
	defer pump.Stop()

	if err := c.pump(ctx); err != nil {
		return true, err
	}
	if err := c.reportCapabilities(ctx); err != nil {
		return true, err
	}
	for {
		select {
		case <-ctx.Done():
			return true, ctx.Err()
		case err := <-readErr:
			return true, err
		case <-heartbeat.C:
			if err := c.heartbeat(ctx); err != nil {
				return true, err
			}
		case <-c.l.wake:
		case <-c.acked:
		case <-pump.C:
		}
		if err := c.pump(ctx); err != nil {
			return true, err
		}
		if err := c.reportCapabilities(ctx); err != nil {
			return true, err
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

func (c *conn) sendEnvelope(ctx context.Context, sessionID string, body agentwire.Body) (int, error) {
	env, err := agentwire.NewEnvelope(ulid.Make().String(), sessionID, body)
	if err != nil {
		return 0, err
	}
	raw, err := env.Encode()
	if err != nil {
		return 0, err
	}
	return len(raw), c.send(ctx, raw)
}

func (c *conn) hello(ctx context.Context) error {
	h := agentwire.Hello{Protocol: agentwire.Protocol, Host: c.l.opts.Local.HostInfo(), Sessions: []agentwire.HelloSession{}}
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
	_, err := c.sendEnvelope(ctx, "", h)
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
	c.syncLevel = effectiveSync(ok.Limits.SyncLevel, cfg.SyncLevel)
	c.mu.Unlock()
	c.l.mu.Lock()
	c.l.state.SyncLevel = c.syncLevel
	c.l.mu.Unlock()

	local := map[string]Session{}
	for _, s := range c.l.opts.Local.Sessions() {
		if s.RemoteID != "" {
			local[s.RemoteID] = s
			c.remoteToLocal[s.RemoteID] = s.LocalID
			c.sent[s.RemoteID] = s.Acked.Seq
		}
	}
	for _, a := range ok.Sessions {
		delete(c.refused, a.SessionID)
		s, found := local[a.SessionID]
		if !found {
			continue
		}
		c.sent[a.SessionID] = a.AckedSeq
		if err := c.l.opts.Local.Acked(s.LocalID, agentwire.Cursor{Epoch: a.Epoch, Seq: a.AckedSeq}); err != nil {
			c.l.logf("agent link: save cursor of %s: %v", s.LocalID, err)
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
	if _, err := c.sendEnvelope(ctx, "", agentwire.Heartbeat{Sessions: live}); err != nil {
		return err
	}
	c.reported = capabilitiesOf(live)
	return nil
}

// reportCapabilities sends a heartbeat at once when the capabilities of a
// session are not those of the last heartbeat, so a person does not wait a
// heartbeat interval for the terminal of a new session.
func (c *conn) reportCapabilities(ctx context.Context) error {
	live := c.liveSessions()
	if maps.Equal(capabilitiesOf(live), c.reported) {
		return nil
	}
	return c.sendHeartbeat(ctx, live)
}

// liveSessions leaves out the sessions that Nullify refused at hello: a
// server refuses the whole heartbeat, and drops the link, for one of them.
func (c *conn) liveSessions() []agentwire.HeartbeatSession {
	live := []agentwire.HeartbeatSession{}
	for _, s := range c.l.opts.Local.Sessions() {
		if s.RemoteID != "" && s.Status != "" && !c.refused[s.RemoteID] {
			live = append(live, agentwire.HeartbeatSession{SessionID: s.RemoteID, Status: s.Status, Capabilities: c.capabilities(s)})
		}
	}
	return live
}

// capabilitiesOf maps each session that offers something to its list.
func capabilitiesOf(sessions []agentwire.HeartbeatSession) map[string]string {
	out := map[string]string{}
	for _, s := range sessions {
		if len(s.Capabilities) > 0 {
			out[s.SessionID] = strings.Join(s.Capabilities, ",")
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
	if c.metadataOnly() {
		return out
	}
	if s.Terminal {
		out = append(out, agentwire.StreamPTY)
	}
	if browsers := c.l.opts.CDP; s.Processes && browsers != nil {
		out = append(out, agentwire.StreamCDP)
		if browsers.CanOpenPort() {
			out = append(out, agentwire.StreamPort)
		}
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

func (c *conn) metadataOnly() bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.syncLevel != agentwire.SyncFull
}

// pump sends what the host has that Nullify lacks: session opens, requests,
// request cancels and journaled events, within the backpressure caps.
func (c *conn) pump(ctx context.Context) error {
	for _, s := range c.l.opts.Local.Sessions() {
		if err := c.pumpSession(ctx, s); err != nil {
			return err
		}
	}
	return nil
}

func (c *conn) pumpSession(ctx context.Context, s Session) error {
	if s.Denied || c.refused[s.RemoteID] {
		return nil
	}
	if s.RemoteID == "" {
		return c.open(ctx, s)
	}
	c.mu.Lock()
	c.remoteToLocal[s.RemoteID] = s.LocalID
	if _, ok := c.sent[s.RemoteID]; !ok {
		c.sent[s.RemoteID] = s.Acked.Seq
	}
	c.mu.Unlock()

	for _, r := range s.Requests {
		key := s.RemoteID + "/" + r.RequestID
		c.mu.Lock()
		done := c.sentRequests[key]
		c.mu.Unlock()
		if done {
			continue
		}
		if c.metadataOnly() {
			r = stripRequest(r)
		}
		if _, err := c.sendEnvelope(ctx, s.RemoteID, r); err != nil {
			return err
		}
		c.mu.Lock()
		c.sentRequests[key] = true
		c.mu.Unlock()
	}
	for _, rc := range s.Cancels {
		key := s.RemoteID + "/" + rc.RequestID
		c.mu.Lock()
		done := c.sentCancels[key]
		c.mu.Unlock()
		if done {
			continue
		}
		if _, err := c.sendEnvelope(ctx, s.RemoteID, rc); err != nil {
			return err
		}
		c.mu.Lock()
		c.sentCancels[key] = true
		c.mu.Unlock()
	}
	return c.pumpEvents(ctx, s)
}

func (c *conn) open(ctx context.Context, s Session) error {
	c.mu.Lock()
	_, pending := c.opening[s.LocalID]
	c.mu.Unlock()
	if pending {
		return nil
	}
	o := s.Open
	if c.metadataOnly() {
		o = stripOpen(o)
	}
	if _, err := c.sendEnvelope(ctx, "", o); err != nil {
		return err
	}
	c.mu.Lock()
	c.opening[s.LocalID] = o.LocalID
	c.mu.Unlock()
	return nil
}

func (c *conn) pumpEvents(ctx context.Context, s Session) error {
	maxItems, maxBytes := c.maxUnacked()
	for {
		c.mu.Lock()
		room := maxItems - len(c.inflight[s.RemoteID])
		full := c.inflightBytes >= maxBytes
		after := c.sent[s.RemoteID]
		c.mu.Unlock()
		if room <= 0 || full {
			return nil
		}

		items, err := c.l.opts.Local.Items(s.LocalID, agentwire.Cursor{Seq: after}, min(room, agentwire.MaxBatchItems))
		if err != nil {
			return fmt.Errorf("read events of %s: %w", s.LocalID, err)
		}
		if len(items) == 0 {
			return nil
		}
		batch, raw, err := c.buildBatch(s.RemoteID, items)
		if err != nil {
			return err
		}
		if err := c.send(ctx, raw); err != nil {
			return err
		}

		c.mu.Lock()
		per := len(raw) / len(batch.Items)
		for _, it := range batch.Items {
			c.inflight[s.RemoteID] = append(c.inflight[s.RemoteID], flight{seq: it.Seq, bytes: per})
		}
		c.inflightBytes += per * len(batch.Items)
		c.sent[s.RemoteID] = batch.Items[len(batch.Items)-1].Seq
		c.mu.Unlock()

		for _, it := range batch.Items {
			if err := c.reportTerminal(ctx, s.RemoteID, it); err != nil {
				return err
			}
		}
	}
}

// buildBatch makes one events message from consecutive items of one epoch
// that fits MaxMessageBytes.
func (c *conn) buildBatch(remoteID string, items []Item) (agentwire.Events, []byte, error) {
	metadata := c.metadataOnly()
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
	for len(batch.Items) > 0 {
		env, err := agentwire.NewEnvelope(ulid.Make().String(), remoteID, batch)
		if err != nil {
			return batch, nil, err
		}
		raw, err := env.Encode()
		if err == nil {
			return batch, raw, nil
		}
		if !errors.Is(err, agentwire.ErrTooLarge) {
			return batch, nil, err
		}
		if len(batch.Items) == 1 {
			batch.Items[0].Payload = stripUpdate(batch.Items[0].Payload)
			continue
		}
		batch.Items = batch.Items[:len(batch.Items)/2]
	}
	return batch, nil, fmt.Errorf("no event of %s fits one message", remoteID)
}

func (c *conn) reportTerminal(ctx context.Context, remoteID string, it agentwire.EventItem) error {
	if it.Type != agentwire.EventStatus {
		return nil
	}
	var st agentwire.SessionStatus
	if json.Unmarshal(it.Payload, &st) != nil || !terminalStatus(st.Status) {
		return nil
	}
	_, err := c.sendEnvelope(ctx, remoteID, st)
	return err
}

func terminalStatus(s string) bool {
	return slices.Contains([]string{agentwire.StatusCompleted, agentwire.StatusFailed, agentwire.StatusStopped, agentwire.StatusKilled, agentwire.StatusTimedOut}, s)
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
			c.streams.handle(f)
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
		c.helloOK <- ok
	case agentwire.TypeAck:
		a, err := decodeBody[agentwire.Ack](env)
		if err != nil {
			return err
		}
		c.ack(a)
	case agentwire.TypeSessionOpened:
		o, err := decodeBody[agentwire.SessionOpened](env)
		if err != nil {
			return err
		}
		c.mu.Lock()
		delete(c.opening, o.LocalID)
		c.remoteToLocal[o.SessionID] = o.LocalID
		c.sent[o.SessionID] = 0
		c.mu.Unlock()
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
		delete(c.opening, d.LocalID)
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
		if local := c.localOf(a.SessionID); local != "" {
			if err := c.l.opts.Local.RequestAcked(local, a.RequestID); err != nil {
				c.l.logf("agent link: record ack of request %s: %v", a.RequestID, err)
			}
		}
	case agentwire.TypeRequestCancelAck:
		a, err := decodeBody[agentwire.RequestCancelAck](env)
		if err != nil {
			return err
		}
		if local := c.localOf(a.SessionID); local != "" {
			if err := c.l.opts.Local.CancelSent(local, a.RequestID); err != nil {
				c.l.logf("agent link: record cancel of %s: %v", a.RequestID, err)
			}
		}
	case agentwire.TypeCommand, agentwire.TypeAnswer, agentwire.TypeSessionStart, agentwire.TypeStreamOpen:
		return c.queue(pushFrame{V: env.V, Type: env.Type, Topic: HostTopic(c.e.HostID), Data: raw})
	case agentwire.TypeError:
		e, err := decodeBody[agentwire.Error](env)
		if err != nil {
			return err
		}
		switch e.Code {
		case agentwire.ErrorCodeRevoked:
			return fmt.Errorf("%w: %s", ErrRevoked, e.Message)
		case agentwire.ErrorCodeUnsupportedVersion:
			return fmt.Errorf("%w: %s", ErrUnsupportedVersion, e.Message)
		case agentwire.ErrorCodeUnauthorized:
			return fmt.Errorf("nullify refused this host: %s", e.Message)
		case agentwire.ErrorCodeRateLimited:
			wait := c.streams.rateLimited(c.l.opts.Now())
			c.l.logf("agent link: over a stream rate limit; streams wait %s", wait)
			return nil
		}
		c.l.logf("agent link: server error %s: %s (message %s)", e.Code, e.Message, e.RefID)
	default:
		c.l.logf("agent link: ignore reply %q", env.Type)
	}
	return nil
}

func (c *conn) ack(a agentwire.Ack) {
	c.mu.Lock()
	local := c.remoteToLocal[a.SessionID]
	flights := c.inflight[a.SessionID]
	i := 0
	for i < len(flights) && flights[i].seq <= a.Seq {
		c.inflightBytes -= flights[i].bytes
		i++
	}
	c.inflight[a.SessionID] = flights[i:]
	c.mu.Unlock()

	if local != "" {
		if err := c.l.opts.Local.Acked(local, agentwire.Cursor{Epoch: a.Epoch, Seq: a.Seq}); err != nil {
			c.l.logf("agent link: save cursor of %s: %v", local, err)
		}
	}
	select {
	case c.acked <- struct{}{}:
	default:
	}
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
	case c.commands <- p:
		return nil
	default:
		return errors.New("command queue is full; reconnecting to replay from the cursor")
	}
}

func (c *conn) commandLoop(ctx context.Context) {
	for {
		select {
		case <-ctx.Done():
			return
		case p := <-c.commands:
			c.handlePush(ctx, p)
			if p.ID != "" {
				c.l.mu.Lock()
				c.l.sinceID = p.ID
				c.l.mu.Unlock()
			}
		}
	}
}

func (c *conn) handlePush(ctx context.Context, p pushFrame) {
	env := agentwire.Envelope{Action: agentwire.ActionAgent, V: agentwire.Version, Type: p.Type, ID: p.ID, Body: p.Data}
	var inner agentwire.Envelope
	if json.Unmarshal(p.Data, &inner) == nil && inner.Action == agentwire.ActionAgent {
		env = inner
	}
	switch env.Type {
	case agentwire.TypeCommand:
		cmd, err := decodeBody[agentwire.Command](env)
		if err != nil {
			c.refuse(ctx, env, err)
			return
		}
		c.command(ctx, cmd)
	case agentwire.TypeAnswer:
		a, err := decodeBody[agentwire.Answer](env)
		if err != nil {
			c.refuse(ctx, env, err)
			return
		}
		c.answer(ctx, a)
	case agentwire.TypeSessionStart:
		s, err := decodeBody[agentwire.SessionStart](env)
		if err != nil {
			c.refuse(ctx, env, err)
			return
		}
		c.start(ctx, s)
	case agentwire.TypeStreamOpen:
		o, err := decodeBody[agentwire.StreamOpen](env)
		if err != nil {
			c.refuse(ctx, env, err)
			return
		}
		c.streams.open(ctx, o)
	default:
		c.refuse(ctx, env, fmt.Errorf("%w: %q", agentwire.ErrUnknownType, env.Type))
	}
}

func (c *conn) localOf(remoteID string) string {
	c.mu.Lock()
	defer c.mu.Unlock()
	if local, ok := c.remoteToLocal[remoteID]; ok {
		return local
	}
	for _, s := range c.l.opts.Local.Sessions() {
		if s.RemoteID == remoteID {
			c.remoteToLocal[remoteID] = s.LocalID
			return s.LocalID
		}
	}
	return ""
}

func (c *conn) command(ctx context.Context, cmd agentwire.Command) {
	if !c.reserve(ctx, cmd.ControlID) {
		return
	}
	code := ""
	local := c.localOf(cmd.SessionID)
	now := c.l.opts.Now()
	switch {
	case cmd.Expired(now):
		code = AckExpired
	case cmd.IssuedAt.After(now.Add(commandSkew)):
		c.l.logf("agent link: refuse command %s: it is stamped %s in the future; check the clock of this host", cmd.ControlID, cmd.IssuedAt.Sub(now).Round(time.Second))
		code = agentwire.ErrorCodeInvalid
	case local == "":
		code = AckNotFound
	case cmd.Kind == agentwire.CommandAnswer:
		code = AckUnsupported
	default:
		code = authorize(c.e, cmd.Kind, cmd.Actor)
	}
	if code == "" {
		code = c.l.opts.Local.Command(ctx, local, cmd)
	}
	ack := agentwire.CommandAck{ControlID: cmd.ControlID, SessionID: cmd.SessionID, OK: code == "", Error: code}
	c.l.remember(ack)
	c.sendAck(ctx, ack)
	c.l.Wake()
}

func (c *conn) sendAck(ctx context.Context, ack agentwire.CommandAck) {
	if _, err := c.sendEnvelope(ctx, ack.SessionID, ack); err != nil {
		c.l.logf("agent link: send ack of %s: %v", ack.ControlID, err)
	}
}

func (c *conn) answer(ctx context.Context, a agentwire.Answer) {
	local := c.localOf(a.SessionID)
	if local == "" {
		c.l.logf("agent link: answer %s names unknown session %s", a.RequestID, a.SessionID)
		return
	}
	if code := authorize(c.e, actAnswer, agentwire.Actor{UserID: a.By}); code != "" {
		c.l.logf("agent link: refuse answer %s: %s", a.RequestID, code)
		return
	}
	if err := c.l.opts.Local.Answer(ctx, local, a); err != nil {
		c.l.logf("agent link: answer %s: %v", a.RequestID, err)
	}
	c.l.Wake()
}

func (c *conn) start(ctx context.Context, s agentwire.SessionStart) {
	controlID := s.AckID()
	if !c.reserve(ctx, controlID) {
		return
	}
	code := authorize(c.e, actStart, s.Actor)
	if code == "" {
		var local string
		local, code = c.l.opts.Local.Start(ctx, s)
		if code == "" {
			c.mu.Lock()
			c.remoteToLocal[s.SessionID] = local
			c.mu.Unlock()
		}
	}
	ack := agentwire.CommandAck{ControlID: controlID, SessionID: s.SessionID, OK: code == "", Error: code}
	if code == AckUnsupported {
		ack.Reason = fmt.Sprintf("the agent %q is not installed on this host", s.Backend)
	}
	c.l.remember(ack)
	c.sendAck(ctx, ack)
	c.l.Wake()
}

// refuse acks a message of the host topic that this CLI cannot decode, so
// Nullify tells the person instead of waiting: with the error code
// unsupported for a type or a value that a newer Nullify sent, and invalid
// for a message that breaks the protocol. An answer has no controlId, so its
// ack names the action item. A message with no session id or nothing to name
// in the ack is only logged.
func (c *conn) refuse(ctx context.Context, env agentwire.Envelope, cause error) {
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
		c.l.logf("agent link: drop %s: %v", env.Type, cause)
		return
	}
	if !c.reserve(ctx, controlID) {
		return
	}

	code, reason := agentwire.ErrorCodeInvalid, strings.TrimPrefix(cause.Error(), agentwire.ErrInvalidMessage.Error()+": ")
	if errors.Is(cause, agentwire.ErrUnsupported) {
		code = agentwire.ErrorCodeUnsupported
		advice := "update the nullify CLI on this host: "
		if c.e.Kind == KindSandbox {
			advice = "the nullify CLI in this sandbox does not support it: "
		}
		reason = advice + strings.TrimPrefix(cause.Error(), agentwire.ErrUnsupported.Error()+": ")
	}
	c.l.logf("agent link: refuse %s %s of session %s: %s", env.Type, controlID, ref.SessionID, reason)
	ack := agentwire.CommandAck{ControlID: controlID, SessionID: ref.SessionID, Error: code, Reason: truncateReason(reason)}
	c.l.remember(ack)
	c.sendAck(ctx, ack)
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
func (c *conn) reserve(ctx context.Context, controlID string) bool {
	prev, running, fresh := c.l.reserve(controlID)
	switch {
	case fresh:
		return true
	case running:
		c.l.logf("agent link: command %s already runs; drop the copy", controlID)
	default:
		c.sendAck(ctx, prev)
	}
	return false
}

func (l *Link) reserve(controlID string) (ack agentwire.CommandAck, running, fresh bool) {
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
	defer l.mu.Unlock()
	h, ok := l.handled[ack.ControlID]
	if !ok {
		h = &handledCommand{}
		l.handled[ack.ControlID] = h
		l.order = append(l.order, ack.ControlID)
	}
	h.ack, h.at = &ack, l.opts.Now()
}
