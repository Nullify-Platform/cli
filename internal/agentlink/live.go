package agentlink

import (
	"context"
	"errors"
	"fmt"
	"math/rand/v2"
	"net/http"
	"sync"
	"time"

	"github.com/coder/websocket"
	"github.com/nullify-platform/cli/internal/agentwire"
)

const (
	dialTimeout = 30 * time.Second
	// stableConn is how long a connection stays up before its drop is a short
	// one, which the link mends at once.
	stableConn = 10 * time.Second
	// reconnectSoon is the longest wait before the link mends a short drop.
	reconnectSoon = 250 * time.Millisecond
	// streamGrace is how long the streams wait for the link to come back.
	streamGrace = time.Minute
	// lossSlack is how much earlier than the last proof that a connection
	// worked the link takes a frame for lost.
	lossSlack = 2 * time.Second
	// handoverSettle is how long an old connection has to get its last event
	// acks, and handoverDrain how long it stays open after the new one works.
	handoverSettle = 5 * time.Second
	handoverDrain  = 3 * time.Second
	// maxConnOverrun is how long past MaxConnAge a connection goes on while no
	// new one can open. Nullify closes it 15 minutes past the default age.
	maxConnOverrun = 10 * time.Minute
	// tokenMargin is how long before its expiry the link stops using a token.
	tokenMargin = time.Minute
	acksKept    = 64
)

// liveConn is the connection that carries what the link sends now. It is
// empty while the link connects again.
type liveConn struct {
	mu      sync.Mutex
	conn    *conn
	changed chan struct{}
}

// get returns the live connection, or nil, and a channel that closes when it
// changes.
func (v *liveConn) get() (*conn, <-chan struct{}) {
	v.mu.Lock()
	defer v.mu.Unlock()
	return v.conn, v.changed
}

func (v *liveConn) current() *conn {
	c, _ := v.get()
	return c
}

func (v *liveConn) set(c *conn) {
	v.mu.Lock()
	defer v.mu.Unlock()
	v.conn = c
	close(v.changed)
	v.changed = make(chan struct{})
}

// drop takes c out when it is the live connection. What c sent after lostAt
// goes out again on the next one.
func (v *liveConn) drop(c *conn, lostAt time.Time) {
	v.mu.Lock()
	defer v.mu.Unlock()
	if v.conn != c {
		return
	}
	v.conn = nil
	c.lostAt.Store(lostAt.UnixNano())
	close(v.changed)
	v.changed = make(chan struct{})
}

// wait returns the live connection once there is one.
func (v *liveConn) wait(ctx context.Context) (*conn, error) {
	for {
		c, changed := v.get()
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		if c != nil {
			return c, nil
		}
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-changed:
		}
	}
}

// lose takes c out after it failed.
func (l *Link) lose(c *conn) {
	l.live.drop(c, time.Unix(0, c.aliveAt.Load()).Add(-lossSlack))
}

// deliver sends raw on the live connection. It waits for one, and sends again
// on the next one when the connection fails.
func (l *Link) deliver(ctx context.Context, raw []byte) error {
	for {
		c, err := l.live.wait(ctx)
		if err != nil {
			return err
		}
		if err = c.send(ctx, raw); err == nil {
			return nil
		}
		if ctx.Err() != nil {
			return ctx.Err()
		}
		l.lose(c)
	}
}

// ackLog holds the newest command acks, so that an ack that a dropped
// connection lost goes out again.
type ackLog struct {
	mu   sync.Mutex
	acks []sentFrame
}

// sentFrame is a message that went out.
type sentFrame struct {
	raw []byte
	at  time.Time
}

func (a *ackLog) add(raw []byte) {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.acks = append(a.acks, sentFrame{raw: raw, at: time.Now()})
	a.acks = a.acks[max(0, len(a.acks)-acksKept):]
}

// lost returns the acks that c may have lost, which go out again now.
func (a *ackLog) lost(c *conn) [][]byte {
	a.mu.Lock()
	defer a.mu.Unlock()
	var out [][]byte
	for i, ack := range a.acks {
		if c.mayHaveLost(ack) {
			a.acks[i].at = time.Now()
			out = append(out, ack.raw)
		}
	}
	return out
}

// mayHaveLost reports whether f may not have reached Nullify on c or on an
// earlier connection. c is nil before the first connection of the link.
func (c *conn) mayHaveLost(f sentFrame) bool {
	return c != nil && f.at.UnixNano() >= c.lostAt.Load()
}

func (l *Link) sendAck(ctx context.Context, ack agentwire.CommandAck) {
	_, raw, err := encodeEnvelope(ack.SessionID, ack)
	if err == nil {
		err = l.deliver(ctx, raw)
	}
	if err != nil {
		l.logf("agent link: send ack of %s: %v", ack.ControlID, err)
		return
	}
	l.acks.add(raw)
}

// Run keeps the link up until ctx ends. It returns ErrRevoked or ErrExpired
// when Nullify refuses the host for good; local sessions keep running.
func (l *Link) Run(ctx context.Context) error {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	l.life = ctx
	go l.renewLoop(ctx)
	commandsDone := make(chan struct{})
	go func() {
		defer close(commandsDone)
		l.commandLoop(ctx)
	}()
	defer func() {
		cancel()
		l.streams.closeAll(closeEnded)
		<-commandsDone
	}()

	attempt, known := 0, false
	for {
		startedAt := time.Now()
		connected, err := l.connect(ctx)
		if ctx.Err() != nil {
			l.setPhase(PhaseStopped, nil)
			return nil
		}
		known = known || connected
		switch {
		case errors.Is(err, ErrRevoked):
			l.setPhase(PhaseRevoked, err)
			l.logf("agent link stopped: %v", err)
			return ErrRevoked
		case errors.Is(err, ErrExpired):
			l.setPhase(PhaseExpired, err)
			l.logf("agent link stopped: %v", err)
			return ErrExpired
		case errors.Is(err, ErrUnsupported), errors.Is(err, ErrUnsupportedVersion), errors.Is(err, errNoHelloOK) && !known:
			reason := ErrUnsupported
			if errors.Is(err, ErrUnsupportedVersion) {
				reason = ErrUnsupportedVersion
			}
			l.setPhase(PhaseUnsupported, reason)
			l.logf("agent link: %v; local sessions keep running, next check in %s", reason, l.opts.UnsupportedRetry)
			l.streams.closeAll(agentwire.StreamCloseSourceGone)
			if !sleep(ctx, l.opts.UnsupportedRetry) {
				l.setPhase(PhaseStopped, nil)
				return nil
			}
			attempt = 0
			continue
		}

		wait := fullJitter(l.opts.BackoffBase, l.opts.BackoffCap, attempt)
		attempt++
		if connected && time.Since(startedAt) >= stableConn {
			wait, attempt = rand.N(min(reconnectSoon, l.opts.BackoffBase)), 0
		}
		l.setPhase(PhaseBackoff, err)
		l.logf("agent link dropped: %v; reconnecting in %s", err, wait.Round(time.Millisecond))
		if !sleep(ctx, wait) {
			l.setPhase(PhaseStopped, nil)
			return nil
		}
	}
}

// connect opens a connection and runs it, and each one that takes over from
// it, until one drops. connected reports whether hello succeeded.
func (l *Link) connect(ctx context.Context) (connected bool, err error) {
	l.setPhase(PhaseConnecting, nil)
	c, err := l.dial(ctx)
	if err != nil {
		return false, err
	}
	if err := c.handshake(ctx); err != nil {
		l.forgetToken()
		c.close()
		return false, err
	}
	l.adopt(ctx, c)
	l.logf("agent link connected as host %s (sync %s)", l.e.HostID, l.State().SyncLevel)

	for {
		next, err := c.loop(ctx)
		if next != nil {
			go c.retire(ctx)
			c = next
			l.logf("agent link moved to a new connection after %s", l.opts.MaxConnAge)
			continue
		}
		c.end()
		if ctx.Err() != nil || errors.Is(err, ErrRevoked) || errors.Is(err, ErrExpired) {
			l.streams.closeAll(closeEnded)
		}
		l.lose(c)
		c.close()
		grace := time.AfterFunc(streamGrace, func() { l.streams.closeAll(agentwire.StreamCloseSourceGone) })
		l.stopGrace(grace)
		return true, err
	}
}

// stopGrace keeps the timer that ends the streams of a link that stays down.
// adopt stops it.
func (l *Link) stopGrace(next *time.Timer) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.grace != nil {
		l.grace.Stop()
	}
	l.grace = next
}

// adopt makes c the live connection and sends the command acks again that the
// last one may have lost. Each stream does the same for its frames.
func (l *Link) adopt(ctx context.Context, c *conn) {
	l.stopGrace(nil)
	for _, raw := range l.acks.lost(l.last) {
		if err := c.send(ctx, raw); err != nil {
			l.logf("agent link: send an ack again: %v", err)
			break
		}
	}
	l.last = c
	l.live.set(c)
	l.setPhase(PhaseConnected, nil)
}

// linkToken returns the last link token while it is good, so that a short drop
// costs no call to Nullify.
func (l *Link) linkToken(ctx context.Context) (LinkToken, error) {
	l.mu.Lock()
	tok := l.token
	l.mu.Unlock()
	if tok.Token != "" && l.opts.Now().Add(tokenMargin).Before(tok.ExpiresAt) {
		return tok, nil
	}
	tok, err := l.opts.Creds.LinkToken(ctx)
	if tok.Token == "" && err != nil {
		return LinkToken{}, err
	}
	if err != nil {
		l.logf("agent link: %v", err)
	}
	l.mu.Lock()
	l.token = tok
	l.mu.Unlock()
	return tok, nil
}

func (l *Link) forgetToken() {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.token = LinkToken{}
}

// dial opens a connection. Nullify does not know its host before handshake.
func (l *Link) dial(ctx context.Context) (*conn, error) {
	tok, err := l.linkToken(ctx)
	if err != nil {
		return nil, err
	}
	header := http.Header{}
	if tok.Token != "" {
		header.Set("Authorization", "Bearer "+tok.Token)
	}
	ctx, cancel := context.WithTimeout(ctx, dialTimeout)
	defer cancel()
	ws, _, err := websocket.Dial(ctx, l.opts.URL(l.e.Instance, tok), &websocket.DialOptions{
		HTTPClient: l.opts.HTTPClient,
		HTTPHeader: header,
	})
	if err != nil {
		l.forgetToken()
		return nil, fmt.Errorf("dial agent link: %w", err)
	}
	ws.SetReadLimit(readLimit)
	return newConn(l, ws, l.e), nil
}

// handshake makes c the connection of the host on Nullify.
func (c *conn) handshake(ctx context.Context) error {
	go func() { c.readErr <- c.readLoop(c.reading) }()
	if err := c.hello(ctx); err != nil {
		return err
	}
	timer := time.NewTimer(c.l.opts.HelloTimeout)
	defer timer.Stop()
	select {
	case ok := <-c.helloOK:
		if err := c.applyHelloOK(ok); err != nil {
			return err
		}
	case err := <-c.readErr:
		return fmt.Errorf("read hello reply: %w", err)
	case <-timer.C:
		return errNoHelloOK
	case <-ctx.Done():
		return ctx.Err()
	}
	return c.subscribe(ctx)
}

// close ends c at once.
func (c *conn) close() {
	c.end()
	c.shut()
	_ = c.ws.CloseNow()
}

// retire closes c after the replies and the input on their way came in.
func (c *conn) retire(ctx context.Context) {
	defer c.close()
	if sleep(ctx, handoverDrain) {
		c.end()
		_ = c.ws.Close(websocket.StatusNormalClosure, "moved to a new connection")
	}
}

type dialed struct {
	conn *conn
	err  error
}

// loop sends what the host has until the connection drops, or until the
// connection that takes over from it works, which it returns.
func (c *conn) loop(ctx context.Context) (*conn, error) {
	go func() { c.pingErr <- c.pingLoop(c.life) }()

	startedAt := time.Now()
	dials := make(chan dialed, 1)
	dialCtx, stopDial := context.WithCancel(ctx)
	dialing := false
	defer func() {
		stopDial()
		if dialing {
			go func() {
				if d := <-dials; d.conn != nil {
					d.conn.close()
				}
			}()
		}
	}()

	maxAge := time.NewTimer(c.l.opts.MaxConnAge)
	defer maxAge.Stop()
	heartbeat := time.NewTicker(c.l.opts.Heartbeat)
	defer heartbeat.Stop()
	pump := time.NewTicker(pumpInterval)
	defer pump.Stop()

	for {
		if err := c.pump(ctx); err != nil {
			return nil, err
		}
		if err := c.reportCapabilities(ctx); err != nil {
			return nil, err
		}
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case err := <-c.readErr:
			return nil, err
		case err := <-c.pingErr:
			return nil, err
		case <-maxAge.C:
			dialing = true
			go func() {
				next, err := c.l.dial(dialCtx)
				dials <- dialed{conn: next, err: err}
			}()
		case d := <-dials:
			dialing = false
			if d.err == nil {
				return c.handover(ctx, d.conn)
			}
			if time.Since(startedAt) > c.l.opts.MaxConnAge+maxConnOverrun {
				return nil, d.err
			}
			c.l.logf("agent link: keep the connection, a new one does not open yet: %v", d.err)
			maxAge.Reset(defaultHandoverRetry)
		case <-heartbeat.C:
			if err := c.heartbeat(ctx); err != nil {
				return nil, err
			}
		case <-c.l.wake:
		case <-c.acked:
		case <-pump.C:
		}
	}
}

// handover moves the link from c to next. The streams hold their frames while
// Nullify learns the new connection, because it refuses the frames of the old
// one from then on.
func (c *conn) handover(ctx context.Context, next *conn) (*conn, error) {
	settled := time.NewTimer(handoverSettle)
	defer settled.Stop()
	for waiting := c.waitsForAck(); waiting; waiting = waiting && c.waitsForAck() {
		select {
		case <-c.acked:
		case <-settled.C:
			waiting = false
		case <-ctx.Done():
			next.close()
			return nil, ctx.Err()
		}
	}

	c.l.live.drop(c, time.Now().Add(-lossSlack))
	if err := next.handshake(ctx); err != nil {
		next.close()
		return nil, fmt.Errorf("move to a new connection: %w", err)
	}
	c.l.adopt(ctx, next)
	return next, nil
}

func (c *conn) waitsForAck() bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	return len(c.inflight) > 0
}
