package agentlink

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/nullify-platform/cli/internal/agentwire"
)

// Stream close reasons.
const (
	closeMetadataSync = "metadata_sync"
	closeNotFound     = "not_found"
	closeUnauthorized = "unauthorized"
	closeTooMany      = "too_many_streams"
	closeUnavailable  = "unavailable"
	closeIdle         = "idle"
	closeByViewer     = "closed_by_viewer"
	closeEnded        = agentwire.StreamCloseEnded
)

const (
	streamQueue       = 64
	idleCheckInterval = 15 * time.Second
	skippedNotice     = "\r\n[output skipped: the viewer fell behind]\r\n"

	// streamByteBurst is the burst of the byte bucket. The bucket fills at
	// the cap less the burst, so no one-second window of Nullify's counter
	// sees more than MaxStreamBytesPerSec.
	streamByteBurst = 64 << 10

	rateLimitBase  = 250 * time.Millisecond
	rateLimitCap   = 8 * time.Second
	rateLimitReset = 10 * time.Second

	// runsKept is how many streams the mux remembers the last run of, so a
	// repeated stream.open does not start a run again.
	runsKept = 1024

	// maxEarlyFrames is how many viewer frames wait for a source that still
	// starts, such as the size of a terminal.
	maxEarlyFrames = 64
)

// closeRepeats are the waits before the close of a run goes out again. Nullify drops a close that comes before the first viewer joined,
// and that viewer would wait for a run that is over.
var closeRepeats = []time.Duration{time.Second, 2 * time.Second, 6 * time.Second}

// streamMux runs the open streams of one connection.
type streamMux struct {
	c       *conn
	mu      sync.Mutex
	streams map[string]*stream
	// runs holds the last run of each stream, also after the run stopped.
	runs     map[string]*streamRun
	runOrder []string

	// The backoff that rate_limited errors from Nullify set on every stream.
	limitedAt   time.Time
	limitWait   time.Duration
	pausedUntil time.Time
}

// streamRun is the last run of a stream: its epoch, and the order of the
// viewer input, which goes on across epochs because a viewer numbers its
// frames per connection.
type streamRun struct {
	epoch int64
	mu    sync.Mutex
	input *inputOrder
}

func newStreamMux(c *conn) *streamMux {
	return &streamMux{c: c, streams: map[string]*stream{}, runs: map[string]*streamRun{}}
}

// claim records epoch as the run of a stream. It returns false when the
// stream already has this run or a later one, and the live stream of an
// earlier run, which the caller stops.
func (m *streamMux) claim(id string, epoch int64) (bool, *stream) {
	m.mu.Lock()
	defer m.mu.Unlock()
	run := m.runs[id]
	if run != nil && epoch <= run.epoch {
		return false, nil
	}
	if run == nil {
		run = &streamRun{input: newInputOrder()}
		m.runs[id] = run
		m.runOrder = append(m.runOrder, id)
		if len(m.runOrder) > runsKept {
			delete(m.runs, m.runOrder[0])
			m.runOrder = m.runOrder[1:]
		}
	}
	run.epoch = epoch
	return true, m.streams[id]
}

// rateLimited backs every stream off after Nullify refused a frame over a
// rate cap. The wait doubles for each refusal that follows within
// rateLimitReset, up to rateLimitCap.
func (m *streamMux) rateLimited(now time.Time) time.Duration {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.limitWait == 0 || now.Sub(m.limitedAt) > rateLimitReset {
		m.limitWait = rateLimitBase
	} else {
		m.limitWait = min(2*m.limitWait, rateLimitCap)
	}
	m.limitedAt = now
	m.pausedUntil = now.Add(m.limitWait)
	return m.limitWait
}

func (m *streamMux) pause(now time.Time) time.Duration {
	m.mu.Lock()
	defer m.mu.Unlock()
	return max(0, m.pausedUntil.Sub(now))
}

type stream struct {
	mux         *streamMux
	id          string
	epoch       int64
	local       string
	spec        agentwire.StreamSpec
	opener      string
	interactive bool
	chunks      chan chunk
	// drained is closed when the source has no more output, so the pump ends
	// the run after the output that waits.
	drained   chan struct{}
	drainOnce sync.Once
	// drainReason is the close reason of a drained run. It is set before
	// drained is closed.
	drainReason string
	skipped     atomic.Bool
	lastActive  atomic.Int64
	seq         atomic.Int64
	cancel      context.CancelFunc
	once        sync.Once

	// sendMu is held while a data frame is sent and counted in seq, so the
	// close of the run names the last data frame that went out.
	sendMu sync.Mutex

	// mu guards src, which is nil until the source started, and early, the
	// viewer frames that wait for it.
	mu    sync.Mutex
	src   StreamSource
	early []agentwire.StreamFrame
	ended bool
}

// chunk is output of a source for one viewer, or for every viewer when to is
// empty.
type chunk struct {
	to   string
	data []byte
}

// open starts the run of a stream that stream.open names. It starts each
// controlId once: a repeat or an earlier epoch does nothing, and a later
// epoch stops the run before it.
func (m *streamMux) open(ctx context.Context, o agentwire.StreamOpen) {
	fresh, prev := m.claim(o.StreamID, o.Epoch)
	if !fresh {
		m.c.l.logf("agent link: ignore stream.open %s: the stream already has this run or a later one", o.ControlID)
		return
	}
	if prev != nil {
		prev.halt()
	}

	if m.c.metadataOnly() {
		m.closeFrame(ctx, o.StreamID, o.Epoch, closeMetadataSync, 0)
		return
	}
	local := m.c.localOf(o.SessionID)
	if local == "" {
		m.closeFrame(ctx, o.StreamID, o.Epoch, closeNotFound, 0)
		return
	}
	spec, ok := agentwire.SpecOf(o.Kind)
	if !ok || (spec.SandboxOnly && m.c.e.Kind != KindSandbox) {
		m.closeFrame(ctx, o.StreamID, o.Epoch, closeUnauthorized, 0)
		return
	}
	if o.Kind == agentwire.StreamShell && m.c.e.Kind != KindSandbox && !slices.ContainsFunc(m.c.l.opts.Local.Sessions(), func(s Session) bool {
		return s.LocalID == local && s.RemoteID == o.SessionID && s.MachineShell && s.ShellOwner != "" && s.ShellOwner == o.Actor.UserID
	}) {
		m.closeFrame(ctx, o.StreamID, o.Epoch, closeUnauthorized, 0)
		return
	}
	action := actStreamView
	if o.Interactive {
		action = actStreamInput
	}
	if code := authorize(m.c.e, m.c.currentConfig(), action, o.Actor); code != "" {
		m.closeFrame(ctx, o.StreamID, o.Epoch, closeUnauthorized, 0)
		return
	}

	m.mu.Lock()
	count, mine := 0, 0
	for _, st := range m.streams {
		if st.local != local {
			continue
		}
		count++
		if st.opener == o.Actor.UserID {
			mine++
		}
	}
	m.mu.Unlock()
	if count >= agentwire.MaxStreamsPerSession || mine >= agentwire.MaxStreamsPerPerson {
		m.closeFrame(ctx, o.StreamID, o.Epoch, closeTooMany, 0)
		return
	}

	sctx, cancel := context.WithCancel(ctx)
	st := &stream{mux: m, id: o.StreamID, epoch: o.Epoch, local: local, spec: spec, opener: o.Actor.UserID, interactive: o.Interactive,
		chunks: make(chan chunk, streamQueue), drained: make(chan struct{}), cancel: cancel}
	st.touch()
	m.mu.Lock()
	m.streams[o.StreamID] = st
	m.mu.Unlock()

	go st.start(sctx, o)
}

// start opens the source of a stream off the command worker: a browser can
// take many seconds to start.
func (st *stream) start(ctx context.Context, o agentwire.StreamOpen) {
	src, err := st.mux.source(ctx, st, o)
	if err != nil {
		st.mux.c.l.logf("agent link: open %s stream %s: %v", o.Kind, o.StreamID, err)
		reason := closeUnavailable
		switch {
		case errors.Is(err, errStreamRefused):
			reason = closeUnauthorized
		case errors.Is(err, ErrTooManyStreams):
			reason = closeTooMany
		}
		st.stop(reason)
		return
	}
	if !st.begin(src) {
		src.Close()
		return
	}
	go st.pump(ctx)
	go st.watchIdle(ctx)
}

// begin sets the source and gives it the viewer frames that waited, before
// any later one. It returns false when the run ended meanwhile.
func (st *stream) begin(src StreamSource) bool {
	st.mux.mu.Lock()
	run := st.mux.runs[st.id]
	st.mux.mu.Unlock()
	if run != nil {
		run.mu.Lock()
		defer run.mu.Unlock()
	}

	st.mu.Lock()
	if st.ended {
		st.mu.Unlock()
		return false
	}
	st.src = src
	early := st.early
	st.early = nil
	st.mu.Unlock()

	for _, f := range early {
		actor := agentwire.Actor{}
		if f.Actor != nil {
			actor = *f.Actor
		}
		st.mux.give(src, f, actor)
	}
	return true
}

// ErrTooManyStreams means that a source is over its cap on the host.
var ErrTooManyStreams = errors.New("too many streams of this kind are open")

// errStreamRefused means the host does not let a stream open the target it
// names: a URL, or a port the session does not listen on.
var errStreamRefused = errors.New("the stream target is not the session's own")

func (m *streamMux) source(ctx context.Context, st *stream, o agentwire.StreamOpen) (StreamSource, error) {
	local, emit := st.local, st.emit
	switch o.Kind {
	case agentwire.StreamShell:
		return m.c.l.opts.Local.OpenShell(ctx, local, o.Actor.UserID, o.Target, emit, st.drain)
	case agentwire.StreamFS:
		return m.c.l.opts.Local.OpenFiles(ctx, local, func(to string, p []byte) { st.reply(ctx, to, p) }, st.drain)
	case agentwire.StreamPTY:
		return m.c.l.opts.Local.OpenPTY(ctx, local, emit)
	case agentwire.StreamCDP:
		if strings.ContainsAny(o.Target, ":/\\") {
			return nil, fmt.Errorf("%w: a browser stream attaches to the session's browser and opens no URL", errStreamRefused)
		}
		if m.c.l.opts.CDP == nil {
			return nil, ErrNoBrowser
		}
		if host, ok := m.c.l.opts.Local.(interface {
			SessionBrowser(string) (SessionBrowser, error)
		}); ok {
			browser, err := host.SessionBrowser(local)
			if err != nil {
				return nil, err
			}
			if browser != nil {
				return attachSessionBrowser(ctx, browser, o.Interactive, emit, st.sourceGone)
			}
		}
		ports, err := m.c.l.opts.Local.SessionPorts(local)
		if err != nil {
			return nil, err
		}
		return m.c.l.opts.CDP.Attach(ctx, ports, func() string { return o.Target }, o.Interactive, emit, st.sourceGone)
	case agentwire.StreamPort:
		port, err := strconv.Atoi(o.Target)
		if err != nil || port < 1 || port > 65535 {
			return nil, errBadPort
		}
		ports, err := m.c.l.opts.Local.SessionPorts(local)
		if err != nil {
			return nil, err
		}
		if !slices.Contains(ports, port) {
			return nil, fmt.Errorf("%w: the session does not listen on port %d", errStreamRefused, port)
		}
		if m.c.l.opts.CDP == nil {
			return nil, ErrNoBrowser
		}
		return m.c.l.opts.CDP.OpenPort(ctx, port, emit, st.sourceGone)
	default:
		return nil, errBadPort
	}
}

// handle takes a viewer frame that Nullify relayed. It drops a frame of
// another epoch than the run, and a duplicate or stale input or resize
// frame of a sender.
func (m *streamMux) handle(f agentwire.StreamFrame) {
	m.mu.Lock()
	st := m.streams[f.StreamID]
	run := m.runs[f.StreamID]
	m.mu.Unlock()
	if st == nil || run == nil {
		return
	}
	if f.Epoch != st.epoch {
		m.c.l.logf("agent link: drop %s frame of stream %s at epoch %d: the run is at epoch %d", f.Type, f.StreamID, f.Epoch, st.epoch)
		return
	}
	switch f.Type {
	case agentwire.StreamFrameClose:
		m.c.l.logf("agent link: Nullify closed stream %s: %s", f.StreamID, f.Reason)
		if f.Reason == agentwire.StreamCloseRateLimited {
			st.halt()
			return
		}
		if f.Reason == closeEnded && f.Actor != nil {
			m.endSource(st, f.Actor.UserID)
			return
		}
		st.stop(closeByViewer)
	case agentwire.StreamFrameInput, agentwire.StreamFrameResize:
		run.mu.Lock()
		defer run.mu.Unlock()
		if !run.input.take(f) {
			m.c.l.logf("agent link: drop duplicate or stale %s frame %d from %s on stream %s", f.Type, f.Seq, senderOf(f), f.StreamID)
			return
		}
		m.apply(f)
	}
}

// endSource ends the source of a stream for the person who opened it. The
// run closes when the source has no more output.
func (m *streamMux) endSource(st *stream, userID string) {
	st.mu.Lock()
	src := st.src
	st.mu.Unlock()
	source, ok := src.(EndableSource)
	if !ok || !st.spec.Endable || userID == "" || userID != st.opener {
		m.c.l.logf("agent link: refuse to end stream %s", st.id)
		return
	}
	source.End()
}

// mayInput reports whether the stream takes input frames of actor. Nullify
// checked the input rule of the kind; the host checks what it knows itself.
func (st *stream) mayInput(actor agentwire.Actor) bool {
	action := actStreamInput
	switch st.spec.Input {
	case agentwire.InputDrivers:
		action = actStreamView
	case agentwire.InputOpener:
		if actor.UserID != st.opener {
			return false
		}
	}
	return (st.interactive || st.spec.Input == agentwire.InputDrivers) && authorize(st.mux.c.e, st.mux.c.currentConfig(), action, actor) == ""
}

// apply gives an input or resize frame to the live run of its epoch.
func (m *streamMux) apply(f agentwire.StreamFrame) {
	m.mu.Lock()
	st := m.streams[f.StreamID]
	m.mu.Unlock()
	if st == nil || st.epoch != f.Epoch {
		return
	}
	actor := agentwire.Actor{}
	if f.Actor != nil {
		actor = *f.Actor
	}
	if !st.mayInput(actor) {
		m.c.l.logf("agent link: refuse %s from %s on stream %s", f.Type, senderOf(f), f.StreamID)
		return
	}
	st.touch()
	st.mu.Lock()
	src := st.src
	if src == nil && len(st.early) < maxEarlyFrames {
		st.early = append(st.early, f)
	}
	st.mu.Unlock()
	if src != nil {
		m.give(src, f, actor)
	}
}

// give passes an input or resize frame to a source.
func (m *streamMux) give(src StreamSource, f agentwire.StreamFrame, actor agentwire.Actor) {
	var err error
	if f.Type == agentwire.StreamFrameInput {
		err = src.Input(actor, f.Data)
	} else {
		err = src.Resize(f.Cols, f.Rows)
	}
	if err != nil {
		m.c.l.logf("agent link: %s on stream %s: %v", f.Type, f.StreamID, err)
	}
}

func (m *streamMux) closeAll() {
	m.mu.Lock()
	all := make([]*stream, 0, len(m.streams))
	for _, st := range m.streams {
		all = append(all, st)
	}
	m.mu.Unlock()
	for _, st := range all {
		st.stop(closeEnded)
	}
}

// closeFrame closes the run epoch of a stream on Nullify. seq is the seq of
// the last data frame of the run, or 0 when it sent none.
func (m *streamMux) closeFrame(ctx context.Context, id string, epoch int64, reason string, seq int64) {
	raw, err := encodeFrame(agentwire.StreamFrame{Action: agentwire.ActionStream, Type: agentwire.StreamFrameClose, StreamID: id, Epoch: epoch, Seq: seq, Reason: reason})
	if err != nil {
		return
	}
	if err := m.c.send(ctx, raw); err != nil {
		m.c.l.logf("agent link: close stream %s: %v", id, err)
	}
}

// repeatClose sends the close of a run again until the connection ends or the
// stream has a later run.
func (m *streamMux) repeatClose(id string, epoch int64, reason string, seq int64) {
	for _, wait := range closeRepeats {
		if !sleep(m.c.life, wait) {
			return
		}
		m.mu.Lock()
		run := m.runs[id]
		current := run != nil && run.epoch == epoch
		m.mu.Unlock()
		if !current {
			return
		}
		m.closeFrame(m.c.life, id, epoch, reason, seq)
	}
}

func (st *stream) touch() {
	st.lastActive.Store(time.Now().UnixNano())
}

// emit queues source output. A full queue drops the output and marks it, so a
// slow viewer never blocks the session.
func (st *stream) emit(p []byte) {
	select {
	case st.chunks <- chunk{data: slices.Clone(p)}:
	default:
		st.skipped.Store(true)
	}
}

// reply queues a message for one viewer, or for each when to is empty. It
// waits for room: a viewer that got no reply would wait for it.
func (st *stream) reply(ctx context.Context, to string, p []byte) {
	select {
	case st.chunks <- chunk{to: to, data: p}:
	case <-ctx.Done():
	}
}

// drain ends the run once the output that waits has gone out.
func (st *stream) drain() { st.drainFor(closeEnded) }

// sourceGone ends the run like drain, for a source that a later run can open
// again.
func (st *stream) sourceGone() { st.drainFor(agentwire.StreamCloseSourceGone) }

func (st *stream) drainFor(reason string) {
	st.drainOnce.Do(func() {
		st.drainReason = reason
		close(st.drained)
	})
}

// next returns the next output of the source, or false when the run is over.
func (st *stream) next(ctx context.Context) (chunk, bool) {
	select {
	case <-ctx.Done():
		return chunk{}, false
	case c := <-st.chunks:
		return c, true
	case <-st.drained:
	}
	select {
	case c := <-st.chunks:
		return c, true
	default:
		st.stop(st.drainReason)
		return chunk{}, false
	}
}

func (st *stream) pump(ctx context.Context) {
	bytes := newBucket(agentwire.MaxStreamBytesPerSec-streamByteBurst, streamByteBurst, time.Now)
	frames := newBucket(st.spec.FramesPerSec, 1, time.Now)
	var rest []byte
	for {
		var out chunk
		if len(rest) == 0 {
			var ok bool
			if out, ok = st.next(ctx); !ok {
				return
			}
		}
		if !sleep(ctx, frames.take(1)) || !sleep(ctx, st.mux.pause(time.Now())) {
			return
		}
		if !st.spec.Messages {
			out.data, rest = st.coalesce(rest, out.data)
		} else if len(out.data) > agentwire.MaxStreamDataBytes {
			st.mux.c.l.logf("agent link: drop a message of %d bytes on stream %s", len(out.data), st.id)
			continue
		}
		if !sleep(ctx, bytes.take(len(out.data))) {
			return
		}
		raw, err := encodeFrame(agentwire.StreamFrame{Action: agentwire.ActionStream, Type: agentwire.StreamFrameData, StreamID: st.id, Epoch: st.epoch, Seq: st.seq.Load() + 1, To: out.to, Data: out.data})
		if err != nil {
			st.mux.c.l.logf("agent link: encode stream frame: %v", err)
			continue
		}
		if err := st.sendData(ctx, raw); err != nil {
			st.stop(closeEnded)
			return
		}
		st.touch()
	}
}

func (st *stream) sendData(ctx context.Context, raw []byte) error {
	st.sendMu.Lock()
	defer st.sendMu.Unlock()
	if err := st.mux.c.send(ctx, raw); err != nil {
		return err
	}
	st.seq.Add(1)
	return nil
}

// coalesce joins queued terminal output after rest, the output that the last
// frame had no room for, and splits it into one frame and the new rest. When
// output was dropped, the skipped notice goes before next.
func (st *stream) coalesce(rest, next []byte) (frame, remaining []byte) {
	out := slices.Clone(rest)
	if st.skipped.Swap(false) {
		out = append(out, skippedNotice...)
	}
	out = append(out, next...)
fill:
	for len(out) < agentwire.MaxStreamDataBytes {
		select {
		case more := <-st.chunks:
			out = append(out, more.data...)
		default:
			break fill
		}
	}
	n := min(len(out), agentwire.MaxStreamDataBytes)
	return out[:n], out[n:]
}

func (st *stream) watchIdle(ctx context.Context) {
	t := time.NewTicker(idleCheckInterval)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			if time.Since(time.Unix(0, st.lastActive.Load())) > agentwire.StreamIdleTimeout {
				st.stop(closeIdle)
				return
			}
		}
	}
}

// stop ends the run and closes it on Nullify.
func (st *stream) stop(reason string) {
	if !st.end() {
		return
	}
	st.sendMu.Lock()
	last := st.seq.Load()
	st.sendMu.Unlock()
	st.mux.closeFrame(context.Background(), st.id, st.epoch, reason, last)
	if reason != closeByViewer {
		go st.mux.repeatClose(st.id, st.epoch, reason, last)
	}
}

// halt ends the run and sends nothing more on it: Nullify refuses the
// frames of the run, or a later run replaced it.
func (st *stream) halt() {
	st.end()
}

// end stops the run once and reports whether this call stopped it.
func (st *stream) end() bool {
	ended := false
	st.once.Do(func() {
		ended = true
		st.cancel()
		st.mu.Lock()
		st.ended = true
		src := st.src
		st.mu.Unlock()
		if src != nil {
			src.Close()
		}
		st.mux.mu.Lock()
		if st.mux.streams[st.id] == st {
			delete(st.mux.streams, st.id)
		}
		st.mux.mu.Unlock()
	})
	return ended
}

// bucket is a token bucket that fills at rate per second up to burst.
type bucket struct {
	rate   float64
	burst  float64
	tokens float64
	last   time.Time
	now    func() time.Time
}

func newBucket(perSecond, burst int, now func() time.Time) *bucket {
	return &bucket{rate: float64(perSecond), burst: float64(burst), tokens: float64(burst), last: now(), now: now}
}

// take spends n tokens and returns how long to wait before using them.
func (b *bucket) take(n int) time.Duration {
	t := b.now()
	b.tokens = min(b.burst, b.tokens+t.Sub(b.last).Seconds()*b.rate)
	b.last = t
	b.tokens -= float64(n)
	if b.tokens >= 0 {
		return 0
	}
	return time.Duration(-b.tokens / b.rate * float64(time.Second))
}
