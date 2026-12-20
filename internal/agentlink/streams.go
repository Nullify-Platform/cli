package agentlink

import (
	"context"
	"strconv"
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
	closeEnded        = "ended"
)

const (
	streamQueue       = 64
	ptyFrameRawBytes  = 48 << 10
	idleCheckInterval = 15 * time.Second
	skippedNotice     = "\r\n[output skipped: the viewer fell behind]\r\n"
)

// streamMux runs the open streams of one connection.
type streamMux struct {
	c       *conn
	mu      sync.Mutex
	streams map[string]*stream
}

func newStreamMux(c *conn) *streamMux {
	return &streamMux{c: c, streams: map[string]*stream{}}
}

type stream struct {
	mux         *streamMux
	id          string
	local       string
	kind        string
	interactive bool
	src         StreamSource
	chunks      chan []byte
	skipped     atomic.Bool
	lastActive  atomic.Int64
	seq         int64
	cancel      context.CancelFunc
	once        sync.Once
}

func (m *streamMux) open(ctx context.Context, o agentwire.StreamOpen) {
	if m.c.metadataOnly() {
		m.closeFrame(ctx, o.StreamID, closeMetadataSync)
		return
	}
	local := m.c.localOf(o.SessionID)
	if local == "" {
		m.closeFrame(ctx, o.StreamID, closeNotFound)
		return
	}
	action := actStreamView
	if o.Interactive {
		action = actStreamInput
	}
	if code := authorize(m.c.e, action, o.Actor); code != "" {
		m.closeFrame(ctx, o.StreamID, closeUnauthorized)
		return
	}

	m.mu.Lock()
	count := 0
	for _, st := range m.streams {
		if st.local == local {
			count++
		}
	}
	_, dup := m.streams[o.StreamID]
	m.mu.Unlock()
	if dup {
		return
	}
	if count >= agentwire.MaxStreamsPerSession {
		m.closeFrame(ctx, o.StreamID, closeTooMany)
		return
	}

	sctx, cancel := context.WithCancel(ctx)
	st := &stream{mux: m, id: o.StreamID, local: local, kind: o.Kind, interactive: o.Interactive, chunks: make(chan []byte, streamQueue), cancel: cancel}
	st.touch()

	src, err := m.source(sctx, local, o, st.emit)
	if err != nil {
		cancel()
		m.c.l.logf("agent link: open %s stream %s: %v", o.Kind, o.StreamID, err)
		m.closeFrame(ctx, o.StreamID, closeUnavailable)
		return
	}
	st.src = src
	m.mu.Lock()
	m.streams[o.StreamID] = st
	m.mu.Unlock()

	go st.pump(sctx)
	go st.watchIdle(sctx)
}

func (m *streamMux) source(ctx context.Context, local string, o agentwire.StreamOpen, emit func([]byte)) (StreamSource, error) {
	switch o.Kind {
	case agentwire.StreamPTY:
		return m.c.l.opts.Local.OpenPTY(ctx, local, emit)
	case agentwire.StreamCDP:
		if m.c.l.opts.CDP == nil {
			return nil, ErrNoBrowser
		}
		return m.c.l.opts.CDP.Open(ctx, o.Target, o.Interactive, emit)
	case agentwire.StreamPort:
		port, err := strconv.Atoi(o.Target)
		if err != nil || port < 1 || port > 65535 {
			return nil, errBadPort
		}
		if m.c.l.opts.CDP == nil {
			return nil, ErrNoBrowser
		}
		return m.c.l.opts.CDP.Open(ctx, "http://localhost:"+strconv.Itoa(port), false, emit)
	default:
		return nil, errBadPort
	}
}

// handle takes a viewer frame that Nullify relayed.
func (m *streamMux) handle(f agentwire.StreamFrame) {
	m.mu.Lock()
	st := m.streams[f.StreamID]
	m.mu.Unlock()
	if st == nil {
		return
	}
	switch f.Type {
	case agentwire.StreamFrameClose:
		st.stop(closeByViewer)
	case agentwire.StreamFrameInput, agentwire.StreamFrameResize:
		actor := agentwire.Actor{}
		if f.Actor != nil {
			actor = *f.Actor
		}
		if !st.interactive || authorize(m.c.e, actStreamInput, actor) != "" {
			m.c.l.logf("agent link: refuse %s on view-only stream %s", f.Type, f.StreamID)
			return
		}
		st.touch()
		var err error
		if f.Type == agentwire.StreamFrameInput {
			err = st.src.Input(actor, f.Data)
		} else {
			err = st.src.Resize(f.Cols, f.Rows)
		}
		if err != nil {
			m.c.l.logf("agent link: %s on stream %s: %v", f.Type, f.StreamID, err)
		}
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

func (m *streamMux) closeFrame(ctx context.Context, id, reason string) {
	raw, err := encodeFrame(agentwire.StreamFrame{Action: agentwire.ActionStream, Type: agentwire.StreamFrameClose, StreamID: id, Reason: reason})
	if err != nil {
		return
	}
	if err := m.c.send(ctx, raw); err != nil {
		m.c.l.logf("agent link: close stream %s: %v", id, err)
	}
}

func (st *stream) touch() {
	st.lastActive.Store(time.Now().UnixNano())
}

// emit queues source output. A full queue drops the output and marks it, so a
// slow viewer never blocks the session.
func (st *stream) emit(p []byte) {
	cp := append([]byte(nil), p...)
	select {
	case st.chunks <- cp:
	default:
		st.skipped.Store(true)
	}
}

func (st *stream) pump(ctx context.Context) {
	limit := newBucket(agentwire.MaxStreamBytesPerSec, time.Now)
	for {
		var frame []byte
		select {
		case <-ctx.Done():
			return
		case frame = <-st.chunks:
		}
		if st.kind == agentwire.StreamPTY {
			frame = st.coalesce(frame)
		} else if len(frame) > MaxCDPFrameBytes {
			continue
		}
		if !sleep(ctx, limit.take(len(frame))) {
			return
		}
		st.seq++
		raw, err := encodeFrame(agentwire.StreamFrame{Action: agentwire.ActionStream, Type: agentwire.StreamFrameData, StreamID: st.id, Seq: st.seq, Data: frame})
		if err != nil {
			st.mux.c.l.logf("agent link: encode stream frame: %v", err)
			continue
		}
		if err := st.mux.c.send(ctx, raw); err != nil {
			st.stop(closeEnded)
			return
		}
		st.touch()
	}
}

// coalesce joins queued terminal output up to one frame and puts the
// skipped notice first when output was dropped.
func (st *stream) coalesce(first []byte) []byte {
	var out []byte
	if st.skipped.Swap(false) {
		out = append(out, skippedNotice...)
	}
	out = append(out, first...)
	for len(out) < ptyFrameRawBytes {
		select {
		case more := <-st.chunks:
			out = append(out, more...)
		default:
			return out
		}
	}
	return out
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

func (st *stream) stop(reason string) {
	st.once.Do(func() {
		st.cancel()
		if st.src != nil {
			st.src.Close()
		}
		st.mux.mu.Lock()
		delete(st.mux.streams, st.id)
		st.mux.mu.Unlock()
		st.mux.closeFrame(context.Background(), st.id, reason)
	})
}

// bucket is a token bucket of bytes per second with one second of burst.
type bucket struct {
	rate   float64
	tokens float64
	last   time.Time
	now    func() time.Time
}

func newBucket(perSecond int, now func() time.Time) *bucket {
	return &bucket{rate: float64(perSecond), tokens: float64(perSecond), last: now(), now: now}
}

// take spends n bytes and returns how long to wait before sending them.
func (b *bucket) take(n int) time.Duration {
	t := b.now()
	b.tokens = min(b.rate, b.tokens+t.Sub(b.last).Seconds()*b.rate)
	b.last = t
	b.tokens -= float64(n)
	if b.tokens >= 0 {
		return 0
	}
	return time.Duration(-b.tokens / b.rate * float64(time.Second))
}
