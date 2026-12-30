package agentlink

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/coder/websocket"
	"github.com/oklog/ulid/v2"
	"github.com/stretchr/testify/require"

	"github.com/nullify-platform/cli/internal/agentwire"
)

// fakeNullify is the agent link side of Nullify for tests: the host token
// routes and the broadcast socket.
type fakeNullify struct {
	t           *testing.T
	srv         *httptest.Server
	linkStatus  int
	helloOK     func(agentwire.Hello) agentwire.HelloOK
	autoAck     bool
	cancelAck   bool
	requestAck  bool
	silentHello bool
	// refusal answers hello with an error of this code.
	refusal string
	// revoke answers hello.ok with a revoked error.
	revoke bool

	mu       sync.Mutex
	frames   []string
	envs     []agentwire.Envelope
	conn     *websocket.Conn
	connCh   chan struct{}
	received chan agentwire.Envelope
	streams  chan agentwire.StreamFrame
}

func newFakeNullify(t *testing.T) *fakeNullify {
	f := &fakeNullify{t: t, linkStatus: http.StatusOK, autoAck: true, connCh: make(chan struct{}, 64), received: make(chan agentwire.Envelope, 4096), streams: make(chan agentwire.StreamFrame, 256)}
	f.helloOK = func(h agentwire.Hello) agentwire.HelloOK {
		return agentwire.HelloOK{HostID: "host-1", Sessions: acceptAll(h), ServerTime: time.Unix(0, 0).UTC(), Limits: agentwire.LinkLimits{SyncLevel: agentwire.SyncMetadata}}
	}
	mux := http.NewServeMux()
	mux.HandleFunc("POST /manager/agent-hosts/link-token", func(w http.ResponseWriter, r *http.Request) {
		require.Equal(t, "Bearer host-token", r.Header.Get("Authorization"))
		w.WriteHeader(f.linkStatus)
		_ = json.NewEncoder(w).Encode(LinkToken{Token: "link-jwt", ExpiresAt: time.Now().Add(10 * time.Minute), TenantID: "tenant-1"})
	})
	mux.HandleFunc("/broadcast", f.broadcast)
	f.srv = httptest.NewTLSServer(mux)
	t.Cleanup(f.srv.Close)
	return f
}

func (f *fakeNullify) host() string {
	return strings.TrimPrefix(f.srv.URL, "https://")
}

func (f *fakeNullify) broadcast(w http.ResponseWriter, r *http.Request) {
	require.Equal(f.t, "Bearer link-jwt", r.Header.Get("Authorization"))
	require.Empty(f.t, r.Header.Get("Cookie"))
	require.Equal(f.t, "tenant-1", r.URL.Query().Get("tenantId"))
	ws, err := websocket.Accept(w, r, nil)
	require.NoError(f.t, err)
	ws.SetReadLimit(1 << 20)
	f.mu.Lock()
	f.conn = ws
	f.mu.Unlock()
	f.connCh <- struct{}{}
	ctx := r.Context()
	for {
		_, raw, err := ws.Read(ctx)
		if err != nil {
			return
		}
		f.mu.Lock()
		f.frames = append(f.frames, string(raw))
		f.mu.Unlock()
		var sf agentwire.StreamFrame
		if json.Unmarshal(raw, &sf) == nil && sf.Action == agentwire.ActionStream {
			f.streams <- sf
			continue
		}
		var env agentwire.Envelope
		if json.Unmarshal(raw, &env) != nil || env.Action != agentwire.ActionAgent {
			continue
		}
		f.mu.Lock()
		f.envs = append(f.envs, env)
		f.mu.Unlock()
		f.received <- env
		f.answer(ctx, ws, env)
	}
}

// acceptAll takes every session that a hello names, as Nullify does for the
// sessions of the host, and has none of their events yet.
func acceptAll(h agentwire.Hello) []agentwire.AckedSession {
	taken := make([]agentwire.AckedSession, 0, len(h.Sessions))
	for _, s := range h.Sessions {
		taken = append(taken, agentwire.AckedSession{SessionID: s.SessionID, Epoch: s.Epoch})
	}
	return taken
}

func (f *fakeNullify) answer(ctx context.Context, ws *websocket.Conn, env agentwire.Envelope) {
	switch env.Type {
	case agentwire.TypeHello:
		if f.silentHello {
			return
		}
		if f.refusal != "" {
			f.reply(ctx, ws, agentwire.TypeError, "", agentwire.Error{Code: f.refusal, Message: "refused"})
			return
		}
		h, err := decodeBody[agentwire.Hello](env)
		require.NoError(f.t, err)
		f.reply(ctx, ws, agentwire.TypeHelloOK, "", f.helloOK(h))
		if f.revoke {
			f.reply(ctx, ws, agentwire.TypeError, "", agentwire.Error{Code: agentwire.ErrorCodeRevoked, Message: "This host is revoked."})
		}
	case agentwire.TypeRequest:
		if !f.requestAck {
			return
		}
		r, err := decodeBody[agentwire.Request](env)
		require.NoError(f.t, err)
		f.reply(ctx, ws, agentwire.TypeRequestAck, env.SessionID, agentwire.RequestAck{SessionID: env.SessionID, RequestID: r.RequestID})
	case agentwire.TypeEvents:
		if !f.autoAck {
			return
		}
		ev, err := decodeBody[agentwire.Events](env)
		require.NoError(f.t, err)
		f.reply(ctx, ws, agentwire.TypeAck, "", agentwire.Ack{SessionID: env.SessionID, Epoch: ev.Epoch, Seq: ev.Items[len(ev.Items)-1].Seq})
	case agentwire.TypeRequestCancel:
		if !f.cancelAck {
			return
		}
		rc, err := decodeBody[agentwire.RequestCancel](env)
		require.NoError(f.t, err)
		f.reply(ctx, ws, agentwire.TypeRequestCancelAck, "", agentwire.RequestCancelAck{SessionID: env.SessionID, RequestID: rc.RequestID})
	case agentwire.TypeSessionOpen:
		o, err := decodeBody[agentwire.SessionOpen](env)
		require.NoError(f.t, err)
		f.reply(ctx, ws, agentwire.TypeSessionOpened, "", agentwire.SessionOpened{LocalID: o.LocalID, SessionID: "remote-" + o.LocalID})
	}
}

func (f *fakeNullify) reply(ctx context.Context, ws *websocket.Conn, typ, sessionID string, body agentwire.Body) {
	env, err := agentwire.NewEnvelope(ulid.Make().String(), sessionID, body)
	require.NoError(f.t, err)
	raw, err := env.Encode()
	require.NoError(f.t, err)
	_ = ws.Write(ctx, websocket.MessageText, raw)
}

// drop closes the host's connection, so the host reconnects.
func (f *fakeNullify) drop() {
	f.mu.Lock()
	defer f.mu.Unlock()
	_ = f.conn.CloseNow()
}

// push sends a host topic row to the connected host.
func (f *fakeNullify) push(typ, id string, body any) {
	raw, err := json.Marshal(body)
	require.NoError(f.t, err)
	frame, err := json.Marshal(pushFrame{V: 1, Type: typ, Topic: HostTopic("host-1"), ID: id, Data: raw})
	require.NoError(f.t, err)
	f.mu.Lock()
	ws := f.conn
	f.mu.Unlock()
	require.NoError(f.t, ws.Write(context.Background(), websocket.MessageText, frame))
}

// ack sends an ack for a session up to seq.
func (f *fakeNullify) ack(sessionID, epoch string, seq int64) {
	f.mu.Lock()
	ws := f.conn
	f.mu.Unlock()
	f.reply(context.Background(), ws, agentwire.TypeAck, "", agentwire.Ack{SessionID: sessionID, Epoch: epoch, Seq: seq})
}

// refuse sends the host an error reply with code.
func (f *fakeNullify) refuse(code string) {
	f.mu.Lock()
	ws := f.conn
	f.mu.Unlock()
	f.reply(context.Background(), ws, agentwire.TypeError, "", agentwire.Error{Code: code, Message: "refused"})
}

// dataFrames returns the stream data frames from the host that arrive within d.
func (f *fakeNullify) dataFrames(d time.Duration) []agentwire.StreamFrame {
	deadline := time.After(d)
	var got []agentwire.StreamFrame
	for {
		select {
		case sf := <-f.streams:
			if sf.Type == agentwire.StreamFrameData {
				got = append(got, sf)
			}
		case <-deadline:
			return got
		}
	}
}

// viewer sends a stream frame from a viewer.
func (f *fakeNullify) viewer(sf agentwire.StreamFrame) {
	raw, err := encodeFrame(sf)
	require.NoError(f.t, err)
	f.mu.Lock()
	ws := f.conn
	f.mu.Unlock()
	require.NoError(f.t, ws.Write(context.Background(), websocket.MessageText, raw))
}

// nextStream returns the next stream frame from the host.
func (f *fakeNullify) nextStream() agentwire.StreamFrame {
	select {
	case sf := <-f.streams:
		return sf
	case <-time.After(10 * time.Second):
		f.t.Fatal("no stream frame from the host")
		return agentwire.StreamFrame{}
	}
}

// nextClose returns the next stream close frame from the host.
func (f *fakeNullify) nextClose() agentwire.StreamFrame {
	for {
		sf := f.nextStream()
		if sf.Type == agentwire.StreamFrameClose {
			return sf
		}
	}
}

func (f *fakeNullify) allFrames() string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return strings.Join(f.frames, "\n")
}

// waitFor returns the received envelopes of type typ once n have arrived.
func (f *fakeNullify) waitFor(typ string, n int) []agentwire.Envelope {
	deadline := time.After(10 * time.Second)
	var got []agentwire.Envelope
	for len(got) < n {
		select {
		case env := <-f.received:
			if env.Type == typ {
				got = append(got, env)
			}
		case <-deadline:
			f.t.Fatalf("got %d %s messages, want %d", len(got), typ, n)
		}
	}
	return got
}

// quiet reports the envelopes of type typ that arrive within d.
func (f *fakeNullify) quiet(typ string, d time.Duration) []agentwire.Envelope {
	deadline := time.After(d)
	var got []agentwire.Envelope
	for {
		select {
		case env := <-f.received:
			if env.Type == typ {
				got = append(got, env)
			}
		case <-deadline:
			return got
		}
	}
}

// fakeLocal is an in-memory daemon.
type fakeLocal struct {
	mu       sync.Mutex
	sessions []Session
	items    map[string][]Item
	commands []agentwire.Command
	answers  []agentwire.Answer
	starts   []agentwire.SessionStart
	acked    map[string]agentwire.Cursor
	pty      *fakeSource
	// ports are the loopback ports the session listens on.
	ports []int
	// shells are the running shells by person.
	shells map[string][]agentwire.ShellTab

	cancelsSent   []string
	requestsAcked []string
}

// fakeSource is a terminal or browser that records viewer input.
type fakeSource struct {
	mu     sync.Mutex
	emit   func([]byte)
	inputs []string
	closed bool
	opens  int
	// targets records what each browser stream opened.
	targets []string
	// noBrowser is a machine with no Chromium.
	noBrowser bool
	// hold, when set, keeps a browser stream starting until it is closed.
	hold chan struct{}
	// reply answers one viewer, and ended ends the output of a shell.
	reply func(to string, p []byte)
	ended func()
}

// Input records the input of a viewer. A files source answers the sender.
func (s *fakeSource) Input(actor agentwire.Actor, p []byte) error {
	s.mu.Lock()
	s.inputs = append(s.inputs, string(p))
	reply := s.reply
	s.mu.Unlock()
	if reply != nil {
		reply(actor.SenderID, []byte("reply to "+string(p)))
	}
	return nil
}

// End writes the last output of a shell and ends it.
func (s *fakeSource) End() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.emit([]byte("exit"))
	s.ended()
}

func (s *fakeSource) Resize(int, int) error { return nil }

func (s *fakeSource) Close() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.closed = true
}

func (s *fakeSource) open(emit func([]byte), target string) (StreamSource, error) {
	s.mu.Lock()
	hold := s.hold
	s.mu.Unlock()
	if hold != nil {
		<-hold
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.emit = emit
	s.opens++
	s.targets = append(s.targets, target)
	emit([]byte("$ "))
	return s, nil
}

func (s *fakeSource) endsWith(ended func()) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.ended = ended
}

func (s *fakeSource) CanOpenPort() bool { return !s.noBrowser }

func (s *fakeSource) OpenPort(_ context.Context, port int, emit func([]byte), ended func()) (StreamSource, error) {
	s.endsWith(ended)
	return s.open(emit, "port "+strconv.Itoa(port))
}

func (s *fakeSource) Attach(_ context.Context, ports []int, page func() string, _ bool, emit func([]byte), ended func()) (StreamSource, error) {
	if len(ports) == 0 {
		return nil, errors.New("no browser in the session")
	}
	s.endsWith(ended)
	return s.open(emit, "attach "+strconv.Itoa(ports[0])+" "+page())
}

// OpenShell and OpenFiles return the terminal source of the fake.
func (l *fakeLocal) OpenShell(_ context.Context, _, userID, n string, emit func([]byte), ended func()) (StreamSource, error) {
	l.pty.endsWith(ended)
	return l.pty.open(emit, "shell "+n+" of "+userID)
}

func (l *fakeLocal) Shells(_, userID string) []agentwire.ShellTab {
	l.mu.Lock()
	defer l.mu.Unlock()
	return slices.Clone(l.shells[userID])
}

func (l *fakeLocal) EndShell(_, userID, n string) error {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.shells[userID] = slices.DeleteFunc(l.shells[userID], func(s agentwire.ShellTab) bool { return s.Target == n })
	return nil
}

func (l *fakeLocal) OpenFiles(_ context.Context, _ string, emit func(to string, p []byte), _ func()) (StreamSource, error) {
	l.pty.mu.Lock()
	l.pty.reply = emit
	l.pty.mu.Unlock()
	return l.pty.open(func(p []byte) { emit("", p) }, "files")
}

func newFakeLocal(sessions []Session, items map[string][]Item) *fakeLocal {
	return &fakeLocal{sessions: sessions, items: items, acked: map[string]agentwire.Cursor{}, pty: &fakeSource{}}
}

func (l *fakeLocal) HostInfo() agentwire.HostInfo {
	return agentwire.HostInfo{Hostname: "test-host", Platform: "linux/amd64", CLIVersion: "1.0.0"}
}

func (l *fakeLocal) Sessions() []Session {
	l.mu.Lock()
	defer l.mu.Unlock()
	return append([]Session(nil), l.sessions...)
}

func (l *fakeLocal) Items(localID string, after agentwire.Cursor, max int) ([]Item, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	var out []Item
	for _, it := range l.items[localID] {
		if it.Seq > after.Seq && len(out) < max {
			out = append(out, it)
		}
	}
	return out, nil
}

func (l *fakeLocal) Opened(localID, remoteID string) error {
	l.mu.Lock()
	defer l.mu.Unlock()
	for i := range l.sessions {
		if l.sessions[i].LocalID == localID {
			l.sessions[i].RemoteID = remoteID
		}
	}
	return nil
}

func (l *fakeLocal) Denied(string, string, string) error { return nil }

func (l *fakeLocal) Acked(localID string, c agentwire.Cursor) error {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.acked[localID] = c
	return nil
}

func (l *fakeLocal) CancelSent(localID, requestID string) error {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.cancelsSent = append(l.cancelsSent, requestID)
	for i := range l.sessions {
		if l.sessions[i].LocalID == localID {
			l.sessions[i].Cancels = nil
		}
	}
	return nil
}

func (l *fakeLocal) RequestAcked(localID, requestID string) error {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.requestsAcked = append(l.requestsAcked, requestID)
	for i := range l.sessions {
		if l.sessions[i].LocalID == localID {
			l.sessions[i].Requests = slices.DeleteFunc(l.sessions[i].Requests, func(r agentwire.Request) bool { return r.RequestID == requestID })
		}
	}
	return nil
}

func (l *fakeLocal) Command(_ context.Context, _ string, cmd agentwire.Command) (string, string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.commands = append(l.commands, cmd)
	return "", ""
}

func (l *fakeLocal) Answer(_ context.Context, _ string, a agentwire.Answer) error {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.answers = append(l.answers, a)
	return nil
}

func (l *fakeLocal) Start(_ context.Context, s agentwire.SessionStart) (string, string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.starts = append(l.starts, s)
	return "local-" + s.SessionID, ""
}

func (l *fakeLocal) OpenPTY(_ context.Context, _ string, emit func([]byte)) (StreamSource, error) {
	return l.pty.open(emit, "pty")
}

func (l *fakeLocal) SessionPorts(string) ([]int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return append([]int(nil), l.ports...), nil
}

func (l *fakeLocal) executed() []string {
	l.mu.Lock()
	defer l.mu.Unlock()
	out := []string{}
	for _, c := range l.commands {
		out = append(out, c.ControlID)
	}
	return out
}

// startLink runs a link against f until the test ends.
func startLink(t *testing.T, f *fakeNullify, local Local, e Enrolment, cfg Config) (*Link, chan error) {
	return startLinkWith(t, f, local, e, cfg, nil)
}

func newTestLink(t *testing.T, f *fakeNullify, local Local, e Enrolment, cfg Config, cdp CDPLauncher) *Link {
	e.Instance = f.host()
	creds := NewCredentials(Store{Dir: t.TempDir()}, &API{Host: f.host(), HTTP: f.srv.Client()}, e)
	return New(Options{
		Creds:            creds,
		Local:            local,
		Config:           func() (Config, error) { return cfg, nil },
		HTTPClient:       f.srv.Client(),
		BackoffBase:      10 * time.Millisecond,
		BackoffCap:       50 * time.Millisecond,
		HelloTimeout:     300 * time.Millisecond,
		UnsupportedRetry: time.Hour,
		CDP:              cdp,
	})
}

func startLinkWith(t *testing.T, f *fakeNullify, local Local, e Enrolment, cfg Config, cdp CDPLauncher) (*Link, chan error) {
	link := newTestLink(t, f, local, e, cfg, cdp)
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- link.Run(ctx) }()
	t.Cleanup(func() {
		cancel()
		<-done
	})
	return link, done
}

func testEnrolment(kind, owner string) Enrolment {
	now := time.Now()
	return Enrolment{HostID: "host-1", Kind: kind, OwnerUserID: owner, Token: "host-token", IssuedAt: now, ExpiresAt: now.Add(30 * 24 * time.Hour)}
}

func update(kind, text string) json.RawMessage {
	raw, _ := json.Marshal(agentwire.SessionUpdate{SessionUpdate: kind, Content: &agentwire.ContentBlock{Type: "text", Text: text}})
	return raw
}

func items(epoch string, from, to int64) []Item {
	var out []Item
	for seq := from; seq <= to; seq++ {
		out = append(out, Item{Epoch: epoch, EventItem: agentwire.EventItem{Seq: seq, TS: time.Unix(seq, 0).UTC(), Type: agentwire.EventSessionUpdate, Payload: update(agentwire.UpdateAgentMessage, "chunk")}})
	}
	return out
}
