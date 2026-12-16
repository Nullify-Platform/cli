package chat

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/coder/websocket"
	"github.com/stretchr/testify/require"
	"go.uber.org/goleak"
)

func TestMain(m *testing.M) {
	goleak.VerifyTestMain(m)
}

func TestBroadcastURLUsesInstanceAPI(t *testing.T) {
	require.Equal(t, "wss://api.acme.nullify.ai/broadcast?tenantId=GitHub-42", BroadcastURL("acme.nullify.ai", "GitHub-42"))
	require.Equal(t, "wss://nullify.example.com:8443/nullify/api/broadcast?tenantId=GitLab-42", BroadcastURL("nullify.example.com:8443/nullify/api", "GitLab-42"))
}

const testChatID = "01JCHAT"

// wsReply is what the scripted server sends after it reads one action. When reached is set, the server closes it
// and waits for release before it sends the frames.
type wsReply struct {
	frames  []string
	drop    bool
	reached chan struct{}
	release chan struct{}
}

// wsAttempt is one handshake the scripted server answers: a refusal status, or a connection that answers actions.
type wsAttempt struct {
	status  int
	date    string
	replies map[string]wsReply
}

type wsServer struct {
	*httptest.Server
	attempts []wsAttempt

	mu       sync.Mutex
	next     int
	cookies  []string
	origins  []string
	agents   []string
	received []string
}

func newWSServer(t *testing.T, attempts ...wsAttempt) *wsServer {
	t.Helper()
	s := &wsServer{attempts: attempts}
	s.Server = httptest.NewServer(http.HandlerFunc(s.handle))
	t.Cleanup(s.Close)
	return s
}

func (s *wsServer) handle(w http.ResponseWriter, r *http.Request) {
	s.mu.Lock()
	attempt := s.attempts[min(s.next, len(s.attempts)-1)]
	s.next++
	s.cookies = append(s.cookies, r.Header.Get("Cookie"))
	s.origins = append(s.origins, r.Header.Get("Origin"))
	s.agents = append(s.agents, r.Header.Get("User-Agent"))
	s.mu.Unlock()

	if attempt.date != "" {
		w.Header().Set("Date", attempt.date)
	}
	if attempt.status != 0 {
		w.WriteHeader(attempt.status)
		return
	}
	conn, err := websocket.Accept(w, r, &websocket.AcceptOptions{OriginPatterns: []string{"app.nullify.ai"}})
	if err != nil {
		return
	}
	defer func() { _ = conn.CloseNow() }()
	conn.SetReadLimit(1 << 20)

	for {
		_, data, err := conn.Read(r.Context())
		if err != nil {
			return
		}
		var action struct {
			Action string `json:"action"`
		}
		_ = json.Unmarshal(data, &action)
		s.mu.Lock()
		s.received = append(s.received, string(data))
		s.mu.Unlock()

		reply := attempt.replies[action.Action]
		if reply.reached != nil {
			close(reply.reached)
			select {
			case <-reply.release:
			case <-r.Context().Done():
				return
			}
		}
		for _, frame := range reply.frames {
			if err := conn.Write(r.Context(), websocket.MessageText, []byte(frame)); err != nil {
				return
			}
		}
		if reply.drop {
			return
		}
	}
}

func (s *wsServer) actions() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]string(nil), s.received...)
}

func (s *wsServer) config(tokens TokenSource) Config {
	cfg := DefaultConfig()
	cfg.URL = "ws" + strings.TrimPrefix(s.URL, "http") + "/broadcast?tenantId=GitHub-42"
	cfg.UserAgent = "Nullify-CLI/test"
	cfg.Tenant = Tenant{ID: "GitHub-42", Owner: OwnerProvider{ID: "GitHub", GitHub: &GitHubOwner{OwnerID: 42}}}
	cfg.ChatID = testChatID
	cfg.Tokens = tokens
	cfg.BackoffBase = time.Millisecond
	cfg.BackoffCap = time.Millisecond
	cfg.PingInterval = 0
	return cfg
}

func frame(typ, data string) string {
	return `{"v":1,"type":"` + typ + `","topic":"chat#` + testChatID + `","id":"","data":` + data + `}`
}

func frameWithID(typ, id, cursor, data string) string {
	return `{"v":1,"type":"` + typ + `","topic":"chat#` + testChatID + `","id":"` + id + `","cursor":"` + cursor + `","data":` + data + `}`
}

var ack = frame("subscription.cursor", `{}`)

var testTokens = TokenFuncs{
	Get:   func(context.Context) (string, error) { return "old/token", nil },
	Fresh: func(context.Context) (string, error) { return "new", nil },
}

func TestOpenHandshake(t *testing.T) {
	subscribed := map[string]wsReply{"subscribe": {frames: []string{ack}}}
	tests := []struct {
		name        string
		attempts    []wsAttempt
		wantCookies []string
		wantErr     error
	}{
		{
			name:        "subscribes with the cookie and origin",
			attempts:    []wsAttempt{{replies: subscribed}},
			wantCookies: []string{"access_token=old%2Ftoken"},
		},
		{
			name:        "401 refreshes the token once",
			attempts:    []wsAttempt{{status: http.StatusUnauthorized}, {replies: subscribed}},
			wantCookies: []string{"access_token=old%2Ftoken", "access_token=new"},
		},
		{
			name:        "403 after the refresh is refused",
			attempts:    []wsAttempt{{status: http.StatusForbidden}, {status: http.StatusForbidden}},
			wantCookies: []string{"access_token=old%2Ftoken", "access_token=new"},
			wantErr:     ErrHandshakeRefused,
		},
		{
			name: "subscription refused",
			attempts: []wsAttempt{{replies: map[string]wsReply{
				"subscribe": {frames: []string{frame("subscription.error", `{"code":"not_found","message":"run not found"}`)}},
			}}},
			wantCookies: []string{"access_token=old%2Ftoken"},
			wantErr:     ErrChatRefused,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			srv := newWSServer(t, tt.attempts...)

			sess, err := Open(context.Background(), srv.config(testTokens))
			t.Cleanup(func() { closeIfOpen(sess) })

			require.ErrorIs(t, err, tt.wantErr)
			require.Equal(t, tt.wantCookies, srv.cookies)
			require.Equal(t, DefaultOrigin, srv.origins[0])
			require.Equal(t, "Nullify-CLI/test", srv.agents[0])
		})
	}
}

func TestOpenStopsAHandshakeThatNeverAnswers(t *testing.T) {
	tests := []struct {
		name        string
		dialTimeout time.Duration
	}{
		{name: "the first dial", dialTimeout: 100 * time.Millisecond},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			srv := httptest.NewServer(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) { <-r.Context().Done() }))
			t.Cleanup(srv.Close)
			cfg := DefaultConfig()
			cfg.URL = "ws" + strings.TrimPrefix(srv.URL, "http") + "/broadcast?tenantId=GitHub-42"
			cfg.Tokens = testTokens
			cfg.DialTimeout = tt.dialTimeout
			ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
			defer cancel()
			started := time.Now()

			sess, err := Open(ctx, cfg)
			t.Cleanup(func() { closeIfOpen(sess) })

			require.ErrorIs(t, err, context.DeadlineExceeded)
			require.Less(t, time.Since(started), 5*time.Second)
		})
	}
}

func closeIfOpen(sess *Session) {
	if sess != nil {
		sess.Close()
	}
}

func TestSessionResumesFromTheLastCursor(t *testing.T) {
	first := frameWithID("chat.statusMessage", "f1", "v1:00000000000000000042", `{"requestId":"r1","status":"In Progress","message":"Searching"}`)
	second := frameWithID("chat.statusMessage", "f2", "v1:00000000000000000043", `{"requestId":"r1","status":"In Progress","message":"Reading"}`)
	srv := newWSServer(t,
		wsAttempt{replies: map[string]wsReply{
			"subscribe":   {frames: []string{ack}},
			"sendMessage": {frames: []string{first}, drop: true},
		}},
		wsAttempt{replies: map[string]wsReply{
			"subscribe": {frames: []string{ack, first, second}},
		}},
	)

	sess, err := Open(context.Background(), srv.config(testTokens))
	require.NoError(t, err)
	defer sess.Close()
	require.NoError(t, sess.SendMessage(context.Background(), Message{RequestID: "r1", Text: "hi"}))

	var got []Event
	for len(got) < 4 {
		ev := <-sess.Events()
		got = append(got, stripErr(ev))
	}

	require.Equal(t, []Event{
		FrameEvent{Frame: StatusMessageFrame{RequestID: "r1", Status: StatusInProgress, Message: "Searching"}},
		Reconnecting{Attempt: 1, Max: 6},
		Connected{Resumed: true, Replayed: true},
		FrameEvent{Frame: StatusMessageFrame{RequestID: "r1", Status: StatusInProgress, Message: "Reading"}},
	}, got)
	require.JSONEq(t, `{"action":"subscribe","runKind":"chat","runId":"01JCHAT","sinceId":"v1:00000000000000000042"}`, srv.actions()[2])
}

func TestReplayAcknowledgementDoesNotSkipPendingFrames(t *testing.T) {
	baseline := frameWithID("subscription.cursor", "", "v1:00000000000000000042", `{}`)
	highWater := frameWithID("subscription.cursor", "", "v1:00000000000000000044", `{}`)
	status := frameWithID("chat.statusMessage", "f43", "v1:00000000000000000043", `{"requestId":"r1","status":"In Progress","message":"Reading"}`)
	srv := newWSServer(t,
		wsAttempt{replies: map[string]wsReply{"subscribe": {frames: []string{baseline}, drop: true}}},
		wsAttempt{replies: map[string]wsReply{"subscribe": {frames: []string{highWater}, drop: true}}},
		wsAttempt{replies: map[string]wsReply{"subscribe": {frames: []string{highWater, status}, drop: true}}},
		wsAttempt{replies: map[string]wsReply{"subscribe": {frames: []string{highWater}}}},
	)
	sess, err := Open(t.Context(), srv.config(testTokens))
	require.NoError(t, err)
	defer sess.Close()

	require.Eventually(t, func() bool { return len(srv.actions()) >= 4 }, 5*time.Second, time.Millisecond)
	actions := srv.actions()
	require.JSONEq(t, `{"action":"subscribe","runKind":"chat","runId":"01JCHAT","sinceId":"v1:00000000000000000042"}`, actions[1])
	require.JSONEq(t, actions[1], actions[2])
	require.JSONEq(t, `{"action":"subscribe","runKind":"chat","runId":"01JCHAT","sinceId":"v1:00000000000000000043"}`, actions[3])
}

func TestSubscriptionErrorAfterAcknowledgement(t *testing.T) {
	baseline := frameWithID("subscription.cursor", "", "v1:00000000000000000042", `{}`)
	transient := frame("subscription.error", `{"code":"internal","message":"backfill failed"}`)
	denied := frame("subscription.error", `{"code":"not_found","message":"run not found"}`)
	for _, tc := range []struct {
		name              string
		failure           string
		wantErr           error
		wantSubscriptions int
	}{
		{"retries backfill failures up to the limit", transient, ErrReconnectsExhausted, 3},
		{"stops on refusal", denied, ErrChatRefused, 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			srv := newWSServer(t, wsAttempt{replies: map[string]wsReply{
				"subscribe": {frames: []string{baseline, tc.failure}},
			}})
			cfg := srv.config(testTokens)
			cfg.MaxAttempts = 2
			sess, err := Open(t.Context(), cfg)
			require.NoError(t, err)
			defer sess.Close()

			deadline := time.After(5 * time.Second)
			for {
				select {
				case ev := <-sess.Events():
					if fatal, ok := ev.(Fatal); ok {
						require.ErrorIs(t, fatal.Err, tc.wantErr)
						actions := srv.actions()
						require.Len(t, actions, tc.wantSubscriptions)
						for _, action := range actions[1:] {
							require.JSONEq(t, `{"action":"subscribe","runKind":"chat","runId":"01JCHAT","sinceId":"v1:00000000000000000042"}`, action)
						}
						return
					}
				case <-deadline:
					t.Fatal("the session did not handle the subscription error")
				}
			}
		})
	}
}

type onWaitContext struct {
	context.Context
	onWait func()
}

func (c onWaitContext) Done() <-chan struct{} {
	c.onWait()
	return c.Context.Done()
}

func TestFatalReconnectWakesPendingWrites(t *testing.T) {
	for _, tc := range []struct {
		name      string
		rejection string
		wantErr   error
	}{
		{"refused", "not_found", ErrChatRefused},
		{"retries exhausted", "internal", ErrReconnectsExhausted},
	} {
		t.Run(tc.name, func(t *testing.T) {
			reached, release := make(chan struct{}), make(chan struct{})
			reject := sync.OnceFunc(func() { close(release) })
			defer reject()
			srv := newWSServer(t,
				wsAttempt{replies: map[string]wsReply{"subscribe": {frames: []string{ack}, drop: true}}},
				wsAttempt{replies: map[string]wsReply{"subscribe": {
					reached: reached, release: release,
					frames: []string{frame("subscription.error", `{"code":"`+tc.rejection+`"}`)},
				}}},
			)
			cfg := srv.config(testTokens)
			cfg.MaxAttempts = 1
			sess, err := Open(t.Context(), cfg)
			require.NoError(t, err)
			defer sess.Close()

			ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
			defer cancel()
			select {
			case <-reached:
			case <-ctx.Done():
				t.Fatal("the session did not reconnect")
			}
			err = sess.SendMessage(onWaitContext{Context: ctx, onWait: reject}, Message{RequestID: "r1", Text: "hi"})
			require.ErrorIs(t, err, tc.wantErr)
			require.ErrorIs(t, sess.CancelTurn(ctx, "r1"), tc.wantErr)
			require.Len(t, srv.actions(), 2)
		})
	}
}

func TestCloseDuringReconnect(t *testing.T) {
	reached, release := make(chan struct{}), make(chan struct{})
	srv := newWSServer(t,
		wsAttempt{replies: map[string]wsReply{
			"subscribe":   {frames: []string{ack}},
			"sendMessage": {drop: true},
		}},
		wsAttempt{replies: map[string]wsReply{
			"subscribe": {frames: []string{ack}, reached: reached, release: release},
		}},
	)
	defer close(release)
	sess, err := Open(context.Background(), srv.config(testTokens))
	require.NoError(t, err)
	require.NoError(t, sess.SendMessage(context.Background(), Message{RequestID: "r1", Text: "hi"}))
	<-reached

	closed := make(chan struct{})
	go func() {
		sess.Close()
		close(closed)
	}()

	require.Eventually(t, func() bool {
		select {
		case <-closed:
			return true
		default:
			return false
		}
	}, 2*time.Second, 10*time.Millisecond)
}

func TestReconnectResumes(t *testing.T) {
	first := frameWithID("chat.statusMessage", "f1", "v1:00000000000000000042", `{"requestId":"r1","status":"In Progress","message":"Searching"}`)
	srv := newWSServer(t,
		wsAttempt{replies: map[string]wsReply{"subscribe": {frames: []string{ack, first}}}},
		wsAttempt{replies: map[string]wsReply{"subscribe": {frames: []string{ack}}}},
	)
	sess, err := Open(context.Background(), srv.config(testTokens))
	require.NoError(t, err)
	defer sess.Close()
	require.Equal(t, FrameEvent{Frame: StatusMessageFrame{RequestID: "r1", Status: StatusInProgress, Message: "Searching"}}, <-sess.Events())

	sess.Reconnect()

	require.Equal(t, []Event{Reconnecting{Attempt: 1, Max: 6}, Connected{Resumed: true, Replayed: true}}, []Event{stripErr(<-sess.Events()), <-sess.Events()})
	require.JSONEq(t, `{"action":"subscribe","runKind":"chat","runId":"01JCHAT","sinceId":"v1:00000000000000000042"}`, srv.actions()[1])
}

func TestReconnectDoesNotWaitForAClosingConnection(t *testing.T) {
	reached, release := make(chan struct{}), make(chan struct{})
	srv := newWSServer(t,
		wsAttempt{replies: map[string]wsReply{
			"subscribe":     {frames: []string{ack}},
			"approveAction": {reached: reached, release: release},
		}},
		wsAttempt{replies: map[string]wsReply{"subscribe": {frames: []string{ack}}}},
	)
	sess, err := Open(context.Background(), srv.config(testTokens))
	require.ErrorIs(t, err, nil)
	defer sess.Close()
	require.ErrorIs(t, sess.Approve(context.Background(), "a1"), nil)
	<-reached

	sess.mu.Lock()
	conn := sess.conn
	sess.mu.Unlock()
	closed := make(chan error, 1)
	go func() { closed <- conn.Close(websocket.StatusNormalClosure, "") }()
	require.Eventually(t, func() bool {
		return conn.Write(context.Background(), websocket.MessageText, []byte(`{}`)) != nil
	}, 5*time.Second, time.Millisecond)

	sess.Reconnect()
	close(release)

	require.ErrorIs(t, <-closed, nil)
}

func stripErr(ev Event) Event {
	r, ok := ev.(Reconnecting)
	if !ok {
		return ev
	}
	r.Err = nil
	return r
}

func TestSendMessageShape(t *testing.T) {
	srv := newWSServer(t, wsAttempt{replies: map[string]wsReply{"subscribe": {frames: []string{ack}}}})
	sess, err := Open(context.Background(), srv.config(testTokens))
	require.NoError(t, err)

	require.NoError(t, sess.SendMessage(context.Background(), Message{
		RequestID:         "r1",
		Text:              "fix <script> & it",
		ExtraSystemPrompt: "Terminal session.",
		LocalTools:        []LocalToolDeclaration{{Name: "read", Description: "Read a file.", InputSchema: json.RawMessage(`{"type":"object"}`)}},
	}))
	require.NoError(t, sess.CancelTurn(context.Background(), "r1"))
	sess.Close()

	require.Equal(t, []string{
		`{"action":"subscribe","runKind":"chat","runId":"01JCHAT","startAtLatest":true}`,
		`{"action":"sendMessage","chatID":"01JCHAT","requestId":"r1","message":"fix <script> & it","extraSystemPrompt":"Terminal session.",` +
			`"ownerProvider":{"id":"GitHub","github":{"ownerId":42}},"approvalsEnabled":true,` +
			`"localTools":[{"name":"read","description":"Read a file.","inputSchema":{"type":"object"}}]}`,
		`{"action":"cancelTurn","chatID":"01JCHAT","tenantID":"GitHub-42","requestId":"r1"}`,
	}, srv.actions())
}

func TestSendMessageSize(t *testing.T) {
	tests := []struct {
		name    string
		text    string
		wantErr error
	}{
		{name: "over the frame limit", text: strings.Repeat("a", 121_000), wantErr: ErrMessageTooLarge},
		{name: "64 KiB of markup fits", text: strings.Repeat("<&>", 64<<10/3)},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			srv := newWSServer(t, wsAttempt{replies: map[string]wsReply{"subscribe": {frames: []string{ack}}}})
			sess, err := Open(context.Background(), srv.config(testTokens))
			require.NoError(t, err)
			defer sess.Close()

			err = sess.SendMessage(context.Background(), Message{RequestID: "r1", Text: tt.text})

			require.ErrorIs(t, err, tt.wantErr)
		})
	}
}

// frameRecorder records the bytes that the client writes to the network.
type frameRecorder struct {
	net.Conn
	mu  *sync.Mutex
	out *bytes.Buffer
}

func (c frameRecorder) Write(p []byte) (int, error) {
	c.mu.Lock()
	c.out.Write(p)
	c.mu.Unlock()
	return c.Conn.Write(p)
}

func TestLargeMessagesAreFragmented(t *testing.T) {
	srv := newWSServer(t, wsAttempt{replies: map[string]wsReply{"subscribe": {frames: []string{ack}}}})
	var mu sync.Mutex
	var out bytes.Buffer
	cfg := srv.config(testTokens)
	cfg.HTTPClient = &http.Client{Transport: &http.Transport{
		DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			conn, err := (&net.Dialer{}).DialContext(ctx, network, addr)
			return frameRecorder{Conn: conn, mu: &mu, out: &out}, err
		},
	}}

	sess, err := Open(context.Background(), cfg)
	require.NoError(t, err)
	require.NoError(t, sess.SendMessage(context.Background(), Message{RequestID: "r1", Text: strings.Repeat("a", 100*1024)}))
	sess.Close()
	cfg.HTTPClient.CloseIdleConnections()

	mu.Lock()
	sizes := dataFrameSizes(t, out.Bytes())
	mu.Unlock()
	require.Len(t, sizes, 7)
	require.Equal(t, []int{16384, 16384, 16384, 16384, 16384, 16384}, sizes[:6])
	require.Less(t, sizes[6], writeChunkBytes)
}

// dataFrameSizes returns the payload size of every non-empty data frame after the subscribe message in a client
// byte stream.
func dataFrameSizes(t *testing.T, stream []byte) []int {
	t.Helper()
	_, frames, ok := bytes.Cut(stream, []byte("\r\n\r\n"))
	require.True(t, ok)

	var sizes []int
	r := bytes.NewReader(frames)
	for r.Len() > 0 {
		var head [2]byte
		_, err := io.ReadFull(r, head[:])
		require.NoError(t, err)
		size := uint64(head[1] & 0x7f)
		switch size {
		case 126:
			var ext uint16
			require.NoError(t, binary.Read(r, binary.BigEndian, &ext))
			size = uint64(ext)
		case 127:
			require.NoError(t, binary.Read(r, binary.BigEndian, &size))
		}
		_, err = r.Seek(int64(4+size), io.SeekCurrent)
		require.NoError(t, err)

		opcode := head[0] & 0x0f
		if size > 0 && (opcode == 0x0 || opcode == 0x1) {
			sizes = append(sizes, int(size))
		}
	}
	return sizes[1:]
}

func TestClockOffset(t *testing.T) {
	local := time.Date(2026, 12, 6, 10, 0, 0, 0, time.UTC)
	tests := []struct {
		name string
		date string
		want time.Duration
	}{
		{name: "server nine minutes ahead", date: "Sun, 06 Dec 2026 10:09:00 GMT", want: 9*time.Minute + 500*time.Millisecond},
		{name: "server ten minutes behind", date: "Sun, 06 Dec 2026 09:50:00 GMT", want: -10*time.Minute + 500*time.Millisecond},
		{name: "server an hour ahead is not believed", date: "Sun, 06 Dec 2026 11:00:00 GMT"},
		{name: "server an hour behind is not believed", date: "Sun, 06 Dec 2026 09:00:00 GMT"},
		{name: "invalid date", date: "soon"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			srv := newWSServer(t, wsAttempt{date: tt.date, replies: map[string]wsReply{"subscribe": {frames: []string{ack}}}})
			cfg := srv.config(testTokens)
			cfg.Now = func() time.Time { return local }
			sess, err := Open(context.Background(), cfg)
			require.NoError(t, err)
			defer sess.Close()

			require.Equal(t, tt.want, sess.ClockOffset())
		})
	}
}

func TestClockOffsetKeepsTheLastGoodMeasurement(t *testing.T) {
	local := time.Date(2026, 12, 6, 10, 0, 0, 0, time.UTC)
	tests := []struct {
		name  string
		after []wsAttempt
	}{
		{name: "a failed handshake is not measured", after: []wsAttempt{
			{status: http.StatusServiceUnavailable, date: "Sun, 06 Dec 2026 10:02:00 GMT"},
			{date: "soon", replies: map[string]wsReply{"subscribe": {frames: []string{ack}}}},
		}},
		{name: "an offset over ten minutes is not believed", after: []wsAttempt{
			{date: "Sun, 06 Dec 2026 11:00:00 GMT", replies: map[string]wsReply{"subscribe": {frames: []string{ack}}}},
		}},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			first := wsAttempt{date: "Sun, 06 Dec 2026 10:05:00 GMT", replies: map[string]wsReply{"subscribe": {frames: []string{ack}}}}
			srv := newWSServer(t, append([]wsAttempt{first}, tt.after...)...)
			cfg := srv.config(testTokens)
			cfg.Now = func() time.Time { return local }
			sess, err := Open(context.Background(), cfg)
			require.NoError(t, err)
			defer sess.Close()

			sess.Reconnect()
			waitConnected(t, sess)

			require.Equal(t, 5*time.Minute+500*time.Millisecond, sess.ClockOffset())
		})
	}
}

// waitConnected reads session events until the session connects again.
func waitConnected(t *testing.T, sess *Session) {
	t.Helper()
	for ev := range sess.Events() {
		if _, ok := ev.(Connected); ok {
			return
		}
	}
	t.Fatal("the session closed before it connected again")
}

func TestClockSkewIsReportedOnce(t *testing.T) {
	srv := newWSServer(t,
		wsAttempt{date: "Sun, 06 Dec 2026 11:00:00 GMT", replies: map[string]wsReply{"subscribe": {frames: []string{ack}}}},
		wsAttempt{date: "Sun, 06 Dec 2026 12:00:00 GMT", replies: map[string]wsReply{"subscribe": {frames: []string{ack}}}},
	)
	cfg := srv.config(testTokens)
	cfg.Now = func() time.Time { return time.Date(2026, 12, 6, 10, 0, 0, 0, time.UTC) }
	sess, err := Open(context.Background(), cfg)
	require.NoError(t, err)
	defer sess.Close()

	sess.Reconnect()

	require.Equal(t,
		[]Event{ClockSkew{Offset: time.Hour + 500*time.Millisecond}, Reconnecting{Attempt: 1, Max: 6}, Connected{Resumed: true}},
		[]Event{<-sess.Events(), stripErr(<-sess.Events()), <-sess.Events()})
	require.Equal(t, time.Duration(0), sess.ClockOffset())
}

func TestSubscribeError(t *testing.T) {
	tests := []struct {
		name  string
		frame SubscriptionErrorFrame
		want  string
	}{
		{name: "a chat that is missing or another user's", frame: SubscriptionErrorFrame{Code: "not_found", Message: "run not found"},
			want: "the Nullify server could not open this chat: it does not exist, or it belongs to another user"},
		{name: "another refusal", frame: SubscriptionErrorFrame{Code: "limit_exceeded", Message: "subscription limit reached"},
			want: "subscribe failed: limit_exceeded: subscription limit reached"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			require.Equal(t, tt.want, subscribeError(tt.frame).Error())
		})
	}
}

func TestOpenHonorsDeadlineWhenPreSubscriptionEventsFillBuffer(t *testing.T) {
	frames := make([]string, 300)
	for i := range frames {
		frames[i] = frame("chat.statusMessage", `{"requestId":"r","status":"In Progress","message":"reading"}`)
	}
	srv := newWSServer(t, wsAttempt{replies: map[string]wsReply{"subscribe": {frames: append(frames, ack)}}})
	cfg := srv.config(testTokens)
	cfg.AckTimeout = 200 * time.Millisecond
	s, err := Open(t.Context(), cfg)
	closeIfOpen(s)
	require.ErrorIs(t, err, context.DeadlineExceeded)
	require.ErrorContains(t, err, "deliver frame before subscription")
}

func TestModelNegotiation(t *testing.T) {
	server := newWSServer(t, wsAttempt{replies: map[string]wsReply{"subscribe": {frames: []string{ack}}}})
	session, err := Open(t.Context(), server.config(testTokens))
	require.NoError(t, err)
	g := General{Models: []ModelOption{{ID: "small"}}}
	id, err := g.SelectModel("small")
	require.NoError(t, err)
	require.NoError(t, session.SendMessage(t.Context(), Message{RequestID: "r1", Text: "hello", ModelID: id}))
	session.Close()
	actions := server.actions()
	require.Len(t, actions, 2)
	var action map[string]any
	require.NoError(t, json.Unmarshal([]byte(actions[1]), &action))
	require.Equal(t, "hello", action["message"])
	require.Equal(t, "small", action["modelId"])
	_, err = (General{}).SelectModel("small")
	require.Error(t, err)
	auto, err := (General{}).SelectModel("auto")
	require.NoError(t, err)
	require.Empty(t, auto)
}
