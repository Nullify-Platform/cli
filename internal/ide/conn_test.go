package ide

import (
	"context"
	"crypto/subtle"
	"encoding/json"
	"net"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/coder/websocket"
	"github.com/stretchr/testify/require"
	"go.uber.org/goleak"
)

const (
	testToken     = "9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08"
	testWorkspace = "/Users/dev/src/payments-api"
	testFile      = "/Users/dev/src/payments-api/src/db.js"
	testDiffID    = "01JF2X8Y9Z0000000000000000"
)

func TestMain(m *testing.M) {
	goleak.VerifyTestMain(m)
}

var allCapabilities = Capabilities{Context: true, SelectionNotifications: true, Diagnostics: true, OpenDiff: true, OpenFile: true}

type reply struct {
	result string
	err    *RPCError
	await  string
	drop   bool
}

type sent struct {
	Method string
	Params string
}

type fakeExtension struct {
	version int
	caps    Capabilities
	replies map[string]reply
	notify  []string

	mu       sync.Mutex
	sent     []sent
	arrived  map[string]chan struct{}
	arriving sync.Once
}

func (f *fakeExtension) start(t *testing.T) Lock {
	t.Helper()
	srv := httptest.NewServer(f)
	t.Cleanup(srv.Close)

	return Lock{Port: srv.Listener.Addr().(*net.TCPAddr).Port, AuthToken: testToken, Cwd: testWorkspace}
}

func (f *fakeExtension) arrival(method string) chan struct{} {
	f.arriving.Do(func() {
		f.arrived = map[string]chan struct{}{"": make(chan struct{})}
		close(f.arrived[""])
		for name := range f.replies {
			f.arrived[name] = make(chan struct{})
		}
	})
	return f.arrived[method]
}

func (f *fakeExtension) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	token := r.Header.Get(tokenHeader)
	if subtle.ConstantTimeCompare([]byte(token), []byte(testToken)) != 1 || r.Header.Get("Origin") != "" ||
		r.URL.Path != bridgePath || !offersSubprotocol(r) {
		http.Error(w, "refused", http.StatusUnauthorized)
		return
	}

	ws, err := websocket.Accept(w, r, &websocket.AcceptOptions{Subprotocols: []string{Subprotocol}})
	if err != nil {
		return
	}
	defer func() { _ = ws.CloseNow() }()

	stop := make(chan struct{})
	var wg sync.WaitGroup
	defer wg.Wait()
	defer close(stop)

	for {
		_, data, err := ws.Read(context.Background())
		if err != nil {
			return
		}
		var req struct {
			ID     int64           `json:"id"`
			Method string          `json:"method"`
			Params json.RawMessage `json:"params"`
		}
		if err := json.Unmarshal(data, &req); err != nil {
			return
		}
		wg.Go(func() { f.answer(ws, req.ID, req.Method, req.Params, stop) })
	}
}

func offersSubprotocol(r *http.Request) bool {
	for _, header := range r.Header.Values("Sec-WebSocket-Protocol") {
		for offered := range strings.SplitSeq(header, ",") {
			if strings.TrimSpace(offered) == Subprotocol {
				return true
			}
		}
	}
	return false
}

func (f *fakeExtension) answer(ws *websocket.Conn, id int64, method string, params json.RawMessage, stop <-chan struct{}) {
	if method == MethodInitialize {
		result, _ := json.Marshal(Info{ProtocolVersion: f.version, WorkspaceFolders: []string{testWorkspace}, Capabilities: f.caps})
		f.write(ws, map[string]any{"jsonrpc": "2.0", "id": id, "result": json.RawMessage(result)})
		for _, params := range f.notify {
			f.write(ws, map[string]any{"jsonrpc": "2.0", "method": MethodSelectionChanged, "params": json.RawMessage(params)})
		}
		return
	}

	f.mu.Lock()
	f.sent = append(f.sent, sent{Method: method, Params: string(params)})
	f.mu.Unlock()
	close(f.arrival(method))

	r := f.replies[method]
	if r.drop {
		_ = ws.Close(websocket.StatusGoingAway, "")
		return
	}
	select {
	case <-f.arrival(r.await):
	case <-stop:
		return
	}

	msg := map[string]any{"jsonrpc": "2.0", "id": id}
	if r.err != nil {
		msg["error"] = r.err
	} else {
		msg["result"] = json.RawMessage(r.result)
	}
	f.write(ws, msg)
}

func (f *fakeExtension) write(ws *websocket.Conn, msg map[string]any) {
	data, _ := json.Marshal(msg)
	_ = ws.Write(context.Background(), websocket.MessageText, data)
}

func (f *fakeExtension) received() []sent {
	f.mu.Lock()
	defer f.mu.Unlock()
	return slices.Clone(f.sent)
}

func connectInfo(ctx context.Context, l Lock) (Info, error) {
	conn, err := Connect(ctx, l)
	if err != nil {
		return Info{}, err
	}
	return conn.Info(), conn.Close()
}

func TestConnect(t *testing.T) {
	tests := []struct {
		name     string
		version  int
		token    string
		wantInfo Info
		wantErr  error
	}{
		{
			name:     "initialized",
			version:  1,
			token:    testToken,
			wantInfo: Info{ProtocolVersion: 1, WorkspaceFolders: []string{testWorkspace}, Capabilities: allCapabilities},
		},
		{name: "wrong token", version: 1, token: "00" + testToken[2:], wantErr: ErrAuthRefused},
		{name: "newer extension", version: 2, token: testToken, wantErr: ErrVersionMismatch},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			ext := &fakeExtension{version: tt.version, caps: allCapabilities}
			lock := ext.start(t)
			lock.AuthToken = tt.token

			got, err := connectInfo(t.Context(), lock)
			require.ErrorIs(t, err, tt.wantErr)
			require.Equal(t, tt.wantInfo, got)
		})
	}
}

const (
	contextResult = `{
		"activeFile": {"path": "/Users/dev/src/payments-api/src/db.js", "languageId": "javascript", "dirty": false},
		"selection": {
			"path": "/Users/dev/src/payments-api/src/db.js",
			"range": {"start": {"line": 5, "character": 0}, "end": {"line": 9, "character": 2}},
			"text": "const q = 1;"
		},
		"workspaceFolders": ["/Users/dev/src/payments-api"]
	}`
	diagnosticsResult = `{
		"files": [{
			"path": "/Users/dev/src/payments-api/src/db.js",
			"diagnostics": [
				{
					"range": {"start": {"line": 5, "character": 12}, "end": {"line": 5, "character": 40}},
					"severity": "error",
					"message": "Unsafe template literal in SQL query.",
					"source": "eslint",
					"code": "security/detect-sql"
				},
				{
					"range": {"start": {"line": 7, "character": 0}, "end": {"line": 7, "character": 3}},
					"severity": "warning",
					"message": "Unused variable.",
					"source": "ts",
					"code": 6133
				}
			]
		}],
		"truncated": false
	}`
)

var specContext = Context{
	ActiveFile: &ActiveFile{Path: testFile, LanguageID: "javascript"},
	Selection: &Selection{
		Path:  testFile,
		Range: Range{Start: Position{Line: 5}, End: Position{Line: 9, Character: 2}},
		Text:  "const q = 1;",
	},
	WorkspaceFolders: []string{testWorkspace},
}

func TestMethods(t *testing.T) {
	tests := []struct {
		name     string
		caps     Capabilities
		replies  map[string]reply
		call     func(ctx context.Context, c *Conn) (any, error)
		want     any
		wantSent []sent
		wantErr  error
	}{
		{
			name:     "context",
			caps:     allCapabilities,
			replies:  map[string]reply{MethodGetContext: {result: contextResult}},
			call:     func(ctx context.Context, c *Conn) (any, error) { return c.Context(ctx) },
			want:     specContext,
			wantSent: []sent{{Method: MethodGetContext, Params: `{}`}},
		},
		{
			name:    "context not supported",
			caps:    Capabilities{},
			call:    func(ctx context.Context, c *Conn) (any, error) { return c.Context(ctx) },
			want:    Context{},
			wantErr: ErrUnsupported,
		},
		{
			name:    "diagnostics",
			caps:    allCapabilities,
			replies: map[string]reply{MethodGetDiagnostics: {result: diagnosticsResult}},
			call: func(ctx context.Context, c *Conn) (any, error) {
				return c.Diagnostics(ctx, []string{testFile})
			},
			want: DiagnosticReport{Files: []FileDiagnostics{{
				Path: testFile,
				Diagnostics: []Diagnostic{
					{
						Range:    Range{Start: Position{Line: 5, Character: 12}, End: Position{Line: 5, Character: 40}},
						Severity: SeverityError,
						Message:  "Unsafe template literal in SQL query.",
						Source:   "eslint",
						Code:     "security/detect-sql",
					},
					{
						Range:    Range{Start: Position{Line: 7}, End: Position{Line: 7, Character: 3}},
						Severity: SeverityWarning,
						Message:  "Unused variable.",
						Source:   "ts",
						Code:     "6133",
					},
				},
			}}},
			wantSent: []sent{{Method: MethodGetDiagnostics, Params: `{"paths":["/Users/dev/src/payments-api/src/db.js"]}`}},
		},
		{
			name:    "diagnostics of all open files",
			caps:    allCapabilities,
			replies: map[string]reply{MethodGetDiagnostics: {result: `{"files":[],"truncated":true}`}},
			call: func(ctx context.Context, c *Conn) (any, error) {
				return c.Diagnostics(ctx, nil)
			},
			want:     DiagnosticReport{Files: []FileDiagnostics{}, Truncated: true},
			wantSent: []sent{{Method: MethodGetDiagnostics, Params: `{}`}},
		},
		{
			name:    "diagnostics outside workspace",
			caps:    allCapabilities,
			replies: map[string]reply{MethodGetDiagnostics: {err: &RPCError{Code: CodeOutsideWorkspace, Message: "outside"}}},
			call: func(ctx context.Context, c *Conn) (any, error) {
				return c.Diagnostics(ctx, []string{"/etc/passwd"})
			},
			want:     DiagnosticReport{},
			wantSent: []sent{{Method: MethodGetDiagnostics, Params: `{"paths":["/etc/passwd"]}`}},
			wantErr:  ErrOutsideWorkspace,
		},
		{
			name:    "open diff accepted",
			caps:    allCapabilities,
			replies: map[string]reply{MethodOpenDiff: {result: `{"diffId":"` + testDiffID + `","outcome":"accepted","content":"edited"}`}},
			call: func(ctx context.Context, c *Conn) (any, error) {
				return c.OpenDiff(ctx, DiffRequest{DiffID: testDiffID, Path: testFile, ProposedContent: "new", Title: "Nullify: fix"})
			},
			want: DiffResult{DiffID: testDiffID, Outcome: DiffAccepted, Content: "edited"},
			wantSent: []sent{{
				Method: MethodOpenDiff,
				Params: `{"diffId":"` + testDiffID + `","path":"` + testFile + `","originalContent":null,"proposedContent":"new","title":"Nullify: fix"}`,
			}},
		},
		{
			name:    "open diff rejected",
			caps:    allCapabilities,
			replies: map[string]reply{MethodOpenDiff: {result: `{"diffId":"` + testDiffID + `","outcome":"rejected"}`}},
			call: func(ctx context.Context, c *Conn) (any, error) {
				return c.OpenDiff(ctx, DiffRequest{DiffID: testDiffID, Path: testFile, OriginalContent: new("old"), ProposedContent: "new"})
			},
			want: DiffResult{DiffID: testDiffID, Outcome: DiffRejected},
			wantSent: []sent{{
				Method: MethodOpenDiff,
				Params: `{"diffId":"` + testDiffID + `","path":"` + testFile + `","originalContent":"old","proposedContent":"new","title":""}`,
			}},
		},
		{
			name:    "open diff for another id",
			caps:    allCapabilities,
			replies: map[string]reply{MethodOpenDiff: {result: `{"diffId":"other","outcome":"rejected"}`}},
			call: func(ctx context.Context, c *Conn) (any, error) {
				return c.OpenDiff(ctx, DiffRequest{DiffID: testDiffID, Path: testFile})
			},
			want: DiffResult{},
			wantSent: []sent{{
				Method: MethodOpenDiff,
				Params: `{"diffId":"` + testDiffID + `","path":"` + testFile + `","originalContent":null,"proposedContent":"","title":""}`,
			}},
			wantErr: ErrInvalidResponse,
		},
		{
			name:    "open diff busy",
			caps:    allCapabilities,
			replies: map[string]reply{MethodOpenDiff: {err: &RPCError{Code: CodeBusy, Message: "busy"}}},
			call: func(ctx context.Context, c *Conn) (any, error) {
				return c.OpenDiff(ctx, DiffRequest{DiffID: testDiffID, Path: testFile})
			},
			want: DiffResult{},
			wantSent: []sent{{
				Method: MethodOpenDiff,
				Params: `{"diffId":"` + testDiffID + `","path":"` + testFile + `","originalContent":null,"proposedContent":"","title":""}`,
			}},
			wantErr: ErrBusy,
		},
		{
			name:    "open diff closed in editor",
			caps:    allCapabilities,
			replies: map[string]reply{MethodOpenDiff: {err: &RPCError{Code: CodeCancelled, Message: "closed"}}},
			call: func(ctx context.Context, c *Conn) (any, error) {
				return c.OpenDiff(ctx, DiffRequest{DiffID: testDiffID, Path: testFile})
			},
			want: DiffResult{},
			wantSent: []sent{{
				Method: MethodOpenDiff,
				Params: `{"diffId":"` + testDiffID + `","path":"` + testFile + `","originalContent":null,"proposedContent":"","title":""}`,
			}},
			wantErr: ErrDiffClosed,
		},
		{
			name: "open diff relative path",
			caps: allCapabilities,
			call: func(ctx context.Context, c *Conn) (any, error) {
				return c.OpenDiff(ctx, DiffRequest{DiffID: testDiffID, Path: "src/db.js"})
			},
			want:    DiffResult{},
			wantErr: ErrRelativePath,
		},
		{
			name:    "close unknown diff",
			caps:    allCapabilities,
			replies: map[string]reply{MethodCloseDiff: {err: &RPCError{Code: CodeNotFound, Message: "no diff"}}},
			call: func(ctx context.Context, c *Conn) (any, error) {
				return nil, c.CloseDiff(ctx, "unknown")
			},
			wantSent: []sent{{Method: MethodCloseDiff, Params: `{"diffId":"unknown"}`}},
			wantErr:  ErrNotFound,
		},
		{
			name:    "open file at a position",
			caps:    allCapabilities,
			replies: map[string]reply{MethodOpenFile: {result: `{}`}},
			call: func(ctx context.Context, c *Conn) (any, error) {
				return nil, c.OpenFile(ctx, testFile, &Position{Line: 41})
			},
			wantSent: []sent{{Method: MethodOpenFile, Params: `{"path":"` + testFile + `","line":41,"character":0}`}},
		},
		{
			name:    "open file",
			caps:    allCapabilities,
			replies: map[string]reply{MethodOpenFile: {result: `{}`}},
			call: func(ctx context.Context, c *Conn) (any, error) {
				return nil, c.OpenFile(ctx, testFile, nil)
			},
			wantSent: []sent{{Method: MethodOpenFile, Params: `{"path":"` + testFile + `"}`}},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			ext := &fakeExtension{version: 1, caps: tt.caps, replies: tt.replies}
			conn, err := Connect(t.Context(), ext.start(t))
			require.NoError(t, err)

			got, err := tt.call(t.Context(), conn)
			require.ErrorIs(t, err, tt.wantErr)
			require.Equal(t, tt.want, got)
			require.NoError(t, conn.Close())
			require.Equal(t, tt.wantSent, ext.received())
		})
	}
}

func TestOpenDiffInterrupted(t *testing.T) {
	tests := []struct {
		name        string
		replies     map[string]reply
		interrupt   func(cancel context.CancelFunc)
		wantMethods []string
		wantErr     error
	}{
		{
			name: "cancel sends close diff",
			replies: map[string]reply{
				MethodOpenDiff:  {await: MethodCloseDiff, err: &RPCError{Code: CodeCancelled, Message: "closed"}},
				MethodCloseDiff: {result: `{}`},
			},
			interrupt:   func(cancel context.CancelFunc) { cancel() },
			wantMethods: []string{MethodOpenDiff, MethodCloseDiff},
			wantErr:     context.Canceled,
		},
		{
			name:        "editor closes the connection",
			replies:     map[string]reply{MethodOpenDiff: {drop: true}},
			interrupt:   func(context.CancelFunc) {},
			wantMethods: []string{MethodOpenDiff},
			wantErr:     ErrClosed,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			ext := &fakeExtension{version: 1, caps: allCapabilities, replies: tt.replies}
			conn, err := Connect(t.Context(), ext.start(t))
			require.NoError(t, err)

			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			var wg sync.WaitGroup
			wg.Go(func() {
				<-ext.arrival(MethodOpenDiff)
				tt.interrupt(cancel)
			})

			got, err := conn.OpenDiff(ctx, DiffRequest{DiffID: testDiffID, Path: testFile, ProposedContent: "new"})
			wg.Wait()
			require.ErrorIs(t, err, tt.wantErr)
			require.Equal(t, DiffResult{}, got)
			require.NoError(t, conn.Close())
			require.Equal(t, tt.wantMethods, sentMethods(ext.received()))
		})
	}
}

func sentMethods(messages []sent) []string {
	var methods []string
	for _, m := range messages {
		methods = append(methods, m.Method)
	}
	return methods
}

func TestSelections(t *testing.T) {
	ext := &fakeExtension{
		version: 1,
		caps:    allCapabilities,
		notify:  []string{contextResult},
	}
	conn, err := Connect(t.Context(), ext.start(t))
	require.NoError(t, err)

	require.Equal(t, specContext, <-conn.Selections())
	require.NoError(t, conn.Close())

	_, open := <-conn.Selections()
	require.False(t, open)

	_, err = conn.Context(t.Context())
	require.ErrorIs(t, err, ErrClosed)
}
