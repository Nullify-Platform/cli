package agentlink

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/coder/websocket"
	"github.com/oklog/ulid/v2"
	"github.com/stretchr/testify/require"

	"github.com/nullify-platform/cli/internal/agentwire"
	"github.com/nullify-platform/cli/internal/cdp"
)

func TestLinkOpensStreamsWithinTheRules(t *testing.T) {
	owner := agentwire.Actor{UserID: "user-owner"}
	admin := agentwire.Actor{UserID: "user-admin"}
	tests := []struct {
		name      string
		sync      string
		open      agentwire.StreamOpen
		wantType  string
		wantClose string
	}{
		{name: "owner opens an interactive terminal", sync: agentwire.SyncFull, open: agentwire.StreamOpen{StreamID: "s1", Epoch: 1, ControlID: "s1:1", SessionID: "remote-1", Open: agentwire.Open{Kind: agentwire.StreamPTY}, Interactive: true, Actor: owner}, wantType: agentwire.StreamFrameData},
		{name: "admin may not view the terminal of a laptop", sync: agentwire.SyncFull, open: agentwire.StreamOpen{StreamID: "s1", Epoch: 1, ControlID: "s1:1", SessionID: "remote-1", Open: agentwire.Open{Kind: agentwire.StreamPTY}, Actor: admin}, wantType: agentwire.StreamFrameClose, wantClose: closeUnauthorized},
		{name: "admin may not type in the terminal of a laptop", sync: agentwire.SyncFull, open: agentwire.StreamOpen{StreamID: "s1", Epoch: 1, ControlID: "s1:1", SessionID: "remote-1", Open: agentwire.Open{Kind: agentwire.StreamPTY}, Interactive: true, Actor: admin}, wantType: agentwire.StreamFrameClose, wantClose: closeUnauthorized},
		{name: "metadata sync sends no terminal", sync: agentwire.SyncMetadata, open: agentwire.StreamOpen{StreamID: "s1", Epoch: 1, ControlID: "s1:1", SessionID: "remote-1", Open: agentwire.Open{Kind: agentwire.StreamPTY}, Actor: owner}, wantType: agentwire.StreamFrameClose, wantClose: closeMetadataSync},
		{name: "unknown session", sync: agentwire.SyncFull, open: agentwire.StreamOpen{StreamID: "s1", Epoch: 1, ControlID: "s1:1", SessionID: "remote-9", Open: agentwire.Open{Kind: agentwire.StreamPTY}, Actor: owner}, wantType: agentwire.StreamFrameClose, wantClose: closeNotFound},
		{name: "browser stream on a host with no browser", sync: agentwire.SyncFull, open: agentwire.StreamOpen{StreamID: "s1", Epoch: 1, ControlID: "s1:1", SessionID: "remote-1", Open: agentwire.Open{Kind: agentwire.StreamCDP, Target: "page"}, Actor: owner}, wantType: agentwire.StreamFrameClose, wantClose: closeUnavailable},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			f := newFakeNullify(t)
			f.helloOK = func(h agentwire.Hello) agentwire.HelloOK {
				return agentwire.HelloOK{HostID: "host-1", Sessions: acceptAll(h), Limits: agentwire.LinkLimits{SyncLevel: tc.sync}}
			}
			local := newFakeLocal([]Session{{LocalID: "work-1", RemoteID: "remote-1", Status: agentwire.StatusRunning}}, nil)
			startLink(t, f, local, testEnrolment(KindLaptop, "user-owner"), Config{SyncLevel: tc.sync})
			f.waitFor(agentwire.TypeHello, 1)
			<-f.connCh

			f.push(agentwire.TypeStreamOpen, "row-1", tc.open)
			got := f.nextStream()
			require.Equal(t, tc.wantType, got.Type)
			require.Equal(t, tc.wantClose, got.Reason)
		})
	}
}

func TestLinkPassesTerminalInputOnlyFromAnInteractiveViewer(t *testing.T) {
	tests := []struct {
		name        string
		interactive bool
		want        []string
	}{
		{name: "interactive stream", interactive: true, want: []string{"ls\r"}},
		{name: "view-only stream", interactive: false, want: nil},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			f := newFakeNullify(t)
			f.helloOK = func(h agentwire.Hello) agentwire.HelloOK {
				return agentwire.HelloOK{HostID: "host-1", Sessions: acceptAll(h), Limits: agentwire.LinkLimits{SyncLevel: agentwire.SyncFull}}
			}
			local := newFakeLocal([]Session{{LocalID: "work-1", RemoteID: "remote-1", Status: agentwire.StatusRunning}}, nil)
			startLink(t, f, local, testEnrolment(KindLaptop, "user-owner"), Config{SyncLevel: agentwire.SyncFull})
			f.waitFor(agentwire.TypeHello, 1)
			<-f.connCh
			owner := agentwire.Actor{UserID: "user-owner"}
			f.push(agentwire.TypeStreamOpen, "row-1", agentwire.StreamOpen{StreamID: "s1", Epoch: 1, ControlID: "s1:1", SessionID: "remote-1", Open: agentwire.Open{Kind: agentwire.StreamPTY}, Interactive: tc.interactive, Actor: owner})
			require.Eventually(t, func() bool {
				local.pty.mu.Lock()
				defer local.pty.mu.Unlock()
				return local.pty.emit != nil
			}, 5*time.Second, 5*time.Millisecond)

			f.viewer(agentwire.StreamFrame{Action: agentwire.ActionStream, Type: agentwire.StreamFrameInput, StreamID: "s1", Epoch: 1, Seq: 1, Data: []byte("ls\r"), Actor: &owner})
			f.viewer(agentwire.StreamFrame{Action: agentwire.ActionStream, Type: agentwire.StreamFrameClose, StreamID: "s1", Epoch: 1})
			require.Equal(t, closeByViewer, f.nextClose().Reason)

			local.pty.mu.Lock()
			defer local.pty.mu.Unlock()
			require.Equal(t, tc.want, local.pty.inputs)
			require.True(t, local.pty.closed)
		})
	}
}

// linkWithWorkspace starts the link of a host that would open shells and
// files.
func linkWithWorkspace(t *testing.T, kind string) (*fakeNullify, *fakeLocal) {
	t.Helper()
	f := newFakeNullify(t)
	f.helloOK = func(h agentwire.Hello) agentwire.HelloOK {
		return agentwire.HelloOK{HostID: "host-1", Sessions: acceptAll(h), Limits: agentwire.LinkLimits{SyncLevel: agentwire.SyncFull}}
	}
	local := newFakeLocal([]Session{{LocalID: "work-1", RemoteID: "remote-1", Status: agentwire.StatusRunning, Workspace: true}}, nil)
	startLink(t, f, local, testEnrolment(kind, ""), Config{SyncLevel: agentwire.SyncFull})
	f.waitFor(agentwire.TypeHello, 1)
	<-f.connCh
	return f, local
}

func workspaceOpen(kind, target string) agentwire.StreamOpen {
	return agentwire.StreamOpen{StreamID: "s1", Epoch: 1, ControlID: "s1:1", SessionID: "remote-1", Open: agentwire.Open{Kind: kind, Target: target},
		Interactive: kind == agentwire.StreamShell, Actor: agentwire.Actor{UserID: "user-1"}}
}

// Nullify sends stream.open and the frames of a viewer on separate paths, so a
// frame can come first.
func TestViewerFramesWaitForTheirRun(t *testing.T) {
	tests := []struct {
		name  string
		epoch int64
		want  []string
	}{
		{name: "input before the open of its run", epoch: 1, want: []string{"a", "b", "end"}},
		{name: "input of a run that did not open", epoch: 2, want: []string{"end"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			f, local := linkWithWorkspace(t, KindSandbox)
			open := workspaceOpen(agentwire.StreamPTY, "")
			open.Interactive = true
			input := func(epoch, seq int64, text string) {
				f.viewer(agentwire.StreamFrame{Action: agentwire.ActionStream, Type: agentwire.StreamFrameInput, StreamID: "s1", Epoch: epoch, Seq: seq, Data: []byte(text), Actor: &open.Actor})
			}

			input(tt.epoch, 1, "a")
			input(tt.epoch, 2, "b")
			f.push(agentwire.TypeStreamOpen, "row-1", open)
			require.Equal(t, agentwire.StreamFrameData, f.nextStream().Type)
			input(1, 3, "end")

			require.Eventually(t, func() bool {
				local.pty.mu.Lock()
				defer local.pty.mu.Unlock()
				return slices.Equal(tt.want, local.pty.inputs)
			}, 5*time.Second, 5*time.Millisecond)
		})
	}
}

func TestOnlyASandboxOpensAWorkspaceStream(t *testing.T) {
	tests := []struct {
		name      string
		kind      string
		open      agentwire.StreamOpen
		want      agentwire.StreamFrame
		wantOpens []string
	}{
		{name: "a shell of a sandbox", kind: KindSandbox, open: workspaceOpen(agentwire.StreamShell, "2"), want: agentwire.StreamFrame{Type: "data", Seq: 1, Data: []byte("$ ")}, wantOpens: []string{"shell 2 of user-1"}},
		{name: "the files of a sandbox", kind: KindSandbox, open: workspaceOpen(agentwire.StreamFS, ""), want: agentwire.StreamFrame{Type: "data", Seq: 1, Data: []byte("$ ")}, wantOpens: []string{"files"}},
		{name: "a shell of a server", kind: KindServer, open: workspaceOpen(agentwire.StreamShell, "1"), want: agentwire.StreamFrame{Type: "close", Reason: closeUnauthorized}},
		{name: "the files of a server", kind: KindServer, open: workspaceOpen(agentwire.StreamFS, ""), want: agentwire.StreamFrame{Type: "close", Reason: closeUnauthorized}},
		{name: "a shell of a laptop", kind: KindLaptop, open: workspaceOpen(agentwire.StreamShell, "1"), want: agentwire.StreamFrame{Type: "close", Reason: closeUnauthorized}},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			f, local := linkWithWorkspace(t, tc.kind)

			f.push(agentwire.TypeStreamOpen, "row-1", tc.open)
			got := f.nextStream()

			tc.want.Action, tc.want.StreamID, tc.want.Epoch = agentwire.ActionStream, "s1", 1
			require.Equal(t, tc.want, got)
			local.pty.mu.Lock()
			defer local.pty.mu.Unlock()
			require.Equal(t, tc.wantOpens, local.pty.targets)
		})
	}
}

// A shell takes input from the person who opened it only, and files answer
// the viewer who asks.
func TestWorkspaceInputFollowsTheRuleOfItsKind(t *testing.T) {
	const viewer = "viewer-1"
	tests := []struct {
		name       string
		open       agentwire.StreamOpen
		actor      agentwire.Actor
		reason     string
		wantInputs []string
		want       []agentwire.StreamFrame
	}{
		{name: "the person who opened the shell", open: workspaceOpen(agentwire.StreamShell, "1"), actor: agentwire.Actor{UserID: "user-1", SenderID: viewer}, reason: agentwire.StreamCloseEnded, wantInputs: []string{"ls"},
			want: []agentwire.StreamFrame{{Type: "data", Seq: 2, Data: []byte("exit")}, {Type: "close", Seq: 2, Reason: closeEnded}}},
		{name: "another person in a shell", open: workspaceOpen(agentwire.StreamShell, "1"), actor: agentwire.Actor{UserID: "user-2", SenderID: viewer}, reason: "",
			want: []agentwire.StreamFrame{{Type: "close", Seq: 1, Reason: closeByViewer}}},
		{name: "a viewer of the files", open: workspaceOpen(agentwire.StreamFS, ""), actor: agentwire.Actor{UserID: "user-2", SenderID: viewer}, reason: "", wantInputs: []string{"ls"},
			want: []agentwire.StreamFrame{{Type: "data", Seq: 2, To: viewer, Data: []byte("reply to ls")}, {Type: "close", Seq: 2, Reason: closeByViewer}}},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			f, local := linkWithWorkspace(t, KindSandbox)
			f.push(agentwire.TypeStreamOpen, "row-1", tc.open)
			f.nextStream()

			f.viewer(agentwire.StreamFrame{Action: agentwire.ActionStream, Type: agentwire.StreamFrameInput, StreamID: "s1", Epoch: 1, Seq: 1, Data: []byte("ls"), Actor: &tc.actor})
			time.Sleep(300 * time.Millisecond)
			f.viewer(agentwire.StreamFrame{Action: agentwire.ActionStream, Type: agentwire.StreamFrameClose, StreamID: "s1", Epoch: 1, Reason: tc.reason, Actor: &tc.actor})

			for _, want := range tc.want {
				want.Action, want.StreamID, want.Epoch = agentwire.ActionStream, "s1", 1
				require.Equal(t, want, f.nextStream())
			}
			local.pty.mu.Lock()
			defer local.pty.mu.Unlock()
			require.Equal(t, tc.wantInputs, local.pty.inputs)
		})
	}
}

// The first viewer can join after a run is over. Nullify drops what comes
// before that join, so the viewer needs the close again.
func TestLinkRepeatsTheCloseOfARun(t *testing.T) {
	tests := []struct {
		name string
		open agentwire.StreamOpen
		end  func(*fakeLocal)
		want agentwire.StreamFrame
	}{
		{name: "a run that sent nothing", open: agentwire.StreamOpen{StreamID: "s1", Epoch: 1, ControlID: "s1:1", SessionID: "remote-1", Open: agentwire.Open{Kind: agentwire.StreamCDP, Target: "page"}, Actor: agentwire.Actor{UserID: "user-1"}},
			end: func(*fakeLocal) {}, want: agentwire.StreamFrame{Reason: closeUnavailable}},
		{name: "a shell that printed and exited", open: workspaceOpen(agentwire.StreamShell, "1"),
			end: func(l *fakeLocal) { l.pty.End() }, want: agentwire.StreamFrame{Seq: 2, Reason: closeEnded}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			f, local := linkWithWorkspace(t, KindSandbox)
			f.push(agentwire.TypeStreamOpen, "row-1", tt.open)
			f.nextStream()
			tt.end(local)

			tt.want.Action, tt.want.Type, tt.want.StreamID, tt.want.Epoch = agentwire.ActionStream, agentwire.StreamFrameClose, "s1", 1
			for range 2 {
				require.Equal(t, tt.want, f.nextClose())
			}
		})
	}
}

func TestLinkRefusesAStreamOverTheCaps(t *testing.T) {
	tests := []struct {
		name    string
		openers int
		before  int
	}{
		{name: "one person", openers: 1, before: agentwire.MaxStreamsPerPerson},
		{name: "the session", openers: agentwire.MaxStreamsPerSession, before: agentwire.MaxStreamsPerSession},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			f := newFakeNullify(t)
			f.helloOK = func(h agentwire.Hello) agentwire.HelloOK {
				return agentwire.HelloOK{HostID: "host-1", Sessions: acceptAll(h), Limits: agentwire.LinkLimits{SyncLevel: agentwire.SyncFull}}
			}
			local := newFakeLocal([]Session{{LocalID: "work-1", RemoteID: "remote-1", Status: agentwire.StatusRunning}}, nil)
			local.ports = []int{3000}
			startLinkWith(t, f, local, testEnrolment(KindServer, ""), Config{SyncLevel: agentwire.SyncFull}, &fakeSource{})
			f.waitFor(agentwire.TypeHello, 1)
			<-f.connCh

			for n := range tt.before + 1 {
				id := fmt.Sprintf("s%d", n+1)
				viewer := agentwire.Actor{UserID: fmt.Sprintf("user-%d", n%tt.openers)}
				f.push(agentwire.TypeStreamOpen, "row-"+id, agentwire.StreamOpen{StreamID: id, Epoch: 1, ControlID: agentwire.StreamOpenControlID(id, 1), SessionID: "remote-1", Open: agentwire.Open{Kind: agentwire.StreamPort, Target: "3000"}, Actor: viewer})
			}

			got := f.nextClose()
			require.Equal(t, agentwire.StreamFrame{Action: agentwire.ActionStream, Type: agentwire.StreamFrameClose, StreamID: fmt.Sprintf("s%d", tt.before+1), Epoch: 1, Reason: closeTooMany}, got)
		})
	}
}

// A viewer can open the browser view again after the browser stopped, and
// cannot open a view again that ended.
func TestLinkNamesWhyTheBrowserViewStopped(t *testing.T) {
	tests := []struct {
		name string
		open agentwire.Open
	}{
		{name: "the browser of the session", open: agentwire.Open{Kind: agentwire.StreamCDP, Target: "page"}},
		{name: "the browser of a port preview", open: agentwire.Open{Kind: agentwire.StreamPort, Target: "3000"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			f := newFakeNullify(t)
			f.helloOK = func(h agentwire.Hello) agentwire.HelloOK {
				return agentwire.HelloOK{HostID: "host-1", Sessions: acceptAll(h), Limits: agentwire.LinkLimits{SyncLevel: agentwire.SyncFull}}
			}
			local := newFakeLocal([]Session{{LocalID: "work-1", RemoteID: "remote-1", Status: agentwire.StatusRunning}}, nil)
			local.ports = []int{3000}
			browser := &fakeSource{}
			startLinkWith(t, f, local, testEnrolment(KindServer, ""), Config{SyncLevel: agentwire.SyncFull}, browser)
			f.waitFor(agentwire.TypeHello, 1)
			<-f.connCh
			f.push(agentwire.TypeStreamOpen, "row-1", agentwire.StreamOpen{StreamID: "s1", Epoch: 1, ControlID: "s1:1", SessionID: "remote-1", Open: tt.open, Actor: agentwire.Actor{UserID: "user-1"}})
			f.nextStream()

			browser.End()

			require.Equal(t, agentwire.StreamCloseSourceGone, f.nextClose().Reason)
		})
	}
}

// All streams of a host share one read loop, so closing the view of a page
// that hangs must not hold it.
func TestClosingABrowserViewNeverWaitsForThePage(t *testing.T) {
	hung := make(chan struct{})
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/json/version" {
			_, _ = io.WriteString(w, `{"webSocketDebuggerUrl":"ws://127.0.0.1/devtools/browser/abc"}`)
			return
		}
		ws, err := websocket.Accept(w, r, nil)
		if err != nil {
			return
		}
		defer func() { _ = ws.CloseNow() }()
		for {
			_, raw, err := ws.Read(r.Context())
			if err != nil {
				return
			}
			var call cdp.Message
			if json.Unmarshal(raw, &call) != nil {
				return
			}
			if call.Method == "Page.stopScreencast" {
				close(hung)
				continue
			}
			reply := fmt.Sprintf(`{"id":%d,"result":{"sessionId":"session-1","targetInfos":[{"targetId":"page-1","type":"page"}]}}`, call.ID)
			if ws.Write(r.Context(), websocket.MessageText, []byte(reply)) != nil {
				return
			}
		}
	}))
	t.Cleanup(srv.Close)
	port, err := strconv.Atoi(srv.URL[strings.LastIndex(srv.URL, ":")+1:])
	require.NoError(t, err)
	ended := make(chan struct{})
	view, err := (&ChromeLauncher{}).Attach(t.Context(), []int{port}, func() string { return "page-1" }, false, func([]byte) {}, func() { close(ended) })
	require.NoError(t, err)

	started := time.Now()
	view.Close()

	require.Less(t, time.Since(started), 500*time.Millisecond)
	<-hung
	<-ended
}

func TestScreencastKeepsFramesWithinTheCaps(t *testing.T) {
	small := bytes.Repeat([]byte{0xff}, agentwire.MaxCDPFrameBytes)
	large := bytes.Repeat([]byte{0xff}, agentwire.MaxCDPFrameBytes+1)
	start := time.Date(2026, 12, 20, 0, 0, 0, 0, time.UTC)
	tests := []struct {
		name        string
		frames      [][]byte
		gaps        []time.Duration
		wantSent    int
		wantQuality int
	}{
		{name: "frames 200 ms apart all pass", frames: [][]byte{small, small, small}, gaps: []time.Duration{0, 200 * time.Millisecond, 400 * time.Millisecond}, wantSent: 3, wantQuality: CDPJPEGQuality},
		{name: "frames faster than five a second are dropped", frames: [][]byte{small, small, small}, gaps: []time.Duration{0, 50 * time.Millisecond, 100 * time.Millisecond}, wantSent: 1, wantQuality: CDPJPEGQuality},
		{name: "a frame over the size cap is dropped and lowers the quality", frames: [][]byte{large, small}, gaps: []time.Duration{0, 300 * time.Millisecond}, wantSent: 1, wantQuality: CDPJPEGQuality - 10},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			var sent [][]byte
			now := start
			sc := newScreencast(false, func(p []byte) { sent = append(sent, p) }, func() time.Time { return now })
			var acks bytes.Buffer
			sc.conn = cdp.NewConn(strings.NewReader(""), &acks, sc.event)
			<-sc.conn.Closed()
			lastID := 0
			for i, frame := range tc.frames {
				now = start.Add(tc.gaps[i])
				params, err := json.Marshal(map[string]any{"data": frame, "sessionId": i + 1})
				require.NoError(t, err)
				sc.frame(cdp.Message{Method: "Page.screencastFrame", SessionID: "tab", Params: params})
				var ack cdp.Message
				require.NoError(t, json.Unmarshal(bytes.TrimSuffix(acks.Bytes(), []byte{0}), &ack))
				require.Greater(t, ack.ID, lastID)
				require.Equal(t, "Page.screencastFrameAck", ack.Method)
				require.Equal(t, "tab", ack.SessionID)
				require.JSONEq(t, fmt.Sprintf(`{"sessionId":%d}`, i+1), string(ack.Params))
				lastID = ack.ID
				acks.Reset()
			}
			require.Len(t, sent, tc.wantSent)
			require.Equal(t, tc.wantQuality, sc.quality)
		})
	}
}

func TestLinkSplitsLargeTerminalOutputIntoFrames(t *testing.T) {
	line := func(n int) string { return strings.Repeat("0123456789abcdef", n/16) }
	tests := []struct {
		name   string
		chunks []string
	}{
		{name: "one write of exactly one frame", chunks: []string{line(agentwire.MaxStreamDataBytes)}},
		{name: "one write larger than one frame", chunks: []string{line(60<<10) + "end"}},
		{name: "several writes that pass the limit together", chunks: []string{line(20<<10) + "a", line(20<<10) + "b", line(20<<10) + "c"}},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			f, local := linkWithTerminal(t)
			f.push(agentwire.TypeStreamOpen, "row-1", ptyOpen(1))
			require.Equal(t, "$ ", string(f.nextStream().Data))
			local.pty.mu.Lock()
			emit := local.pty.emit
			local.pty.mu.Unlock()

			want := strings.Join(tc.chunks, "")
			for _, chunk := range tc.chunks {
				emit([]byte(chunk))
			}

			var got []byte
			for seq := int64(2); len(got) < len(want); seq++ {
				sf := f.nextStream()
				require.Equal(t, agentwire.StreamFrameData, sf.Type)
				require.Equal(t, seq, sf.Seq)
				require.LessOrEqual(t, len(sf.Data), agentwire.MaxStreamDataBytes)
				got = append(got, sf.Data...)
			}
			require.True(t, want == string(got), "the output changed on the way")
		})
	}
}

func TestEncodeFrameRefusesAStreamMessageOverTheFrameLimit(t *testing.T) {
	tests := []struct {
		name    string
		id      string
		wantErr error
	}{
		{name: "largest data with a normal stream id", id: ulid.Make().String()},
		{name: "a message over the frame limit", id: strings.Repeat("s", agentwire.MaxFrameBytes), wantErr: agentwire.ErrTooLarge},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			_, err := encodeFrame(agentwire.StreamFrame{Action: agentwire.ActionStream, Type: agentwire.StreamFrameData, StreamID: tc.id, Epoch: 1, Seq: 1, Data: bytes.Repeat([]byte{0xff}, agentwire.MaxStreamDataBytes)})
			require.ErrorIs(t, err, tc.wantErr)
		})
	}
}

// flood emits output on src every millisecond until the test ends.
func flood(t *testing.T, src *fakeSource) {
	t.Helper()
	require.Eventually(t, func() bool {
		src.mu.Lock()
		defer src.mu.Unlock()
		return src.emit != nil
	}, 5*time.Second, 5*time.Millisecond)
	stop := make(chan struct{})
	t.Cleanup(func() { close(stop) })
	go func() {
		tick := time.NewTicker(time.Millisecond)
		defer tick.Stop()
		for {
			select {
			case <-stop:
				return
			case <-tick.C:
				src.mu.Lock()
				emit := src.emit
				src.mu.Unlock()
				emit([]byte("line of build output\r\n"))
			}
		}
	}()
}

func TestLinkPacesStreamFramesUnderTheCaps(t *testing.T) {
	tests := []struct {
		name    string
		open    agentwire.StreamOpen
		source  func(local *fakeLocal, browser *fakeSource) *fakeSource
		wantMin int
		wantMax int
	}{
		{
			name:    "terminal at most 10 frames a second",
			open:    agentwire.StreamOpen{StreamID: "s1", Epoch: 1, ControlID: "s1:1", SessionID: "remote-1", Open: agentwire.Open{Kind: agentwire.StreamPTY}, Actor: agentwire.Actor{UserID: "user-ops"}},
			source:  func(local *fakeLocal, _ *fakeSource) *fakeSource { return local.pty },
			wantMin: 5,
			wantMax: 10,
		},
		{
			name:    "port preview at most 5 frames a second",
			open:    agentwire.StreamOpen{StreamID: "s1", Epoch: 1, ControlID: "s1:1", SessionID: "remote-1", Open: agentwire.Open{Kind: agentwire.StreamPort, Target: "3000"}, Actor: agentwire.Actor{UserID: "user-ops"}},
			source:  func(_ *fakeLocal, browser *fakeSource) *fakeSource { return browser },
			wantMin: 3,
			wantMax: agentwire.MaxCDPFramesPerSec,
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			f := newFakeNullify(t)
			f.helloOK = func(h agentwire.Hello) agentwire.HelloOK {
				return agentwire.HelloOK{HostID: "host-1", Sessions: acceptAll(h), Limits: agentwire.LinkLimits{SyncLevel: agentwire.SyncFull}}
			}
			local := newFakeLocal([]Session{{LocalID: "work-1", RemoteID: "remote-1", Status: agentwire.StatusRunning}}, nil)
			local.ports = []int{3000}
			browser := &fakeSource{}
			startLinkWith(t, f, local, testEnrolment(KindServer, ""), Config{SyncLevel: agentwire.SyncFull}, browser)
			f.waitFor(agentwire.TypeHello, 1)
			<-f.connCh

			f.push(agentwire.TypeStreamOpen, "row-1", tc.open)
			flood(t, tc.source(local, browser))
			f.nextStream()
			got := f.dataFrames(time.Second)

			require.GreaterOrEqual(t, len(got), tc.wantMin)
			require.LessOrEqual(t, len(got), tc.wantMax)
		})
	}
}

func TestLinkStopsAStreamThatNullifyClosesAndRestartsItAtSeqOne(t *testing.T) {
	tests := []struct {
		name   string
		reason string
	}{
		{name: "no viewers", reason: agentwire.StreamCloseNoViewers},
		{name: "closed by the viewer", reason: agentwire.StreamCloseByViewer},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			f := newFakeNullify(t)
			f.helloOK = func(h agentwire.Hello) agentwire.HelloOK {
				return agentwire.HelloOK{HostID: "host-1", Sessions: acceptAll(h), Limits: agentwire.LinkLimits{SyncLevel: agentwire.SyncFull}}
			}
			local := newFakeLocal([]Session{{LocalID: "work-1", RemoteID: "remote-1", Status: agentwire.StatusRunning}}, nil)
			startLink(t, f, local, testEnrolment(KindServer, ""), Config{SyncLevel: agentwire.SyncFull})
			f.waitFor(agentwire.TypeHello, 1)
			<-f.connCh
			open := agentwire.StreamOpen{StreamID: "s1", Epoch: 1, ControlID: "s1:1", SessionID: "remote-1", Open: agentwire.Open{Kind: agentwire.StreamPTY}, Actor: agentwire.Actor{UserID: "user-ops"}}

			f.push(agentwire.TypeStreamOpen, "row-1", open)
			first := []agentwire.StreamFrame{f.nextStream()}
			for _, line := range []string{"make test\r\n", "ok\r\n"} {
				time.Sleep(50 * time.Millisecond)
				local.pty.mu.Lock()
				emit := local.pty.emit
				local.pty.mu.Unlock()
				emit([]byte(line))
				first = append(first, f.nextStream())
			}
			f.viewer(agentwire.StreamFrame{Action: agentwire.ActionStream, Type: agentwire.StreamFrameClose, StreamID: "s1", Epoch: 1, Reason: tc.reason})
			closed := f.nextClose()

			reopen := open
			reopen.Epoch, reopen.ControlID = 2, "s1:2"
			f.push(agentwire.TypeStreamOpen, "row-2", reopen)
			again := f.nextStream()

			require.Equal(t, []int64{1, 2, 3}, []int64{first[0].Seq, first[1].Seq, first[2].Seq})
			require.Equal(t, agentwire.StreamFrame{Action: agentwire.ActionStream, Type: agentwire.StreamFrameClose, StreamID: "s1", Epoch: 1, Seq: 3, Reason: agentwire.StreamCloseByViewer}, closed)
			require.Equal(t, []int64{1, 1}, []int64{first[0].Epoch, first[2].Epoch})
			require.Equal(t, int64(2), again.Epoch)
			require.Equal(t, int64(1), again.Seq)
			require.Equal(t, agentwire.StreamFrameData, again.Type)
		})
	}
}

func TestStreamsBackOffWhenNullifyRateLimitsThem(t *testing.T) {
	start := time.Date(2026, 12, 21, 0, 0, 0, 0, time.UTC)
	tests := []struct {
		name      string
		refusals  []time.Duration
		wantWaits []time.Duration
	}{
		{name: "one refusal", refusals: []time.Duration{0}, wantWaits: []time.Duration{250 * time.Millisecond}},
		{name: "refusals close together double the wait", refusals: []time.Duration{0, time.Second, 2 * time.Second, 3 * time.Second}, wantWaits: []time.Duration{250 * time.Millisecond, 500 * time.Millisecond, time.Second, 2 * time.Second}},
		{name: "the wait stops at the cap", refusals: []time.Duration{0, 1, 2, 3, 4, 5, 6}, wantWaits: []time.Duration{250 * time.Millisecond, 500 * time.Millisecond, time.Second, 2 * time.Second, 4 * time.Second, 8 * time.Second, 8 * time.Second}},
		{name: "a quiet time resets the wait", refusals: []time.Duration{0, time.Second, 20 * time.Second}, wantWaits: []time.Duration{250 * time.Millisecond, 500 * time.Millisecond, 250 * time.Millisecond}},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			m := newStreamMux(nil)
			var waits []time.Duration
			for _, at := range tc.refusals {
				waits = append(waits, m.rateLimited(start.Add(at)))
			}
			require.Equal(t, tc.wantWaits, waits)
			last := start.Add(tc.refusals[len(tc.refusals)-1])
			require.Equal(t, tc.wantWaits[len(tc.wantWaits)-1], m.pause(last))
		})
	}
}

func TestLinkHoldsStreamFramesAfterARateLimitError(t *testing.T) {
	f := newFakeNullify(t)
	f.helloOK = func(h agentwire.Hello) agentwire.HelloOK {
		return agentwire.HelloOK{HostID: "host-1", Sessions: acceptAll(h), Limits: agentwire.LinkLimits{SyncLevel: agentwire.SyncFull}}
	}
	local := newFakeLocal([]Session{{LocalID: "work-1", RemoteID: "remote-1", Status: agentwire.StatusRunning}}, nil)
	startLink(t, f, local, testEnrolment(KindServer, ""), Config{SyncLevel: agentwire.SyncFull})
	f.waitFor(agentwire.TypeHello, 1)
	<-f.connCh

	f.push(agentwire.TypeStreamOpen, "row-1", agentwire.StreamOpen{StreamID: "s1", Epoch: 1, ControlID: "s1:1", SessionID: "remote-1", Open: agentwire.Open{Kind: agentwire.StreamPTY}, Actor: agentwire.Actor{UserID: "user-ops"}})
	f.nextStream()
	f.refuse(agentwire.ErrorCodeRateLimited)
	time.Sleep(20 * time.Millisecond)
	flood(t, local.pty)

	require.Empty(t, f.dataFrames(150*time.Millisecond))
	require.NotEmpty(t, f.dataFrames(500*time.Millisecond))
}

// linkWithTerminal starts a link with one running session and returns the
// fake Nullify and the session's terminal.
func linkWithTerminal(t *testing.T) (*fakeNullify, *fakeLocal) {
	t.Helper()
	f := newFakeNullify(t)
	f.helloOK = func(h agentwire.Hello) agentwire.HelloOK {
		return agentwire.HelloOK{HostID: "host-1", Sessions: acceptAll(h), Limits: agentwire.LinkLimits{SyncLevel: agentwire.SyncFull}}
	}
	local := newFakeLocal([]Session{{LocalID: "work-1", RemoteID: "remote-1", Status: agentwire.StatusRunning}}, nil)
	startLink(t, f, local, testEnrolment(KindLaptop, "user-owner"), Config{SyncLevel: agentwire.SyncFull})
	f.waitFor(agentwire.TypeHello, 1)
	<-f.connCh
	return f, local
}

func ptyOpen(epoch int64) agentwire.StreamOpen {
	return agentwire.StreamOpen{StreamID: "s1", Epoch: epoch, ControlID: agentwire.StreamOpenControlID("s1", epoch), SessionID: "remote-1", Open: agentwire.Open{Kind: agentwire.StreamPTY}, Interactive: true, Actor: agentwire.Actor{UserID: "user-owner"}}
}

func TestLinkStartsEachStreamRunOncePerControlID(t *testing.T) {
	tests := []struct {
		name       string
		epochs     []int64
		wantOpens  int
		wantFrames []agentwire.StreamFrame
	}{
		{
			name:       "a repeated stream.open starts one run",
			epochs:     []int64{1, 1},
			wantOpens:  1,
			wantFrames: []agentwire.StreamFrame{{Type: agentwire.StreamFrameData, Epoch: 1, Seq: 1}},
		},
		{
			name:       "a later epoch replaces the run and restarts seq",
			epochs:     []int64{1, 2},
			wantOpens:  2,
			wantFrames: []agentwire.StreamFrame{{Type: agentwire.StreamFrameData, Epoch: 1, Seq: 1}, {Type: agentwire.StreamFrameData, Epoch: 2, Seq: 1}},
		},
		{
			name:       "an earlier epoch after a later one starts nothing",
			epochs:     []int64{2, 1},
			wantOpens:  1,
			wantFrames: []agentwire.StreamFrame{{Type: agentwire.StreamFrameData, Epoch: 2, Seq: 1}},
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			f, local := linkWithTerminal(t)

			var got []agentwire.StreamFrame
			for i, epoch := range tc.epochs {
				f.push(agentwire.TypeStreamOpen, "row-"+strconv.Itoa(i), ptyOpen(epoch))
				time.Sleep(150 * time.Millisecond)
			}
			for _, sf := range f.dataFrames(300 * time.Millisecond) {
				got = append(got, agentwire.StreamFrame{Type: sf.Type, Epoch: sf.Epoch, Seq: sf.Seq})
			}

			local.pty.mu.Lock()
			defer local.pty.mu.Unlock()
			require.Equal(t, tc.wantOpens, local.pty.opens)
			require.Equal(t, tc.wantFrames, got)
		})
	}
}

func TestLinkAppliesViewerInputOfTheRunInSeqOrderPerSender(t *testing.T) {
	owner := func(sender string) *agentwire.Actor {
		return &agentwire.Actor{UserID: "user-owner", SenderID: sender}
	}
	input := func(epoch, seq int64, sender, data string) agentwire.StreamFrame {
		return agentwire.StreamFrame{Action: agentwire.ActionStream, Type: agentwire.StreamFrameInput, StreamID: "s1", Epoch: epoch, Seq: seq, Data: []byte(data), Actor: owner(sender)}
	}
	tests := []struct {
		name   string
		frames []agentwire.StreamFrame
		want   []string
	}{
		{name: "frames in order", frames: []agentwire.StreamFrame{input(1, 1, "c1", "a"), input(1, 2, "c1", "b")}, want: []string{"a", "b"}},
		{name: "a duplicate is dropped", frames: []agentwire.StreamFrame{input(1, 1, "c1", "a"), input(1, 1, "c1", "a"), input(1, 2, "c1", "b")}, want: []string{"a", "b"}},
		{name: "a late frame goes back into its place", frames: []agentwire.StreamFrame{input(1, 2, "c1", "b"), input(1, 1, "c1", "a"), input(1, 3, "c1", "c")}, want: []string{"a", "b", "c"}},
		{name: "a gap is waited for only a short time", frames: []agentwire.StreamFrame{input(1, 1, "c1", "a"), input(1, 5, "c1", "e")}, want: []string{"a", "e"}},
		{name: "each sender has its own seq", frames: []agentwire.StreamFrame{input(1, 1, "c1", "a"), input(1, 1, "c2", "b"), input(1, 2, "c2", "c")}, want: []string{"a", "b", "c"}},
		{name: "a frame of another epoch is dropped", frames: []agentwire.StreamFrame{input(2, 1, "c1", "a"), input(0, 2, "c1", "b"), input(1, 3, "c1", "c")}, want: []string{"c"}},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			f, local := linkWithTerminal(t)
			f.push(agentwire.TypeStreamOpen, "row-1", ptyOpen(1))
			f.nextStream()

			for _, sf := range tc.frames {
				f.viewer(sf)
			}
			time.Sleep(2 * agentwire.StreamReorderWait)
			f.viewer(agentwire.StreamFrame{Action: agentwire.ActionStream, Type: agentwire.StreamFrameClose, StreamID: "s1", Epoch: 1})
			require.Equal(t, closeByViewer, f.nextClose().Reason)

			local.pty.mu.Lock()
			defer local.pty.mu.Unlock()
			require.Equal(t, tc.want, local.pty.inputs)
		})
	}
}

func TestLinkStopsAStreamThatNullifyCloses(t *testing.T) {
	tests := []struct {
		name       string
		close      agentwire.StreamFrame
		wantClosed bool
		wantFrames []agentwire.StreamFrame
	}{
		{
			name:       "rate limited: the host stops and sends nothing more",
			close:      agentwire.StreamFrame{Action: agentwire.ActionStream, Type: agentwire.StreamFrameClose, StreamID: "s1", Epoch: 1, Reason: agentwire.StreamCloseRateLimited},
			wantClosed: true,
			wantFrames: nil,
		},
		{
			name:       "no viewers: the host stops and closes its run",
			close:      agentwire.StreamFrame{Action: agentwire.ActionStream, Type: agentwire.StreamFrameClose, StreamID: "s1", Epoch: 1, Reason: agentwire.StreamCloseNoViewers},
			wantClosed: true,
			wantFrames: []agentwire.StreamFrame{{Type: agentwire.StreamFrameClose, Epoch: 1, Seq: 1, Reason: closeByViewer}},
		},
		{
			name:       "a close of another epoch is dropped",
			close:      agentwire.StreamFrame{Action: agentwire.ActionStream, Type: agentwire.StreamFrameClose, StreamID: "s1", Epoch: 2, Reason: agentwire.StreamCloseNoViewers},
			wantClosed: false,
			wantFrames: []agentwire.StreamFrame{{Type: agentwire.StreamFrameData, Epoch: 1, Seq: 2}},
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			f, local := linkWithTerminal(t)
			f.push(agentwire.TypeStreamOpen, "row-1", ptyOpen(1))
			f.nextStream()

			f.viewer(tc.close)
			time.Sleep(100 * time.Millisecond)
			local.pty.mu.Lock()
			emit := local.pty.emit
			local.pty.mu.Unlock()
			emit([]byte("more output\r\n"))

			var got []agentwire.StreamFrame
			deadline := time.After(400 * time.Millisecond)
		collect:
			for {
				select {
				case sf := <-f.streams:
					got = append(got, agentwire.StreamFrame{Type: sf.Type, Epoch: sf.Epoch, Seq: sf.Seq, Reason: sf.Reason})
				case <-deadline:
					break collect
				}
			}

			local.pty.mu.Lock()
			defer local.pty.mu.Unlock()
			require.Equal(t, tc.wantClosed, local.pty.closed)
			require.Equal(t, tc.wantFrames, got)
		})
	}
}

// heldConn is the network of the host. While hold is set, a write waits for
// its release or for the close of the connection, as on a link that is slow to
// take a frame.
type heldConn struct {
	net.Conn
	hold      *atomic.Pointer[heldWrite]
	closed    chan struct{}
	closeOnce sync.Once
}

type heldWrite struct {
	started chan struct{}
	once    sync.Once
	release chan struct{}
}

func (c *heldConn) Write(p []byte) (int, error) {
	if h := c.hold.Load(); h != nil {
		h.once.Do(func() { close(h.started) })
		select {
		case <-h.release:
		case <-c.closed:
		}
	}
	return c.Conn.Write(p)
}

func (c *heldConn) Close() error {
	c.closeOnce.Do(func() { close(c.closed) })
	return c.Conn.Close()
}

// holdWrites makes the host of f dial through a heldConn. The host's writes
// wait while the returned pointer is set.
func holdWrites(f *fakeNullify) *atomic.Pointer[heldWrite] {
	hold := &atomic.Pointer[heldWrite]{}
	f.srv.Client().Transport.(*http.Transport).DialContext = func(ctx context.Context, network, addr string) (net.Conn, error) {
		c, err := (&net.Dialer{}).DialContext(ctx, network, addr)
		if err != nil {
			return nil, err
		}
		return &heldConn{Conn: c, hold: hold, closed: make(chan struct{})}, nil
	}
	return hold
}

// stickWrite sends terminal output to the last stream that opened and returns
// once the write of its frame waits.
func stickWrite(hold *atomic.Pointer[heldWrite], local *fakeLocal) *heldWrite {
	write := &heldWrite{started: make(chan struct{}), release: make(chan struct{})}
	hold.Store(write)
	local.pty.mu.Lock()
	emit := local.pty.emit
	local.pty.mu.Unlock()
	emit([]byte("more output\r\n"))
	<-write.started
	return write
}

func (s *fakeSource) isClosed() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.closed
}

// The supervisor of the links waits for a link to stop, so a write that a slow
// network holds must not keep a stopped link running for the write timeout.
func TestLinkStopsDuringAStuckWrite(t *testing.T) {
	tests := []struct {
		name    string
		streams []string
		stop    func(*testing.T, *fakeNullify, *fakeLocal, context.CancelFunc)
		wantErr error
	}{
		{
			name:    "the host stops the link after a viewer closed one of two streams",
			streams: []string{"s1", "s2"},
			stop: func(t *testing.T, f *fakeNullify, local *fakeLocal, cancel context.CancelFunc) {
				f.viewer(agentwire.StreamFrame{Action: agentwire.ActionStream, Type: agentwire.StreamFrameClose, StreamID: "s2", Epoch: 1})
				require.Eventually(t, local.pty.isClosed, writeTimeout/2, time.Millisecond)
				cancel()
			},
		},
		{
			name:    "Nullify revokes the host",
			streams: []string{"s1"},
			stop: func(_ *testing.T, f *fakeNullify, _ *fakeLocal, _ context.CancelFunc) {
				f.refuse(agentwire.ErrorCodeRevoked)
			},
			wantErr: ErrRevoked,
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			f := newFakeNullify(t)
			f.helloOK = func(h agentwire.Hello) agentwire.HelloOK {
				return agentwire.HelloOK{HostID: "host-1", Sessions: acceptAll(h), Limits: agentwire.LinkLimits{SyncLevel: agentwire.SyncFull}}
			}
			hold := holdWrites(f)
			local := newFakeLocal([]Session{{LocalID: "work-1", RemoteID: "remote-1", Status: agentwire.StatusRunning}}, nil)
			link := newTestLink(t, f, local, testEnrolment(KindLaptop, "user-owner"), Config{SyncLevel: agentwire.SyncFull}, nil)
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			done := make(chan error, 1)
			go func() { done <- link.Run(ctx) }()
			f.waitFor(agentwire.TypeHello, 1)
			for _, id := range tc.streams {
				open := ptyOpen(1)
				open.StreamID, open.ControlID = id, agentwire.StreamOpenControlID(id, 1)
				f.push(agentwire.TypeStreamOpen, "row-"+id, open)
				f.nextStream()
			}

			write := stickWrite(hold, local)
			defer func() {
				hold.Store(nil)
				close(write.release)
			}()
			tc.stop(t, f, local, cancel)

			select {
			case err := <-done:
				require.ErrorIs(t, err, tc.wantErr)
			case <-time.After(writeTimeout / 2):
				t.Fatal("the link still waits for the stuck write")
			}
		})
	}
}

// A revoked host whose network takes frames still closes its streams.
func TestRevokedLinkClosesItsStreams(t *testing.T) {
	f, _ := linkWithTerminal(t)
	f.push(agentwire.TypeStreamOpen, "row-1", ptyOpen(1))
	f.nextStream()
	f.refuse(agentwire.ErrorCodeRevoked)

	got := f.nextStream()
	require.Equal(t, agentwire.StreamFrame{Action: agentwire.ActionStream, Type: agentwire.StreamFrameClose, StreamID: "s1", Epoch: 1, Seq: 1, Reason: closeEnded}, got)
}

// Every session of a host shares one connection, so a stream that stops while
// its frame is on the way must not drop the connection.
func TestStreamThatStopsDuringAWriteKeepsTheLink(t *testing.T) {
	closeWith := func(reason string) func(*fakeNullify) {
		return func(f *fakeNullify) {
			f.viewer(agentwire.StreamFrame{Action: agentwire.ActionStream, Type: agentwire.StreamFrameClose, StreamID: "s1", Epoch: 1, Reason: reason})
		}
	}
	tests := []struct {
		name string
		stop func(*fakeNullify)
		want []agentwire.StreamFrame
	}{
		{
			name: "the viewer closes the stream",
			stop: closeWith(agentwire.StreamCloseByViewer),
			want: []agentwire.StreamFrame{{Type: agentwire.StreamFrameData, Epoch: 1, Seq: 2}, {Type: agentwire.StreamFrameClose, Epoch: 1, Seq: 2, Reason: closeByViewer}},
		},
		{
			name: "Nullify refuses the stream over a rate limit",
			stop: closeWith(agentwire.StreamCloseRateLimited),
			want: []agentwire.StreamFrame{{Type: agentwire.StreamFrameData, Epoch: 1, Seq: 2}},
		},
		{
			name: "a later run replaces the stream",
			stop: func(f *fakeNullify) { f.push(agentwire.TypeStreamOpen, "row-2", ptyOpen(2)) },
			want: []agentwire.StreamFrame{{Type: agentwire.StreamFrameData, Epoch: 1, Seq: 2}, {Type: agentwire.StreamFrameData, Epoch: 2, Seq: 1}},
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			f := newFakeNullify(t)
			f.helloOK = func(h agentwire.Hello) agentwire.HelloOK {
				return agentwire.HelloOK{HostID: "host-1", Sessions: acceptAll(h), Limits: agentwire.LinkLimits{SyncLevel: agentwire.SyncFull}}
			}
			hold := holdWrites(f)
			local := newFakeLocal([]Session{{LocalID: "work-1", RemoteID: "remote-1", Status: agentwire.StatusRunning}}, nil)
			startLink(t, f, local, testEnrolment(KindLaptop, "user-owner"), Config{SyncLevel: agentwire.SyncFull})
			f.waitFor(agentwire.TypeHello, 1)
			<-f.connCh
			f.push(agentwire.TypeStreamOpen, "row-1", ptyOpen(1))
			f.nextStream()

			write := stickWrite(hold, local)
			tc.stop(f)
			require.Eventually(t, local.pty.isClosed, 5*time.Second, time.Millisecond)
			require.Never(t, func() bool { return len(f.connCh) > 0 }, 100*time.Millisecond, 5*time.Millisecond)
			hold.Store(nil)
			close(write.release)

			got := make([]agentwire.StreamFrame, len(tc.want))
			for i := range got {
				sf := f.nextStream()
				got[i] = agentwire.StreamFrame{Type: sf.Type, Epoch: sf.Epoch, Seq: sf.Seq, Reason: sf.Reason}
			}
			require.Equal(t, tc.want, got)

			other := ptyOpen(1)
			other.StreamID, other.ControlID = "s2", agentwire.StreamOpenControlID("s2", 1)
			f.push(agentwire.TypeStreamOpen, "row-3", other)
			require.Equal(t, "s2", f.nextStream().StreamID)
			require.Empty(t, f.connCh, "the link must not reconnect")
		})
	}
}

func TestLinkOpensOnlyTheSessionsOwnBrowserAndPorts(t *testing.T) {
	owner := agentwire.Actor{UserID: "user-owner"}
	admin := agentwire.Actor{UserID: "user-admin"}
	open := func(kind, target string, actor agentwire.Actor) agentwire.StreamOpen {
		return agentwire.StreamOpen{StreamID: "s1", Epoch: 1, ControlID: "s1:1", SessionID: "remote-1", Open: agentwire.Open{Kind: kind, Target: target}, Actor: actor}
	}
	tests := []struct {
		name        string
		kind        string
		open        agentwire.StreamOpen
		ports       []int
		wantType    string
		wantClose   string
		wantTargets []string
	}{
		{name: "a file URL", kind: KindServer, open: open(agentwire.StreamCDP, "file:///home/owner/.ssh/id_ed25519", admin), ports: []int{9222}, wantType: agentwire.StreamFrameClose, wantClose: closeUnauthorized},
		{name: "the cloud metadata address", kind: KindServer, open: open(agentwire.StreamCDP, "http://169.254.169.254/latest/meta-data/", admin), ports: []int{9222}, wantType: agentwire.StreamFrameClose, wantClose: closeUnauthorized},
		{name: "a browser settings page", kind: KindServer, open: open(agentwire.StreamCDP, "chrome://settings", admin), ports: []int{9222}, wantType: agentwire.StreamFrameClose, wantClose: closeUnauthorized},
		{name: "a data URL", kind: KindServer, open: open(agentwire.StreamCDP, "data:text/html,<script>", admin), ports: []int{9222}, wantType: agentwire.StreamFrameClose, wantClose: closeUnauthorized},
		{name: "a session with no browser", kind: KindServer, open: open(agentwire.StreamCDP, "page", admin), ports: nil, wantType: agentwire.StreamFrameClose, wantClose: closeUnavailable},
		{name: "the session's own browser", kind: KindServer, open: open(agentwire.StreamCDP, "page", admin), ports: []int{9222}, wantType: agentwire.StreamFrameData, wantTargets: []string{"attach 9222 page"}},
		{name: "a port the session does not listen on", kind: KindServer, open: open(agentwire.StreamPort, "5432", admin), ports: []int{3000}, wantType: agentwire.StreamFrameClose, wantClose: closeUnauthorized},
		{name: "a port the session listens on", kind: KindServer, open: open(agentwire.StreamPort, "3000", admin), ports: []int{3000}, wantType: agentwire.StreamFrameData, wantTargets: []string{"port 3000"}},
		{name: "an admin views a port of a laptop", kind: KindLaptop, open: open(agentwire.StreamPort, "3000", admin), ports: []int{3000}, wantType: agentwire.StreamFrameClose, wantClose: closeUnauthorized},
		{name: "an admin views the browser of a laptop", kind: KindLaptop, open: open(agentwire.StreamCDP, "page", admin), ports: []int{9222}, wantType: agentwire.StreamFrameClose, wantClose: closeUnauthorized},
		{name: "the owner views a port of a laptop", kind: KindLaptop, open: open(agentwire.StreamPort, "3000", owner), ports: []int{3000}, wantType: agentwire.StreamFrameData, wantTargets: []string{"port 3000"}},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			f := newFakeNullify(t)
			f.helloOK = func(h agentwire.Hello) agentwire.HelloOK {
				return agentwire.HelloOK{HostID: "host-1", Sessions: acceptAll(h), Limits: agentwire.LinkLimits{SyncLevel: agentwire.SyncFull}}
			}
			local := newFakeLocal([]Session{{LocalID: "work-1", RemoteID: "remote-1", Status: agentwire.StatusRunning}}, nil)
			local.ports = tc.ports
			browser := &fakeSource{}
			startLinkWith(t, f, local, testEnrolment(tc.kind, "user-owner"), Config{SyncLevel: agentwire.SyncFull}, browser)
			f.waitFor(agentwire.TypeHello, 1)
			<-f.connCh

			f.push(agentwire.TypeStreamOpen, "row-1", tc.open)
			got := f.nextStream()

			browser.mu.Lock()
			defer browser.mu.Unlock()
			require.Equal(t, tc.wantType, got.Type)
			require.Equal(t, tc.wantClose, got.Reason)
			require.Equal(t, tc.wantTargets, browser.targets)
		})
	}
}

func TestLinkRunsCommandsWhileABrowserStreamStarts(t *testing.T) {
	tests := []struct {
		name    string
		command agentwire.Command
		wantOK  bool
	}{
		{name: "a cancel while the browser starts", command: agentwire.Command{ControlID: "ctl-1", SessionID: "remote-1", Kind: agentwire.CommandCancel, Actor: agentwire.Actor{UserID: "user-ops"}}, wantOK: true},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			f := newFakeNullify(t)
			f.helloOK = func(h agentwire.Hello) agentwire.HelloOK {
				return agentwire.HelloOK{HostID: "host-1", Sessions: acceptAll(h), Limits: agentwire.LinkLimits{SyncLevel: agentwire.SyncFull}}
			}
			local := newFakeLocal([]Session{{LocalID: "work-1", RemoteID: "remote-1", Status: agentwire.StatusRunning}}, nil)
			local.ports = []int{3000}
			browser := &fakeSource{hold: make(chan struct{})}
			t.Cleanup(func() { close(browser.hold) })
			startLinkWith(t, f, local, testEnrolment(KindServer, ""), Config{SyncLevel: agentwire.SyncFull}, browser)
			f.waitFor(agentwire.TypeHello, 1)
			<-f.connCh

			f.push(agentwire.TypeStreamOpen, "row-1", agentwire.StreamOpen{StreamID: "s1", Epoch: 1, ControlID: "s1:1", SessionID: "remote-1", Open: agentwire.Open{Kind: agentwire.StreamPort, Target: "3000"}, Actor: agentwire.Actor{UserID: "user-ops"}})
			cmd := tc.command
			cmd.IssuedAt = time.Now()
			f.push(agentwire.TypeCommand, "row-2", cmd)
			acks := f.waitFor(agentwire.TypeCommandAck, 1)
			require.Len(t, acks, 1)

			var ack agentwire.CommandAck
			require.NoError(t, json.Unmarshal(acks[0].Body, &ack))
			require.Equal(t, tc.wantOK, ack.OK)
		})
	}
}

func TestScreencastPassesOnlyMouseKeyTextAndTouchInput(t *testing.T) {
	tests := []struct {
		name        string
		input       string
		interactive bool
		wantErr     error
		wantSent    string
	}{
		{name: "a click", input: `{"method":"Input.dispatchMouseEvent","params":{"type":"mousePressed","x":10,"y":10,"button":"left","clickCount":1}}`, interactive: true, wantSent: "Input.dispatchMouseEvent"},
		{name: "a key", input: `{"method":"Input.dispatchKeyEvent","params":{"type":"keyDown","key":"a"}}`, interactive: true, wantSent: "Input.dispatchKeyEvent"},
		{name: "text", input: `{"method":"Input.insertText","params":{"text":"hello"}}`, interactive: true, wantSent: "Input.insertText"},
		{name: "a touch", input: `{"method":"Input.dispatchTouchEvent","params":{"type":"touchStart","touchPoints":[]}}`, interactive: true, wantSent: "Input.dispatchTouchEvent"},
		{name: "a drag that drops a local file", input: `{"method":"Input.dispatchDragEvent","params":{"type":"drop","x":10,"y":10,"data":{"items":[],"files":["/home/u/.aws/credentials"],"dragOperationsMask":1}}}`, interactive: true, wantErr: errBrowserInputRefused, wantSent: ""},
		{name: "drag interception", input: `{"method":"Input.setInterceptDrags","params":{"enabled":true}}`, interactive: true, wantErr: errBrowserInputRefused, wantSent: ""},
		{name: "a file chosen for a file input", input: `{"method":"Page.handleFileChooser","params":{"action":"accept","files":["/etc/passwd"]}}`, interactive: true, wantErr: errBrowserInputRefused, wantSent: ""},
		{name: "files set on a file input", input: `{"method":"DOM.setFileInputFiles","params":{"files":["/etc/passwd"],"backendNodeId":1}}`, interactive: true, wantErr: errBrowserInputRefused, wantSent: ""},
		{name: "a page navigation", input: `{"method":"Page.navigate","params":{"url":"file:///etc/passwd"}}`, interactive: true, wantErr: errBrowserInputRefused, wantSent: ""},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			sc := newScreencast(tc.interactive, func([]byte) {}, time.Now)

			err := sc.Input(agentwire.Actor{UserID: "user-owner"}, []byte(tc.input))
			close(sc.inputs)

			require.ErrorIs(t, err, tc.wantErr)
			require.Equal(t, tc.wantSent, (<-sc.inputs).method)
		})
	}
}

func TestScreencastInputNeverWaitsForThePage(t *testing.T) {
	page, silent := io.Pipe()
	t.Cleanup(func() { _ = silent.Close() })
	sc := newScreencast(true, func([]byte) {}, time.Now)
	sc.conn = cdp.NewConn(page, io.Discard, sc.event)
	go sc.inputLoop()
	started := time.Now()

	var errs []error
	for range 2 * cap(sc.inputs) {
		errs = append(errs, sc.Input(agentwire.Actor{UserID: "user-owner"}, []byte(`{"method":"Input.insertText","params":{"text":"a"}}`)))
	}

	require.Less(t, time.Since(started), cdpCallTimeout)
	require.NoError(t, errs[0])
	require.ErrorIs(t, errs[len(errs)-1], errBrowserBusy)
}
