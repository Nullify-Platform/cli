package agentlink

import (
	"bytes"
	"encoding/json"
	"io"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/nullify-platform/cli/internal/agentwire"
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
		{name: "owner opens an interactive terminal", sync: agentwire.SyncFull, open: agentwire.StreamOpen{StreamID: "s1", SessionID: "remote-1", Open: agentwire.Open{Kind: agentwire.StreamPTY}, Interactive: true, Actor: owner}, wantType: agentwire.StreamFrameData},
		{name: "admin views the terminal", sync: agentwire.SyncFull, open: agentwire.StreamOpen{StreamID: "s1", SessionID: "remote-1", Open: agentwire.Open{Kind: agentwire.StreamPTY}, Actor: admin}, wantType: agentwire.StreamFrameData},
		{name: "admin may not type in the terminal of a laptop", sync: agentwire.SyncFull, open: agentwire.StreamOpen{StreamID: "s1", SessionID: "remote-1", Open: agentwire.Open{Kind: agentwire.StreamPTY}, Interactive: true, Actor: admin}, wantType: agentwire.StreamFrameClose, wantClose: closeUnauthorized},
		{name: "metadata sync sends no terminal", sync: agentwire.SyncMetadata, open: agentwire.StreamOpen{StreamID: "s1", SessionID: "remote-1", Open: agentwire.Open{Kind: agentwire.StreamPTY}, Actor: owner}, wantType: agentwire.StreamFrameClose, wantClose: closeMetadataSync},
		{name: "unknown session", sync: agentwire.SyncFull, open: agentwire.StreamOpen{StreamID: "s1", SessionID: "remote-9", Open: agentwire.Open{Kind: agentwire.StreamPTY}, Actor: owner}, wantType: agentwire.StreamFrameClose, wantClose: closeNotFound},
		{name: "browser stream on a host with no browser", sync: agentwire.SyncFull, open: agentwire.StreamOpen{StreamID: "s1", SessionID: "remote-1", Open: agentwire.Open{Kind: agentwire.StreamCDP, Target: "http://localhost:3000"}, Actor: owner}, wantType: agentwire.StreamFrameClose, wantClose: closeUnavailable},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			f := newFakeNullify(t)
			f.helloOK = func(agentwire.Hello) agentwire.HelloOK {
				return agentwire.HelloOK{HostID: "host-1", Sessions: []agentwire.AckedSession{}, Limits: agentwire.LinkLimits{SyncLevel: tc.sync}}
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
			f.helloOK = func(agentwire.Hello) agentwire.HelloOK {
				return agentwire.HelloOK{HostID: "host-1", Sessions: []agentwire.AckedSession{}, Limits: agentwire.LinkLimits{SyncLevel: agentwire.SyncFull}}
			}
			local := newFakeLocal([]Session{{LocalID: "work-1", RemoteID: "remote-1", Status: agentwire.StatusRunning}}, nil)
			startLink(t, f, local, testEnrolment(KindLaptop, "user-owner"), Config{SyncLevel: agentwire.SyncFull})
			f.waitFor(agentwire.TypeHello, 1)
			<-f.connCh
			owner := agentwire.Actor{UserID: "user-owner"}
			f.push(agentwire.TypeStreamOpen, "row-1", agentwire.StreamOpen{StreamID: "s1", SessionID: "remote-1", Open: agentwire.Open{Kind: agentwire.StreamPTY}, Interactive: tc.interactive, Actor: owner})
			require.Eventually(t, func() bool {
				local.pty.mu.Lock()
				defer local.pty.mu.Unlock()
				return local.pty.emit != nil
			}, 5*time.Second, 5*time.Millisecond)

			f.viewer(agentwire.StreamFrame{Action: agentwire.ActionStream, Type: agentwire.StreamFrameInput, StreamID: "s1", Seq: 1, Data: []byte("ls\r"), Actor: &owner})
			f.viewer(agentwire.StreamFrame{Action: agentwire.ActionStream, Type: agentwire.StreamFrameClose, StreamID: "s1"})
			require.Equal(t, closeByViewer, f.nextClose().Reason)

			local.pty.mu.Lock()
			defer local.pty.mu.Unlock()
			require.Equal(t, tc.want, local.pty.inputs)
			require.True(t, local.pty.closed)
		})
	}
}

func TestLinkRefusesAFifthStreamOfASession(t *testing.T) {
	f := newFakeNullify(t)
	f.helloOK = func(agentwire.Hello) agentwire.HelloOK {
		return agentwire.HelloOK{HostID: "host-1", Sessions: []agentwire.AckedSession{}, Limits: agentwire.LinkLimits{SyncLevel: agentwire.SyncFull}}
	}
	local := newFakeLocal([]Session{{LocalID: "work-1", RemoteID: "remote-1", Status: agentwire.StatusRunning}}, nil)
	startLinkWith(t, f, local, testEnrolment(KindServer, ""), Config{SyncLevel: agentwire.SyncFull}, &fakeSource{})
	f.waitFor(agentwire.TypeHello, 1)
	<-f.connCh

	viewer := agentwire.Actor{UserID: "user-ops"}
	for _, id := range []string{"s1", "s2", "s3", "s4", "s5"} {
		f.push(agentwire.TypeStreamOpen, "row-"+id, agentwire.StreamOpen{StreamID: id, SessionID: "remote-1", Open: agentwire.Open{Kind: agentwire.StreamPort, Target: "3000"}, Actor: viewer})
	}
	got := f.nextClose()
	require.Equal(t, agentwire.StreamFrame{Action: agentwire.ActionStream, Type: agentwire.StreamFrameClose, StreamID: "s5", Reason: closeTooMany}, got)
}

func TestScreencastKeepsFramesWithinTheCaps(t *testing.T) {
	small := bytes.Repeat([]byte{0xff}, 20<<10)
	large := bytes.Repeat([]byte{0xff}, MaxCDPFrameBytes+1)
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
		{name: "a frame over 48 KB is dropped and lowers the quality", frames: [][]byte{large, small}, gaps: []time.Duration{0, 300 * time.Millisecond}, wantSent: 1, wantQuality: CDPJPEGQuality - 10},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			var sent [][]byte
			now := start
			sc := &screencast{w: io.Discard, emit: func(p []byte) { sent = append(sent, p) }, now: func() time.Time { return now },
				pending: map[int]chan cdpMessage{}, quality: CDPJPEGQuality, width: screencastWidth, closed: make(chan struct{})}
			close(sc.closed)
			for i, frame := range tc.frames {
				now = start.Add(tc.gaps[i])
				params, err := json.Marshal(map[string]any{"data": frame, "sessionId": i + 1})
				require.NoError(t, err)
				sc.frame(cdpMessage{Method: "Page.screencastFrame", Params: params})
			}
			require.Len(t, sent, tc.wantSent)
			require.Equal(t, tc.wantQuality, sc.quality)
		})
	}
}
