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
			name:    "terminal at most 60 frames a second",
			open:    agentwire.StreamOpen{StreamID: "s1", SessionID: "remote-1", Open: agentwire.Open{Kind: agentwire.StreamPTY}, Actor: agentwire.Actor{UserID: "user-ops"}},
			source:  func(local *fakeLocal, _ *fakeSource) *fakeSource { return local.pty },
			wantMin: 30,
			wantMax: agentwire.MaxPTYFramesPerSec,
		},
		{
			name:    "port preview at most 5 frames a second",
			open:    agentwire.StreamOpen{StreamID: "s1", SessionID: "remote-1", Open: agentwire.Open{Kind: agentwire.StreamPort, Target: "3000"}, Actor: agentwire.Actor{UserID: "user-ops"}},
			source:  func(_ *fakeLocal, browser *fakeSource) *fakeSource { return browser },
			wantMin: 3,
			wantMax: agentwire.MaxCDPFramesPerSec,
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			f := newFakeNullify(t)
			f.helloOK = func(agentwire.Hello) agentwire.HelloOK {
				return agentwire.HelloOK{HostID: "host-1", Sessions: []agentwire.AckedSession{}, Limits: agentwire.LinkLimits{SyncLevel: agentwire.SyncFull}}
			}
			local := newFakeLocal([]Session{{LocalID: "work-1", RemoteID: "remote-1", Status: agentwire.StatusRunning}}, nil)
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
			f.helloOK = func(agentwire.Hello) agentwire.HelloOK {
				return agentwire.HelloOK{HostID: "host-1", Sessions: []agentwire.AckedSession{}, Limits: agentwire.LinkLimits{SyncLevel: agentwire.SyncFull}}
			}
			local := newFakeLocal([]Session{{LocalID: "work-1", RemoteID: "remote-1", Status: agentwire.StatusRunning}}, nil)
			startLink(t, f, local, testEnrolment(KindServer, ""), Config{SyncLevel: agentwire.SyncFull})
			f.waitFor(agentwire.TypeHello, 1)
			<-f.connCh
			open := agentwire.StreamOpen{StreamID: "s1", SessionID: "remote-1", Open: agentwire.Open{Kind: agentwire.StreamPTY}, Actor: agentwire.Actor{UserID: "user-ops"}}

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
			f.viewer(agentwire.StreamFrame{Action: agentwire.ActionStream, Type: agentwire.StreamFrameClose, StreamID: "s1", Reason: tc.reason})
			closed := f.nextClose()

			f.push(agentwire.TypeStreamOpen, "row-2", open)
			again := f.nextStream()

			require.Equal(t, []int64{1, 2, 3}, []int64{first[0].Seq, first[1].Seq, first[2].Seq})
			require.Equal(t, agentwire.StreamFrame{Action: agentwire.ActionStream, Type: agentwire.StreamFrameClose, StreamID: "s1", Seq: 3, Reason: agentwire.StreamCloseByViewer}, closed)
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
	f.helloOK = func(agentwire.Hello) agentwire.HelloOK {
		return agentwire.HelloOK{HostID: "host-1", Sessions: []agentwire.AckedSession{}, Limits: agentwire.LinkLimits{SyncLevel: agentwire.SyncFull}}
	}
	local := newFakeLocal([]Session{{LocalID: "work-1", RemoteID: "remote-1", Status: agentwire.StatusRunning}}, nil)
	startLink(t, f, local, testEnrolment(KindServer, ""), Config{SyncLevel: agentwire.SyncFull})
	f.waitFor(agentwire.TypeHello, 1)
	<-f.connCh

	f.push(agentwire.TypeStreamOpen, "row-1", agentwire.StreamOpen{StreamID: "s1", SessionID: "remote-1", Open: agentwire.Open{Kind: agentwire.StreamPTY}, Actor: agentwire.Actor{UserID: "user-ops"}})
	f.nextStream()
	f.refuse(agentwire.ErrorCodeRateLimited)
	time.Sleep(20 * time.Millisecond)
	flood(t, local.pty)

	require.Empty(t, f.dataFrames(150*time.Millisecond))
	require.NotEmpty(t, f.dataFrames(500*time.Millisecond))
}
