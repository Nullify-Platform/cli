package agentlink

import (
	"bufio"
	"cmp"
	"encoding/json"
	"net/http"
	"os"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/nullify-platform/cli/internal/agentwire"
)

const epochA = "01JFK0000000000000000000AA"

func TestLinkResumesFromTheAckedCursor(t *testing.T) {
	tests := []struct {
		name      string
		acked     agentwire.Cursor
		serverAck int64
		wantHello agentwire.HelloSession
		wantFirst int64
		wantCount int
	}{
		{
			name:      "server has nothing past the saved cursor",
			acked:     agentwire.Cursor{Epoch: epochA, Seq: 3},
			serverAck: 3,
			wantHello: agentwire.HelloSession{SessionID: "remote-1", Epoch: epochA, LastSeq: 10},
			wantFirst: 4,
			wantCount: 7,
		},
		{
			name:      "server committed more than the host saved",
			acked:     agentwire.Cursor{Epoch: epochA, Seq: 3},
			serverAck: 8,
			wantHello: agentwire.HelloSession{SessionID: "remote-1", Epoch: epochA, LastSeq: 10},
			wantFirst: 9,
			wantCount: 2,
		},
		{
			name:      "nothing acked yet names the epoch of the first event",
			acked:     agentwire.Cursor{},
			serverAck: 0,
			wantHello: agentwire.HelloSession{SessionID: "remote-1", Epoch: epochA, LastSeq: 10},
			wantFirst: 1,
			wantCount: 10,
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			f := newFakeNullify(t)
			f.helloOK = func(agentwire.Hello) agentwire.HelloOK {
				return agentwire.HelloOK{HostID: "host-1", Sessions: []agentwire.AckedSession{{SessionID: "remote-1", Epoch: epochA, AckedSeq: tc.serverAck}}, Limits: agentwire.LinkLimits{SyncLevel: agentwire.SyncFull}}
			}
			local := newFakeLocal(
				[]Session{{LocalID: "work-1", RemoteID: "remote-1", Status: agentwire.StatusRunning, Acked: tc.acked, LastSeq: 10}},
				map[string][]Item{"work-1": items(epochA, 1, 10)},
			)
			startLink(t, f, local, testEnrolment(KindServer, ""), Config{})

			hello, err := decodeBody[agentwire.Hello](f.waitFor(agentwire.TypeHello, 1)[0])
			require.NoError(t, err)
			require.Equal(t, []agentwire.HelloSession{tc.wantHello}, hello.Sessions)

			ev, err := decodeBody[agentwire.Events](f.waitFor(agentwire.TypeEvents, 1)[0])
			require.NoError(t, err)
			require.Equal(t, epochA, ev.Epoch)
			require.Equal(t, tc.wantFirst, ev.Items[0].Seq)
			require.Len(t, ev.Items, tc.wantCount)
		})
	}
}

func TestLinkWaitsForOneBatchPerSession(t *testing.T) {
	f := newFakeNullify(t)
	f.autoAck = false
	local := newFakeLocal(
		[]Session{{LocalID: "work-1", RemoteID: "remote-1", Status: agentwire.StatusRunning, LastSeq: 400}},
		map[string][]Item{"work-1": items(epochA, 1, 400)},
	)
	startLink(t, f, local, testEnrolment(KindServer, ""), Config{})

	sent := countItems(f.waitFor(agentwire.TypeEvents, 1))
	require.Equal(t, agentwire.MaxBatchItems, sent)
	require.Empty(t, f.quiet(agentwire.TypeEvents, 100*time.Millisecond))
	f.ack("remote-1", epochA, int64(sent))
	second, err := decodeBody[agentwire.Events](f.waitFor(agentwire.TypeEvents, 1)[0])
	require.NoError(t, err)
	require.Equal(t, int64(sent+1), second.FromSeq)
	require.Empty(t, f.quiet(agentwire.TypeEvents, 100*time.Millisecond))
	local.mu.Lock()
	defer local.mu.Unlock()
	require.Equal(t, agentwire.Cursor{Epoch: epochA, Seq: int64(sent)}, local.acked["work-1"])
}

func countItems(envs []agentwire.Envelope) int {
	n := 0
	for _, env := range envs {
		ev, _ := decodeBody[agentwire.Events](env)
		n += len(ev.Items)
	}
	return n
}

func TestLinkAuthorizesRemoteCommands(t *testing.T) {
	recent := time.Now().UTC()
	tests := []struct {
		skipPermissions bool
		name            string
		kind            string
		owner           string
		cmd             agentwire.Command
		wantAck         agentwire.CommandAck
		executed        []string
	}{
		{
			name:     "laptop owner sends a message",
			kind:     KindLaptop,
			owner:    "user-owner",
			cmd:      agentwire.Command{SessionID: "remote-1", ControlID: "c1", Kind: agentwire.CommandMessage, Text: "hi", Actor: agentwire.Actor{UserID: "user-owner"}, IssuedAt: recent},
			wantAck:  agentwire.CommandAck{ControlID: "c1", SessionID: "remote-1", OK: true},
			executed: []string{"c1"},
		},
		{
			name:     "laptop allows a shared member to send a message",
			kind:     KindLaptop,
			owner:    "user-owner",
			cmd:      agentwire.Command{SessionID: "remote-1", ControlID: "c2", Kind: agentwire.CommandMessage, Text: "hi", Actor: agentwire.Actor{UserID: "user-admin"}, IssuedAt: recent},
			wantAck:  agentwire.CommandAck{ControlID: "c2", SessionID: "remote-1", OK: true},
			executed: []string{"c2"},
		},
		{
			name: "laptop refuses shared messages when permissions are skipped",
			kind: KindLaptop, owner: "user-owner", skipPermissions: true,
			cmd:      agentwire.Command{SessionID: "remote-1", ControlID: "blocked", Kind: agentwire.CommandMessage, Text: "hi", Actor: agentwire.Actor{UserID: "user-admin"}, IssuedAt: recent},
			wantAck:  agentwire.CommandAck{ControlID: "blocked", SessionID: "remote-1", Error: AckUnauthorized},
			executed: []string{},
		},
		{
			name:     "laptop refuses a pause from another user",
			kind:     KindLaptop,
			owner:    "user-owner",
			cmd:      agentwire.Command{SessionID: "remote-1", ControlID: "c2p", Kind: agentwire.CommandPause, Actor: agentwire.Actor{UserID: "user-admin"}, IssuedAt: recent},
			wantAck:  agentwire.CommandAck{ControlID: "c2p", SessionID: "remote-1", Error: AckUnauthorized},
			executed: []string{},
		},
		{
			name:     "laptop lets another user cancel",
			kind:     KindLaptop,
			owner:    "user-owner",
			cmd:      agentwire.Command{SessionID: "remote-1", ControlID: "c3", Kind: agentwire.CommandCancel, Actor: agentwire.Actor{UserID: "user-admin"}, IssuedAt: recent},
			wantAck:  agentwire.CommandAck{ControlID: "c3", SessionID: "remote-1", OK: true},
			executed: []string{"c3"},
		},
		{
			name:     "laptop with no recorded owner refuses a takeover",
			kind:     KindLaptop,
			owner:    "",
			cmd:      agentwire.Command{SessionID: "remote-1", ControlID: "c4", Kind: agentwire.CommandTakeover, Actor: agentwire.Actor{UserID: "user-owner"}, IssuedAt: recent},
			wantAck:  agentwire.CommandAck{ControlID: "c4", SessionID: "remote-1", Error: AckUnauthorized},
			executed: []string{},
		},
		{
			name:     "server host takes a pause from an operator",
			kind:     KindServer,
			owner:    "",
			cmd:      agentwire.Command{SessionID: "remote-1", ControlID: "c5", Kind: agentwire.CommandPause, Actor: agentwire.Actor{UserID: "user-ops"}, IssuedAt: recent},
			wantAck:  agentwire.CommandAck{ControlID: "c5", SessionID: "remote-1", OK: true},
			executed: []string{"c5"},
		},
		{
			name:     "command older than ten minutes expires",
			kind:     KindServer,
			owner:    "",
			cmd:      agentwire.Command{SessionID: "remote-1", ControlID: "c7", Kind: agentwire.CommandPause, Actor: agentwire.Actor{UserID: "user-ops"}, IssuedAt: recent.Add(-11 * time.Minute)},
			wantAck:  agentwire.CommandAck{ControlID: "c7", SessionID: "remote-1", Error: AckExpired},
			executed: []string{},
		},
		{
			name:     "command stamped too far in the future",
			kind:     KindServer,
			owner:    "",
			cmd:      agentwire.Command{SessionID: "remote-1", ControlID: "c9", Kind: agentwire.CommandPause, Actor: agentwire.Actor{UserID: "user-ops"}, IssuedAt: recent.Add(6 * time.Minute)},
			wantAck:  agentwire.CommandAck{ControlID: "c9", SessionID: "remote-1", Error: agentwire.ErrorCodeInvalid},
			executed: []string{},
		},
		{
			name:     "command from a clock some minutes ahead",
			kind:     KindServer,
			owner:    "",
			cmd:      agentwire.Command{SessionID: "remote-1", ControlID: "c10", Kind: agentwire.CommandPause, Actor: agentwire.Actor{UserID: "user-ops"}, IssuedAt: recent.Add(4 * time.Minute)},
			wantAck:  agentwire.CommandAck{ControlID: "c10", SessionID: "remote-1", OK: true},
			executed: []string{"c10"},
		},
		{
			name:     "command for an unknown session",
			kind:     KindServer,
			owner:    "",
			cmd:      agentwire.Command{SessionID: "remote-9", ControlID: "c8", Kind: agentwire.CommandPause, Actor: agentwire.Actor{UserID: "user-ops"}, IssuedAt: recent},
			wantAck:  agentwire.CommandAck{ControlID: "c8", SessionID: "remote-9", Error: AckNotFound},
			executed: []string{},
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			f := newFakeNullify(t)
			local := newFakeLocal([]Session{{LocalID: "work-1", RemoteID: "remote-1", Status: agentwire.StatusRunning, SkipPermissions: tc.skipPermissions}}, nil)
			startLink(t, f, local, testEnrolment(tc.kind, tc.owner), Config{})
			f.waitFor(agentwire.TypeHello, 1)
			<-f.connCh

			f.push(agentwire.TypeCommand, "row-1", tc.cmd)
			f.push(agentwire.TypeCommand, "row-2", tc.cmd)

			acks := f.waitFor(agentwire.TypeCommandAck, 2)
			for _, env := range acks {
				got, err := decodeBody[agentwire.CommandAck](env)
				require.NoError(t, err)
				require.Equal(t, tc.wantAck, got)
			}
			require.Equal(t, tc.executed, local.executed())
		})
	}
}

func TestLinkStopsOrWaitsWhenNullifyRefusesIt(t *testing.T) {
	tests := []struct {
		name        string
		linkStatus  int
		silentHello bool
		refusal     string
		wantErr     error
		wantPhase   string
	}{
		{name: "revoked host token", linkStatus: http.StatusUnauthorized, wantErr: ErrRevoked, wantPhase: PhaseRevoked},
		{name: "disabled host", linkStatus: http.StatusGone, wantErr: ErrRevoked, wantPhase: PhaseRevoked},
		{name: "old server without the routes", linkStatus: http.StatusNotFound, wantErr: nil, wantPhase: PhaseUnsupported},
		{name: "old server that never answers hello", linkStatus: http.StatusOK, silentHello: true, wantErr: nil, wantPhase: PhaseUnsupported},
		{name: "server of another protocol version", linkStatus: http.StatusOK, refusal: agentwire.ErrorCodeUnsupportedVersion, wantErr: nil, wantPhase: PhaseUnsupported},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			f := newFakeNullify(t)
			f.linkStatus = tc.linkStatus
			f.silentHello = tc.silentHello
			f.refusal = tc.refusal
			local := newFakeLocal([]Session{{LocalID: "work-1", RemoteID: "remote-1", Status: agentwire.StatusRunning, LastSeq: 2}}, map[string][]Item{"work-1": items(epochA, 1, 2)})
			link, done := startLink(t, f, local, testEnrolment(KindServer, ""), Config{})

			require.Eventually(t, func() bool { return link.State().Phase == tc.wantPhase }, 5*time.Second, 10*time.Millisecond)
			var err error
			select {
			case err = <-done:
				done <- err
			case <-time.After(100 * time.Millisecond):
			}
			require.ErrorIs(t, err, tc.wantErr)
			require.Empty(t, f.quiet(agentwire.TypeEvents, 100*time.Millisecond))
		})
	}
}

// transcriptTexts returns the text that claude-code wrote in a recorded
// session.
func transcriptTexts(t *testing.T) []string {
	file, err := os.Open("../daemon/testdata/claude/transcript-2.1.330.jsonl")
	require.NoError(t, err)
	defer func() { _ = file.Close() }()
	var texts []string
	sc := bufio.NewScanner(file)
	sc.Buffer(make([]byte, 1<<20), 1<<20)
	for sc.Scan() {
		var line struct {
			Type    string `json:"type"`
			Message struct {
				Content json.RawMessage `json:"content"`
			} `json:"message"`
		}
		require.NoError(t, json.Unmarshal(sc.Bytes(), &line))
		var blocks []struct {
			Type string `json:"type"`
			Text string `json:"text"`
		}
		_ = json.Unmarshal(line.Message.Content, &blocks)
		for _, b := range blocks {
			if line.Type == "assistant" && b.Type == "text" && len(b.Text) > 12 {
				texts = append(texts, b.Text)
			}
		}
	}
	require.NoError(t, sc.Err())
	require.NotEmpty(t, texts)
	return texts
}

func TestLinkKeepsTranscriptTextOnTheHostInMetadataSync(t *testing.T) {
	texts := transcriptTexts(t)
	tests := []struct {
		name      string
		customer  string
		local     string
		wantLevel string
		wantText  bool
	}{
		{name: "customer chose metadata", customer: agentwire.SyncMetadata, local: agentwire.SyncFull, wantLevel: agentwire.SyncMetadata, wantText: false},
		{name: "customer chose full and the owner chose metadata", customer: agentwire.SyncFull, local: agentwire.SyncMetadata, wantLevel: agentwire.SyncMetadata, wantText: false},
		{name: "customer and owner chose full", customer: agentwire.SyncFull, local: "", wantLevel: agentwire.SyncFull, wantText: true},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			var its []Item
			for i, text := range texts {
				its = append(its, Item{Epoch: epochA, EventItem: agentwire.EventItem{Seq: int64(i + 1), TS: time.Unix(int64(i), 0).UTC(), Type: agentwire.EventSessionUpdate, Payload: update(agentwire.UpdateAgentMessage, text)}})
			}
			req := agentwire.Request{RequestID: "r1", Kind: agentwire.RequestPermission, Title: "Bash", Question: texts[0], AnswerType: agentwire.AnswerSingleChoice,
				Options: []agentwire.RequestOption{PermissionOption(OptionAllowOnce, "Allow"), PermissionOption(OptionRejectOnce, "Deny")}}
			local := newFakeLocal(
				[]Session{
					{LocalID: "work-1", RemoteID: "remote-1", Status: agentwire.StatusRunning, LastSeq: int64(len(its)), Requests: []agentwire.Request{req}},
					{LocalID: "work-2", Status: agentwire.StatusRunning, Open: agentwire.SessionOpen{LocalID: "work-2", Backend: "claude-code", Mode: "coding", Cwd: "/work", Title: texts[1], TokenSource: agentwire.TokenSourceCustomer, Origin: agentwire.Origin{Kind: "cli", ID: "work-2"}}},
				},
				map[string][]Item{"work-1": its},
			)
			f := newFakeNullify(t)
			f.helloOK = func(h agentwire.Hello) agentwire.HelloOK {
				return agentwire.HelloOK{HostID: "host-1", Sessions: acceptAll(h), Limits: agentwire.LinkLimits{SyncLevel: tc.customer}}
			}
			link, _ := startLink(t, f, local, testEnrolment(KindServer, ""), Config{SyncLevel: tc.local})

			f.waitFor(agentwire.TypeEvents, 1)
			f.waitFor(agentwire.TypeSessionOpen, 1)
			f.quiet(agentwire.TypeEvents, 200*time.Millisecond)
			require.Equal(t, tc.wantLevel, link.State().SyncLevel)
			frames := f.allFrames()
			for _, text := range texts {
				raw, err := json.Marshal(text)
				require.NoError(t, err)
				require.Equal(t, tc.wantText, strings.Contains(frames, strings.Trim(string(raw), `"`)), text)
			}
		})
	}
}

func TestLinkKeepsARequestCancelUntilNullifyAcksIt(t *testing.T) {
	allow := AnswerValue{OptionID: OptionAllowOnce}
	tests := []struct {
		name       string
		cancelAck  bool
		wantSent   int
		wantClosed []string
	}{
		{name: "nullify acks the cancel", cancelAck: true, wantSent: 1, wantClosed: []string{"r1"}},
		{name: "no ack keeps the cancel and sends it once per connection", cancelAck: false, wantSent: 1, wantClosed: nil},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			f := newFakeNullify(t)
			f.cancelAck = tc.cancelAck
			cancel := agentwire.RequestCancel{RequestID: "r1", Reason: agentwire.CancelAnsweredLocally, Via: agentwire.ViaHost, Answer: allow.RawAnswer()}
			local := newFakeLocal([]Session{{LocalID: "work-1", RemoteID: "remote-1", Status: agentwire.StatusRunning, Cancels: []agentwire.RequestCancel{cancel}}}, nil)
			link, _ := startLink(t, f, local, testEnrolment(KindServer, ""), Config{})

			got := f.waitFor(agentwire.TypeRequestCancel, 1)
			link.Wake()
			got = append(got, f.quiet(agentwire.TypeRequestCancel, 2500*time.Millisecond)...)
			require.Len(t, got, tc.wantSent)
			local.mu.Lock()
			defer local.mu.Unlock()
			require.Equal(t, tc.wantClosed, local.cancelsSent)
		})
	}
}

func TestLinkSendsARequestAgainOnReconnectUntilNullifyAcksIt(t *testing.T) {
	tests := []struct {
		name       string
		requestAck bool
		wantSent   int
		wantAcked  []string
	}{
		{name: "nullify acks the request", requestAck: true, wantSent: 1, wantAcked: []string{"perm-9"}},
		{name: "no ack sends it again on the next connection", requestAck: false, wantSent: 2, wantAcked: nil},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			f := newFakeNullify(t)
			f.requestAck = tc.requestAck
			req := agentwire.Request{RequestID: "perm-9", Kind: agentwire.RequestPermission, Title: "Run tests", Question: "May I run make test?", AnswerType: agentwire.AnswerApproveDeny,
				Options: []agentwire.RequestOption{PermissionOption(OptionAllowOnce, "Allow"), PermissionOption(OptionRejectOnce, "Deny")}}
			local := newFakeLocal([]Session{{LocalID: "work-1", RemoteID: "remote-1", Status: agentwire.StatusRunning, Requests: []agentwire.Request{req}}}, nil)
			startLink(t, f, local, testEnrolment(KindServer, ""), Config{})

			got := f.waitFor(agentwire.TypeRequest, 1)
			f.quiet(agentwire.TypeRequest, 200*time.Millisecond)
			f.drop()
			f.waitFor(agentwire.TypeHello, 1)
			got = append(got, f.quiet(agentwire.TypeRequest, time.Second)...)

			require.Len(t, got, tc.wantSent)
			local.mu.Lock()
			defer local.mu.Unlock()
			require.Equal(t, tc.wantAcked, local.requestsAcked)
		})
	}
}

func TestLinkStopsWhenNullifyRevokesALinkedHost(t *testing.T) {
	f := newFakeNullify(t)
	f.revoke = true
	local := newFakeLocal([]Session{{LocalID: "work-1", RemoteID: "remote-1", Status: agentwire.StatusRunning}}, nil)
	link, done := startLink(t, f, local, testEnrolment(KindServer, ""), Config{})
	f.waitFor(agentwire.TypeHello, 1)

	require.Eventually(t, func() bool { return link.State().Phase == PhaseRevoked }, 5*time.Second, 10*time.Millisecond)
	err := <-done
	done <- err
	require.ErrorIs(t, err, ErrRevoked)
	require.Len(t, f.quiet(agentwire.TypeHello, 200*time.Millisecond), 0)
}

func TestLinkAcksASessionStartWithItsControlID(t *testing.T) {
	start := agentwire.SessionStart{
		SessionID: "01JGXK6T7Z0000000000000S01", Backend: "claude-code", Mode: agentwire.ModeCoding, Cwd: "/work/app",
		Origin: agentwire.Origin{Kind: "api", ID: "user-ops"}, TokenSource: agentwire.TokenSourceCustomer, Actor: agentwire.Actor{UserID: "user-ops"},
	}
	tests := []struct {
		name       string
		controlID  string
		wantAck    agentwire.CommandAck
		wantStarts int
	}{
		{name: "start with a controlId", controlID: "01JGXK6T7Z00000000000CTL01", wantAck: agentwire.CommandAck{ControlID: "01JGXK6T7Z00000000000CTL01", SessionID: start.SessionID, OK: true}, wantStarts: 1},
		{name: "start without a controlId", controlID: "", wantAck: agentwire.CommandAck{ControlID: start.SessionID, SessionID: start.SessionID, OK: true}, wantStarts: 1},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			f := newFakeNullify(t)
			local := newFakeLocal(nil, nil)
			startLink(t, f, local, testEnrolment(KindServer, ""), Config{})
			f.waitFor(agentwire.TypeHello, 1)
			<-f.connCh

			row := start
			row.ControlID = tc.controlID
			f.push(agentwire.TypeSessionStart, "row-1", row)
			f.push(agentwire.TypeSessionStart, "row-2", row)

			for _, env := range f.waitFor(agentwire.TypeCommandAck, 2) {
				got, err := decodeBody[agentwire.CommandAck](env)
				require.NoError(t, err)
				require.Equal(t, tc.wantAck, got)
			}
			local.mu.Lock()
			defer local.mu.Unlock()
			require.Len(t, local.starts, tc.wantStarts)
		})
	}
}

func TestLinkAcksASessionStartThatIsNotValidWithAnError(t *testing.T) {
	tests := []struct {
		name    string
		row     map[string]any
		wantAck []agentwire.CommandAck
	}{
		{
			name: "unknown origin kind",
			row: map[string]any{"sessionId": "01JGXK6T7Z0000000000000S01", "controlId": "01JGXK6T7Z00000000000CTL01", "backend": "claude-code", "mode": "coding",
				"tokenSource": "customer", "origin": map[string]string{"kind": "web", "id": "user-ops"}, "actor": map[string]string{"userId": "user-ops"}},
			wantAck: []agentwire.CommandAck{{ControlID: "01JGXK6T7Z00000000000CTL01", SessionID: "01JGXK6T7Z0000000000000S01", Error: agentwire.ErrorCodeUnsupported, Reason: `update the nullify CLI on this host: origin.kind "web" is not one of [operator_chat api cli desktop daemon slack teams job parent_session plugin]`}},
		},
		{
			name: "no actor and no controlId",
			row: map[string]any{"sessionId": "01JGXK6T7Z0000000000000S02", "backend": "nullify", "mode": "coding",
				"tokenSource": "nullify", "origin": map[string]string{"kind": "api", "id": "user-ops"}},
			wantAck: []agentwire.CommandAck{{ControlID: "01JGXK6T7Z0000000000000S02", SessionID: "01JGXK6T7Z0000000000000S02", Error: agentwire.ErrorCodeInvalid, Reason: "actor.userId is required"}},
		},
		{
			name:    "no session id cannot be acked",
			row:     map[string]any{"controlId": "01JGXK6T7Z00000000000CTL03", "backend": "nullify", "mode": "coding"},
			wantAck: []agentwire.CommandAck{},
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			f := newFakeNullify(t)
			local := newFakeLocal(nil, nil)
			startLink(t, f, local, testEnrolment(KindServer, ""), Config{})
			f.waitFor(agentwire.TypeHello, 1)
			<-f.connCh

			f.push(agentwire.TypeSessionStart, "row-1", tc.row)

			got := []agentwire.CommandAck{}
			for _, env := range f.quiet(agentwire.TypeCommandAck, 500*time.Millisecond) {
				ack, err := decodeBody[agentwire.CommandAck](env)
				require.NoError(t, err)
				got = append(got, ack)
			}
			require.Equal(t, tc.wantAck, got)
			local.mu.Lock()
			defer local.mu.Unlock()
			require.Empty(t, local.starts)
		})
	}
}

func TestLinkRemembersCommandsForTheirLifetime(t *testing.T) {
	start := time.Date(2026, 12, 21, 0, 0, 0, 0, time.UTC)
	tests := []struct {
		name      string
		done      []string
		others    int
		after     time.Duration
		wantFresh bool
		wantRuns  bool
	}{
		{name: "a copy while the command runs", done: nil, others: 0, after: time.Second, wantFresh: false, wantRuns: true},
		{name: "a copy after the command ran", done: []string{"ctl-1"}, others: 0, after: time.Second, wantFresh: false, wantRuns: false},
		{name: "a copy nine minutes later after many other commands", done: []string{"ctl-1"}, others: 2000, after: 9 * time.Minute, wantFresh: false, wantRuns: false},
		{name: "a copy after the command lifetime", done: []string{"ctl-1"}, others: 0, after: 16 * time.Minute, wantFresh: true, wantRuns: false},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			now := start
			l := New(Options{Creds: Guest{SessionID: "s-1"}, Now: func() time.Time { return now }})
			_, _, fresh := l.claim("ctl-1")
			require.True(t, fresh)
			for _, id := range tc.done {
				l.remember(agentwire.CommandAck{ControlID: id, OK: true})
			}
			for i := range tc.others {
				l.claim("other-" + strconv.Itoa(i))
				l.remember(agentwire.CommandAck{ControlID: "other-" + strconv.Itoa(i), OK: true})
			}

			now = start.Add(tc.after)
			_, running, fresh := l.claim("ctl-1")

			require.Equal(t, tc.wantFresh, fresh)
			require.Equal(t, tc.wantRuns, running)
		})
	}
}

func TestLinkReportsWhatEachSessionOffers(t *testing.T) {
	running := Session{LocalID: "work-1", RemoteID: "remote-1", Status: agentwire.StatusRunning, Pausable: true, Terminal: true, Processes: true, Browser: true}
	noTerminal, noProcesses, noPause, ended := running, running, running, running
	noTerminal.Terminal = false
	noProcesses.Processes = false
	noBrowser := running
	noBrowser.Browser = false
	noPause.Pausable = false
	ended.Status = agentwire.StatusCompleted
	shared := noTerminal
	shared.Workspace = true
	machine := noTerminal
	machine.MachineShell, machine.ShellOwner = true, "user-1"
	live := running
	live.LocalID, live.RemoteID = "work-2", "remote-2"
	tests := []struct {
		name    string
		kind    string
		session Session
		browser CDPLauncher
		sync    string
		want    []string
	}{
		{name: "a sandbox that shares its workspace", kind: KindSandbox, session: shared, sync: agentwire.SyncFull, want: []string{"pause", "takeover", "shell", "fs", "tabs"}},
		{name: "a sandbox that sends metadata only", kind: KindSandbox, session: shared, sync: agentwire.SyncMetadata, want: []string{"pause", "takeover"}},
		{name: "a server offers an owner shell without files", session: machine, sync: agentwire.SyncFull, want: []string{"pause", "takeover", "shell", "tabs"}},
		{name: "a server never shares its workspace", session: shared, sync: agentwire.SyncFull, want: []string{"pause", "takeover"}},
		{name: "a terminal session on a host with a browser", session: running, browser: &fakeSource{}, sync: agentwire.SyncFull, want: []string{"pause", "takeover", "pty", "cdp", "browser", "port", "tabs"}},
		{name: "a session with no terminal", session: noTerminal, browser: &fakeSource{}, sync: agentwire.SyncFull, want: []string{"pause", "takeover", "cdp", "browser", "port", "tabs"}},
		{name: "a host with no Chromium for port previews", session: running, browser: &fakeSource{noBrowser: true}, sync: agentwire.SyncFull, want: []string{"pause", "takeover", "pty", "cdp", "browser", "tabs"}},
		{name: "a managed browser does not require process port discovery", session: noProcesses, browser: &fakeSource{}, sync: agentwire.SyncFull, want: []string{"pause", "takeover", "pty", "cdp", "browser", "tabs"}},
		{name: "a missing session browser does not disable port previews", session: noBrowser, browser: &fakeSource{}, sync: agentwire.SyncFull, want: []string{"pause", "takeover", "pty", "port"}},
		{name: "a missing session browser and no launcher", session: noBrowser, browser: &fakeSource{noBrowser: true}, sync: agentwire.SyncFull, want: []string{"pause", "takeover", "pty"}},
		{name: "a host with no browser streams", session: running, sync: agentwire.SyncFull, want: []string{"pause", "takeover", "pty"}},
		{name: "metadata sync refuses every stream", session: running, browser: &fakeSource{}, sync: agentwire.SyncMetadata, want: []string{"pause", "takeover"}},
		{name: "a session that this platform cannot pause", session: noPause, browser: &fakeSource{}, sync: agentwire.SyncFull, want: []string{"takeover", "pty", "cdp", "browser", "port", "tabs"}},
		{name: "a session that ended", session: ended, browser: &fakeSource{}, sync: agentwire.SyncFull, want: []string{}},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			f := newFakeNullify(t)
			f.helloOK = func(h agentwire.Hello) agentwire.HelloOK {
				return agentwire.HelloOK{HostID: "host-1", Sessions: acceptAll(h), Limits: agentwire.LinkLimits{SyncLevel: tc.sync}}
			}
			startLinkWith(t, f, newFakeLocal([]Session{tc.session, live}, nil), testEnrolment(cmp.Or(tc.kind, KindServer), ""), Config{SyncLevel: agentwire.SyncFull}, tc.browser)

			sent := f.waitFor(agentwire.TypeHeartbeat, 1)

			var got agentwire.Heartbeat
			require.NoError(t, json.Unmarshal(sent[0].Body, &got))
			require.Len(t, got.Sessions, 2)
			require.Equal(t, agentwire.HeartbeatSession{SessionID: "remote-1", Status: tc.session.Status, Capabilities: tc.want, SkipPermissions: &tc.session.SkipPermissions}, got.Sessions[0])
		})
	}
}

func TestLinkReportsASessionAtOnceWhenItChanges(t *testing.T) {
	running := Session{LocalID: "work-1", RemoteID: "remote-1", Status: agentwire.StatusRunning, Terminal: true}
	noTerminal, waiting, other := running, running, running
	other.LocalID, other.RemoteID = "work-2", "remote-2"
	noTerminal.Terminal = false
	waiting.Status = agentwire.StatusPaused
	works, answered := running, running
	works.AwaitsMessage, answered.AwaitsMessage = new(false), new(true)
	tests := []struct {
		name  string
		first []Session
		next  []Session
		want  int
	}{
		{name: "a new session", first: []Session{other}, next: []Session{running, other}, want: 1},
		{name: "a session that lost its terminal", first: []Session{running}, next: []Session{noTerminal}, want: 1},
		{name: "a session that only changed status", first: []Session{running}, next: []Session{waiting}, want: 0},
		{name: "an agent that ended its answer", first: []Session{works}, next: []Session{answered}, want: 1},
		{name: "an agent that got a message", first: []Session{answered}, next: []Session{works}, want: 1},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			f := newFakeNullify(t)
			f.helloOK = func(h agentwire.Hello) agentwire.HelloOK {
				return agentwire.HelloOK{HostID: "host-1", Sessions: acceptAll(h), Limits: agentwire.LinkLimits{SyncLevel: agentwire.SyncFull}}
			}
			local := newFakeLocal(tc.first, nil)
			link, _ := startLink(t, f, local, testEnrolment(KindServer, ""), Config{SyncLevel: agentwire.SyncFull})
			f.waitFor(agentwire.TypeHeartbeat, 1)

			local.mu.Lock()
			local.sessions = tc.next
			local.mu.Unlock()
			link.Wake()

			require.Len(t, f.quiet(agentwire.TypeHeartbeat, 500*time.Millisecond), tc.want)
		})
	}
}

func TestLinkAcksWhatItCannotDecode(t *testing.T) {
	actor := map[string]string{"userId": "user-ops"}
	tests := []struct {
		name    string
		typ     string
		row     map[string]any
		wantAck []agentwire.CommandAck
	}{
		{
			name: "a command of a newer Nullify", typ: agentwire.TypeCommand,
			row:     map[string]any{"sessionId": "remote-1", "controlId": "ctl-1", "kind": "rewind", "actor": actor, "issuedAt": time.Now()},
			wantAck: []agentwire.CommandAck{{ControlID: "ctl-1", SessionID: "remote-1", Error: agentwire.ErrorCodeUnsupported, Reason: `update the nullify CLI on this host: kind "rewind" is not one of [message answer pause resume cancel takeover release resize]`}},
		},
		{
			name: "a command with no actor", typ: agentwire.TypeCommand,
			row:     map[string]any{"sessionId": "remote-1", "controlId": "ctl-1", "kind": "pause", "issuedAt": time.Now()},
			wantAck: []agentwire.CommandAck{{ControlID: "ctl-1", SessionID: "remote-1", Error: agentwire.ErrorCodeInvalid, Reason: "actor.userId is required"}},
		},
		{
			name: "an answer from a client this CLI does not know", typ: agentwire.TypeAnswer,
			row:     map[string]any{"sessionId": "remote-1", "requestId": "r1", "actionItemId": "item-1", "answer": map[string]string{"optionId": "allow_once"}, "by": "user-ops", "via": "watch"},
			wantAck: []agentwire.CommandAck{{ControlID: "item-1", SessionID: "remote-1", Error: agentwire.ErrorCodeUnsupported, Reason: `update the nullify CLI on this host: via "watch" is not one of [web desktop mobile cli slack teams email host]`}},
		},
		{
			name: "a stream of a kind this CLI does not know", typ: agentwire.TypeStreamOpen,
			row:     map[string]any{"sessionId": "remote-1", "streamId": "s1", "epoch": 1, "controlId": "s1:1", "kind": "vnc", "actor": actor},
			wantAck: []agentwire.CommandAck{{ControlID: "s1:1", SessionID: "remote-1", Error: agentwire.ErrorCodeUnsupported, Reason: `update the nullify CLI on this host: kind "vnc" is not one of [pty port cdp shell fs browser tabs]`}},
		},
		{
			name: "a message type this CLI does not know", typ: "session.fork",
			row:     map[string]any{"sessionId": "remote-1", "controlId": "ctl-1"},
			wantAck: []agentwire.CommandAck{{ControlID: "ctl-1", SessionID: "remote-1", Error: agentwire.ErrorCodeUnsupported, Reason: `update the nullify CLI on this host: unknown type: "session.fork"`}},
		},
		{
			name: "a command that names no controlId", typ: agentwire.TypeCommand,
			row:     map[string]any{"sessionId": "remote-1", "kind": "rewind"},
			wantAck: []agentwire.CommandAck{},
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			f := newFakeNullify(t)
			local := newFakeLocal([]Session{{LocalID: "work-1", RemoteID: "remote-1", Status: agentwire.StatusRunning}}, nil)
			startLink(t, f, local, testEnrolment(KindServer, ""), Config{})
			f.waitFor(agentwire.TypeHello, 1)
			<-f.connCh

			f.push(tc.typ, "row-1", tc.row)

			got := []agentwire.CommandAck{}
			for _, env := range f.quiet(agentwire.TypeCommandAck, 500*time.Millisecond) {
				ack, err := decodeBody[agentwire.CommandAck](env)
				require.NoError(t, err)
				got = append(got, ack)
			}
			require.Equal(t, tc.wantAck, got)
			require.Empty(t, local.executed())
		})
	}
}

func TestLinkLeavesARefusedSessionOutOfItsHeartbeats(t *testing.T) {
	tests := []struct {
		name  string
		taken []agentwire.AckedSession
		want  []string
		// wantEvents is how many event batches of remote-1 go out.
		wantEvents int
	}{
		{name: "Nullify takes both", taken: []agentwire.AckedSession{{SessionID: "remote-1", Epoch: epochA, AckedSeq: 1}, {SessionID: "remote-2", Epoch: epochA, AckedSeq: 1}}, want: []string{"remote-1", "remote-2"}, wantEvents: 1},
		{name: "one was deleted in Nullify", taken: []agentwire.AckedSession{{SessionID: "remote-2", Epoch: epochA, AckedSeq: 1}}, want: []string{"remote-2"}},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			f := newFakeNullify(t)
			f.helloOK = func(agentwire.Hello) agentwire.HelloOK {
				return agentwire.HelloOK{HostID: "host-1", Sessions: tc.taken, Limits: agentwire.LinkLimits{SyncLevel: agentwire.SyncFull}}
			}
			acked := agentwire.Cursor{Epoch: epochA, Seq: 1}
			local := newFakeLocal([]Session{
				{LocalID: "work-1", RemoteID: "remote-1", Status: agentwire.StatusRunning, LastSeq: 3, Acked: acked},
				{LocalID: "work-2", RemoteID: "remote-2", Status: agentwire.StatusRunning, LastSeq: 1, Acked: acked},
			}, map[string][]Item{"work-1": items(epochA, 1, 3), "work-2": items(epochA, 1, 1)})
			startLink(t, f, local, testEnrolment(KindServer, ""), Config{SyncLevel: agentwire.SyncFull})

			sent := f.waitFor(agentwire.TypeHeartbeat, 1)

			hb, err := decodeBody[agentwire.Heartbeat](sent[0])
			require.NoError(t, err)
			got := []string{}
			for _, s := range hb.Sessions {
				got = append(got, s.SessionID)
			}
			require.Equal(t, tc.want, got)
			f.quiet(agentwire.TypeEvents, 200*time.Millisecond)
			require.Equal(t, tc.wantEvents, strings.Count(f.allFrames(), `"type":"events"`))
		})
	}
}
