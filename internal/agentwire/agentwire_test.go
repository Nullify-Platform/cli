// Wire types shared with the Nullify service. Do not edit; run make fetch-agentwire.

package agentwire

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

func TestGoldenMessagesRoundTrip(t *testing.T) {
	tests := []struct {
		fixture string
		want    Body
	}{
		{fixture: "hello", want: &Hello{}},
		{fixture: "session.open", want: &SessionOpen{}},
		{fixture: "events", want: &Events{}},
		{fixture: "request", want: &Request{}},
		{fixture: "request.cancel", want: &RequestCancel{}},
		{fixture: "request.ack", want: &RequestAck{}},
		{fixture: "request.cancel.ack", want: &RequestCancelAck{}},
		{fixture: "heartbeat", want: &Heartbeat{}},
		{fixture: "command.ack", want: &CommandAck{}},
		{fixture: "session.status", want: &SessionStatus{}},
		{fixture: "hello.ok", want: &HelloOK{}},
		{fixture: "session.opened", want: &SessionOpened{}},
		{fixture: "session.denied", want: &SessionDenied{}},
		{fixture: "ack", want: &Ack{}},
		{fixture: "command", want: &Command{}},
		{fixture: "answer", want: &Answer{}},
		{fixture: "session.start", want: &SessionStart{}},
		{fixture: "stream.open", want: &StreamOpen{}},
		{fixture: "stream.join", want: &StreamJoin{}},
		{fixture: "stream.joined", want: &StreamJoined{}},
		{fixture: "presence", want: &Presence{}},
		{fixture: "error", want: &Error{}},
	}

	covered := make([]string, 0, len(tests))
	for _, tt := range tests {
		covered = append(covered, tt.fixture)
		t.Run(tt.fixture, func(t *testing.T) {
			raw, err := os.ReadFile(filepath.Join("testdata", tt.fixture+".json"))
			require.NoError(t, err)

			env, body, err := DecodeEnvelope(raw)
			require.ErrorIs(t, err, nil)
			require.IsType(t, tt.want, body)
			require.Equal(t, tt.fixture, env.Type)

			again, err := NewEnvelope(env.ID, env.SessionID, body)
			require.ErrorIs(t, err, nil)
			encoded, err := again.Encode()
			require.ErrorIs(t, err, nil)
			require.JSONEq(t, string(raw), string(encoded))
		})
	}
	require.ElementsMatch(t, MessageTypes(), covered)
}

// The error codes of refusals that clients tell apart have their own golden
// frames.
func TestGoldenErrorCodesRoundTrip(t *testing.T) {
	tests := []struct {
		fixture  string
		wantCode string
	}{
		{fixture: "error.too_many_viewers", wantCode: ErrorCodeTooManyViewers},
	}
	for _, tt := range tests {
		t.Run(tt.fixture, func(t *testing.T) {
			raw, err := os.ReadFile(filepath.Join("testdata", tt.fixture+".json"))
			require.NoError(t, err)

			env, body, err := DecodeEnvelope(raw)
			require.ErrorIs(t, err, nil)
			require.Equal(t, tt.wantCode, body.(*Error).Code)

			again, err := NewEnvelope(env.ID, env.SessionID, body)
			require.ErrorIs(t, err, nil)
			encoded, err := again.Encode()
			require.ErrorIs(t, err, nil)
			require.JSONEq(t, string(raw), string(encoded))
		})
	}
}

func TestGoldenStreamFramesRoundTrip(t *testing.T) {
	tests := []string{"stream.data", "stream.resize", "stream.input", "stream.request", "stream.reply"}

	for _, fixture := range tests {
		t.Run(fixture, func(t *testing.T) {
			raw, err := os.ReadFile(filepath.Join("testdata", fixture+".json"))
			require.NoError(t, err)

			frame, err := DecodeStreamFrame(raw)
			require.ErrorIs(t, err, nil)
			encoded, err := json.Marshal(frame)
			require.NoError(t, err)
			require.JSONEq(t, string(raw), string(encoded))
		})
	}
}

func TestDecodeEnvelopeRefusesBrokenMessages(t *testing.T) {
	const id = "01JFQ3Z8K4M2N6P7R9S0T1V2W3"
	tests := []struct {
		name    string
		raw     string
		wantErr error
	}{
		{name: "wrong action", raw: `{"action":"subscribe","v":1,"type":"heartbeat","id":"` + id + `","body":{"sessions":[]}}`, wantErr: ErrInvalidMessage},
		{name: "wrong version", raw: `{"action":"agent","v":2,"type":"heartbeat","id":"` + id + `","body":{"sessions":[]}}`, wantErr: ErrUnsupportedVersion},
		{name: "unknown type", raw: `{"action":"agent","v":1,"type":"telemetry","id":"` + id + `","body":{}}`, wantErr: ErrUnknownType},
		{name: "id is not a ULID", raw: `{"action":"agent","v":1,"type":"heartbeat","id":"msg-1","body":{"sessions":[]}}`, wantErr: ErrInvalidMessage},
		{name: "events without a session", raw: `{"action":"agent","v":1,"type":"events","id":"` + id + `","body":{"epoch":"e","fromSeq":1,"items":[{"seq":1,"ts":"2026-12-20T03:10:00Z","type":"status","payload":{}}]}}`, wantErr: ErrInvalidMessage},
		{name: "events with a gap", raw: `{"action":"agent","v":1,"type":"events","id":"` + id + `","sessionId":"s","body":{"epoch":"e","fromSeq":1,"items":[{"seq":2,"ts":"2026-12-20T03:10:00Z","type":"status","payload":{}}]}}`, wantErr: ErrInvalidMessage},
		{name: "an event type of a newer host", raw: `{"action":"agent","v":1,"type":"events","id":"` + id + `","sessionId":"s","body":{"epoch":"e","fromSeq":1,"items":[{"seq":1,"ts":"2026-12-20T03:10:00Z","type":"log.line","payload":{}}]}}`, wantErr: nil},
		{name: "an event type with other characters", raw: `{"action":"agent","v":1,"type":"events","id":"` + id + `","sessionId":"s","body":{"epoch":"e","fromSeq":1,"items":[{"seq":1,"ts":"2026-12-20T03:10:00Z","type":"Log line","payload":{}}]}}`, wantErr: ErrInvalidMessage},
		{name: "an event type that is too long", raw: `{"action":"agent","v":1,"type":"events","id":"` + id + `","sessionId":"s","body":{"epoch":"e","fromSeq":1,"items":[{"seq":1,"ts":"2026-12-20T03:10:00Z","type":"` + strings.Repeat("a", 65) + `","payload":{}}]}}`, wantErr: ErrInvalidMessage},
		{name: "option without a kind, from an older host", raw: `{"action":"agent","v":1,"type":"request","id":"` + id + `","sessionId":"s","body":{"requestId":"r","kind":"question","title":"t","question":"q","answerType":"single_choice","options":[{"id":"a","label":"A"},{"id":"b","label":"B"}]}}`, wantErr: nil},
		{name: "the longest request id", raw: `{"action":"agent","v":1,"type":"request","id":"` + id + `","sessionId":"s","body":{"requestId":"` + strings.Repeat("r", maxRequestIDBytes) + `","kind":"question","title":"t","question":"q","answerType":"free_text"}}`, wantErr: nil},
		{name: "a request id that is too long", raw: `{"action":"agent","v":1,"type":"request","id":"` + id + `","sessionId":"s","body":{"requestId":"` + strings.Repeat("r", maxRequestIDBytes+1) + `","kind":"question","title":"t","question":"q","answerType":"free_text"}}`, wantErr: ErrInvalidMessage},
		{name: "option of an unknown kind", raw: `{"action":"agent","v":1,"type":"request","id":"` + id + `","sessionId":"s","body":{"requestId":"r","kind":"question","title":"t","question":"q","answerType":"single_choice","options":[{"id":"a","label":"A","kind":"defer"},{"id":"b","label":"B"}]}}`, wantErr: ErrUnsupported},
		{name: "option that is a choice", raw: `{"action":"agent","v":1,"type":"request","id":"` + id + `","sessionId":"s","body":{"requestId":"r","kind":"question","title":"t","question":"q","answerType":"single_choice","options":[{"id":"a","label":"A","kind":"choice"},{"id":"b","label":"B"}]}}`, wantErr: nil},
		{name: "a command of a newer Nullify", raw: `{"action":"agent","v":1,"type":"command","id":"` + id + `","body":{"sessionId":"s","controlId":"c","kind":"rewind","actor":{"userId":"u"},"issuedAt":"2026-12-20T03:10:00Z"}}`, wantErr: ErrUnsupported},
		{name: "empty events batch", raw: `{"action":"agent","v":1,"type":"events","id":"` + id + `","sessionId":"s","body":{"epoch":"e","fromSeq":1,"items":[]}}`, wantErr: ErrInvalidMessage},
		{name: "hello with another protocol", raw: `{"action":"agent","v":1,"type":"hello","id":"` + id + `","body":{"protocol":"acp/1","host":{"hostname":"h","platform":"p","cliVersion":"1"},"sessions":[]}}`, wantErr: ErrUnsupportedVersion},
		{name: "choice request without options", raw: `{"action":"agent","v":1,"type":"request","id":"` + id + `","sessionId":"s","body":{"requestId":"r","kind":"question","title":"t","question":"q","answerType":"single_choice"}}`, wantErr: ErrInvalidMessage},
		{name: "request with one option, which nobody could answer", raw: `{"action":"agent","v":1,"type":"request","id":"` + id + `","sessionId":"s","body":{"requestId":"r","kind":"permission","title":"t","question":"q","answerType":"approve_deny","options":[{"id":"a","label":"A"}]}}`, wantErr: ErrInvalidMessage},
		{name: "cancel command with a model", raw: `{"action":"agent","v":1,"type":"command","id":"` + id + `","body":{"sessionId":"s","controlId":"c","kind":"cancel","model":"m","actor":{"userId":"u"},"issuedAt":"2026-12-20T03:10:00Z"}}`, wantErr: ErrInvalidMessage},
		{name: "request owned by a user and a team", raw: `{"action":"agent","v":1,"type":"request","id":"` + id + `","sessionId":"s","body":{"requestId":"r","kind":"question","title":"t","question":"q","answerType":"free_text","owner":{"userId":"u","teamId":"t"}}}`, wantErr: ErrInvalidMessage},
		{name: "failed ack without an error", raw: `{"action":"agent","v":1,"type":"command.ack","id":"` + id + `","body":{"controlId":"c","sessionId":"s","ok":false}}`, wantErr: ErrInvalidMessage},
		{name: "message command without text", raw: `{"action":"agent","v":1,"type":"command","id":"` + id + `","body":{"sessionId":"s","controlId":"c","kind":"message","actor":{"userId":"u"},"issuedAt":"2026-12-20T03:10:00Z"}}`, wantErr: ErrInvalidMessage},
		{name: "command without an actor", raw: `{"action":"agent","v":1,"type":"command","id":"` + id + `","body":{"sessionId":"s","controlId":"c","kind":"pause","actor":{"userId":""},"issuedAt":"2026-12-20T03:10:00Z"}}`, wantErr: ErrInvalidMessage},
		{name: "command without issuedAt", raw: `{"action":"agent","v":1,"type":"command","id":"` + id + `","body":{"sessionId":"s","controlId":"c","kind":"pause","actor":{"userId":"u"}}}`, wantErr: ErrInvalidMessage},
		{name: "session start without an actor", raw: `{"action":"agent","v":1,"type":"session.start","id":"` + id + `","body":{"sessionId":"s","backend":"codex","mode":"coding","prompt":"p","tokenSource":"customer","origin":{"kind":"api"}}}`, wantErr: ErrInvalidMessage},
		{name: "stream open without an actor", raw: `{"action":"agent","v":1,"type":"stream.open","id":"` + id + `","body":{"sessionId":"s","streamId":"x","epoch":1,"controlId":"x:1","kind":"pty","interactive":true}}`, wantErr: ErrInvalidMessage},
		{name: "hello.ok without a sync level", raw: `{"action":"agent","v":1,"type":"hello.ok","id":"` + id + `","body":{"hostId":"h","sessions":[],"serverTime":"2026-12-20T03:10:00Z","limits":{}}}`, wantErr: ErrInvalidMessage},
		{name: "local answer cancel without via", raw: `{"action":"agent","v":1,"type":"request.cancel","id":"` + id + `","sessionId":"s","body":{"requestId":"r","reason":"answered_locally"}}`, wantErr: ErrInvalidMessage},
		{name: "cancel with an unknown reason", raw: `{"action":"agent","v":1,"type":"request.cancel","id":"` + id + `","sessionId":"s","body":{"requestId":"r","reason":"bored"}}`, wantErr: ErrInvalidMessage},
		{name: "cancel ack without a request", raw: `{"action":"agent","v":1,"type":"request.cancel.ack","id":"` + id + `","body":{"sessionId":"s"}}`, wantErr: ErrInvalidMessage},
		{name: "valid not needed cancel", raw: `{"action":"agent","v":1,"type":"request.cancel","id":"` + id + `","sessionId":"s","body":{"requestId":"r","reason":"not_needed"}}`, wantErr: nil},
		{name: "answer from an unknown client", raw: `{"action":"agent","v":1,"type":"answer","id":"` + id + `","body":{"sessionId":"s","requestId":"r","actionItemId":"a","answer":{"optionId":"x"},"by":"u","via":"fax"}}`, wantErr: ErrInvalidMessage},
		{name: "interactive port stream", raw: `{"action":"agent","v":1,"type":"stream.open","id":"` + id + `","body":{"sessionId":"s","streamId":"x","epoch":1,"controlId":"x:1","kind":"port","target":"3000","interactive":true,"actor":{"userId":"u"}}}`, wantErr: ErrInvalidMessage},
		{name: "port stream on port 0", raw: `{"action":"agent","v":1,"type":"stream.open","id":"` + id + `","body":{"sessionId":"s","streamId":"x","epoch":1,"controlId":"x:1","kind":"port","target":"0","interactive":false,"actor":{"userId":"u"}}}`, wantErr: ErrInvalidMessage},
		{name: "stream open without an epoch", raw: `{"action":"agent","v":1,"type":"stream.open","id":"` + id + `","body":{"sessionId":"s","streamId":"x","controlId":"x:0","kind":"pty","interactive":true,"actor":{"userId":"u"}}}`, wantErr: ErrInvalidMessage},
		{name: "stream open whose controlId names another epoch", raw: `{"action":"agent","v":1,"type":"stream.open","id":"` + id + `","body":{"sessionId":"s","streamId":"x","epoch":2,"controlId":"x:1","kind":"pty","interactive":true,"actor":{"userId":"u"}}}`, wantErr: ErrInvalidMessage},
		{name: "stream join without a stream", raw: `{"action":"agent","v":1,"type":"stream.join","id":"` + id + `","body":{}}`, wantErr: ErrInvalidMessage},
		{name: "stream joined without an expiry", raw: `{"action":"agent","v":1,"type":"stream.joined","id":"` + id + `","body":{"streamId":"x","epoch":1,"mayInput":false}}`, wantErr: ErrInvalidMessage},
		{name: "session open with an unknown origin", raw: `{"action":"agent","v":1,"type":"session.open","id":"` + id + `","body":{"localId":"l","backend":"codex","mode":"coding","tokenSource":"customer","origin":{"kind":"email"}}}`, wantErr: ErrInvalidMessage},
		{name: "message over the size limit", raw: `{"action":"agent","v":1,"type":"error","id":"` + id + `","body":{"code":"x","message":"` + strings.Repeat("a", MaxMessageBytes) + `"}}`, wantErr: ErrTooLarge},
		{name: "a heartbeat with the session status of a newer host", raw: `{"action":"agent","v":1,"type":"heartbeat","id":"` + id + `","body":{"sessions":[{"sessionId":"s","status":"hibernating"}]}}`, wantErr: nil},
		{name: "a heartbeat with no session status", raw: `{"action":"agent","v":1,"type":"heartbeat","id":"` + id + `","body":{"sessions":[{"sessionId":"s"}]}}`, wantErr: ErrInvalidMessage},
		{name: "valid heartbeat", raw: `{"action":"agent","v":1,"type":"heartbeat","id":"` + id + `","body":{"sessions":[{"sessionId":"s","status":"running"}]}}`, wantErr: nil},
		{name: "valid resize command", raw: `{"action":"agent","v":1,"type":"command","id":"` + id + `","body":{"sessionId":"s","controlId":"c","kind":"resize","sizeTier":"large","actor":{"userId":"u"},"issuedAt":"2026-12-20T03:10:00Z"}}`, wantErr: nil},
		{name: "resize command with invalid size tier", raw: `{"action":"agent","v":1,"type":"command","id":"` + id + `","body":{"sessionId":"s","controlId":"c","kind":"resize","sizeTier":"huge","actor":{"userId":"u"},"issuedAt":"2026-12-20T03:10:00Z"}}`, wantErr: ErrUnsupported},
		{name: "resize command without size tier", raw: `{"action":"agent","v":1,"type":"command","id":"` + id + `","body":{"sessionId":"s","controlId":"c","kind":"resize","actor":{"userId":"u"},"issuedAt":"2026-12-20T03:10:00Z"}}`, wantErr: ErrUnsupported},
		{name: "session start with chrome profile and size tier", raw: `{"action":"agent","v":1,"type":"session.start","id":"` + id + `","body":{"sessionId":"s","backend":"codex","mode":"coding","prompt":"p","tokenSource":"customer","sizeTier":"xlarge","chromeProfile":"staging","origin":{"kind":"api"},"actor":{"userId":"u"}}}`, wantErr: nil},
		{name: "session start with invalid size tier", raw: `{"action":"agent","v":1,"type":"session.start","id":"` + id + `","body":{"sessionId":"s","backend":"codex","mode":"coding","prompt":"p","tokenSource":"customer","sizeTier":"tiny","origin":{"kind":"api"},"actor":{"userId":"u"}}}`, wantErr: ErrUnsupported},
		{name: "presence without session id", raw: `{"action":"agent","v":1,"type":"presence","id":"` + id + `","body":{"panel":"terminal"}}`, wantErr: ErrInvalidMessage},
		{name: "presence with viewer missing userId", raw: `{"action":"agent","v":1,"type":"presence","id":"` + id + `","body":{"sessionId":"s","viewers":[{"updatedAt":"2026-12-20T03:10:00Z"}]}}`, wantErr: ErrInvalidMessage},
		{name: "presence with viewer missing updatedAt", raw: `{"action":"agent","v":1,"type":"presence","id":"` + id + `","body":{"sessionId":"s","viewers":[{"userId":"u1"}]}}`, wantErr: ErrInvalidMessage},
		{name: "valid presence heartbeat", raw: `{"action":"agent","v":1,"type":"presence","id":"` + id + `","body":{"sessionId":"s","panel":"terminal","path":"src/main.go","client":"web","name":"Alex"}}`, wantErr: nil},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, _, err := DecodeEnvelope([]byte(tt.raw))
			require.ErrorIs(t, err, tt.wantErr)
		})
	}
}

func TestDecodeStreamFrameRefusesBrokenFrames(t *testing.T) {
	tests := []struct {
		name    string
		raw     string
		wantErr error
	}{
		{name: "unknown frame type", raw: `{"action":"stream","type":"seek","streamId":"x"}`, wantErr: ErrUnknownType},
		{name: "a join frame, which stream.join replaced", raw: `{"action":"stream","type":"join","streamId":"x"}`, wantErr: ErrUnknownType},
		{name: "data frame without data", raw: `{"action":"stream","type":"data","streamId":"x","seq":1}`, wantErr: ErrInvalidMessage},
		{name: "data frame without a seq", raw: `{"action":"stream","type":"data","streamId":"x","epoch":1,"data":"bHMK"}`, wantErr: ErrInvalidMessage},
		{name: "input frame without a seq", raw: `{"action":"stream","type":"input","streamId":"x","data":"bHMK"}`, wantErr: ErrInvalidMessage},
		{name: "resize frame without a seq", raw: `{"action":"stream","type":"resize","streamId":"x","cols":80,"rows":24}`, wantErr: ErrInvalidMessage},
		{name: "resize without rows", raw: `{"action":"stream","type":"resize","streamId":"x","seq":1,"cols":80}`, wantErr: ErrInvalidMessage},
		{name: "frame without a stream", raw: `{"action":"stream","type":"close"}`, wantErr: ErrInvalidMessage},
		{name: "frame with a negative epoch", raw: `{"action":"stream","type":"close","streamId":"x","epoch":-1}`, wantErr: ErrInvalidMessage},
		{name: "viewer frame with an empty actor", raw: `{"action":"stream","type":"input","streamId":"x","seq":1,"data":"bHMK","actor":{"userId":""}}`, wantErr: ErrInvalidMessage},
		{name: "valid input", raw: `{"action":"stream","type":"input","streamId":"x","seq":1,"data":"bHMK"}`, wantErr: nil},
		{name: "valid close", raw: `{"action":"stream","type":"close","streamId":"x","epoch":1,"seq":4,"reason":"idle"}`, wantErr: nil},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, err := DecodeStreamFrame([]byte(tt.raw))
			require.ErrorIs(t, err, tt.wantErr)
		})
	}
}

func TestIsULID(t *testing.T) {
	tests := []struct {
		id   string
		want bool
	}{
		{id: "01JFQ3Z8K4M2N6P7R9S0T1V2W3", want: true},
		{id: "81JFQ3Z8K4M2N6P7R9S0T1V2W3", want: false},
		{id: "01JFQ3Z8K4M2N6P7R9S0T1V2WI", want: false},
		{id: "01jfq3z8k4m2n6p7r9s0t1v2w3", want: false},
		{id: "01JFQ3Z8K4M2N6P7R9S0T1V2W", want: false},
	}

	for _, tt := range tests {
		t.Run(tt.id, func(t *testing.T) {
			require.Equal(t, tt.want, IsULID(tt.id))
		})
	}
}

func TestGoldenTokenRepliesValidate(t *testing.T) {
	tests := []struct {
		fixture string
		reply   interface{ Validate() error }
	}{
		{fixture: "host-token", reply: &HostToken{}},
		{fixture: "link-token", reply: &LinkToken{}},
	}

	for _, tt := range tests {
		t.Run(tt.fixture, func(t *testing.T) {
			raw, err := os.ReadFile(filepath.Join("testdata", tt.fixture+".json"))
			require.NoError(t, err)

			require.NoError(t, json.Unmarshal(raw, tt.reply))
			require.ErrorIs(t, tt.reply.Validate(), nil)
			encoded, err := json.Marshal(tt.reply)
			require.NoError(t, err)
			require.JSONEq(t, string(raw), string(encoded))
		})
	}
}

func TestTokenRepliesRefuseMissingFields(t *testing.T) {
	expires := time.Date(2027, 1, 19, 3, 10, 0, 0, time.UTC)
	tests := []struct {
		name    string
		reply   interface{ Validate() error }
		wantErr error
	}{
		{name: "host token without an owner", reply: HostToken{HostID: "h", HostToken: "t", ExpiresAt: expires, Kind: HostLaptop}, wantErr: ErrInvalidMessage},
		{name: "host token of a sandbox", reply: HostToken{HostID: "h", HostToken: "t", ExpiresAt: expires, Kind: HostSandbox, OwnerUserID: "u"}, wantErr: ErrInvalidMessage},
		{name: "server host token", reply: HostToken{HostID: "h", HostToken: "t", ExpiresAt: expires, Kind: HostServer, OwnerUserID: "u"}, wantErr: nil},
		{name: "link token without a tenant", reply: LinkToken{Token: "t", ExpiresAt: expires}, wantErr: ErrInvalidMessage},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			require.ErrorIs(t, tt.reply.Validate(), tt.wantErr)
		})
	}
}

func TestCommandExpired(t *testing.T) {
	issued := time.Date(2026, 12, 20, 3, 0, 0, 0, time.UTC)
	tests := []struct {
		name string
		now  time.Time
		want bool
	}{
		{name: "just issued", now: issued, want: false},
		{name: "at the expiry", now: issued.Add(CommandExpiry), want: false},
		{name: "past the expiry", now: issued.Add(CommandExpiry + time.Second), want: true},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			require.Equal(t, tt.want, Command{IssuedAt: issued}.Expired(tt.now))
		})
	}
}

func TestSessionStartAckID(t *testing.T) {
	tests := []struct {
		name  string
		start SessionStart
		want  string
	}{
		{name: "client control id", start: SessionStart{SessionID: "01JFQ3Y0A1B2C3D4E5F6G7H8J9", ControlID: "01JFQ3ZC7D8E9F0G1H2J3K4M5N"}, want: "01JFQ3ZC7D8E9F0G1H2J3K4M5N"},
		{name: "no control id acks with the session id", start: SessionStart{SessionID: "01JFQ3Y0A1B2C3D4E5F6G7H8J9"}, want: "01JFQ3Y0A1B2C3D4E5F6G7H8J9"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			require.Equal(t, tt.want, tt.start.AckID())
		})
	}
}

// hello.ok tells the host the stream caps that Nullify applies, so a host
// can size its frames before Nullify refuses one.
func TestDefaultLinkLimitsCarryTheStreamCaps(t *testing.T) {
	tests := []struct {
		name string
		got  func(LinkLimits) int
		want int
	}{
		{name: "the largest stream message", got: func(l LinkLimits) int { return l.MaxFrameBytes }, want: MaxFrameBytes},
		{name: "the largest stream data", got: func(l LinkLimits) int { return l.MaxStreamDataBytes }, want: MaxStreamDataBytes},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			require.Equal(t, tt.want, tt.got(DefaultLinkLimits(SyncMetadata)))
		})
	}
}

func TestCodesAreTheContractList(t *testing.T) {
	require.Equal(t, []any{
		"user_limit", "team_limit", "tenant_limit", "run_limit", "concurrency_limit", "budget_unavailable",
		"host_offline", "session_ended", "turned_off", "not_offered", "busy", "diff_pending",
		"repository_unavailable", "shared_channel", "forbidden", "not_found", "invalid", "conflict",
		"start_key_reused", "already_resolved", "internal",
	}, Code("").Enum())
}

func TestSandboxSizesAndChromeProfile(t *testing.T) {
	for _, tt := range []struct {
		size string
		want bool
	}{
		{size: SandboxSizeSmall, want: true},
		{size: SandboxSizeMedium, want: true},
		{size: SandboxSizeLarge, want: true},
		{size: SandboxSizeXLarge, want: true},
		{size: "", want: false},
		{size: "mega", want: false},
	} {
		t.Run(tt.size, func(t *testing.T) {
			require.Equal(t, tt.want, IsSandboxSize(tt.size))
		})
	}

	raw := `{"action":"agent","v":1,"type":"session.start","id":"01JFQ3Z8K4M2N6P7R9S0T1V2W3","body":{"sessionId":"s1","backend":"codex","mode":"coding","prompt":"hi","tokenSource":"nullify","sizeTier":"large","chromeProfile":"pentest-staging","origin":{"kind":"api"},"actor":{"userId":"u1"}}}`
	_, body, err := DecodeEnvelope([]byte(raw))
	require.ErrorIs(t, err, nil)
	start, ok := body.(*SessionStart)
	require.True(t, ok)
	require.Equal(t, "pentest-staging", start.ChromeProfile)
	require.Equal(t, SandboxSizeLarge, start.SizeTier)
	require.Equal(t, "presence", StreamPresence)
}
