// Written from the agent platform contract (docs/architecture/agent-platform.md section 4.4 at nullify
// 6f7f2d9aff0). make fetch-agentwire replaces this file with hyperdrive/pkg/lib/agentwire. DO NOT EDIT.

package agentwire

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

func roundTrip[T Validator](t *testing.T, env Envelope) []byte {
	body, err := DecodeBody[T](env)
	require.NoError(t, err)
	out, err := NewEnvelope(env.Type, env.ID, env.SessionID, body)
	require.NoError(t, err)
	raw, err := out.Encode()
	require.NoError(t, err)
	return raw
}

func TestGoldenFixturesRoundTrip(t *testing.T) {
	tests := []struct {
		file   string
		decode func(*testing.T, Envelope) []byte
	}{
		{"hello.json", roundTrip[Hello]},
		{"session.open.json", roundTrip[SessionOpen]},
		{"events.json", roundTrip[Events]},
		{"request.json", roundTrip[Request]},
		{"request.cancel.json", roundTrip[RequestCancel]},
		{"heartbeat.json", roundTrip[Heartbeat]},
		{"command.ack.json", roundTrip[CommandAck]},
		{"session.status.json", roundTrip[SessionStatus]},
		{"hello.ok.json", roundTrip[HelloOK]},
		{"session.opened.json", roundTrip[SessionOpened]},
		{"session.denied.json", roundTrip[SessionDenied]},
		{"ack.json", roundTrip[Ack]},
		{"error.json", roundTrip[Error]},
		{"command.json", roundTrip[Command]},
		{"answer.json", roundTrip[Answer]},
		{"session.start.json", roundTrip[SessionStart]},
		{"stream.open.json", roundTrip[StreamOpen]},
	}
	for _, tt := range tests {
		t.Run(tt.file, func(t *testing.T) {
			want, err := os.ReadFile(filepath.Join("testdata", tt.file))
			require.NoError(t, err)
			var env Envelope
			require.NoError(t, json.Unmarshal(want, &env))
			require.Equal(t, strings.TrimSuffix(tt.file, ".json"), env.Type)

			require.JSONEq(t, string(want), string(tt.decode(t, env)))
		})
	}
}

func TestValidateRefusesBadMessages(t *testing.T) {
	tests := []struct {
		name string
		msg  Validator
	}{
		{"hello wrong protocol", Hello{Protocol: "nullify-daemon/1", Host: HostInfo{Hostname: "h", Platform: "p"}}},
		{"hello session without epoch", Hello{Protocol: Protocol, Host: HostInfo{Hostname: "h", Platform: "p"}, Sessions: []SessionCursor{{SessionID: "s"}}}},
		{"events over item cap", Events{Epoch: "e", FromSeq: 1, Items: make([]EventItem, MaxEventItems+1)}},
		{"events out of order", Events{Epoch: "e", FromSeq: 2, Items: []EventItem{{Seq: 2, Type: ItemStatus, Payload: json.RawMessage(`{}`)}, {Seq: 2, Type: ItemStatus, Payload: json.RawMessage(`{}`)}}}},
		{"events fromSeq mismatch", Events{Epoch: "e", FromSeq: 1, Items: []EventItem{{Seq: 2, Type: ItemStatus, Payload: json.RawMessage(`{}`)}}}},
		{"events unknown item", Events{Epoch: "e", FromSeq: 1, Items: []EventItem{{Seq: 1, Type: "stdout", Payload: json.RawMessage(`{}`)}}}},
		{"request choice without options", Request{RequestID: "r", Kind: RequestQuestion, Title: "t", AnswerType: AnswerSingle}},
		{"request two owners", Request{RequestID: "r", Kind: RequestPermission, Title: "t", AnswerType: AnswerApproveDeny, Owner: &Owner{UserID: "u", TeamID: "t"}}},
		{"cancel local without via", RequestCancel{RequestID: "r", Reason: CancelAnsweredLocally}},
		{"ack ok with error", CommandAck{ControlID: "c", SessionID: "s", OK: true, Error: AckFailed}},
		{"status unknown", SessionStatus{Status: "awaiting_approval"}},
		{"hello.ok bad sync level", HelloOK{HostID: "h", Limits: Limits{SyncLevel: "everything"}}},
		{"command without actor", Command{SessionID: "s", ControlID: "c", Kind: CommandPause}},
		{"command empty message", Command{SessionID: "s", ControlID: "c", Kind: CommandMessage, Actor: Actor{UserID: "u"}}},
		{"answer empty", Answer{SessionID: "s", RequestID: "r", By: "u", Via: "web"}},
		{"start without cwd", SessionStart{SessionID: "s", ControlID: "c", Backend: "codex", Actor: Actor{UserID: "u"}}},
		{"interactive port", StreamOpen{SessionID: "s", StreamID: "x", Kind: OpenPort, Interactive: true, Actor: Actor{UserID: "u"}}},
		{"stream resize without size", StreamFrame{Action: ActionStream, Type: StreamResize, StreamID: "x"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			require.ErrorIs(t, tt.msg.Validate(), ErrInvalid)
		})
	}
}

func TestEncodeRefusesOversizedMessages(t *testing.T) {
	big := strings.Repeat("x", MaxMessageBytes)
	tests := []struct {
		name   string
		encode func() ([]byte, error)
		want   error
	}{
		{"small envelope", func() ([]byte, error) {
			return Envelope{Action: ActionAgent, V: Version, Type: TypeHeartbeat, ID: "1"}.Encode()
		}, nil},
		{"envelope over cap", func() ([]byte, error) {
			return Envelope{Action: ActionAgent, V: Version, Type: TypeHeartbeat, ID: big}.Encode()
		}, ErrTooLarge},
		{"stream frame over cap", func() ([]byte, error) {
			return StreamFrame{Action: ActionStream, Type: StreamData, StreamID: "s", Data: []byte(big)}.Encode()
		}, ErrTooLarge},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, err := tt.encode()
			require.ErrorIs(t, err, tt.want)
		})
	}
}

func TestCursorUsesStringEpochs(t *testing.T) {
	tests := []struct {
		in     string
		want   Cursor
		err    error
		format string
	}{
		{"", Cursor{}, nil, ""},
		{"01JFKX0000000000000000EPCH:42", Cursor{Epoch: "01JFKX0000000000000000EPCH", Seq: 42}, nil, "01JFKX0000000000000000EPCH:42"},
		{"42", Cursor{}, ErrBadCursor, ""},
		{"e:-1", Cursor{}, ErrBadCursor, ""},
	}
	for _, tt := range tests {
		t.Run(tt.in, func(t *testing.T) {
			got, err := ParseCursor(tt.in)
			require.ErrorIs(t, err, tt.err)
			require.Equal(t, tt.want, got)
			require.Equal(t, tt.format, got.String())
		})
	}
}
