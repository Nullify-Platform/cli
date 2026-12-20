// Written from the agent platform contract (docs/architecture/agent-platform.md section 4.4 at nullify
// 6f7f2d9aff0). make fetch-agentwire replaces this file with hyperdrive/pkg/lib/agentwire. DO NOT EDIT.

// Package agentwire holds the messages of the agent link (protocol
// nullify-agentlink/1) between a host and Nullify, and the ACP session updates
// that the messages carry. It uses only the standard library.
package agentwire

import (
	"encoding/json"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"time"
)

// Protocol identifies the agent link protocol in hello.
const Protocol = "nullify-agentlink/1"

// Version is the envelope version.
const Version = 1

// Envelope actions on the broadcast socket.
const (
	ActionAgent     = "agent"
	ActionStream    = "stream"
	ActionSubscribe = "subscribe"
	ActionPing      = "ping"
)

// Host to server message types.
const (
	TypeHello         = "hello"
	TypeSessionOpen   = "session.open"
	TypeEvents        = "events"
	TypeRequest       = "request"
	TypeRequestCancel = "request.cancel"
	TypeHeartbeat     = "heartbeat"
	TypeCommandAck    = "command.ack"
	TypeSessionStatus = "session.status"
)

// Server to host message types. Replies come back on the calling connection;
// the others are rows on the agent_host#<hostKey> topic.
const (
	TypeHelloOK       = "hello.ok"
	TypeSessionOpened = "session.opened"
	TypeSessionDenied = "session.denied"
	TypeAck           = "ack"
	TypeError         = "error"
	TypeCommand       = "command"
	TypeAnswer        = "answer"
	TypeSessionStart  = "session.start"
	TypeStreamOpen    = "stream.open"
)

// Stream frame types.
const (
	StreamJoin   = "join"
	StreamData   = "data"
	StreamInput  = "input"
	StreamResize = "resize"
	StreamClose  = "close"
)

// Event item types inside an events message.
const (
	ItemSessionUpdate = "session.update"
	ItemStatus        = "status"
	ItemUsage         = "usage"
	ItemError         = "error"
	ItemDiffChanged   = "diff.changed"
)

// Command kinds.
const (
	CommandMessage  = "message"
	CommandAnswer   = "answer"
	CommandPause    = "pause"
	CommandResume   = "resume"
	CommandCancel   = "cancel"
	CommandTakeover = "takeover"
	CommandRelease  = "release"
)

// Session status values.
const (
	StatusQueued       = "queued"
	StatusProvisioning = "provisioning"
	StatusRunning      = "running"
	StatusPaused       = "paused"
	StatusCompleted    = "completed"
	StatusFailed       = "failed"
	StatusStopped      = "stopped"
	StatusKilled       = "killed"
	StatusTimedOut     = "timed_out"
)

// Request kinds.
const (
	RequestPermission = "permission"
	RequestQuestion   = "question"
	RequestPlan       = "plan"
)

// Answer types of a request.
const (
	AnswerApproveDeny = "approve_deny"
	AnswerSingle      = "single_choice"
	AnswerMulti       = "multi_choice"
	AnswerFreeText    = "free_text"
	AnswerYesNo       = "yes_no"
)

// Permission request options.
const (
	OptionAllowOnce    = "allow_once"
	OptionAllowAlways  = "allow_always"
	OptionRejectOnce   = "reject_once"
	OptionRejectAlways = "reject_always"
)

// Open stream kinds.
const (
	OpenPTY  = "pty"
	OpenPort = "port"
	OpenCDP  = "cdp"
)

// Token sources of a session.
const (
	TokenSourceNullify  = "nullify"
	TokenSourceCustomer = "customer"
)

// Request cancel reasons.
const (
	CancelAnsweredLocally = "answered_locally"
	CancelNotNeeded       = "not_needed"
)

// Answer channels. ViaHost marks an answer that the user gave at the host
// terminal.
const (
	ViaHost = "host"
	ViaCLI  = "cli"
)

// Sync levels. In SyncMetadata the host sends no transcript text.
const (
	SyncMetadata = "metadata"
	SyncFull     = "full"
)

// Limits of the agent link.
const (
	MaxMessageBytes      = 96 << 10
	MaxEventItems        = 64
	MaxUpdateBytes       = 32 << 10
	MaxUnackedItems      = 256
	MaxUnackedBytes      = 1 << 20
	MaxStreamsPerSession = 4
	MaxStreamBytesPerSec = 256 << 10
	MaxCDPFrameBytes     = 48 << 10
	MaxCDPFramesPerSec   = 5
	CDPJPEGQuality       = 60
	HeartbeatInterval    = 20 * time.Second
	StreamIdleTimeout    = 2 * time.Minute
	CommandMaxAge        = 10 * time.Minute
)

var (
	// ErrInvalid marks a message that fails validation.
	ErrInvalid = errors.New("invalid agent link message")
	// ErrTooLarge marks a message over MaxMessageBytes.
	ErrTooLarge = errors.New("agent link message too large")
	// ErrBadCursor marks a cursor that is not "<epoch>:<seq>".
	ErrBadCursor = errors.New("invalid agent link cursor")
)

// Envelope is one agent link message. Stream frames use StreamFrame.
type Envelope struct {
	Action    string          `json:"action"`
	V         int             `json:"v"`
	Type      string          `json:"type"`
	ID        string          `json:"id"`
	SessionID string          `json:"sessionId,omitempty"`
	Body      json.RawMessage `json:"body,omitempty"`
}

// NewEnvelope builds an agent envelope for body after it validates body.
func NewEnvelope(typ, id, sessionID string, body Validator) (Envelope, error) {
	if body != nil {
		if err := body.Validate(); err != nil {
			return Envelope{}, fmt.Errorf("%s: %w", typ, err)
		}
	}
	raw, err := json.Marshal(body)
	if err != nil {
		return Envelope{}, fmt.Errorf("encode %s: %w", typ, err)
	}
	return Envelope{Action: ActionAgent, V: Version, Type: typ, ID: id, SessionID: sessionID, Body: raw}, nil
}

// Validate checks the envelope fields.
func (e Envelope) Validate() error {
	switch {
	case e.Action != ActionAgent:
		return fmt.Errorf("%w: action %q", ErrInvalid, e.Action)
	case e.V != Version:
		return fmt.Errorf("%w: version %d", ErrInvalid, e.V)
	case e.Type == "":
		return fmt.Errorf("%w: no type", ErrInvalid)
	}
	return nil
}

// Encode marshals the envelope and refuses one over MaxMessageBytes.
func (e Envelope) Encode() ([]byte, error) {
	if err := e.Validate(); err != nil {
		return nil, err
	}
	raw, err := json.Marshal(e)
	if err != nil {
		return nil, fmt.Errorf("encode envelope: %w", err)
	}
	if len(raw) > MaxMessageBytes {
		return nil, fmt.Errorf("%w: %s is %d bytes", ErrTooLarge, e.Type, len(raw))
	}
	return raw, nil
}

// Validator is a message body that can check itself.
type Validator interface {
	Validate() error
}

// DecodeBody decodes the body of e into a T and validates it.
func DecodeBody[T Validator](e Envelope) (T, error) {
	var out T
	if err := json.Unmarshal(e.Body, &out); err != nil {
		return out, fmt.Errorf("%w: decode %s: %v", ErrInvalid, e.Type, err)
	}
	if err := out.Validate(); err != nil {
		return out, fmt.Errorf("%s: %w", e.Type, err)
	}
	return out, nil
}

// StreamFrame is one frame of an open stream (action "stream").
type StreamFrame struct {
	Action   string `json:"action"`
	Type     string `json:"type"`
	StreamID string `json:"streamId"`
	Seq      int64  `json:"seq,omitempty"`
	Data     []byte `json:"data,omitempty"`
	Cols     int    `json:"cols,omitempty"`
	Rows     int    `json:"rows,omitempty"`
	Reason   string `json:"reason,omitempty"`
	Actor    *Actor `json:"actor,omitempty"`
}

// Validate checks the frame fields and size.
func (f StreamFrame) Validate() error {
	switch {
	case f.Action != ActionStream:
		return fmt.Errorf("%w: action %q", ErrInvalid, f.Action)
	case f.StreamID == "":
		return fmt.Errorf("%w: no streamId", ErrInvalid)
	}
	switch f.Type {
	case StreamJoin, StreamClose:
	case StreamData, StreamInput:
		if len(f.Data) == 0 {
			return fmt.Errorf("%w: %s frame has no data", ErrInvalid, f.Type)
		}
	case StreamResize:
		if f.Cols <= 0 || f.Rows <= 0 {
			return fmt.Errorf("%w: resize needs cols and rows", ErrInvalid)
		}
	default:
		return fmt.Errorf("%w: stream type %q", ErrInvalid, f.Type)
	}
	return nil
}

// Encode marshals the frame and refuses one over MaxMessageBytes.
func (f StreamFrame) Encode() ([]byte, error) {
	if err := f.Validate(); err != nil {
		return nil, err
	}
	raw, err := json.Marshal(f)
	if err != nil {
		return nil, fmt.Errorf("encode stream frame: %w", err)
	}
	if len(raw) > MaxMessageBytes {
		return nil, fmt.Errorf("%w: stream frame is %d bytes", ErrTooLarge, len(raw))
	}
	return raw, nil
}

// Push is one frame that the broadcast pusher sends for a topic row.
type Push struct {
	V      int             `json:"v"`
	Type   string          `json:"type"`
	Topic  string          `json:"topic"`
	ID     string          `json:"id"`
	Cursor string          `json:"cursor,omitempty"`
	Data   json.RawMessage `json:"data"`
}

// Subscribe is the broadcast subscribe action. A host subscribes only to
// agent_host#<hostKey>.
type Subscribe struct {
	Action  string `json:"action"`
	RunKind string `json:"runKind"`
	RunID   string `json:"runId"`
	SinceID string `json:"sinceId,omitempty"`
}

// RunKindAgentHost is the run kind of the host topic.
const RunKindAgentHost = "agent_host"

// HostTopic returns the topic of a host key.
func HostTopic(hostKey string) string {
	return RunKindAgentHost + "#" + hostKey
}

// Cursor is a position in a session's event stream: the daemon epoch (a ULID
// string) and the sequence number in that epoch.
type Cursor struct {
	Epoch string
	Seq   int64
}

// String formats the cursor as "<epoch>:<seq>", or "" for the zero cursor.
func (c Cursor) String() string {
	if c.Epoch == "" && c.Seq == 0 {
		return ""
	}
	return c.Epoch + ":" + strconv.FormatInt(c.Seq, 10)
}

// ParseCursor parses "<epoch>:<seq>". The empty string is the zero cursor.
func ParseCursor(s string) (Cursor, error) {
	if s == "" {
		return Cursor{}, nil
	}
	i := strings.LastIndexByte(s, ':')
	if i <= 0 {
		return Cursor{}, fmt.Errorf("%w: %q", ErrBadCursor, s)
	}
	seq, err := strconv.ParseInt(s[i+1:], 10, 64)
	if err != nil || seq < 0 {
		return Cursor{}, fmt.Errorf("%w: %q", ErrBadCursor, s)
	}
	return Cursor{Epoch: s[:i], Seq: seq}, nil
}
