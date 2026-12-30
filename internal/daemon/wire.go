// Package daemon implements the Nullify remote agent daemon, durable session
// journal, and resumable NDJSON sync protocol (nullify-daemon/1).
package daemon

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/nullify-platform/cli/internal/agentwire"
	"github.com/nullify-platform/cli/internal/providerhome"
)

// ProtocolVersion is the major version of the nullify-daemon wire protocol.
const ProtocolVersion = 1

// ProtocolName identifies the wire protocol in hello handshakes.
const ProtocolName = "nullify-daemon/1"

// MaxLine is the maximum allowed size of one NDJSON wire envelope.
const MaxLine = 1 << 20

// MaxPreamble is the maximum non-JSON preamble skipped before a hello response.
const MaxPreamble = 64 << 10

// Wire envelope types and RPC method names.
const (
	TypeHello      = "hello"
	TypeOK         = "ok"
	TypeError      = "error"
	TypeEvent      = "event"
	TypePing       = "ping"
	TypePong       = "pong"
	TypeReplayDone = "replay.done"

	MethodSessionCreate  = "session.create"
	MethodSessionList    = "session.list"
	MethodSessionGet     = "session.get"
	MethodSessionAttach  = "session.attach"
	MethodSessionDetach  = "session.detach"
	MethodSessionSend    = "session.send"
	MethodSessionSteer   = "session.steer"
	MethodSessionApprove = "session.approve"
	MethodSessionPause   = "session.pause"
	MethodSessionResume  = "session.resume"
	MethodSessionStop    = "session.stop"
	MethodSessionDiff    = "session.diff"
	MethodSessionResize  = "session.resize"
	MethodSessionSignal  = "session.signal"
	MethodAgentStatus    = "agent.status"
	MethodDaemonRestart  = "daemon.restart"

	TypeSessionResize = MethodSessionResize
	TypeSessionSignal = MethodSessionSignal
)

// Session status values tracked by the daemon.
const (
	StatusRunning         = "running"
	StatusWaitingApproval = "waiting_approval"
	StatusPaused          = "paused"
	StatusCompleted       = "completed"
	StatusFailed          = "failed"
	StatusStopped         = "stopped"
)

// Event kind values recorded in the session journal.
const (
	EventKindStdout           = "stdout"
	EventKindStderr           = "stderr"
	EventKindDelta            = "delta"
	EventKindInput            = "input"
	EventKindSteer            = "steer"
	EventKindStatus           = "status"
	EventKindApprovalRequest  = "approval_request"
	EventKindApprovalResponse = "approval_response"
	EventKindExit             = "exit"
)

// AgentNullify is the agent label of the in-process Nullify agent.
const AgentNullify = "nullify"

// WireError carries a structured error code and message inside an envelope.
type WireError struct {
	Code    string `json:"code"`
	Message string `json:"message"`
}

// Error formats the wire error for Go error interfaces.
func (e *WireError) Error() string {
	if e == nil {
		return ""
	}
	if e.Code == "" {
		return e.Message
	}
	return fmt.Sprintf("%s: %s", e.Code, e.Message)
}

// Envelope is a single NDJSON frame in the nullify-daemon/1 protocol.
type Envelope struct {
	V         int             `json:"v"`
	ID        string          `json:"id,omitempty"`
	Type      string          `json:"type"`
	SessionID string          `json:"sessionId,omitempty"`
	Epoch     string          `json:"epoch,omitempty"`
	Seq       uint64          `json:"seq,omitempty"`
	Payload   json.RawMessage `json:"payload,omitempty"`
	Error     *WireError      `json:"error,omitempty"`
}

// Cursor returns the epoch and sequence position carried by the envelope.
func (e Envelope) Cursor() Cursor {
	return Cursor{Epoch: e.Epoch, Seq: e.Seq}
}

// DecodePayload unmarshals the envelope payload into dst.
func (e Envelope) DecodePayload(dst any) error {
	if len(e.Payload) == 0 {
		return nil
	}
	if err := json.Unmarshal(e.Payload, dst); err != nil {
		return fmt.Errorf("decode %s payload: %w", e.Type, err)
	}
	return nil
}

// NewRequest builds a protocol request envelope.
func NewRequest(id, typ, sessionID string, payload any) (Envelope, error) {
	raw, err := marshalPayload(payload)
	if err != nil {
		return Envelope{}, err
	}
	return Envelope{
		V:         ProtocolVersion,
		ID:        id,
		Type:      typ,
		SessionID: sessionID,
		Payload:   raw,
	}, nil
}

// NewOK builds a success response envelope for id.
func NewOK(id string, payload any) (Envelope, error) {
	raw, err := marshalPayload(payload)
	if err != nil {
		return Envelope{}, err
	}
	return Envelope{
		V:       ProtocolVersion,
		ID:      id,
		Type:    TypeOK,
		Payload: raw,
	}, nil
}

// NewError builds an error response envelope for id.
func NewError(id, code, message string) Envelope {
	return Envelope{
		V:    ProtocolVersion,
		ID:   id,
		Type: TypeError,
		Error: &WireError{
			Code:    code,
			Message: message,
		},
	}
}

// NewEventEnvelope builds an event envelope from a recorded journal event.
func NewEventEnvelope(sessionID string, ev JournalEvent) (Envelope, error) {
	raw, err := marshalPayload(ev)
	if err != nil {
		return Envelope{}, err
	}
	return Envelope{
		V:         ProtocolVersion,
		Type:      TypeEvent,
		SessionID: sessionID,
		Epoch:     ev.Epoch,
		Seq:       ev.Seq,
		Payload:   raw,
	}, nil
}

func marshalPayload(v any) (json.RawMessage, error) {
	if v == nil {
		return nil, nil
	}
	if raw, ok := v.(json.RawMessage); ok {
		return raw, nil
	}
	data, err := json.Marshal(v)
	if err != nil {
		return nil, fmt.Errorf("marshal payload: %w", err)
	}
	return data, nil
}

// Cursor identifies the position of an event by daemon epoch and sequence number.
// A zero Cursor represents a position before the first event.
type Cursor struct {
	Epoch string `json:"epoch"`
	Seq   uint64 `json:"seq"`
}

// IsZero reports whether the cursor points before the first event.
func (c Cursor) IsZero() bool {
	return c.Epoch == "" && c.Seq == 0
}

// String formats the cursor as "<epoch>:<seq>", or "" for the zero cursor.
func (c Cursor) String() string {
	if c.IsZero() {
		return ""
	}
	return c.Epoch + ":" + strconv.FormatUint(c.Seq, 10)
}

// MarshalText encodes the cursor using String.
func (c Cursor) MarshalText() ([]byte, error) {
	return []byte(c.String()), nil
}

// UnmarshalText decodes a cursor formatted by String.
func (c *Cursor) UnmarshalText(text []byte) error {
	parsed, err := ParseCursor(string(text))
	if err != nil {
		return err
	}
	*c = parsed
	return nil
}

// ParseCursor parses "<epoch>:<seq>". The empty string decodes to the zero cursor.
func ParseCursor(s string) (Cursor, error) {
	s = strings.TrimSpace(s)
	if s == "" {
		return Cursor{}, nil
	}
	i := strings.LastIndexByte(s, ':')
	if i <= 0 || i == len(s)-1 {
		return Cursor{}, fmt.Errorf("%w: %q", ErrBadCursor, s)
	}
	seq, err := strconv.ParseUint(s[i+1:], 10, 64)
	if err != nil {
		return Cursor{}, fmt.Errorf("%w: %q", ErrBadCursor, s)
	}
	return Cursor{Epoch: s[:i], Seq: seq}, nil
}

// EpochStart records the first sequence number written by a daemon epoch.
type EpochStart struct {
	Epoch    string `json:"epoch"`
	FirstSeq uint64 `json:"firstSeq"`
}

// ResumeAfter computes the sequence number after which a client holding events up
// to cursor must replay, given the ordered list of epoch starts recorded in the
// session journal.
//
// Because sequence numbers are unique only within one daemon run, a crash or
// power loss can cause a subsequent epoch to reuse sequence numbers that were
// streamed to a client before flushing to disk. ResumeAfter rolls back to the
// smallest (FirstSeq - 1) among all epochs that started after cursor.Epoch, or
// to 0 if cursor.Epoch is unknown or a later epoch restarted from 0.
func ResumeAfter(cursor Cursor, epochs []EpochStart) uint64 {
	if cursor.IsZero() {
		return 0
	}

	at := -1
	for i, e := range epochs {
		if e.Epoch == cursor.Epoch {
			at = i
			break
		}
	}
	if at < 0 {
		return 0
	}

	resume := cursor.Seq
	for _, e := range epochs[at+1:] {
		if e.FirstSeq <= resume {
			if e.FirstSeq == 0 {
				return 0
			}
			resume = e.FirstSeq - 1
		}
	}
	return resume
}

// HelloRequest is sent by clients on connect.
type HelloRequest struct {
	Protocol string `json:"protocol"`
	Client   string `json:"client,omitempty"`
}

// HelloResponse is returned by the daemon on connect.
type HelloResponse struct {
	Protocol  string `json:"protocol"`
	DaemonPID int    `json:"daemonPid"`
	Epoch     string `json:"epoch"`
}

// CreateSessionRequest starts a new managed session in the daemon.
type CreateSessionRequest struct {
	shellOwner       string
	subscriptionPool []string
	subscriptionHome providerhome.Home
	// mustAsk says that the owner of this machine requires approvals.
	mustAsk         bool
	SkipPermissions bool              `json:"skipPermissions,omitempty"`
	ID              string            `json:"id,omitempty"`
	Name            string            `json:"name,omitempty"`
	Agent           string            `json:"agent,omitempty"`
	Command         string            `json:"command,omitempty"`
	Args            []string          `json:"args,omitempty"`
	WorkDir         string            `json:"workDir,omitempty"`
	Env             map[string]string `json:"env,omitempty"`
	Prompt          string            `json:"prompt,omitempty"`
	ViaGateway      bool              `json:"viaGateway,omitempty"`
	PTY             bool              `json:"pty,omitempty"`
	Cols            uint16            `json:"cols,omitempty"`
	Rows            uint16            `json:"rows,omitempty"`
	// RemoteID is the Nullify session id of a session that Nullify started.
	RemoteID string `json:"remoteId,omitempty"`
	// LinkInstance is the enrolled instance whose agent link started the
	// session.
	LinkInstance string `json:"linkInstance,omitempty"`
	Title        string `json:"title,omitempty"`
	Mode         string `json:"mode,omitempty"`
	Model        string `json:"model,omitempty"`
	OriginKind   string `json:"originKind,omitempty"`
	OriginID     string `json:"originId,omitempty"`
	// ToolScope is the allowed root that holds WorkDir for a session that
	// Nullify started. Only the agent link sets it, never a local client.
	ToolScope string `json:"-"`
}

// PendingApproval describes an approval gate waiting on a user decision.
type PendingApproval struct {
	ID        string    `json:"id"`
	Summary   string    `json:"summary,omitempty"`
	CreatedAt time.Time `json:"createdAt"`
}

// SessionInfo summarizes a daemon-managed session.
type SessionInfo struct {
	ShellOwner      string `json:"shellOwner,omitempty"`
	SkipPermissions bool   `json:"skipPermissions,omitempty"`
	ID              string `json:"id"`
	Name            string `json:"name"`
	Agent           string `json:"agent"`
	Status          string `json:"status"`
	WorkDir         string `json:"workDir"`
	Epoch           string `json:"epoch"`
	LastSeq         uint64 `json:"lastSeq"`
	PID             int    `json:"pid,omitempty"`
	// PIDStart names the start of the process PID, which tells it from a later
	// process with the same id.
	PIDStart        string           `json:"pidStart,omitempty"`
	ExitCode        *int             `json:"exitCode,omitempty"`
	CreatedAt       time.Time        `json:"createdAt"`
	UpdatedAt       time.Time        `json:"updatedAt"`
	ViaGateway      bool             `json:"viaGateway,omitempty"`
	PendingApproval *PendingApproval `json:"pendingApproval,omitempty"`

	// RemoteID is the Nullify session id after the agent link opened the
	// session, or the id of a session that Nullify started.
	RemoteID    string           `json:"remoteId,omitempty"`
	Title       string           `json:"title,omitempty"`
	Mode        string           `json:"mode,omitempty"`
	Model       string           `json:"model,omitempty"`
	OriginKind  string           `json:"originKind,omitempty"`
	OriginID    string           `json:"originId,omitempty"`
	TokenSource string           `json:"tokenSource,omitempty"`
	Requests    []PendingRequest `json:"requests,omitempty"`
	// AwaitsMessage is true while the agent waits for the next message of a
	// person, and nil when the daemon does not know.
	AwaitsMessage *bool `json:"awaitsMessage,omitempty"`
	// Controller is the user who took over the session; empty when the
	// agent drives it.
	Controller string `json:"controller,omitempty"`
	// LinkAcked is the last ACP event that Nullify committed.
	LinkAcked agentwire.Cursor `json:"linkAcked,omitzero"`
	// LinkTerminalSent records the terminal status delivered to Nullify so a
	// connection drop between the final event batch and session.status still
	// retries on reconnect.
	LinkTerminalSent string `json:"linkTerminalSent,omitempty"`
	// LinkDenied is the reason Nullify refused to record the session.
	LinkDenied string `json:"linkDenied,omitempty"`
	// OutboundCancels are request cancels that the agent link has not sent.
	OutboundCancels []agentwire.RequestCancel `json:"outboundCancels,omitempty"`
	// LinkInstance is the enrolled instance that the session belongs to. Only
	// the agent link of that instance reports it and runs its commands.
	LinkInstance string `json:"linkInstance,omitempty"`
	// Custom is true for a session that runs a command the user named, not
	// an agent backend.
	Custom bool `json:"custom,omitempty"`
}

// ListSessionsResponse wraps the session list payload.
type ListSessionsResponse struct {
	Sessions []SessionInfo `json:"sessions"`
}

// AttachRequest asks to replay events since a cursor and stream live updates.
type AttachRequest struct {
	SinceEpoch string `json:"sinceEpoch,omitempty"`
	SinceSeq   uint64 `json:"sinceSeq,omitempty"`
}

// AttachResponse acknowledges an attach request with the computed rollback point.
type AttachResponse struct {
	Session      SessionInfo `json:"session"`
	ResumeAfter  uint64      `json:"resumeAfter"`
	CurrentEpoch string      `json:"currentEpoch"`
	LastSeq      uint64      `json:"lastSeq"`
}

// SendRequest delivers input or a prompt to a running session.
type SendRequest struct {
	Content string `json:"content"`
}

// SteerRequest delivers a steering instruction to a running session.
type SteerRequest struct {
	Content string `json:"content"`
}

// ApproveRequest resolves a pending approval request.
type ApproveRequest struct {
	ApprovalID string `json:"approvalId"`
	Decision   string `json:"decision"`
	Reason     string `json:"reason,omitempty"`
}

// StopRequest terminates a session.
type StopRequest struct {
	Force bool `json:"force,omitempty"`
}

// ResizeRequest updates the PTY dimensions of a running session.
type ResizeRequest struct {
	Cols uint16 `json:"cols"`
	Rows uint16 `json:"rows"`
}

// SignalRequest delivers a POSIX signal to a running session process group.
type SignalRequest struct {
	Signal string `json:"signal"`
}

// DiffResponse returns the git diff output for a session's working directory.
type DiffResponse struct {
	WorkDir   string `json:"workDir"`
	Diff      string `json:"diff"`
	Truncated bool   `json:"truncated,omitempty"`
}

// JournalEvent is one persisted event in a session's append-only log.
type JournalEvent struct {
	Epoch      string    `json:"epoch"`
	Seq        uint64    `json:"seq"`
	Timestamp  time.Time `json:"timestamp"`
	Kind       string    `json:"kind"`
	Stream     string    `json:"stream,omitempty"`
	Data       string    `json:"data,omitempty"`
	Status     string    `json:"status,omitempty"`
	ApprovalID string    `json:"approvalId,omitempty"`
	Decision   string    `json:"decision,omitempty"`
	Reason     string    `json:"reason,omitempty"`
	ExitCode   *int      `json:"exitCode,omitempty"`
	// Payload is the JSON payload of an ACP journal event.
	Payload json.RawMessage `json:"payload,omitempty"`
}

// Reader reads newline-delimited JSON envelopes with a bounded line size.
type Reader struct {
	r   *bufio.Reader
	max int
}

// NewReader creates an NDJSON reader enforcing max bytes per frame.
func NewReader(r io.Reader, max int) *Reader {
	if max <= 0 {
		max = MaxLine
	}
	return &Reader{
		r:   bufio.NewReaderSize(r, 64<<10),
		max: max,
	}
}

// Next reads and decodes the next envelope.
func (r *Reader) Next() (Envelope, error) {
	line, err := r.readLine()
	if err != nil {
		return Envelope{}, err
	}
	var env Envelope
	if err := json.Unmarshal(line, &env); err != nil {
		return Envelope{}, fmt.Errorf("decode envelope: %w", err)
	}
	return env, nil
}

// SkipPreamble discards non-protocol lines (such as SSH login banners) until a
// line starts with prefix, then decodes that line as an Envelope.
func (r *Reader) SkipPreamble(prefix []byte) (Envelope, error) {
	skipped := 0
	for {
		line, err := r.readLine()
		if err != nil {
			return Envelope{}, err
		}
		if bytes.HasPrefix(line, prefix) {
			var env Envelope
			if err := json.Unmarshal(line, &env); err != nil {
				return Envelope{}, fmt.Errorf("decode handshake: %w", err)
			}
			return env, nil
		}
		skipped += len(line) + 1
		if skipped > MaxPreamble {
			return Envelope{}, ErrNoHandshake
		}
	}
}

func (r *Reader) readLine() ([]byte, error) {
	var buf []byte
	for {
		chunk, err := r.r.ReadSlice('\n')
		if len(buf)+len(chunk) > r.max+1 {
			if err == nil {
				return nil, ErrLineTooLong
			}
			if err == bufio.ErrBufferFull {
				if dErr := r.discardLine(); dErr != nil {
					return nil, dErr
				}
				return nil, ErrLineTooLong
			}
		}
		buf = append(buf, chunk...)
		switch err {
		case nil:
			return bytes.TrimRight(buf, "\r\n"), nil
		case bufio.ErrBufferFull:
			continue
		case io.EOF:
			if len(buf) == 0 {
				return nil, io.EOF
			}
			return nil, io.ErrUnexpectedEOF
		default:
			return nil, err
		}
	}
}

func (r *Reader) discardLine() error {
	for {
		_, err := r.r.ReadSlice('\n')
		if err == nil {
			return nil
		}
		if err != bufio.ErrBufferFull {
			return err
		}
	}
}

// Writer encodes NDJSON envelopes safely across concurrent callers.
type Writer struct {
	mu sync.Mutex
	w  io.Writer
}

// NewWriter creates a thread-safe NDJSON writer.
func NewWriter(w io.Writer) *Writer {
	return &Writer{w: w}
}

// Write encodes env as a single NDJSON line.
func (w *Writer) Write(env Envelope) error {
	return w.WriteContext(context.Background(), env)
}

// WriteContext encodes env if ctx is not canceled before acquiring the write lock.
func (w *Writer) WriteContext(ctx context.Context, env Envelope) error {
	if env.V == 0 {
		env.V = ProtocolVersion
	}
	line, err := json.Marshal(env)
	if err != nil {
		return fmt.Errorf("encode envelope: %w", err)
	}
	if len(line) > MaxLine {
		return ErrLineTooLong
	}
	line = append(line, '\n')

	w.mu.Lock()
	defer w.mu.Unlock()
	if err := ctx.Err(); err != nil {
		return err
	}
	if _, err := w.w.Write(line); err != nil {
		return fmt.Errorf("write envelope: %w", err)
	}
	return nil
}
