// Written from the agent platform contract (docs/architecture/agent-platform.md section 4.4 at nullify
// 6f7f2d9aff0). make fetch-agentwire replaces this file with hyperdrive/pkg/lib/agentwire. DO NOT EDIT.

package agentwire

import (
	"encoding/json"
	"fmt"
	"slices"
	"time"
)

// HostInfo describes the host in hello.
type HostInfo struct {
	Hostname   string   `json:"hostname"`
	Platform   string   `json:"platform"`
	OSVersion  string   `json:"osVersion,omitempty"`
	CLIVersion string   `json:"cliVersion,omitempty"`
	Backends   []string `json:"backends,omitempty"`
}

// SessionCursor is the last sequence that a host journaled for a session in
// an epoch.
type SessionCursor struct {
	SessionID string `json:"sessionId"`
	Epoch     string `json:"epoch"`
	LastSeq   int64  `json:"lastSeq"`
}

// Hello is the first message of a host connection.
type Hello struct {
	Protocol string          `json:"protocol"`
	Host     HostInfo        `json:"host"`
	Sessions []SessionCursor `json:"sessions"`
}

// Validate checks hello.
func (h Hello) Validate() error {
	if h.Protocol != Protocol {
		return fmt.Errorf("%w: protocol %q", ErrInvalid, h.Protocol)
	}
	if h.Host.Hostname == "" || h.Host.Platform == "" {
		return fmt.Errorf("%w: hello needs host hostname and platform", ErrInvalid)
	}
	for _, s := range h.Sessions {
		if s.SessionID == "" || s.Epoch == "" || s.LastSeq < 0 {
			return fmt.Errorf("%w: hello session needs sessionId, epoch and lastSeq", ErrInvalid)
		}
	}
	return nil
}

// Origin is what started a session.
type Origin struct {
	Kind string `json:"kind"`
	ID   string `json:"id"`
}

// Repo is the repository of a session.
type Repo struct {
	RepositoryID string `json:"repositoryId,omitempty"`
	Name         string `json:"name"`
	Branch       string `json:"branch,omitempty"`
	BaseBranch   string `json:"baseBranch,omitempty"`
}

// SessionOpen asks Nullify to record a session that the host started.
type SessionOpen struct {
	LocalID         string `json:"localId"`
	Backend         string `json:"backend"`
	Mode            string `json:"mode"`
	Cwd             string `json:"cwd,omitempty"`
	Repo            *Repo  `json:"repo,omitempty"`
	Title           string `json:"title,omitempty"`
	Model           string `json:"model,omitempty"`
	TokenSource     string `json:"tokenSource"`
	Origin          Origin `json:"origin"`
	ParentSessionID string `json:"parentSessionId,omitempty"`
}

// Validate checks session.open.
func (s SessionOpen) Validate() error {
	switch {
	case s.LocalID == "" || s.Backend == "" || s.Mode == "":
		return fmt.Errorf("%w: session.open needs localId, backend and mode", ErrInvalid)
	case s.TokenSource != TokenSourceNullify && s.TokenSource != TokenSourceCustomer:
		return fmt.Errorf("%w: tokenSource %q", ErrInvalid, s.TokenSource)
	case s.Origin.Kind == "":
		return fmt.Errorf("%w: session.open needs origin kind", ErrInvalid)
	}
	return nil
}

// EventItem is one journaled event of a session.
type EventItem struct {
	Seq     int64           `json:"seq"`
	TS      time.Time       `json:"ts"`
	Type    string          `json:"type"`
	Payload json.RawMessage `json:"payload"`
}

var itemTypes = []string{ItemSessionUpdate, ItemStatus, ItemUsage, ItemError, ItemDiffChanged}

// Events carries consecutive journaled events of one session in one epoch.
type Events struct {
	Epoch   string      `json:"epoch"`
	FromSeq int64       `json:"fromSeq"`
	Items   []EventItem `json:"items"`
}

// Validate checks the batch caps and that the items are in order.
func (e Events) Validate() error {
	switch {
	case e.Epoch == "":
		return fmt.Errorf("%w: events needs epoch", ErrInvalid)
	case len(e.Items) == 0 || len(e.Items) > MaxEventItems:
		return fmt.Errorf("%w: events has %d items, want 1 to %d", ErrInvalid, len(e.Items), MaxEventItems)
	case e.Items[0].Seq != e.FromSeq:
		return fmt.Errorf("%w: events fromSeq %d is not the first item seq %d", ErrInvalid, e.FromSeq, e.Items[0].Seq)
	}
	for i, it := range e.Items {
		if !slices.Contains(itemTypes, it.Type) {
			return fmt.Errorf("%w: event item type %q", ErrInvalid, it.Type)
		}
		if i > 0 && it.Seq <= e.Items[i-1].Seq {
			return fmt.Errorf("%w: event item seq %d is not after %d", ErrInvalid, it.Seq, e.Items[i-1].Seq)
		}
		if !json.Valid(it.Payload) {
			return fmt.Errorf("%w: event item %d payload is not JSON", ErrInvalid, it.Seq)
		}
	}
	return nil
}

// Option is one answer choice of a request.
type Option struct {
	ID    string `json:"id"`
	Label string `json:"label"`
}

// Owner is the user or team that may answer a request.
type Owner struct {
	UserID string `json:"userId,omitempty"`
	TeamID string `json:"teamId,omitempty"`
}

// Request asks a person for a decision. Nullify stores it as an
// AGENT_REQUEST action item.
type Request struct {
	RequestID  string          `json:"requestId"`
	Kind       string          `json:"kind"`
	Title      string          `json:"title"`
	Question   string          `json:"question"`
	AnswerType string          `json:"answerType"`
	Options    []Option        `json:"options,omitempty"`
	ToolCall   json.RawMessage `json:"toolCall,omitempty"`
	Owner      *Owner          `json:"owner,omitempty"`
	ExpiresAt  *time.Time      `json:"expiresAt,omitempty"`
}

// Validate checks request.
func (r Request) Validate() error {
	switch {
	case r.RequestID == "" || r.Title == "":
		return fmt.Errorf("%w: request needs requestId and title", ErrInvalid)
	case !slices.Contains([]string{RequestPermission, RequestQuestion, RequestPlan}, r.Kind):
		return fmt.Errorf("%w: request kind %q", ErrInvalid, r.Kind)
	case !slices.Contains([]string{AnswerApproveDeny, AnswerSingle, AnswerMulti, AnswerFreeText, AnswerYesNo}, r.AnswerType):
		return fmt.Errorf("%w: answerType %q", ErrInvalid, r.AnswerType)
	case (r.AnswerType == AnswerSingle || r.AnswerType == AnswerMulti) && len(r.Options) == 0:
		return fmt.Errorf("%w: %s request needs options", ErrInvalid, r.AnswerType)
	case r.Owner != nil && (r.Owner.UserID == "") == (r.Owner.TeamID == ""):
		return fmt.Errorf("%w: request owner needs exactly one of userId and teamId", ErrInvalid)
	case len(r.ToolCall) > 0 && !json.Valid(r.ToolCall):
		return fmt.Errorf("%w: request toolCall is not JSON", ErrInvalid)
	}
	return nil
}

// RequestCancel withdraws a request that was answered at the host or is no
// longer needed. Via names where a local answer came from.
type RequestCancel struct {
	RequestID string       `json:"requestId"`
	Reason    string       `json:"reason"`
	Via       string       `json:"via,omitempty"`
	Answer    *AnswerValue `json:"answer,omitempty"`
}

// Validate checks request.cancel.
func (r RequestCancel) Validate() error {
	switch {
	case r.RequestID == "":
		return fmt.Errorf("%w: request.cancel needs requestId", ErrInvalid)
	case r.Reason != CancelAnsweredLocally && r.Reason != CancelNotNeeded:
		return fmt.Errorf("%w: request.cancel reason %q", ErrInvalid, r.Reason)
	case r.Reason == CancelAnsweredLocally && r.Via == "":
		return fmt.Errorf("%w: a local answer needs via", ErrInvalid)
	}
	return nil
}

// SessionState is the status of one session in a heartbeat.
type SessionState struct {
	SessionID string `json:"sessionId"`
	Status    string `json:"status"`
}

// Heartbeat keeps the host online and the connection open.
type Heartbeat struct {
	Sessions []SessionState `json:"sessions"`
}

// Validate checks heartbeat.
func (h Heartbeat) Validate() error {
	for _, s := range h.Sessions {
		if s.SessionID == "" || s.Status == "" {
			return fmt.Errorf("%w: heartbeat session needs sessionId and status", ErrInvalid)
		}
	}
	return nil
}

// CommandAck reports the result of a command.
type CommandAck struct {
	ControlID string `json:"controlId"`
	SessionID string `json:"sessionId"`
	OK        bool   `json:"ok"`
	Error     string `json:"error,omitempty"`
}

// Command ack errors.
const (
	AckExpired      = "expired"
	AckUnauthorized = "unauthorized"
	AckUnsupported  = "unsupported"
	AckNotFound     = "not_found"
	AckFailed       = "failed"
	AckTakenOver    = "taken_over"
	AckRootRefused  = "root_not_allowed"
)

// Validate checks command.ack.
func (c CommandAck) Validate() error {
	switch {
	case c.ControlID == "" || c.SessionID == "":
		return fmt.Errorf("%w: command.ack needs controlId and sessionId", ErrInvalid)
	case c.OK == (c.Error != ""):
		return fmt.Errorf("%w: command.ack needs an error exactly when not ok", ErrInvalid)
	}
	return nil
}

// SessionStatus reports a session status change.
type SessionStatus struct {
	Status string `json:"status"`
	Reason string `json:"reason,omitempty"`
}

var statuses = []string{StatusQueued, StatusProvisioning, StatusRunning, StatusPaused, StatusCompleted, StatusFailed, StatusStopped, StatusKilled, StatusTimedOut}

// Validate checks session.status.
func (s SessionStatus) Validate() error {
	if !slices.Contains(statuses, s.Status) {
		return fmt.Errorf("%w: status %q", ErrInvalid, s.Status)
	}
	return nil
}

// AckedCursor is the committed sequence of a session in an epoch.
type AckedCursor struct {
	SessionID string `json:"sessionId"`
	Epoch     string `json:"epoch"`
	AckedSeq  int64  `json:"ackedSeq"`
}

// Limits are the server limits for the connection. A zero field means the
// default constant. SyncLevel is the customer's transcript sync setting.
type Limits struct {
	MaxMessageBytes int    `json:"maxMessageBytes,omitempty"`
	MaxEventItems   int    `json:"maxEventItems,omitempty"`
	MaxUnackedItems int    `json:"maxUnackedItems,omitempty"`
	MaxUnackedBytes int    `json:"maxUnackedBytes,omitempty"`
	SyncLevel       string `json:"syncLevel,omitempty"`
}

// HelloOK answers hello.
type HelloOK struct {
	HostID     string        `json:"hostId"`
	Sessions   []AckedCursor `json:"sessions"`
	ServerTime time.Time     `json:"serverTime"`
	Limits     Limits        `json:"limits"`
}

// Validate checks hello.ok.
func (h HelloOK) Validate() error {
	if h.HostID == "" {
		return fmt.Errorf("%w: hello.ok needs hostId", ErrInvalid)
	}
	if h.Limits.SyncLevel != "" && h.Limits.SyncLevel != SyncMetadata && h.Limits.SyncLevel != SyncFull {
		return fmt.Errorf("%w: syncLevel %q", ErrInvalid, h.Limits.SyncLevel)
	}
	return nil
}

// SessionOpened answers session.open with the session id.
type SessionOpened struct {
	LocalID   string `json:"localId"`
	SessionID string `json:"sessionId"`
}

// Validate checks session.opened.
func (s SessionOpened) Validate() error {
	if s.LocalID == "" || s.SessionID == "" {
		return fmt.Errorf("%w: session.opened needs localId and sessionId", ErrInvalid)
	}
	return nil
}

// SessionDenied answers session.open with a refusal.
type SessionDenied struct {
	LocalID string `json:"localId"`
	Reason  string `json:"reason"`
	Message string `json:"message"`
}

// Validate checks session.denied.
func (s SessionDenied) Validate() error {
	if s.LocalID == "" || s.Reason == "" {
		return fmt.Errorf("%w: session.denied needs localId and reason", ErrInvalid)
	}
	return nil
}

// Ack confirms that the server committed a session's events up to Seq.
type Ack struct {
	SessionID string `json:"sessionId"`
	Epoch     string `json:"epoch"`
	Seq       int64  `json:"seq"`
}

// Validate checks ack.
func (a Ack) Validate() error {
	if a.SessionID == "" || a.Epoch == "" || a.Seq < 0 {
		return fmt.Errorf("%w: ack needs sessionId, epoch and seq", ErrInvalid)
	}
	return nil
}

// Error is an error reply. Error codes.
type Error struct {
	Code    string `json:"code"`
	Message string `json:"message,omitempty"`
	RefID   string `json:"refId,omitempty"`
}

// Error reply codes.
const (
	CodeTooLarge = "too_large"
	CodeRevoked  = "revoked"
	CodeInvalid  = "invalid"
)

// Validate checks error.
func (e Error) Validate() error {
	if e.Code == "" {
		return fmt.Errorf("%w: error needs code", ErrInvalid)
	}
	return nil
}

// Actor is the user who caused a command, answer, start or stream.
type Actor struct {
	UserID string `json:"userId"`
}

// Command is a command row for a session on the host.
type Command struct {
	SessionID string    `json:"sessionId"`
	ControlID string    `json:"controlId"`
	Kind      string    `json:"kind"`
	Text      string    `json:"text,omitempty"`
	Reason    string    `json:"reason,omitempty"`
	Actor     Actor     `json:"actor"`
	IssuedAt  time.Time `json:"issuedAt"`
}

var commandKinds = []string{CommandMessage, CommandAnswer, CommandPause, CommandResume, CommandCancel, CommandTakeover, CommandRelease}

// Validate checks command.
func (c Command) Validate() error {
	switch {
	case c.SessionID == "" || c.ControlID == "":
		return fmt.Errorf("%w: command needs sessionId and controlId", ErrInvalid)
	case !slices.Contains(commandKinds, c.Kind):
		return fmt.Errorf("%w: command kind %q", ErrInvalid, c.Kind)
	case c.Kind == CommandMessage && c.Text == "":
		return fmt.Errorf("%w: message command needs text", ErrInvalid)
	case c.Actor.UserID == "":
		return fmt.Errorf("%w: command needs actor", ErrInvalid)
	}
	return nil
}

// AnswerValue is the answer to a request: an option, options or text.
type AnswerValue struct {
	OptionID  string   `json:"optionId,omitempty"`
	OptionIDs []string `json:"optionIds,omitempty"`
	Text      string   `json:"text,omitempty"`
}

// Answer is the first answer to a request, from any client.
type Answer struct {
	SessionID    string      `json:"sessionId"`
	RequestID    string      `json:"requestId"`
	ActionItemID string      `json:"actionItemId"`
	Answer       AnswerValue `json:"answer"`
	By           string      `json:"by"`
	Via          string      `json:"via"`
}

// Validate checks answer.
func (a Answer) Validate() error {
	switch {
	case a.SessionID == "" || a.RequestID == "":
		return fmt.Errorf("%w: answer needs sessionId and requestId", ErrInvalid)
	case a.Answer.OptionID == "" && len(a.Answer.OptionIDs) == 0 && a.Answer.Text == "":
		return fmt.Errorf("%w: answer is empty", ErrInvalid)
	case a.By == "" || a.Via == "":
		return fmt.Errorf("%w: answer needs by and via", ErrInvalid)
	}
	return nil
}

// SessionStart asks the host to start a session.
type SessionStart struct {
	SessionID   string `json:"sessionId"`
	ControlID   string `json:"controlId"`
	Backend     string `json:"backend"`
	Mode        string `json:"mode"`
	Cwd         string `json:"cwd"`
	Prompt      string `json:"prompt,omitempty"`
	Model       string `json:"model,omitempty"`
	Title       string `json:"title,omitempty"`
	Repo        *Repo  `json:"repo,omitempty"`
	Origin      Origin `json:"origin"`
	TokenSource string `json:"tokenSource"`
	Actor       Actor  `json:"actor"`
}

// Validate checks session.start.
func (s SessionStart) Validate() error {
	switch {
	case s.SessionID == "" || s.ControlID == "":
		return fmt.Errorf("%w: session.start needs sessionId and controlId", ErrInvalid)
	case s.Backend == "" || s.Cwd == "":
		return fmt.Errorf("%w: session.start needs backend and cwd", ErrInvalid)
	case s.Actor.UserID == "":
		return fmt.Errorf("%w: session.start needs actor", ErrInvalid)
	}
	return nil
}

// StreamOpen asks the host to start an open stream for a session.
type StreamOpen struct {
	SessionID   string `json:"sessionId"`
	StreamID    string `json:"streamId"`
	Kind        string `json:"kind"`
	Target      string `json:"target"`
	Interactive bool   `json:"interactive"`
	Actor       Actor  `json:"actor"`
}

// Validate checks stream.open.
func (s StreamOpen) Validate() error {
	switch {
	case s.SessionID == "" || s.StreamID == "":
		return fmt.Errorf("%w: stream.open needs sessionId and streamId", ErrInvalid)
	case !slices.Contains([]string{OpenPTY, OpenPort, OpenCDP}, s.Kind):
		return fmt.Errorf("%w: stream kind %q", ErrInvalid, s.Kind)
	case s.Kind == OpenPort && s.Interactive:
		return fmt.Errorf("%w: a port preview is view only", ErrInvalid)
	case s.Actor.UserID == "":
		return fmt.Errorf("%w: stream.open needs actor", ErrInvalid)
	}
	return nil
}
