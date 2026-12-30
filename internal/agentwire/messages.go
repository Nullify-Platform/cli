// Wire types shared with the Nullify service. Do not edit; run make fetch-agentwire.

package agentwire

import (
	"encoding/json"
	"fmt"
	"regexp"
	"slices"
	"strconv"
	"time"
)

// Message types a host sends to Nullify.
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

// Message types a viewer sends to Nullify on a person's connection.
const (
	TypeStreamJoin = "stream.join"
	TypePresence   = "presence"
)

// Message types Nullify sends to a host. hello.ok, session.opened,
// session.denied, ack, request.ack, request.cancel.ack and error are replies on the
// calling connection; the others arrive on the host's agent_host topic.
const (
	TypeHelloOK          = "hello.ok"
	TypeSessionOpened    = "session.opened"
	TypeSessionDenied    = "session.denied"
	TypeAck              = "ack"
	TypeRequestAck       = "request.ack"
	TypeRequestCancelAck = "request.cancel.ack"
	TypeCommand          = "command"
	TypeAnswer           = "answer"
	TypeSessionStart     = "session.start"
	TypeStreamOpen       = "stream.open"
	TypeStreamJoined     = "stream.joined"
	TypeError            = "error"
)

// Body is the body of an agent message.
type Body interface {
	// MessageType returns the envelope type that carries the body.
	MessageType() string
	// Validate reports the first field that breaks the protocol.
	Validate() error
}

// Cursor is a position in a host's event stream: the daemon epoch (a ULID
// string that changes when the daemon restarts) and the sequence number in
// that epoch.
type Cursor struct {
	Epoch string `json:"epoch"`
	Seq   int64  `json:"seq"`
}

// Origin names what started a session.
type Origin struct {
	Kind string `json:"kind"`
	ID   string `json:"id,omitempty"`
}

// Validate reports an unknown origin kind.
func (o Origin) Validate() error {
	return requireOneOf("origin.kind", o.Kind, OriginKinds)
}

// RepoRef names the repository a session works in.
type RepoRef struct {
	RepositoryID string `json:"repositoryId,omitempty"`
	Name         string `json:"name"`
	Branch       string `json:"branch,omitempty"`
	BaseBranch   string `json:"baseBranch,omitempty"`
}

// Open names the source of a viewer stream: its kind, and the target that the
// kind needs (a port, a browser page or the number of a shell).
type Open struct {
	Kind   string `json:"kind"`
	Target string `json:"target,omitempty"`
}

// Validate reports an unknown stream kind or a target that the kind cannot
// use.
func (o Open) Validate() error {
	spec, ok := SpecOf(o.Kind)
	if !ok {
		return requireOneOf("kind", o.Kind, StreamKinds)
	}
	return spec.checkTarget(o.Target)
}

// HostInfo describes a host in its hello.
type HostInfo struct {
	Hostname   string   `json:"hostname"`
	Platform   string   `json:"platform"`
	OSVersion  string   `json:"osVersion,omitempty"`
	CLIVersion string   `json:"cliVersion"`
	Backends   []string `json:"backends,omitempty"`
	// AllowedRoots are the directories that the owner of the host lets
	// sessions start in. The host enforces them; Nullify only shows them. It is
	// empty when the owner lets none, and nil when the host does not say.
	AllowedRoots []string `json:"allowedRoots,omitzero"`
	// RequiresApprovals is true when the owner of the host turned approvals on
	// for every session, whatever a session.start asks for.
	RequiresApprovals bool `json:"requiresApprovals,omitempty"`
}

// HelloSession is the last event a host sent for one of its sessions.
type HelloSession struct {
	SessionID string `json:"sessionId"`
	Epoch     string `json:"epoch"`
	LastSeq   int64  `json:"lastSeq"`
}

// Hello is the first message of a host connection.
type Hello struct {
	Protocol string         `json:"protocol"`
	Host     HostInfo       `json:"host"`
	Sessions []HelloSession `json:"sessions"`
}

// MessageType returns TypeHello.
func (Hello) MessageType() string { return TypeHello }

// Validate checks the protocol, the host and each session cursor.
func (h Hello) Validate() error {
	if h.Protocol != Protocol {
		return fmt.Errorf("%w: protocol %q is not %q", ErrUnsupportedVersion, h.Protocol, Protocol)
	}
	if err := requireField("host.hostname", h.Host.Hostname); err != nil {
		return err
	}
	if err := requireField("host.cliVersion", h.Host.CLIVersion); err != nil {
		return err
	}
	for _, s := range h.Sessions {
		if s.SessionID == "" || s.Epoch == "" || s.LastSeq < 0 {
			return invalid("session cursor needs a sessionId, an epoch and a lastSeq of 0 or more")
		}
	}
	return nil
}

// SessionOpen asks Nullify to record a session the host started. LocalID is
// unique on the host: an open with the LocalID of a live session returns that
// session.
type SessionOpen struct {
	SkipPermissions *bool    `json:"skipPermissions,omitempty"`
	LocalID         string   `json:"localId"`
	Backend         string   `json:"backend"`
	Mode            string   `json:"mode"`
	Cwd             string   `json:"cwd,omitempty"`
	Repo            *RepoRef `json:"repo,omitempty"`
	Title           string   `json:"title,omitempty"`
	Model           string   `json:"model,omitempty"`
	TokenSource     string   `json:"tokenSource"`
	Origin          Origin   `json:"origin"`
	ParentSessionID string   `json:"parentSessionId,omitempty"`
}

// MessageType returns TypeSessionOpen.
func (SessionOpen) MessageType() string { return TypeSessionOpen }

// Validate checks the required fields and the enumerations.
func (s SessionOpen) Validate() error {
	if err := requireField("localId", s.LocalID); err != nil {
		return err
	}
	if err := requireField("backend", s.Backend); err != nil {
		return err
	}
	if err := requireOneOf("mode", s.Mode, Modes); err != nil {
		return err
	}
	if err := requireOneOf("tokenSource", s.TokenSource, TokenSources); err != nil {
		return err
	}
	if s.Repo != nil && s.Repo.Name == "" {
		return invalid("repo.name is required")
	}
	if s.Origin.Kind == OriginParentSession && s.ParentSessionID == "" {
		return invalid("parentSessionId is required for a parent_session origin")
	}
	return s.Origin.Validate()
}

// EventItem is one event of a session.
type EventItem struct {
	Seq     int64           `json:"seq"`
	TS      time.Time       `json:"ts"`
	Type    string          `json:"type"`
	Payload json.RawMessage `json:"payload"`
}

// Events is a batch of a session's events, in sequence order from FromSeq.
type Events struct {
	Epoch   string      `json:"epoch"`
	FromSeq int64       `json:"fromSeq"`
	Items   []EventItem `json:"items"`
}

// MessageType returns TypeEvents.
func (Events) MessageType() string { return TypeEvents }

// Validate checks the epoch, the batch size and that the items run without a
// gap from FromSeq.
func (e Events) Validate() error {
	if err := requireField("epoch", e.Epoch); err != nil {
		return err
	}
	if e.FromSeq < 1 {
		return invalid("fromSeq must be 1 or more")
	}
	if len(e.Items) == 0 || len(e.Items) > MaxBatchItems {
		return invalid("a batch has from 1 to %d items, not %d", MaxBatchItems, len(e.Items))
	}
	for i, item := range e.Items {
		if item.Seq != e.FromSeq+int64(i) {
			return invalid("item %d has seq %d, want %d", i, item.Seq, e.FromSeq+int64(i))
		}
		if !validEventType(item.Type) {
			return invalid("item %d type %q is not 1 to %d lower case letters and dots", i, item.Type, maxEventTypeBytes)
		}
		if !json.Valid(item.Payload) {
			return invalid("item %d payload is not JSON", i)
		}
		if item.Type == EventSessionUpdate && len(item.Payload) > MaxUpdateBytes {
			return invalid("item %d session update is over %d bytes: %w", i, MaxUpdateBytes, ErrTooLarge)
		}
	}
	return nil
}

// Last returns the cursor of the batch's last item.
func (e Events) Last() Cursor {
	return Cursor{Epoch: e.Epoch, Seq: e.FromSeq + int64(len(e.Items)) - 1}
}

// RequestOption is one answer a person can choose. Kind is what the choice
// means (OptionKinds): a client never reads the meaning from the id or the
// label. An option with no Kind is an OptionChoice.
type RequestOption struct {
	ID    string `json:"id"`
	Label string `json:"label"`
	Kind  string `json:"kind,omitempty"`
}

// maxModelBytes is the longest name of a model.
const maxModelBytes = 200

// maxRequestIDBytes is the longest request id of a host.
const maxRequestIDBytes = 256

// RequestOwner names the user or the team that must answer a request.
type RequestOwner struct {
	UserID string `json:"userId,omitempty"`
	TeamID string `json:"teamId,omitempty"`
}

// Request asks a person to approve an action, answer a question or accept a
// plan. ToolCall is the raw call the host reports and is shown as it is.
type Request struct {
	RequestID  string          `json:"requestId"`
	Kind       string          `json:"kind"`
	Title      string          `json:"title"`
	Question   string          `json:"question"`
	AnswerType string          `json:"answerType"`
	Options    []RequestOption `json:"options,omitempty"`
	ToolCall   json.RawMessage `json:"toolCall,omitempty"`
	Owner      *RequestOwner   `json:"owner,omitempty"`
	ExpiresAt  *time.Time      `json:"expiresAt,omitempty"`
	// AnswerOnMachine is true when the host left out the text of the request, so
	// that a person can read it only on the machine. Nullify then takes no answer
	// from anywhere else but a rejection.
	AnswerOnMachine bool `json:"answerOnMachine,omitempty"`
}

// MessageType returns TypeRequest.
func (Request) MessageType() string { return TypeRequest }

// Validate checks the required fields, the options a choice needs and that
// the owner is one user or one team.
func (r Request) Validate() error {
	if err := requireField("requestId", r.RequestID); err != nil {
		return err
	}
	if len(r.RequestID) > maxRequestIDBytes {
		return invalid("a requestId has at most %d bytes", maxRequestIDBytes)
	}
	if err := requireOneOf("kind", r.Kind, RequestKinds); err != nil {
		return err
	}
	if err := requireField("question", r.Question); err != nil {
		return err
	}
	if err := requireOneOf("answerType", r.AnswerType, AnswerTypes); err != nil {
		return err
	}
	if choice := []string{AnswerSingleChoice, AnswerMultiChoice, AnswerApproveDeny}; slices.Contains(choice, r.AnswerType) && len(r.Options) < 2 {
		return invalid("options: a %s request needs at least two", r.AnswerType)
	}
	for _, o := range r.Options {
		if o.ID == "" || o.Label == "" {
			return invalid("each option needs an id and a label")
		}
		if o.Kind == "" {
			continue
		}
		if err := requireOneOf("option kind", o.Kind, OptionKinds); err != nil {
			return err
		}
	}
	if len(r.ToolCall) > 0 && !json.Valid(r.ToolCall) {
		return invalid("toolCall is not JSON")
	}
	if r.Owner != nil && (r.Owner.UserID == "") == (r.Owner.TeamID == "") {
		return invalid("owner names exactly one of userId and teamId")
	}
	return nil
}

// RequestCancel withdraws a request: it was answered in the terminal or is no
// longer needed.
type RequestCancel struct {
	RequestID string          `json:"requestId"`
	Reason    string          `json:"reason"`
	Via       string          `json:"via,omitempty"`
	Answer    json.RawMessage `json:"answer,omitempty"`
}

// MessageType returns TypeRequestCancel.
func (RequestCancel) MessageType() string { return TypeRequestCancel }

// Validate checks the request id, the reason, and that a local answer names
// where it was given.
func (r RequestCancel) Validate() error {
	if err := requireField("requestId", r.RequestID); err != nil {
		return err
	}
	if err := requireOneOf("reason", r.Reason, CancelReasons); err != nil {
		return err
	}
	if r.Reason == CancelAnsweredLocally {
		if err := requireOneOf("via", r.Via, Vias); err != nil {
			return err
		}
	}
	if len(r.Answer) > 0 && !json.Valid(r.Answer) {
		return invalid("answer must be JSON")
	}
	return nil
}

// RequestAck confirms that Nullify stored a request that the host raised.
// A host sends the request again until it gets this reply.
type RequestAck struct {
	SessionID string `json:"sessionId"`
	RequestID string `json:"requestId"`
}

// MessageType returns TypeRequestAck.
func (RequestAck) MessageType() string { return TypeRequestAck }

// Validate checks both ids.
func (a RequestAck) Validate() error {
	if err := requireField("sessionId", a.SessionID); err != nil {
		return err
	}
	return requireField("requestId", a.RequestID)
}

// RequestCancelAck confirms that Nullify closed a request that the host
// withdrew.
type RequestCancelAck struct {
	SessionID string `json:"sessionId"`
	RequestID string `json:"requestId"`
}

// MessageType returns TypeRequestCancelAck.
func (RequestCancelAck) MessageType() string { return TypeRequestCancelAck }

// Validate checks both ids.
func (a RequestCancelAck) Validate() error {
	if err := requireField("sessionId", a.SessionID); err != nil {
		return err
	}
	return requireField("requestId", a.RequestID)
}

// HeartbeatSession is the status of one session in a heartbeat, and what the
// host offers for it now (see Capabilities). Only the host knows it: a
// backend with no terminal has no pty stream. Nullify assumes nothing for a
// session with no Capabilities. A host sends a heartbeat at once when the
// list of a session changes. A Status that this version does not know does not
// refuse the heartbeat, which speaks for every session of the host.
// SkipPermissions is what the agent runs with, which the owner of the host can
// set against the session.start. It is nil when the host does not say.
// AwaitsMessage is true while the agent waits for the next message of a person,
// false while it works, and nil when the host does not know. A host sends a
// heartbeat at once when it changes. An agent that waits for the answer to a
// request is in its turn, so AwaitsMessage is false then.
type HeartbeatSession struct {
	SessionID       string   `json:"sessionId"`
	Status          string   `json:"status"`
	Capabilities    []string `json:"capabilities"`
	SkipPermissions *bool    `json:"skipPermissions,omitempty"`
	AwaitsMessage   *bool    `json:"awaitsMessage,omitempty"`
}

// SubscriptionCapacity reports a host profile alias and the tightest confirmed usage limit.
type SubscriptionCapacity struct {
	AgentBackend     string `json:"agentBackend" required:"true"`
	Profile          string `json:"profile" required:"true"`
	State            string `json:"state" required:"true"`
	RemainingPercent *int   `json:"remainingPercent,omitempty"`
	CheckedAt        int64  `json:"checkedAt" required:"true"`
	Selected         bool   `json:"selected,omitempty"`
}

var subscriptionName = regexp.MustCompile(`^[a-z0-9][a-z0-9_-]{0,63}$`)

// Available reports whether the profile has recent evidence of remaining capacity.
func (s SubscriptionCapacity) Available(now time.Time) bool {
	return s.State == "available" && s.RemainingPercent != nil && *s.RemainingPercent > 0 && *s.RemainingPercent <= 100 && s.CheckedAt <= now.Add(30*time.Second).Unix() && s.CheckedAt > now.Add(-10*time.Minute).Unix()
}

// Heartbeat keeps the connection open and reports the host's live sessions.
type Heartbeat struct {
	Subscriptions []SubscriptionCapacity `json:"subscriptions,omitempty"`
	Sessions      []HeartbeatSession     `json:"sessions"`
}

// MessageType returns TypeHeartbeat.
func (Heartbeat) MessageType() string { return TypeHeartbeat }

// UnmarshalJSON isolates a capacity row with incompatible fields from the live session list.
func (h *Heartbeat) UnmarshalJSON(data []byte) error {
	var wire struct {
		Subscriptions json.RawMessage    `json:"subscriptions"`
		Sessions      []HeartbeatSession `json:"sessions"`
	}
	if err := json.Unmarshal(data, &wire); err != nil {
		return err
	}
	*h = Heartbeat{Sessions: wire.Sessions}
	var rows []json.RawMessage
	if len(wire.Subscriptions) > 0 && json.Unmarshal(wire.Subscriptions, &rows) != nil {
		rows = nil
		h.Subscriptions = []SubscriptionCapacity{{}}
	}

	for _, raw := range rows {
		var row SubscriptionCapacity
		if err := json.Unmarshal(raw, &row); err != nil {
			row = SubscriptionCapacity{}
		}
		h.Subscriptions = append(h.Subscriptions, row)
	}
	return nil
}

func (s SubscriptionCapacity) valid() bool {
	if (s.AgentBackend != "codex" && s.AgentBackend != "claude-code") || !subscriptionName.MatchString(s.Profile) || s.Profile == "default" || s.Profile == "auto" || s.CheckedAt <= 0 {
		return false
	}
	switch s.State {
	case "available":
		return s.RemainingPercent != nil && *s.RemainingPercent > 0 && *s.RemainingPercent <= 100
	case "limited":
		return s.RemainingPercent != nil && *s.RemainingPercent == 0
	case "unknown", "signed_out":
		return s.RemainingPercent == nil
	default:
		return false
	}
}

// ValidSubscriptions returns at most 32 profiles. A repeated alias for the same backend is ambiguous.
func (h Heartbeat) ValidSubscriptions() []SubscriptionCapacity {
	const limit = 32
	type key struct{ backend, profile string }
	counts := make(map[key]int, min(len(h.Subscriptions), limit))
	for _, row := range h.Subscriptions {
		counts[key{row.AgentBackend, row.Profile}]++
	}
	var valid []SubscriptionCapacity
	for _, row := range h.Subscriptions {
		if counts[key{row.AgentBackend, row.Profile}] != 1 || !row.valid() {
			continue
		}
		valid = append(valid, row)
		if len(valid) == limit {
			break
		}
	}
	return valid
}

// Validate checks each session's id and status. Optional capacity never blocks a heartbeat.
func (h Heartbeat) Validate() error {
	for _, s := range h.Sessions {
		if err := requireField("sessionId", s.SessionID); err != nil {
			return err
		}
		if err := requireField("status", s.Status); err != nil {
			return err
		}
	}
	return nil
}

// CommandAck reports whether the host ran a command. A failed command sets
// Error to an error code (ErrorCodeInvalid, ErrorCodeExpired and others) and
// may set Reason to text that Nullify shows to the person.
type CommandAck struct {
	ControlID string `json:"controlId"`
	SessionID string `json:"sessionId"`
	OK        bool   `json:"ok"`
	Error     string `json:"error,omitempty"`
	Reason    string `json:"reason,omitempty"`
}

// MessageType returns TypeCommandAck.
func (CommandAck) MessageType() string { return TypeCommandAck }

// Validate checks the ids and that a failed command says why.
func (a CommandAck) Validate() error {
	if err := requireField("controlId", a.ControlID); err != nil {
		return err
	}
	if err := requireField("sessionId", a.SessionID); err != nil {
		return err
	}
	if !a.OK && a.Error == "" {
		return invalid("a failed command ack needs an error")
	}
	return nil
}

// SessionStatus reports a change of a session's status.
type SessionStatus struct {
	Status string `json:"status"`
	Reason string `json:"reason,omitempty"`
}

// MessageType returns TypeSessionStatus.
func (SessionStatus) MessageType() string { return TypeSessionStatus }

// Validate checks the status.
func (s SessionStatus) Validate() error {
	return requireOneOf("status", s.Status, Statuses)
}

// AckedSession is the last event Nullify stored for one of a host's sessions.
type AckedSession struct {
	SessionID string `json:"sessionId"`
	Epoch     string `json:"epoch"`
	AckedSeq  int64  `json:"ackedSeq"`
}

// LinkLimits are the limits Nullify applies to a host connection. A host
// reads a missing or zero numeric limit as the default of its protocol
// version. SyncLevel is required.
type LinkLimits struct {
	MaxMessageBytes int `json:"maxMessageBytes"`
	// MaxFrameBytes is the largest stream message, sent as one frame.
	MaxFrameBytes int `json:"maxFrameBytes"`
	// MaxStreamDataBytes is the largest data of one stream data or input
	// frame, before base64. A cdp screencast frame is a JPEG of at most this
	// size: lower the viewport or the JPEG quality until it fits.
	MaxStreamDataBytes int `json:"maxStreamDataBytes"`
	MaxBatchItems      int `json:"maxBatchItems"`
	MaxUnackedItems    int `json:"maxUnackedItems"`
	MaxUnackedBytes    int `json:"maxUnackedBytes"`
	HeartbeatSeconds   int `json:"heartbeatSeconds"`
	MaxStreamsSession  int `json:"maxStreamsPerSession"`
	// SyncLevel is the customer's transcript sync setting.
	SyncLevel string `json:"syncLevel"`
}

// DefaultLinkLimits returns the limits of this protocol version for a
// customer's sync level.
func DefaultLinkLimits(syncLevel string) LinkLimits {
	return LinkLimits{
		MaxMessageBytes:    MaxMessageBytes,
		MaxFrameBytes:      MaxFrameBytes,
		MaxStreamDataBytes: MaxStreamDataBytes,
		MaxBatchItems:      MaxBatchItems,
		MaxUnackedItems:    MaxUnackedItems,
		MaxUnackedBytes:    MaxUnackedBytes,
		HeartbeatSeconds:   int(HeartbeatInterval / time.Second),
		MaxStreamsSession:  MaxStreamsPerSession,
		SyncLevel:          syncLevel,
	}
}

// HelloOK accepts a hello and tells the host where each session resumes.
type HelloOK struct {
	HostID     string         `json:"hostId"`
	Sessions   []AckedSession `json:"sessions"`
	ServerTime time.Time      `json:"serverTime"`
	Limits     LinkLimits     `json:"limits"`
}

// MessageType returns TypeHelloOK.
func (HelloOK) MessageType() string { return TypeHelloOK }

// Validate checks the host id, the sync level and each session cursor.
func (h HelloOK) Validate() error {
	if err := requireField("hostId", h.HostID); err != nil {
		return err
	}
	if err := requireOneOf("limits.syncLevel", h.Limits.SyncLevel, SyncLevels); err != nil {
		return err
	}
	for _, s := range h.Sessions {
		if s.SessionID == "" || s.Epoch == "" || s.AckedSeq < 0 {
			return invalid("session cursor needs a sessionId, an epoch and an ackedSeq of 0 or more")
		}
	}
	return nil
}

// SessionOpened accepts a session.open and gives the session id.
type SessionOpened struct {
	LocalID   string `json:"localId"`
	SessionID string `json:"sessionId"`
}

// MessageType returns TypeSessionOpened.
func (SessionOpened) MessageType() string { return TypeSessionOpened }

// Validate checks both ids.
func (s SessionOpened) Validate() error {
	if err := requireField("localId", s.LocalID); err != nil {
		return err
	}
	return requireField("sessionId", s.SessionID)
}

// SessionDenied refuses a session.open.
type SessionDenied struct {
	LocalID string `json:"localId"`
	Reason  string `json:"reason"`
	Message string `json:"message,omitempty"`
}

// MessageType returns TypeSessionDenied.
func (SessionDenied) MessageType() string { return TypeSessionDenied }

// Validate checks the local id and the reason.
func (s SessionDenied) Validate() error {
	if err := requireField("localId", s.LocalID); err != nil {
		return err
	}
	return requireField("reason", s.Reason)
}

// Ack confirms that Nullify stored a session's events up to Seq.
type Ack struct {
	SessionID string `json:"sessionId"`
	Epoch     string `json:"epoch"`
	Seq       int64  `json:"seq"`
}

// MessageType returns TypeAck.
func (Ack) MessageType() string { return TypeAck }

// Validate checks the session, the epoch and the sequence number.
func (a Ack) Validate() error {
	if err := requireField("sessionId", a.SessionID); err != nil {
		return err
	}
	if err := requireField("epoch", a.Epoch); err != nil {
		return err
	}
	if a.Seq < 1 {
		return invalid("seq must be 1 or more")
	}
	return nil
}

// Actor is the user who caused a command, a session start, a stream or a
// stream frame. Nullify sets it on every message it forwards to a host. On a
// viewer's stream frame SenderID names the viewer connection, so the host
// orders the frames of each sender by seq, and MayWrite is true when the
// person may change what an InputDrivers stream serves.
type Actor struct {
	UserID   string `json:"userId"`
	SenderID string `json:"senderId,omitempty"`
	MayWrite bool   `json:"mayWrite,omitempty"`
}

// Validate checks the user id.
func (a Actor) Validate() error {
	return requireField("actor.userId", a.UserID)
}

// Command tells a host to act on a session for a person. A host drops a
// command issued more than CommandExpiry ago. Model, on a message command,
// changes the model of the agent from that message on, for a session that offers
// CapabilityModel.
type Command struct {
	SessionID string    `json:"sessionId"`
	ControlID string    `json:"controlId"`
	Kind      string    `json:"kind"`
	Text      string    `json:"text,omitempty"`
	Reason    string    `json:"reason,omitempty"`
	SizeTier  string    `json:"sizeTier,omitempty"`
	Model     string    `json:"model,omitempty"`
	Actor     Actor     `json:"actor"`
	IssuedAt  time.Time `json:"issuedAt"`
}

// Expired reports whether the command was issued more than CommandExpiry
// before now.
func (c Command) Expired(now time.Time) bool {
	return now.Sub(c.IssuedAt) > CommandExpiry
}

// MessageType returns TypeCommand.
func (Command) MessageType() string { return TypeCommand }

// Validate checks the ids, the kind, that a message has text, the actor and
// the issue time.
func (c Command) Validate() error {
	if err := requireField("sessionId", c.SessionID); err != nil {
		return err
	}
	if err := requireField("controlId", c.ControlID); err != nil {
		return err
	}
	if err := requireOneOf("kind", c.Kind, Commands); err != nil {
		return err
	}
	if c.Kind == CommandMessage && c.Text == "" {
		return invalid("a message command needs text")
	}
	if c.Model != "" && c.Kind != CommandMessage {
		return invalid("only a message command has a model")
	}
	if len(c.Model) > maxModelBytes {
		return invalid("a model has at most %d bytes", maxModelBytes)
	}
	if c.Kind == CommandResize {
		if err := requireOneOf("sizeTier", c.SizeTier, SandboxSizes); err != nil {
			return err
		}
	}
	if c.IssuedAt.IsZero() {
		return invalid("a command needs issuedAt")
	}
	return c.Actor.Validate()
}

// Answer gives a host the answer to one of its requests.
type Answer struct {
	SessionID    string          `json:"sessionId"`
	RequestID    string          `json:"requestId"`
	ActionItemID string          `json:"actionItemId"`
	Answer       json.RawMessage `json:"answer"`
	By           string          `json:"by"`
	Via          string          `json:"via"`
}

// MessageType returns TypeAnswer.
func (Answer) MessageType() string { return TypeAnswer }

// Validate checks the ids, the answer and the client.
func (a Answer) Validate() error {
	if err := requireField("sessionId", a.SessionID); err != nil {
		return err
	}
	if err := requireField("requestId", a.RequestID); err != nil {
		return err
	}
	if err := requireField("actionItemId", a.ActionItemID); err != nil {
		return err
	}
	if len(a.Answer) == 0 || !json.Valid(a.Answer) {
		return invalid("answer must be JSON")
	}
	if err := requireField("by", a.By); err != nil {
		return err
	}
	return requireOneOf("via", a.Via, Vias)
}

// SessionStart tells a host to start a session that a person created in
// Nullify. The host starts it only in a directory its owner allows. The host
// sends a command.ack with ControlID, or with SessionID when ControlID is
// empty (see AckID).
type SessionStart struct {
	SubscriptionProfile string   `json:"subscriptionProfile,omitempty"`
	SessionID           string   `json:"sessionId"`
	ControlID           string   `json:"controlId,omitempty"`
	Backend             string   `json:"backend"`
	Mode                string   `json:"mode"`
	Cwd                 string   `json:"cwd,omitempty"`
	Repo                *RepoRef `json:"repo,omitempty"`
	Title               string   `json:"title,omitempty"`
	Model               string   `json:"model,omitempty"`
	Prompt              string   `json:"prompt"`
	SkipPermissions     bool     `json:"skipPermissions,omitempty"`
	TokenSource         string   `json:"tokenSource"`
	Origin              Origin   `json:"origin"`
	BudgetLimitCents    int64    `json:"budgetLimitCents,omitempty"`
	TTLSeconds          int32    `json:"ttlSeconds,omitempty"`
	SizeTier            string   `json:"sizeTier,omitempty"`
	ChromeProfile       string   `json:"chromeProfile,omitempty"`
	Actor               Actor    `json:"actor"`
}

// MessageType returns TypeSessionStart.
func (SessionStart) MessageType() string { return TypeSessionStart }

// AckID returns the controlId that the host puts in its command.ack.
func (s SessionStart) AckID() string {
	if s.ControlID != "" {
		return s.ControlID
	}
	return s.SessionID
}

// Validate checks the required fields and the enumerations.
func (s SessionStart) Validate() error {
	if s.SubscriptionProfile != "" && (!subscriptionName.MatchString(s.SubscriptionProfile) || s.SubscriptionProfile == "default" || s.TokenSource != TokenSourceCustomer || (s.Backend != "claude-code" && s.Backend != "codex")) {
		return invalid("subscriptionProfile: this backend and token source do not take it")
	}
	if err := requireField("sessionId", s.SessionID); err != nil {
		return err
	}
	if err := requireField("backend", s.Backend); err != nil {
		return err
	}
	if err := requireOneOf("mode", s.Mode, Modes); err != nil {
		return err
	}
	if err := requireOneOf("tokenSource", s.TokenSource, TokenSources); err != nil {
		return err
	}
	if s.SizeTier != "" {
		if err := requireOneOf("sizeTier", s.SizeTier, SandboxSizes); err != nil {
			return err
		}
	}
	if s.BudgetLimitCents < 0 || s.TTLSeconds < 0 {
		return invalid("budgetLimitCents and ttlSeconds must be 0 or more")
	}
	if err := s.Actor.Validate(); err != nil {
		return err
	}
	return s.Origin.Validate()
}

// StreamOpen tells a host to start a run of a viewer stream. Epoch numbers
// the run from 1; a re-open sends the same stream with the next epoch, and
// the host restarts the stream at seq 1. ControlID is StreamOpenControlID of
// the stream and epoch, so a host that gets a run twice starts it once.
type StreamOpen struct {
	SessionID string `json:"sessionId"`
	StreamID  string `json:"streamId"`
	Epoch     int64  `json:"epoch"`
	ControlID string `json:"controlId"`
	Open
	Interactive bool  `json:"interactive"`
	Actor       Actor `json:"actor"`
}

// StreamOpenControlID is the controlId of the stream.open of one run of a
// stream.
func StreamOpenControlID(streamID string, epoch int64) string {
	return streamID + ":" + strconv.FormatInt(epoch, 10)
}

// MessageType returns TypeStreamOpen.
func (StreamOpen) MessageType() string { return TypeStreamOpen }

// Validate checks the ids and the stream source.
func (s StreamOpen) Validate() error {
	if err := requireField("sessionId", s.SessionID); err != nil {
		return err
	}
	if err := requireField("streamId", s.StreamID); err != nil {
		return err
	}
	if s.Epoch < 1 {
		return invalid("a stream.open needs an epoch of 1 or more")
	}
	if s.ControlID != StreamOpenControlID(s.StreamID, s.Epoch) {
		return invalid("the controlId of a stream.open is <streamId>:<epoch>")
	}
	if err := s.Actor.Validate(); err != nil {
		return err
	}
	if err := s.Open.Validate(); err != nil {
		return err
	}
	spec, _ := SpecOf(s.Kind)
	return spec.checkInteractive(s.Interactive)
}

// StreamJoin asks Nullify for a grant to view a stream. A viewer sends it to
// join and again every StreamGrantRenewal while it views, and stops after it
// gets a close frame of the stream. A join of a stream that its host stopped
// for no viewer, for no activity or after a viewer close opens it again.
type StreamJoin struct {
	StreamID string `json:"streamId"`
}

// MessageType returns TypeStreamJoin.
func (StreamJoin) MessageType() string { return TypeStreamJoin }

// Validate checks the stream id.
func (j StreamJoin) Validate() error {
	return requireField("streamId", j.StreamID)
}

// StreamJoined grants a viewer the stream until ExpiresAt. Epoch is the
// current run of the stream. MayInput reports whether the viewer may send
// input and resize frames, or on an InputDrivers stream, which takes the
// requests of every viewer, whether the viewer may write. It is decided at
// each join and renewal, so a change of the person in control of the session
// reaches a viewer at its next renewal.
type StreamJoined struct {
	StreamID  string    `json:"streamId"`
	Epoch     int64     `json:"epoch"`
	MayInput  bool      `json:"mayInput"`
	ExpiresAt time.Time `json:"expiresAt"`
}

// MessageType returns TypeStreamJoined.
func (StreamJoined) MessageType() string { return TypeStreamJoined }

// Validate checks the stream, the epoch and the expiry.
func (j StreamJoined) Validate() error {
	if err := requireField("streamId", j.StreamID); err != nil {
		return err
	}
	if j.Epoch < 1 || j.ExpiresAt.IsZero() {
		return invalid("a stream.joined needs an epoch of 1 or more and expiresAt")
	}
	return nil
}

// PresenceFrame describes one active viewer of an agent session.
type PresenceFrame struct {
	UserID    string    `json:"userId"`
	Name      string    `json:"name,omitempty"`
	Client    string    `json:"client,omitempty"`
	Panel     string    `json:"panel,omitempty"`
	Path      string    `json:"path,omitempty"`
	UpdatedAt time.Time `json:"updatedAt"`
}

// Validate checks the required fields of a presence frame.
func (p PresenceFrame) Validate() error {
	if err := requireField("userId", p.UserID); err != nil {
		return err
	}
	if p.UpdatedAt.IsZero() {
		return invalid("a presence frame needs updatedAt")
	}
	return nil
}

// Presence reports a viewer's live activity on an agent session, or broadcasts
// the active viewers of that session to its participants.
type Presence struct {
	SessionID string          `json:"sessionId"`
	Panel     string          `json:"panel,omitempty"`
	Path      string          `json:"path,omitempty"`
	Client    string          `json:"client,omitempty"`
	Name      string          `json:"name,omitempty"`
	Leaving   bool            `json:"leaving,omitempty"`
	Viewers   []PresenceFrame `json:"viewers,omitempty"`
}

// MessageType returns TypePresence.
func (Presence) MessageType() string { return TypePresence }

// Validate checks the session id and every viewer frame.
func (p Presence) Validate() error {
	if err := requireField("sessionId", p.SessionID); err != nil {
		return err
	}
	for _, v := range p.Viewers {
		if err := v.Validate(); err != nil {
			return err
		}
	}
	return nil
}

// Error refuses a message.
type Error struct {
	Code    string `json:"code"`
	Message string `json:"message,omitempty"`
	// RefID is the id of the message refused.
	RefID string `json:"refId,omitempty"`
	// StreamID and Seq name the stream frame refused, so a viewer can tell
	// which stream and which input or resize it was. A refused viewer
	// frame does not close the view.
	StreamID string `json:"streamId,omitempty"`
	Seq      int64  `json:"seq,omitempty"`
}

// MessageType returns TypeError.
func (Error) MessageType() string { return TypeError }

// Validate checks the code.
func (e Error) Validate() error {
	return requireField("code", e.Code)
}

var newBody = map[string]func() Body{
	TypeHello:            func() Body { return &Hello{} },
	TypeSessionOpen:      func() Body { return &SessionOpen{} },
	TypeEvents:           func() Body { return &Events{} },
	TypeRequest:          func() Body { return &Request{} },
	TypeRequestCancel:    func() Body { return &RequestCancel{} },
	TypeRequestAck:       func() Body { return &RequestAck{} },
	TypeRequestCancelAck: func() Body { return &RequestCancelAck{} },
	TypeHeartbeat:        func() Body { return &Heartbeat{} },
	TypeCommandAck:       func() Body { return &CommandAck{} },
	TypeSessionStatus:    func() Body { return &SessionStatus{} },
	TypeHelloOK:          func() Body { return &HelloOK{} },
	TypeSessionOpened:    func() Body { return &SessionOpened{} },
	TypeSessionDenied:    func() Body { return &SessionDenied{} },
	TypeAck:              func() Body { return &Ack{} },
	TypeCommand:          func() Body { return &Command{} },
	TypeAnswer:           func() Body { return &Answer{} },
	TypeSessionStart:     func() Body { return &SessionStart{} },
	TypeStreamOpen:       func() Body { return &StreamOpen{} },
	TypeStreamJoin:       func() Body { return &StreamJoin{} },
	TypeStreamJoined:     func() Body { return &StreamJoined{} },
	TypePresence:         func() Body { return &Presence{} },
	TypeError:            func() Body { return &Error{} },
}

// sessionScoped lists the message types whose envelope must name a session.
var sessionScoped = []string{TypeEvents, TypeRequest, TypeRequestCancel, TypeSessionStatus}

// MessageTypes lists every agent message type.
func MessageTypes() []string {
	types := make([]string, 0, len(newBody))
	for t := range newBody {
		types = append(types, t)
	}
	slices.Sort(types)
	return types
}

// HostToken is the reply of POST /manager/agent-hosts/enroll, redeem and
// renew. Nullify returns the token once.
type HostToken struct {
	HostID      string    `json:"hostId"`
	HostToken   string    `json:"hostToken"`
	ExpiresAt   time.Time `json:"expiresAt"`
	Kind        string    `json:"kind"`
	OwnerUserID string    `json:"ownerUserId"`
}

// Validate checks that the reply is complete.
func (t HostToken) Validate() error {
	if t.HostID == "" || t.HostToken == "" || t.ExpiresAt.IsZero() {
		return invalid("a host token reply needs hostId, hostToken and expiresAt")
	}
	if err := requireOneOf("kind", t.Kind, []string{HostLaptop, HostServer}); err != nil {
		return err
	}
	return requireField("ownerUserId", t.OwnerUserID)
}

// LinkToken is the reply of POST /manager/agent-hosts/link-token: a
// short-lived agent link token for host:<hostId>. TenantID is not secret.
type LinkToken struct {
	Token     string    `json:"token"`
	ExpiresAt time.Time `json:"expiresAt"`
	TenantID  string    `json:"tenantId"`
}

// Validate checks that the reply is complete.
func (t LinkToken) Validate() error {
	if t.Token == "" || t.ExpiresAt.IsZero() {
		return invalid("a link token reply needs token and expiresAt")
	}
	return requireField("tenantId", t.TenantID)
}
