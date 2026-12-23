// Package chat is the client for the Nullify chat: wire types, tenant mapping, a websocket session with reconnect
// and resume, turn tracking, the REST calls that the chat needs and the result submission for local tool calls. It
// contains no terminal UI code.
package chat

import "encoding/json"

// ProtocolVersion is the broadcast protocol version that this client reads.
const ProtocolVersion = 1

// Status values of chat frames. A frame with a status other than StatusInProgress ends its turn.
const (
	StatusInProgress  = "In Progress"
	StatusErrored     = "Errored"
	StatusFinished    = "Finished"
	StatusSurrendered = "Surrendered"
	StatusCancelled   = "Cancelled"
)

// Envelope is one frame from the broadcast websocket.
type Envelope struct {
	V      int             `json:"v"`
	Type   string          `json:"type"`
	Topic  string          `json:"topic"`
	ID     string          `json:"id"`
	Cursor string          `json:"cursor,omitempty"`
	Data   json.RawMessage `json:"data"`
}

// Frame is a decoded chat frame.
type Frame interface {
	FrameType() string
}

// ResponseFrame carries the reply text. While Status is StatusInProgress, Message holds the cumulative text so far.
type ResponseFrame struct {
	RequestID string `json:"requestId,omitempty"`
	Status    string `json:"status"`
	Message   string `json:"message"`
	MessageID string `json:"messageId,omitempty"`
}

// FrameType returns the frame type.
func (ResponseFrame) FrameType() string { return "chat.response" }

// ErrorFrame reports a failed request. ActionID set means that it answers an approval decision, and CancelRequestID
// set means that it refuses a stop; neither ends a turn.
type ErrorFrame struct {
	RequestID       string `json:"requestId,omitempty"`
	ActionID        string `json:"actionId,omitempty"`
	CancelRequestID string `json:"cancelRequestId,omitempty"`
	Status          string `json:"status"`
	Message         string `json:"message"`
}

// FrameType returns the frame type.
func (ErrorFrame) FrameType() string { return "chat.error" }

// StatusMessageFrame is a short progress text.
type StatusMessageFrame struct {
	RequestID string `json:"requestId,omitempty"`
	Status    string `json:"status"`
	Message   string `json:"message"`
}

// FrameType returns the frame type.
func (StatusMessageFrame) FrameType() string { return "chat.statusMessage" }

// ToolCallFrame is the legacy text form of a server tool call.
type ToolCallFrame struct {
	RequestID string `json:"requestId,omitempty"`
	Status    string `json:"status"`
	Message   string `json:"message"`
}

// FrameType returns the frame type.
func (ToolCallFrame) FrameType() string { return "chat.toolCall" }

// SubtaskStartFrame reports that a sub-task started.
type SubtaskStartFrame struct {
	TaskName    string `json:"taskName"`
	RequestID   string `json:"requestId,omitempty"`
	Status      string `json:"status"`
	TaskID      string `json:"taskId"`
	Description string `json:"description"`
}

// FrameType returns the frame type.
func (SubtaskStartFrame) FrameType() string { return "chat.subagentStart" }

// Label returns the public name of a task.
func (f SubtaskStartFrame) Label() string {
	if name := SafeLine(f.TaskName); name != "" && len(name) <= 72 {
		return name
	}
	return "Background task"
}

// SubtaskThoughtFrame is the latest progress note of a sub-task.
type SubtaskThoughtFrame struct {
	RequestID string `json:"requestId,omitempty"`
	Status    string `json:"status"`
	TaskID    string `json:"taskId"`
	Thought   string `json:"thought"`
}

// FrameType returns the frame type.
func (SubtaskThoughtFrame) FrameType() string { return "chat.subagentThought" }

// SubtaskEndFrame reports that a sub-task ended.
type SubtaskEndFrame struct {
	RequestID  string `json:"requestId,omitempty"`
	Status     string `json:"status"`
	TaskID     string `json:"taskId"`
	Summary    string `json:"summary"`
	DurationMs int    `json:"durationMs"`
}

// FrameType returns the frame type.
func (SubtaskEndFrame) FrameType() string { return "chat.subagentEnd" }

// ToolStartFrame reports that a server tool call started.
type ToolStartFrame struct {
	RequestID   string         `json:"requestId,omitempty"`
	Status      string         `json:"status"`
	TaskID      string         `json:"taskId"`
	ToolName    string         `json:"toolName"`
	DisplayName string         `json:"displayName"`
	Params      map[string]any `json:"params"`
}

// FrameType returns the frame type.
func (ToolStartFrame) FrameType() string { return "chat.toolCallStart" }

// ToolResultFrame reports that a server tool call ended.
type ToolResultFrame struct {
	RequestID   string `json:"requestId,omitempty"`
	Status      string `json:"status"`
	TaskID      string `json:"taskId"`
	ToolName    string `json:"toolName"`
	DisplayName string `json:"displayName"`
	Success     bool   `json:"success"`
	Summary     string `json:"summary"`
	DurationMs  int    `json:"durationMs"`
}

// FrameType returns the frame type.
func (ToolResultFrame) FrameType() string { return "chat.toolCallResult" }

// PendingActionFrame asks the user to approve an action on the server.
type PendingActionFrame struct {
	RequestID   string         `json:"requestId,omitempty"`
	Status      string         `json:"status"`
	ActionID    string         `json:"actionId"`
	ToolName    string         `json:"toolName"`
	DisplayName string         `json:"displayName"`
	Description string         `json:"description"`
	Params      map[string]any `json:"params"`
	Severity    string         `json:"severity"`
}

// FrameType returns the frame type.
func (PendingActionFrame) FrameType() string { return "chat.pendingAction" }

// ActionCancelled is the status of an action whose reply stopped before the user answered.
const ActionCancelled = "cancelled"

// ActionResultFrame reports the result of an approved or denied action.
type ActionResultFrame struct {
	Status       string `json:"status"`
	Message      string `json:"message"`
	ActionID     string `json:"actionId"`
	ActionStatus string `json:"actionStatus"`
	Result       string `json:"result,omitempty"`
}

// FrameType returns the frame type.
func (ActionResultFrame) FrameType() string { return "chat.actionResult" }

// TitleFrame sets the chat title.
type TitleFrame struct {
	RequestID string `json:"requestId,omitempty"`
	Title     string `json:"title"`
}

// FrameType returns the frame type.
func (TitleFrame) FrameType() string { return "chat.chatTitle" }

// AnswerCard is a structured card shown after the reply text.
type AnswerCard struct {
	Kind          string         `json:"kind"`
	Severity      string         `json:"severity,omitempty"`
	Headline      string         `json:"headline"`
	Body          string         `json:"body,omitempty"`
	Callout       string         `json:"callout,omitempty"`
	Facts         []AnswerFact   `json:"facts,omitempty"`
	Chips         []string       `json:"chips,omitempty"`
	Actions       []AnswerAction `json:"actions,omitempty"`
	Options       []string       `json:"options,omitempty"`
	OptionsPrompt string         `json:"optionsPrompt,omitempty"`
	CTA           string         `json:"cta,omitempty"`
}

// AnswerFact is one label and value of a card.
type AnswerFact struct {
	Label string `json:"label"`
	Value string `json:"value"`
}

// AnswerAction is one link of a card.
type AnswerAction struct {
	Label string `json:"label"`
	URL   string `json:"url"`
}

// AnswerCardsFrame carries the cards of one reply.
type AnswerCardsFrame struct {
	RequestID string       `json:"requestId,omitempty"`
	Status    string       `json:"status"`
	Cards     []AnswerCard `json:"cards"`
}

// FrameType returns the frame type.
func (AnswerCardsFrame) FrameType() string { return "chat.answerCards" }

// ResultCard is one record of a change that the reply made.
type ResultCard struct {
	Type string          `json:"type"`
	Data json.RawMessage `json:"data"`
}

// ResultCardsFrame carries the result cards of one reply.
type ResultCardsFrame struct {
	RequestID string       `json:"requestId,omitempty"`
	Status    string       `json:"status"`
	Cards     []ResultCard `json:"cards"`
}

// FrameType returns the frame type.
func (ResultCardsFrame) FrameType() string { return "chat.resultCards" }

// LocalToolCallFrame asks the client that sent turn RequestID to run one of its declared local tools.
type LocalToolCallFrame struct {
	RequestID string          `json:"requestId"`
	Status    string          `json:"status"`
	CallID    string          `json:"callId"`
	ToolName  string          `json:"toolName"`
	Input     json.RawMessage `json:"input"`
	Deadline  string          `json:"deadline"`
}

// FrameType returns the frame type.
func (LocalToolCallFrame) FrameType() string { return "chat.localToolCall" }

// OversizedFrame replaces a frame that was too large to deliver.
type OversizedFrame struct {
	OriginalType string `json:"originalType"`
	Bytes        int    `json:"bytes"`
	Limit        int    `json:"limit"`
}

// FrameType returns the frame type.
func (OversizedFrame) FrameType() string { return "frame.oversized" }

// SubscriptionCursorFrame acknowledges a subscription.
type SubscriptionCursorFrame struct{}

// FrameType returns the frame type.
func (SubscriptionCursorFrame) FrameType() string { return "subscription.cursor" }

// SubscriptionErrorFrame refuses a subscription.
type SubscriptionErrorFrame struct {
	Code    string `json:"code"`
	Message string `json:"message"`
}

// FrameType returns the frame type.
func (SubscriptionErrorFrame) FrameType() string { return "subscription.error" }

// UnknownFrame is a frame type that this client does not know. The client ignores it.
type UnknownFrame struct {
	Type string
}

// FrameType returns the frame type.
func (f UnknownFrame) FrameType() string { return f.Type }

// LocalToolDeclaration declares one local tool in sendMessage.
type LocalToolDeclaration struct {
	Name        string          `json:"name"`
	Description string          `json:"description"`
	InputSchema json.RawMessage `json:"inputSchema"`
}

// ModeReview is the Message.Mode of a security review of a local change. Send it only when General.ReviewMode is set.
const ModeReview = "review"

// LocalRepository names the git repository of the folder where the CLI runs. Remote is host/owner/name from the git
// remote, with no scheme and no credentials, and Branch is the checked-out branch. Nullify binds it to a repository of
// the organisation and never uses it for authorization.
type LocalRepository struct {
	Remote string `json:"remote"`
	Branch string `json:"branch,omitempty"`
}

// Message is one user message to send.
type Message struct {
	ModelID           string
	RequestID         string
	Text              string
	ExtraSystemPrompt string
	LocalTools        []LocalToolDeclaration
	// LocalRepository is the repository of the working folder. It is nil outside a git repository with a remote.
	LocalRepository *LocalRepository
	// Mode is empty for a normal turn, or ModeReview.
	Mode string
}

type subscribeAction struct {
	Action        string `json:"action"`
	RunKind       string `json:"runKind"`
	RunID         string `json:"runId"`
	SinceID       string `json:"sinceId,omitempty"`
	StartAtLatest bool   `json:"startAtLatest,omitempty"`
}

type pingAction struct {
	Action string `json:"action"`
}

type sendMessageAction struct {
	ModelID           string                 `json:"modelId,omitempty"`
	Action            string                 `json:"action"`
	ChatID            string                 `json:"chatID"`
	RequestID         string                 `json:"requestId"`
	Message           string                 `json:"message"`
	ExtraSystemPrompt string                 `json:"extraSystemPrompt"`
	OwnerProvider     OwnerProvider          `json:"ownerProvider"`
	ApprovalsEnabled  bool                   `json:"approvalsEnabled"`
	LocalTools        []LocalToolDeclaration `json:"localTools,omitempty"`
	LocalRepository   *LocalRepository       `json:"localRepository,omitempty"`
	Mode              string                 `json:"mode,omitempty"`
}

type controlAction struct {
	Action    string `json:"action"`
	ChatID    string `json:"chatID"`
	TenantID  string `json:"tenantID"`
	RequestID string `json:"requestId,omitempty"`
	ActionID  string `json:"actionId,omitempty"`
}
