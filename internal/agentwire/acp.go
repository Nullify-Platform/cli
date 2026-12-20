// Written from the agent platform contract (docs/architecture/agent-platform.md section 4.4 at nullify
// 6f7f2d9aff0). make fetch-agentwire replaces this file with hyperdrive/pkg/lib/agentwire. DO NOT EDIT.

package agentwire

import "encoding/json"

// ACP v1 SessionUpdate discriminators
// (https://agentclientprotocol.com/protocol/v1/schema).
const (
	UpdateUserMessage       = "user_message_chunk"
	UpdateAgentMessage      = "agent_message_chunk"
	UpdateAgentThought      = "agent_thought_chunk"
	UpdateToolCall          = "tool_call"
	UpdateToolCallUpdate    = "tool_call_update"
	UpdatePlan              = "plan"
	UpdateAvailableCommands = "available_commands_update"
	UpdateCurrentMode       = "current_mode_update"
)

// ACP v1 tool kinds.
const (
	ToolKindRead    = "read"
	ToolKindEdit    = "edit"
	ToolKindDelete  = "delete"
	ToolKindMove    = "move"
	ToolKindSearch  = "search"
	ToolKindExecute = "execute"
	ToolKindThink   = "think"
	ToolKindFetch   = "fetch"
	ToolKindOther   = "other"
)

// ACP v1 tool call statuses.
const (
	ToolPending    = "pending"
	ToolInProgress = "in_progress"
	ToolCompleted  = "completed"
	ToolFailed     = "failed"
)

// SessionUpdate is an ACP v1 SessionUpdate. One struct carries every variant;
// SessionUpdate names the variant and the fields of other variants are empty.
type SessionUpdate struct {
	SessionUpdate string `json:"sessionUpdate"`

	// user_message_chunk, agent_message_chunk, agent_thought_chunk.
	Content *ContentBlock `json:"content,omitempty"`

	// tool_call, tool_call_update.
	ToolCallID  string            `json:"toolCallId,omitempty"`
	Title       string            `json:"title,omitempty"`
	Kind        string            `json:"kind,omitempty"`
	Status      string            `json:"status,omitempty"`
	RawInput    json.RawMessage   `json:"rawInput,omitempty"`
	RawOutput   json.RawMessage   `json:"rawOutput,omitempty"`
	ToolContent []ToolCallContent `json:"-"`
	Locations   []ToolLocation    `json:"locations,omitempty"`

	// plan.
	Entries []PlanEntry `json:"entries,omitempty"`

	// available_commands_update.
	AvailableCommands []AvailableCommand `json:"availableCommands,omitempty"`

	// current_mode_update.
	CurrentModeID string `json:"currentModeId,omitempty"`

	Meta *UpdateMeta `json:"_meta,omitempty"`
}

type sessionUpdateJSON SessionUpdate

// MarshalJSON writes tool call content under "content", the name that the
// message variants use for a single block.
func (u SessionUpdate) MarshalJSON() ([]byte, error) {
	if !u.isTool() {
		return json.Marshal(sessionUpdateJSON(u))
	}
	plain := sessionUpdateJSON(u)
	plain.Content = nil
	return json.Marshal(struct {
		sessionUpdateJSON
		Content []ToolCallContent `json:"content,omitempty"`
	}{plain, u.ToolContent})
}

// UnmarshalJSON reads "content" as a block or as tool call content by variant.
func (u *SessionUpdate) UnmarshalJSON(data []byte) error {
	var probe struct {
		SessionUpdate string `json:"sessionUpdate"`
	}
	if err := json.Unmarshal(data, &probe); err != nil {
		return err
	}
	if probe.SessionUpdate != UpdateToolCall && probe.SessionUpdate != UpdateToolCallUpdate {
		return json.Unmarshal(data, (*sessionUpdateJSON)(u))
	}

	tool := struct {
		*sessionUpdateJSON
		Content []ToolCallContent `json:"content,omitempty"`
	}{sessionUpdateJSON: (*sessionUpdateJSON)(u)}
	if err := json.Unmarshal(data, &tool); err != nil {
		return err
	}
	u.Content = nil
	u.ToolContent = tool.Content
	return nil
}

func (u SessionUpdate) isTool() bool {
	return u.SessionUpdate == UpdateToolCall || u.SessionUpdate == UpdateToolCallUpdate
}

// ContentBlock is an ACP v1 content block. Only text and resource links are
// produced.
type ContentBlock struct {
	Type string `json:"type"`
	Text string `json:"text,omitempty"`
	URI  string `json:"uri,omitempty"`
	Name string `json:"name,omitempty"`
}

// ToolCallContent is ACP v1 tool call content: "content" or "diff".
type ToolCallContent struct {
	Type    string        `json:"type"`
	Content *ContentBlock `json:"content,omitempty"`
	Path    string        `json:"path,omitempty"`
	OldText *string       `json:"oldText,omitempty"`
	NewText string        `json:"newText,omitempty"`
}

// ToolLocation is a file a tool call touches.
type ToolLocation struct {
	Path string `json:"path"`
	Line int    `json:"line,omitempty"`
}

// PlanEntry is one ACP v1 plan entry.
type PlanEntry struct {
	Content  string `json:"content"`
	Priority string `json:"priority,omitempty"`
	Status   string `json:"status"`
}

// AvailableCommand is one ACP v1 slash command.
type AvailableCommand struct {
	Name        string `json:"name"`
	Description string `json:"description,omitempty"`
	Interactive bool   `json:"-"`
}

// UpdateMeta holds the Nullify fields of a session update.
type UpdateMeta struct {
	Nullify UpdateNullify `json:"nullify"`
}

// UpdateNullify holds the Nullify fields of a session update.
type UpdateNullify struct {
	// Src is the agent store position the event was imported from.
	Src              *Source `json:"src,omitempty"`
	Complete         bool    `json:"complete,omitempty"`
	ParentToolCallID string  `json:"parent_tool_call_id,omitempty"`
	ThinkingTokens   int64   `json:"thinking_tokens,omitempty"`
	DurationMS       int64   `json:"duration_ms,omitempty"`
	Outcome          string  `json:"outcome,omitempty"`
	Reason           string  `json:"reason,omitempty"`
	InputID          string  `json:"input_id,omitempty"`
	Origin           string  `json:"origin,omitempty"`
	Device           string  `json:"device,omitempty"`
	Imported         bool    `json:"imported,omitempty"`
	ToolName         string  `json:"tool_name,omitempty"`
	BlobRef          string  `json:"blob_ref,omitempty"`
	Truncated        bool    `json:"truncated,omitempty"`
}

// Source is a position in an agent's own store. For Claude it is the
// transcript path, the byte offset after the entry and the entry uuid. For
// Codex it is the thread id and the item id.
type Source struct {
	Path   string `json:"path,omitempty"`
	Offset int64  `json:"off,omitempty"`
	UUID   string `json:"uuid,omitempty"`
	Thread string `json:"thread,omitempty"`
	Item   string `json:"item,omitempty"`
}
