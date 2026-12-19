// Package sandboxcli provides a typed HTTP client and live event follower for
// Nullify Cloud Agent Sandboxes.
package sandboxcli

import (
	"encoding/json"
	"strings"
	"time"
)

// Sandbox mode, backend, runtime, control, and approval constants.
const (
	ModeCoding   = "coding"
	ModeSecurity = "security"

	ActionPause  = "pause"
	ActionResume = "resume"
	ActionStop   = "stop"
	ActionKill   = "kill"

	DecisionApproved = "approved"
	DecisionDenied   = "denied"
)

// CreateRequest is the payload for POST /manager/sandboxes.
type CreateRequest struct {
	Mode             string `json:"mode"`
	AgentBackend     string `json:"agentBackend,omitempty"`
	Model            string `json:"model,omitempty"`
	RepositoryID     string `json:"repositoryId,omitempty"`
	RepoName         string `json:"repoName,omitempty"`
	Branch           string `json:"branch,omitempty"`
	Prompt           string `json:"prompt"`
	RuntimeKind      string `json:"runtimeKind,omitempty"`
	BudgetLimitCents int64  `json:"budgetLimitCents,omitempty"`
	TTLSeconds       int64  `json:"ttlSeconds,omitempty"`
}

// PendingApproval describes an approval gate waiting on a user decision.
type PendingApproval struct {
	ID             string     `json:"id,omitempty"`
	SessionID      string     `json:"sessionId,omitempty"`
	ActionKind     string     `json:"actionKind,omitempty"`
	Title          string     `json:"title,omitempty"`
	Description    string     `json:"description,omitempty"`
	Command        string     `json:"command,omitempty"`
	RiskLevel      string     `json:"riskLevel,omitempty"`
	Status         string     `json:"status,omitempty"`
	Summary        string     `json:"summary,omitempty"`
	DecidedBy      string     `json:"decidedBy,omitempty"`
	DecisionReason string     `json:"decisionReason,omitempty"`
	DecidedAt      *time.Time `json:"decidedAt,omitempty"`
	ExpiresAt      *time.Time `json:"expiresAt,omitempty"`
	CreatedAt      *time.Time `json:"createdAt,omitempty"`
}

// EffectiveSummary returns the most descriptive human-readable summary for the approval.
func (a PendingApproval) EffectiveSummary() string {
	for _, s := range []string{a.Summary, a.Title, a.Description, a.Command, a.ActionKind} {
		if trimmed := strings.TrimSpace(s); trimmed != "" {
			return trimmed
		}
	}
	return ""
}

// Sandbox describes one cloud agent sandbox session.
type Sandbox struct {
	ID               string            `json:"id,omitempty"`
	SessionID        string            `json:"sessionId,omitempty"`
	Mode             string            `json:"mode,omitempty"`
	AgentBackend     string            `json:"agentBackend,omitempty"`
	Model            string            `json:"model,omitempty"`
	Status           string            `json:"status,omitempty"`
	StatusReason     string            `json:"statusReason,omitempty"`
	UserID           string            `json:"userId,omitempty"`
	UserEmail        string            `json:"userEmail,omitempty"`
	RepositoryID     string            `json:"repositoryId,omitempty"`
	RepoName         string            `json:"repoName,omitempty"`
	Branch           string            `json:"branch,omitempty"`
	BaseBranch       string            `json:"baseBranch,omitempty"`
	Prompt           string            `json:"prompt,omitempty"`
	RuntimeKind      string            `json:"runtimeKind,omitempty"`
	RuntimeHandle    string            `json:"runtimeHandle,omitempty"`
	BudgetLimitCents int64             `json:"budgetLimitCents,omitempty"`
	SpentCents       int64             `json:"spentCents,omitempty"`
	TTLSeconds       int32             `json:"ttlSeconds,omitempty"`
	Summary          string            `json:"summary,omitempty"`
	DiffSummary      string            `json:"diffSummary,omitempty"`
	DiffFilesChanged int32             `json:"diffFilesChanged,omitempty"`
	Error            string            `json:"error,omitempty"`
	PRURL            string            `json:"prUrl,omitempty"`
	PRNumber         int32             `json:"prNumber,omitempty"`
	PRBranch         string            `json:"prBranch,omitempty"`
	LastSeq          int64             `json:"lastSeq,omitempty"`
	PendingApproval  *PendingApproval  `json:"pendingApproval,omitempty"`
	Approvals        []PendingApproval `json:"approvals,omitempty"`
	StartedAt        *time.Time        `json:"startedAt,omitempty"`
	ExpiresAt        *time.Time        `json:"expiresAt,omitempty"`
	CreatedAt        *time.Time        `json:"createdAt,omitempty"`
	UpdatedAt        *time.Time        `json:"updatedAt,omitempty"`
	CompletedAt      *time.Time        `json:"completedAt,omitempty"`
}

// EffectiveID returns SessionID when set, otherwise ID.
func (s Sandbox) EffectiveID() string {
	if s.SessionID != "" {
		return s.SessionID
	}
	return s.ID
}

// ActivePendingApproval returns PendingApproval when set, otherwise the first pending entry from Approvals.
func (s Sandbox) ActivePendingApproval() *PendingApproval {
	if s.PendingApproval != nil {
		cp := *s.PendingApproval
		if cp.Summary == "" {
			cp.Summary = cp.EffectiveSummary()
		}
		return &cp
	}
	for i := range s.Approvals {
		status := strings.ToLower(strings.TrimSpace(s.Approvals[i].Status))
		if status == "" || status == "pending" {
			cp := s.Approvals[i]
			if cp.Summary == "" {
				cp.Summary = cp.EffectiveSummary()
			}
			return &cp
		}
	}
	return nil
}

// EffectiveSummary returns the best available status or diff summary for the sandbox.
func (s Sandbox) EffectiveSummary() string {
	for _, candidate := range []string{s.Summary, s.DiffSummary, s.StatusReason, s.Error, s.Branch} {
		if trimmed := strings.TrimSpace(candidate); trimmed != "" {
			return trimmed
		}
	}
	return ""
}

// IsTerminalStatus reports whether status represents a finished sandbox.
func IsTerminalStatus(status string) bool {
	switch strings.ToLower(strings.TrimSpace(status)) {
	case "completed", "failed", "stopped", "killed", "timed_out", "cancelled", "canceled":
		return true
	default:
		return false
	}
}

// ListParams holds optional filters for GET /manager/sandboxes.
type ListParams struct {
	UserID       string
	Status       string
	Mode         string
	RepositoryID string
	Limit        int
	Offset       int
}

// ListResponse wraps the list of sandboxes returned by GET /manager/sandboxes.
type ListResponse struct {
	Sessions  []Sandbox `json:"sessions,omitempty"`
	Sandboxes []Sandbox `json:"sandboxes,omitempty"`
	Items     []Sandbox `json:"items,omitempty"`
	Total     int       `json:"total,omitempty"`
}

// All returns the normalized slice of sandboxes regardless of wrapper field name.
func (r ListResponse) All() []Sandbox {
	if len(r.Sessions) > 0 {
		return r.Sessions
	}
	if len(r.Sandboxes) > 0 {
		return r.Sandboxes
	}
	return r.Items
}

// Event represents one ordered event in GET /manager/sandboxes/{sessionId}/events.
type Event struct {
	ID              string          `json:"id,omitempty"`
	SessionID       string          `json:"sessionId,omitempty"`
	Seq             uint64          `json:"seq"`
	EventType       string          `json:"eventType,omitempty"`
	Type            string          `json:"type,omitempty"`
	Kind            string          `json:"kind,omitempty"`
	Role            string          `json:"role,omitempty"`
	Stream          string          `json:"stream,omitempty"`
	Content         string          `json:"content,omitempty"`
	Data            string          `json:"data,omitempty"`
	ToolName        string          `json:"toolName,omitempty"`
	ToolCallID      string          `json:"toolCallId,omitempty"`
	ToolArgsSummary string          `json:"toolArgsSummary,omitempty"`
	ToolOK          *bool           `json:"toolOk,omitempty"`
	InputTokens     int64           `json:"inputTokens,omitempty"`
	OutputTokens    int64           `json:"outputTokens,omitempty"`
	CostCents       int64           `json:"costCents,omitempty"`
	Status          string          `json:"status,omitempty"`
	ApprovalID      string          `json:"approvalId,omitempty"`
	CreatedAt       *time.Time      `json:"createdAt,omitempty"`
	Timestamp       *time.Time      `json:"timestamp,omitempty"`
	Payload         json.RawMessage `json:"payload,omitempty"`
}

// EffectiveType returns EventType if set, otherwise Type, otherwise Kind.
func (e Event) EffectiveType() string {
	if e.EventType != "" {
		return e.EventType
	}
	if e.Type != "" {
		return e.Type
	}
	return e.Kind
}

// EffectiveTime returns CreatedAt when set, otherwise Timestamp.
func (e Event) EffectiveTime() *time.Time {
	if e.CreatedAt != nil {
		return e.CreatedAt
	}
	return e.Timestamp
}

// Text returns the event's primary textual payload.
func (e Event) Text() string {
	if e.Content != "" {
		return e.Content
	}
	if e.Data != "" {
		return e.Data
	}
	if e.ToolName != "" {
		if e.ToolArgsSummary != "" {
			return e.ToolName + " " + e.ToolArgsSummary
		}
		return e.ToolName
	}
	return ""
}

// EventsResponse is returned by GET /manager/sandboxes/{sessionId}/events.
type EventsResponse struct {
	Events  []Event `json:"events"`
	LastSeq int64   `json:"lastSeq,omitempty"`
	NextSeq uint64  `json:"nextSeq,omitempty"`
	HasMore bool    `json:"hasMore,omitempty"`
	Status  string  `json:"status,omitempty"`
}

// EffectiveLastSeq returns the highest known sequence cursor across LastSeq, NextSeq, and Events.
func (r EventsResponse) EffectiveLastSeq() uint64 {
	var best uint64
	if r.LastSeq > 0 {
		best = uint64(r.LastSeq)
	}
	if r.NextSeq > best {
		best = r.NextSeq
	}
	for _, ev := range r.Events {
		if ev.Seq > best {
			best = ev.Seq
		}
	}
	return best
}

// MessageRequest is the payload for POST /manager/sandboxes/{sessionId}/messages.
type MessageRequest struct {
	Content string `json:"content"`
	Steer   bool   `json:"steer,omitempty"`
}

// ControlRequest is the payload for POST /manager/sandboxes/{sessionId}/control.
type ControlRequest struct {
	Action string `json:"action"`
	Reason string `json:"reason,omitempty"`
}

// ApprovalRequest is the payload for POST /manager/sandboxes/{sessionId}/approvals/{approvalId}.
type ApprovalRequest struct {
	Decision string `json:"decision"`
	Reason   string `json:"reason,omitempty"`
}

// DiffFile describes one changed file in a sandbox diff response.
type DiffFile struct {
	Path      string `json:"path"`
	Status    string `json:"status,omitempty"`
	Additions int    `json:"additions,omitempty"`
	Deletions int    `json:"deletions,omitempty"`
}

// DiffResponse is returned by GET /manager/sandboxes/{sessionId}/diff.
type DiffResponse struct {
	SessionID    string     `json:"sessionId,omitempty"`
	Diff         string     `json:"diff"`
	Patch        string     `json:"patch,omitempty"`
	BaseBranch   string     `json:"baseBranch,omitempty"`
	Branch       string     `json:"branch,omitempty"`
	HeadBranch   string     `json:"headBranch,omitempty"`
	FilesChanged int32      `json:"filesChanged,omitempty"`
	Summary      string     `json:"summary,omitempty"`
	Files        []DiffFile `json:"files,omitempty"`
}

// Text returns Diff if present, otherwise Patch.
func (d DiffResponse) Text() string {
	if d.Diff != "" {
		return d.Diff
	}
	return d.Patch
}

// EffectiveBranch returns Branch when set, otherwise HeadBranch.
func (d DiffResponse) EffectiveBranch() string {
	if d.Branch != "" {
		return d.Branch
	}
	return d.HeadBranch
}

// PublishPRRequest is the payload for POST /manager/sandboxes/{sessionId}/publish-pr.
type PublishPRRequest struct {
	Title      string `json:"title"`
	Body       string `json:"body,omitempty"`
	Draft      bool   `json:"draft,omitempty"`
	BaseBranch string `json:"baseBranch,omitempty"`
}

// PublishPRResponse is returned by POST /manager/sandboxes/{sessionId}/publish-pr.
type PublishPRResponse struct {
	SessionID string `json:"sessionId,omitempty"`
	URL       string `json:"url,omitempty"`
	PRURL     string `json:"prUrl,omitempty"`
	Number    int    `json:"number,omitempty"`
	PRNumber  int    `json:"prNumber,omitempty"`
	Title     string `json:"title,omitempty"`
	Branch    string `json:"branch,omitempty"`
	Draft     bool   `json:"draft,omitempty"`
}

// EffectiveURL returns URL when set, otherwise PRURL.
func (r PublishPRResponse) EffectiveURL() string {
	if r.URL != "" {
		return r.URL
	}
	return r.PRURL
}

// EffectiveNumber returns PRNumber when set, otherwise Number.
func (r PublishPRResponse) EffectiveNumber() int {
	if r.PRNumber != 0 {
		return r.PRNumber
	}
	return r.Number
}
