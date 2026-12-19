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
	ID      string `json:"id,omitempty"`
	Summary string `json:"summary,omitempty"`
}

// Sandbox describes one cloud agent sandbox session.
type Sandbox struct {
	ID               string           `json:"id,omitempty"`
	SessionID        string           `json:"sessionId,omitempty"`
	Mode             string           `json:"mode,omitempty"`
	AgentBackend     string           `json:"agentBackend,omitempty"`
	Model            string           `json:"model,omitempty"`
	Status           string           `json:"status,omitempty"`
	UserID           string           `json:"userId,omitempty"`
	RepositoryID     string           `json:"repositoryId,omitempty"`
	RepoName         string           `json:"repoName,omitempty"`
	Branch           string           `json:"branch,omitempty"`
	RuntimeKind      string           `json:"runtimeKind,omitempty"`
	BudgetLimitCents int64            `json:"budgetLimitCents,omitempty"`
	SpentCents       int64            `json:"spentCents,omitempty"`
	Summary          string           `json:"summary,omitempty"`
	Error            string           `json:"error,omitempty"`
	PRURL            string           `json:"prUrl,omitempty"`
	PendingApproval  *PendingApproval `json:"pendingApproval,omitempty"`
	CreatedAt        *time.Time       `json:"createdAt,omitempty"`
	UpdatedAt        *time.Time       `json:"updatedAt,omitempty"`
	CompletedAt      *time.Time       `json:"completedAt,omitempty"`
}

// EffectiveID returns SessionID when set, otherwise ID.
func (s Sandbox) EffectiveID() string {
	if s.SessionID != "" {
		return s.SessionID
	}
	return s.ID
}

// IsTerminalStatus reports whether status represents a finished sandbox.
func IsTerminalStatus(status string) bool {
	switch strings.ToLower(strings.TrimSpace(status)) {
	case "completed", "failed", "stopped", "killed", "cancelled", "canceled":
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
	Sandboxes []Sandbox `json:"sandboxes,omitempty"`
	Items     []Sandbox `json:"items,omitempty"`
	Total     int       `json:"total,omitempty"`
}

// All returns the normalized slice of sandboxes regardless of wrapper field name.
func (r ListResponse) All() []Sandbox {
	if len(r.Sandboxes) > 0 {
		return r.Sandboxes
	}
	return r.Items
}

// Event represents one ordered event in GET /manager/sandboxes/{sessionId}/events.
type Event struct {
	Seq        uint64          `json:"seq"`
	Type       string          `json:"type,omitempty"`
	Kind       string          `json:"kind,omitempty"`
	Stream     string          `json:"stream,omitempty"`
	Content    string          `json:"content,omitempty"`
	Data       string          `json:"data,omitempty"`
	Status     string          `json:"status,omitempty"`
	ApprovalID string          `json:"approvalId,omitempty"`
	Timestamp  *time.Time      `json:"timestamp,omitempty"`
	Payload    json.RawMessage `json:"payload,omitempty"`
}

// EffectiveType returns Type if set, otherwise Kind.
func (e Event) EffectiveType() string {
	if e.Type != "" {
		return e.Type
	}
	return e.Kind
}

// Text returns the event's primary textual payload.
func (e Event) Text() string {
	if e.Content != "" {
		return e.Content
	}
	return e.Data
}

// EventsResponse is returned by GET /manager/sandboxes/{sessionId}/events.
type EventsResponse struct {
	Events  []Event `json:"events"`
	NextSeq uint64  `json:"nextSeq,omitempty"`
	HasMore bool    `json:"hasMore,omitempty"`
	Status  string  `json:"status,omitempty"`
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
	Diff       string     `json:"diff"`
	Patch      string     `json:"patch,omitempty"`
	BaseBranch string     `json:"baseBranch,omitempty"`
	HeadBranch string     `json:"headBranch,omitempty"`
	Files      []DiffFile `json:"files,omitempty"`
}

// Text returns Diff if present, otherwise Patch.
func (d DiffResponse) Text() string {
	if d.Diff != "" {
		return d.Diff
	}
	return d.Patch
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
	URL    string `json:"url,omitempty"`
	PRURL  string `json:"prUrl,omitempty"`
	Number int    `json:"number,omitempty"`
	Title  string `json:"title,omitempty"`
	Branch string `json:"branch,omitempty"`
	Draft  bool   `json:"draft,omitempty"`
}

// EffectiveURL returns URL when set, otherwise PRURL.
func (r PublishPRResponse) EffectiveURL() string {
	if r.URL != "" {
		return r.URL
	}
	return r.PRURL
}
