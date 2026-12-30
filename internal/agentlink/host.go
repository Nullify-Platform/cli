package agentlink

import (
	"context"
	"encoding/json"

	"github.com/nullify-platform/cli/internal/agentwire"
)

// Session is a local session as the link sees it.
type Session struct {
	MachineShell    bool
	ShellOwner      string
	SkipPermissions bool
	LocalID         string
	// RemoteID is empty until Nullify opened the session.
	RemoteID string
	// Denied is set when Nullify refused to record the session.
	Denied bool
	Open   agentwire.SessionOpen
	Status string
	Acked  agentwire.Cursor
	// LastSeq is the last journaled ACP sequence of the session.
	LastSeq  int64
	Requests []agentwire.Request
	Cancels  []agentwire.RequestCancel
	// AwaitsMessage is true while the agent waits for the next message of a
	// person, and nil when the host does not know.
	AwaitsMessage *bool
	// Pausable is set while the session runs as a process that this
	// platform can stop and continue.
	Pausable bool
	// Terminal is set while the session runs in a terminal that OpenPTY can
	// stream.
	Terminal bool
	// Processes is set while the session can run processes whose ports
	// SessionPorts finds.
	Processes bool
	// Browser is set while the daemon has a browser for the session. The agent
	// and the people each use their own tabs in it.
	Browser bool
	// Model is set when the agent takes another model with a message.
	Model bool
	// Workspace is set while OpenShell and OpenFiles serve the working
	// directory of the session: only on a sandbox host.
	Workspace bool
}

// Item is one journaled ACP event with its epoch.
type Item struct {
	Epoch string
	agentwire.EventItem
}

// StreamSource is a running open stream on the host.
type StreamSource interface {
	Input(actor agentwire.Actor, p []byte) error
	Resize(cols, rows int) error
	Close()
}

// EndableSource is a source that the person who opened it can end, such as a
// shell. Close only stops the copy of its output.
type EndableSource interface {
	StreamSource
	End()
}

// Local is the daemon side of the link.
type Local interface {
	// HostInfo describes the host for hello.
	HostInfo() agentwire.HostInfo
	// Sessions returns the sessions to report.
	Sessions() []Session
	// Items returns up to max ACP events of a session after cursor.
	Items(localID string, after agentwire.Cursor, max int) ([]Item, error)
	// Opened records the Nullify id of a session.
	Opened(localID, remoteID string) error
	// Denied records that Nullify refused a session.
	Denied(localID, reason, message string) error
	// Acked records the committed cursor of a session.
	Acked(localID string, c agentwire.Cursor) error
	// CancelSent records that a request cancel reached the connection.
	CancelSent(localID, requestID string) error
	// RequestAcked records that Nullify stored a request. Sessions does not
	// list the request again.
	RequestAcked(localID, requestID string) error
	// Command runs an authorized command and returns an ack error code, or
	// "" for success. reason tells the person why the host refused it.
	Command(ctx context.Context, localID string, cmd agentwire.Command) (code, reason string)
	// Answer gives an answer to the backend of a session.
	Answer(ctx context.Context, localID string, a agentwire.Answer) error
	// Start starts a session that Nullify asked for under an allowed root
	// and returns its local id, or an ack error code.
	Start(ctx context.Context, s agentwire.SessionStart) (string, string)
	// OpenPTY starts a terminal stream of a session; emit gets its output.
	OpenPTY(ctx context.Context, localID string, emit func([]byte)) (StreamSource, error)
	// OpenShell opens shell n of a person in the working directory of a
	// session, or attaches to it when it runs. ended is called when the shell
	// exits, after its last output.
	OpenShell(ctx context.Context, localID, userID, n string, emit func([]byte), ended func()) (StreamSource, error)
	// Shells returns the running shells of a person in a session, in the order in
	// which they opened.
	Shells(localID, userID string) []agentwire.ShellTab
	// EndShell ends shell n of a person and all that it started.
	EndShell(localID, userID, n string) error
	// OpenFiles serves the files of the working directory of a session. emit
	// gets each message with the viewer it is for, or none for all of them,
	// and can wait. ended is called when the session ends.
	OpenFiles(ctx context.Context, localID string, emit func(to string, p []byte), ended func()) (StreamSource, error)
	// SessionPorts returns the TCP ports that the processes of a session
	// listen on, reachable on loopback.
	SessionPorts(localID string) ([]int, error)
}

// TerminalReporter is optionally implemented by Local to record that a
// session's terminal status was delivered to Nullify.
type TerminalReporter interface {
	TerminalReported(localID, status string) error
}

// stripUpdate removes transcript text from an ACP update for metadata sync:
// it keeps the variant, tool ids, kinds and statuses, and plan entry states.
func stripUpdate(raw json.RawMessage) json.RawMessage {
	var u agentwire.SessionUpdate
	if json.Unmarshal(raw, &u) != nil {
		return json.RawMessage(`{}`)
	}
	out := agentwire.SessionUpdate{
		SessionUpdate: u.SessionUpdate,
		ToolCallID:    u.ToolCallID,
		Kind:          u.Kind,
		Status:        u.Status,
		CurrentModeID: u.CurrentModeID,
	}
	for _, e := range u.Entries {
		out.Entries = append(out.Entries, agentwire.PlanEntry{Priority: e.Priority, Status: e.Status})
	}
	for _, c := range u.AvailableCommands {
		out.AvailableCommands = append(out.AvailableCommands, agentwire.AvailableCommand{Name: c.Name})
	}
	if u.Meta != nil {
		n := u.Meta.Nullify
		out.Meta = &agentwire.UpdateMeta{Nullify: agentwire.UpdateNullify{
			Complete:         n.Complete,
			ParentToolCallID: n.ParentToolCallID,
			DurationMS:       n.DurationMS,
			Outcome:          n.Outcome,
			ToolName:         n.ToolName,
			Truncated:        n.Truncated,
		}}
	}
	stripped, err := json.Marshal(out)
	if err != nil {
		return json.RawMessage(`{}`)
	}
	return stripped
}

// stripItem applies metadata sync to one event item.
func stripItem(it agentwire.EventItem) agentwire.EventItem {
	switch it.Type {
	case agentwire.EventSessionUpdate:
		it.Payload = stripUpdate(it.Payload)
	case agentwire.EventError, agentwire.EventDiffChanged:
		var keep struct {
			Code  string `json:"code,omitempty"`
			Files int    `json:"files,omitempty"`
		}
		_ = json.Unmarshal(it.Payload, &keep)
		it.Payload, _ = json.Marshal(keep)
	}
	return it
}

// stripRequest removes the agent's own words and the raw tool call from a
// request for metadata sync. The title names the tool only.
func stripRequest(r agentwire.Request) agentwire.Request {
	r.Question = r.Title
	if r.Question == "" {
		r.Question = r.Kind
	}
	r.ToolCall = nil
	return r
}

// stripOpen removes the title of a session for metadata sync.
func stripOpen(o agentwire.SessionOpen) agentwire.SessionOpen {
	o.Title = ""
	return o
}

// effectiveSync is the stricter of the customer setting and the host
// owner's setting. With no customer setting the host sends metadata only.
func effectiveSync(customer, local string) string {
	if customer == agentwire.SyncFull && local != agentwire.SyncMetadata {
		return agentwire.SyncFull
	}
	return agentwire.SyncMetadata
}
