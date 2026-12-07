package chat

import (
	"fmt"
	"time"
)

// Local tool call outcomes, as the result submission carries them.
const (
	OutcomeOK     = "ok"
	OutcomeError  = "error"
	OutcomeDenied = "denied"
)

// Admission is what the client does with a chat.localToolCall frame.
type Admission int

const (
	// AdmitIgnore drops the frame: it belongs to another turn or another client, or the call is still running.
	AdmitIgnore Admission = iota
	// AdmitRun runs the call.
	AdmitRun
	// AdmitRepost posts the stored result of a call that already ran.
	AdmitRepost
	// AdmitReject posts an error result without running anything.
	AdmitReject
)

// CallGuard decides which local tool calls of one turn may run. A call runs only when it belongs to the turn that
// this process sent, names a tool declared in that turn and has a call id not seen before.
type CallGuard struct {
	requestID string
	declared  map[string]bool
	calls     map[string]*LocalToolResult
}

// NewCallGuard returns the guard for turn requestID, which declared the tools in declared.
func NewCallGuard(requestID string, declared []string) *CallGuard {
	g := &CallGuard{requestID: requestID, declared: map[string]bool{}, calls: map[string]*LocalToolResult{}}
	for _, name := range declared {
		g.declared[name] = true
	}
	return g
}

// Admit returns what to do with f. For AdmitRepost and AdmitReject it also returns the result to post.
func (g *CallGuard) Admit(f LocalToolCallFrame) (Admission, LocalToolResult) {
	if g == nil || f.RequestID != g.requestID || f.CallID == "" {
		return AdmitIgnore, LocalToolResult{}
	}

	result, seen := g.calls[f.CallID]
	switch {
	case seen && result == nil:
		return AdmitIgnore, LocalToolResult{}
	case seen:
		return AdmitRepost, *result
	case !g.declared[f.ToolName]:
		rejected := LocalToolResult{
			RequestID: g.requestID,
			Outcome:   OutcomeError,
			Output:    fmt.Sprintf("The tool %q was not offered in this turn.", SafeLine(f.ToolName)),
		}
		g.calls[f.CallID] = &rejected
		return AdmitReject, rejected
	default:
		g.calls[f.CallID] = nil
		return AdmitRun, LocalToolResult{}
	}
}

// Done stores the result of a call that ran, so a repeated frame re-posts it.
func (g *CallGuard) Done(callID string, result LocalToolResult) {
	if g == nil {
		return
	}
	g.calls[callID] = &result
}

// MinCallTime is the least time that must be left before the deadline of a local tool call for the call to start.
// With less time left the call does not run, so it cannot change anything after the server stopped waiting for it.
const MinCallTime = 15 * time.Second

// CallBudget returns the time a call may take: the time left before the server stops waiting, at most 10 minutes. It
// returns ErrCallExpired when the deadline has passed and ErrCallTooLate when less than MinCallTime is left; the call
// must then not start. A missing or invalid deadline gives MinCallTime.
func CallBudget(deadline string, now time.Time) (time.Duration, error) {
	at, err := time.Parse(time.RFC3339, deadline)
	if err != nil {
		return MinCallTime, nil
	}

	left := at.Sub(now)
	switch {
	case left <= 0:
		return 0, ErrCallExpired
	case left < MinCallTime:
		return 0, ErrCallTooLate
	}
	return min(left, 10*time.Minute), nil
}

// NotStarted returns the result to post for a call that CallBudget did not let start. It is posted even when the
// deadline seems to have passed, because the local clock can be wrong; a server that no longer waits refuses it.
func NotStarted(f LocalToolCallFrame) LocalToolResult {
	return LocalToolResult{
		RequestID: f.RequestID,
		Outcome:   OutcomeError,
		Output:    "The action did not run on the user's computer: too little time was left before its deadline.",
	}
}

// Clone returns an independent copy of g.
func (g *CallGuard) Clone() *CallGuard {
	if g == nil {
		return nil
	}
	c := &CallGuard{requestID: g.requestID, declared: g.declared, calls: make(map[string]*LocalToolResult, len(g.calls))}
	for id, result := range g.calls {
		c.calls[id] = result
	}
	return c
}
