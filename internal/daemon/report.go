package daemon

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/nullify-platform/cli/internal/agentlink"
	"github.com/nullify-platform/cli/internal/agentwire"
	"github.com/nullify-platform/cli/internal/scanfile"
)

// Report is what a backend tells the daemon about its session. The daemon
// journals each report and the agent link sends it to Nullify.
type Report interface {
	// Update records one ACP session update.
	Update(u agentwire.SessionUpdate)
	// Output shows text in `nullify session attach` for a session that has
	// no terminal of its own.
	Output(text string)
	// Ask raises a request and waits for no answer: answer runs once, with
	// the first answer from any client.
	Ask(req agentwire.Request, answer Answerer)
	// AnsweredAtHost records that the user answered a request in the agent's
	// own terminal UI.
	AnsweredAtHost(requestID string, value agentlink.AnswerValue)
	// Withdraw records that a request is no longer needed.
	Withdraw(requestID string)
	// Turn records whether the agent ended its answer and waits for the next
	// message of a person. waits reads the state of the agent now, so the last
	// of the calls that run at once records the last state.
	Turn(waits func() bool)
}

// Answerer delivers an answer to the backend in its native form.
type Answerer func(ctx context.Context, value agentlink.AnswerValue) error

// Driver runs a backend that is not a plain terminal process: a headless
// JSON-RPC server, an Agent Client Protocol server or the in-process Nullify
// agent.
type Driver interface {
	// Start starts the backend. It returns when the backend runs.
	Start(ctx context.Context, r Report) error
	// Send gives the backend a user message. A model that is not empty applies
	// from this message on. It returns a ModelRefused when the backend
	// cannot change to it.
	Send(ctx context.Context, text, model string) error
	// PID is the process to pause and resume, or 0.
	PID() int
	// Wait blocks until the backend ends.
	Wait() error
	// Stop ends the backend.
	Stop(force bool) error
}

// PendingRequest is an open request of a session.
type PendingRequest struct {
	agentwire.Request
	CreatedAt time.Time `json:"createdAt"`
	// LinkAcked is true once Nullify stored the request.
	LinkAcked bool `json:"linkAcked,omitempty"`
}

// Local event kinds of the ACP journal. The agent link sends them as event
// items of the same type.
const (
	acpKindUpdate = agentwire.EventSessionUpdate
	acpKindStatus = agentwire.EventStatus
)

type reporter struct {
	s    *Server
	sess *managedSession
}

func (r reporter) Update(u agentwire.SessionUpdate) {
	u = redactUpdate(u)
	r.sess.turnMu.Lock()
	r.sess.saying = u.SessionUpdate == agentwire.UpdateAgentMessage && (u.Meta == nil || !u.Meta.Nullify.Complete)
	r.sess.turnMu.Unlock()
	r.record(u)
}

func (r reporter) record(u agentwire.SessionUpdate) {
	raw, err := json.Marshal(truncateUpdate(u, agentwire.MaxUpdateBytes))
	if err != nil {
		r.s.logf("encode session update: %v", err)
		return
	}
	r.s.recordACP(r.sess, acpKindUpdate, raw)
}

func (r reporter) Turn(waits func() bool) {
	r.sess.turnMu.Lock()
	defer r.sess.turnMu.Unlock()
	now := waits()
	if before := r.sess.journal.Info().AwaitsMessage; before != nil && *before == now {
		return
	}
	if now && r.sess.saying {
		r.sess.saying = false
		r.record(agentwire.SessionUpdate{SessionUpdate: agentwire.UpdateAgentMessage, Content: &agentwire.ContentBlock{Type: "text"},
			Meta: &agentwire.UpdateMeta{Nullify: agentwire.UpdateNullify{Complete: true}}})
	}
	if err := r.sess.journal.UpdateInfo(func(si *SessionInfo) { si.AwaitsMessage = &now }); err != nil {
		r.s.logf("save the end of a turn: %v", err)
	}
	r.s.changed(r.sess)
}

func (r reporter) Output(text string) {
	if text == "" {
		return
	}
	if _, err := r.sess.appendAndBroadcast(JournalEvent{Kind: EventKindDelta, Data: text}); err != nil {
		r.s.logf("journal output: %v", err)
	}
}

func (r reporter) Ask(req agentwire.Request, answer Answerer) {
	r.s.raiseRequest(r.sess, req, answer)
}

func (r reporter) AnsweredAtHost(requestID string, value agentlink.AnswerValue) {
	r.s.closeRequest(r.sess, requestID, value, agentwire.ViaHost, "")
}

func (r reporter) Withdraw(requestID string) {
	r.s.closeRequest(r.sess, requestID, agentlink.AnswerValue{}, "", "")
}

// redactUpdate removes secrets from the text of an update before it is
// journaled.
func redactUpdate(u agentwire.SessionUpdate) agentwire.SessionUpdate {
	red := func(s string) string {
		out, _ := scanfile.Redact(s)
		return out
	}
	if u.Content != nil {
		c := *u.Content
		c.Text = red(c.Text)
		u.Content = &c
	}
	u.Title = red(u.Title)
	u.RawInput = redactJSON(u.RawInput)
	u.RawOutput = redactJSON(u.RawOutput)
	tc := make([]agentwire.ToolCallContent, len(u.ToolContent))
	for i, c := range u.ToolContent {
		if c.Content != nil {
			block := *c.Content
			block.Text = red(block.Text)
			c.Content = &block
		}
		c.NewText = red(c.NewText)
		if c.OldText != nil {
			old := red(*c.OldText)
			c.OldText = &old
		}
		tc[i] = c
	}
	u.ToolContent = tc
	entries := make([]agentwire.PlanEntry, len(u.Entries))
	for i, e := range u.Entries {
		e.Content = red(e.Content)
		entries[i] = e
	}
	u.Entries = entries
	return u
}

// redactRequest removes secrets from what a request shows.
func redactRequest(req agentwire.Request) agentwire.Request {
	req.Title, _ = scanfile.Redact(req.Title)
	req.Question, _ = scanfile.Redact(req.Question)
	req.ToolCall = redactJSON(req.ToolCall)
	return req
}

func redactJSON(raw json.RawMessage) json.RawMessage {
	if len(raw) == 0 {
		return raw
	}
	var v any
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.UseNumber()
	if decoder.Decode(&v) != nil {
		return nil
	}
	out, err := json.Marshal(redactValue(v))
	if err != nil {
		return nil
	}
	return out
}

func redactValue(v any) any {
	switch t := v.(type) {
	case string:
		out, _ := scanfile.Redact(t)
		return out
	case []any:
		for i := range t {
			t[i] = redactValue(t[i])
		}
		return t
	case map[string]any:
		for k := range t {
			t[k] = redactValue(t[k])
		}
		return t
	default:
		return v
	}
}

// truncateUpdate cuts the text of an update over limit bytes and marks it
// truncated, as the contract asks of the host.
func truncateUpdate(u agentwire.SessionUpdate, limit int) agentwire.SessionUpdate {
	if updateSize(u) <= limit {
		return u
	}
	budget := limit / 4
	if u.Content != nil {
		c := *u.Content
		c.Text = cutUTF8(c.Text, budget)
		u.Content = &c
	}
	u.Title = cutUTF8(u.Title, 512)
	if len(u.RawInput) > budget {
		u.RawInput = mustJSON(cutUTF8(string(u.RawInput), budget))
	}
	if len(u.RawOutput) > budget {
		u.RawOutput = mustJSON(cutUTF8(string(u.RawOutput), budget))
	}
	tc := make([]agentwire.ToolCallContent, 0, len(u.ToolContent))
	for _, c := range u.ToolContent {
		if c.Content != nil {
			block := *c.Content
			block.Text = cutUTF8(block.Text, budget/max(1, len(u.ToolContent)))
			c.Content = &block
		}
		c.NewText = cutUTF8(c.NewText, budget/max(1, len(u.ToolContent)))
		if c.OldText != nil {
			old := cutUTF8(*c.OldText, budget/max(1, len(u.ToolContent)))
			c.OldText = &old
		}
		tc = append(tc, c)
	}
	u.ToolContent = tc
	if updateSize(u) > limit {
		u.ToolContent = nil
		u.Entries = nil
		u.Locations = nil
	}
	meta := agentwire.UpdateMeta{}
	if u.Meta != nil {
		meta = *u.Meta
	}
	meta.Nullify.Truncated = true
	u.Meta = &meta
	return u
}

func updateSize(u agentwire.SessionUpdate) int {
	raw, err := json.Marshal(u)
	if err != nil {
		return 0
	}
	return len(raw)
}

func cutUTF8(s string, n int) string {
	if len(s) <= n {
		return s
	}
	for n > 0 && !utf8.RuneStart(s[n]) {
		n--
	}
	return s[:n]
}

func mustJSON(v any) json.RawMessage {
	raw, err := json.Marshal(v)
	if err != nil {
		return json.RawMessage(`null`)
	}
	return raw
}

// requestSummary is the one-line text of a request in the terminal.
func requestSummary(req agentwire.Request) string {
	parts := []string{req.Title}
	if q := strings.TrimSpace(req.Question); q != "" && q != req.Title {
		parts = append(parts, q)
	}
	return strings.Join(parts, ": ")
}

// answerFromDecision maps a terminal /approve or /deny to an answer.
func answerFromDecision(decision string) (agentlink.AnswerValue, error) {
	switch strings.ToLower(strings.TrimSpace(decision)) {
	case "approved", "approve", "allow":
		return agentlink.AnswerValue{OptionID: agentlink.OptionAllowOnce}, nil
	case "denied", "deny", "reject":
		return agentlink.AnswerValue{OptionID: agentlink.OptionRejectOnce}, nil
	default:
		return agentlink.AnswerValue{}, fmt.Errorf("%w: decision must be approved or denied", ErrInvalidAction)
	}
}
