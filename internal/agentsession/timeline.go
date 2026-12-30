package agentsession

import (
	"encoding/json"
	"fmt"
	"io"
	"slices"
	"strings"

	"github.com/nullify-platform/cli/internal/agentwire"
	"github.com/nullify-platform/cli/internal/api/models"
	"github.com/nullify-platform/cli/internal/chat"
)

const (
	maxToolLines = 20
	noteTrimmed  = "the host shortened this output"
)

var messageLabels = map[string]string{
	agentwire.UpdateUserMessage:  "you",
	agentwire.UpdateAgentMessage: "agent",
	agentwire.UpdateAgentThought: "thinking",
}

// Timeline writes the events of a session as text that is safe for a
// terminal: it removes every escape sequence, control character and invisible
// character of the session.
type Timeline struct {
	w       io.Writer
	err     error
	speaker string
	midLine bool
	steered map[string]bool
	tools   map[string]string
	plan    []agentwire.PlanEntry
	shown   string
}

// NewTimeline returns a Timeline that writes to w.
func NewTimeline(w io.Writer) *Timeline {
	return &Timeline{w: w, steered: map[string]bool{}, tools: map[string]string{}}
}

// Add writes events. A message can come in parts, so the last line can stay
// open until the next event or Close.
func (t *Timeline) Add(events []models.EndpointsAgentSessionEvent) error {
	for _, event := range events {
		switch event.Type {
		case eventSteer:
			t.steer(event.Actor, event.Data)
		case agentwire.EventSessionUpdate:
			t.update(event.Data)
		case agentwire.EventError:
			t.failure(event.Data)
		}
	}
	return t.err
}

// Close ends the open line.
func (t *Timeline) Close() error {
	t.endLine()
	return t.err
}

// Session writes the status of the session when it changed.
func (t *Timeline) Session(session *models.EndpointsAgentSessionDetail) error {
	if line := StatusLine(session.Display); line != t.shown {
		t.shown = line
		t.block("status", line)
	}
	return t.err
}

// Note writes a line of the CLI itself.
func (t *Timeline) Note(format string, args ...any) error {
	t.block("nullify", fmt.Sprintf(format, args...))
	return t.err
}

// StatusLine returns the status of a session and its reason on one line.
func StatusLine(display models.EndpointsAgentSessionDisplay) string {
	status := chat.SafeLine(display.Status)
	if reason := chat.SafeLine(deref(display.Reason)); reason != "" {
		status += ": " + reason
	}
	return status
}

func (t *Timeline) steer(actor *models.RuneventsEventActor, body json.RawMessage) {
	var steer struct {
		ControlID string `json:"controlId"`
		Message   string `json:"message"`
		Text      string `json:"text"`
	}
	if json.Unmarshal(body, &steer) != nil {
		return
	}
	if steer.ControlID != "" {
		t.steered[steer.ControlID] = true
	}
	text := steer.Message
	if text == "" {
		text = steer.Text
	}
	if text == "" {
		return
	}
	name := chat.SafeLine(deref(deref(actor).Name))
	if name == "" {
		name = "a person"
	}
	t.block(name, text)
}

func (t *Timeline) update(body json.RawMessage) {
	var update agentwire.SessionUpdate
	if json.Unmarshal(body, &update) != nil {
		return
	}
	var meta agentwire.UpdateNullify
	if update.Meta != nil {
		meta = update.Meta.Nullify
	}

	switch update.SessionUpdate {
	case agentwire.UpdateUserMessage, agentwire.UpdateAgentMessage, agentwire.UpdateAgentThought:
		if update.Content == nil || t.steered[meta.InputID] {
			return
		}
		t.speak(messageLabels[update.SessionUpdate], update.Content.Text)
		if meta.Truncated {
			t.block("nullify", noteTrimmed)
		}
	case agentwire.UpdateToolCall, agentwire.UpdateToolCallUpdate:
		t.tool(update, meta)
	case agentwire.UpdatePlan:
		t.planned(update.Entries)
	}
}

// tool writes a tool call once when it starts, and once when it ends.
func (t *Timeline) tool(update agentwire.SessionUpdate, meta agentwire.UpdateNullify) {
	name, started := t.tools[update.ToolCallID]
	if !started {
		name = toolTitle(meta.ToolName, update.Title, update.Kind)
		t.tools[update.ToolCallID] = name
		t.block("tool", name)
	}
	if update.Status != agentwire.ToolCompleted && update.Status != agentwire.ToolFailed {
		return
	}

	result := map[string]string{agentwire.ToolCompleted: "done", agentwire.ToolFailed: "failed"}[update.Status]
	t.block("tool", name+": "+result)
	t.indent(toolOutput(update))
	if meta.Truncated {
		t.indent(noteTrimmed)
	}
}

func toolTitle(name, title, kind string) string {
	parts := []string{}
	for _, part := range []string{name, title} {
		if part = chat.SafeLine(part); part != "" && (len(parts) == 0 || parts[0] != part) {
			parts = append(parts, part)
		}
	}
	if len(parts) == 0 {
		return "a " + chat.SafeLine(strings.TrimSpace(kind+" tool"))
	}
	return strings.Join(parts, "  ")
}

func toolOutput(update agentwire.SessionUpdate) string {
	lines := []string{}
	for _, content := range update.ToolContent {
		switch {
		case content.Type == "diff":
			lines = append(lines, "changed "+content.Path)
		case content.Content != nil:
			lines = append(lines, content.Content.Text+content.Content.URI)
		}
	}
	if len(lines) > 0 {
		return strings.Join(lines, "\n")
	}

	var text string
	if json.Unmarshal(update.RawOutput, &text) == nil {
		return text
	}
	return string(update.RawOutput)
}

func (t *Timeline) planned(entries []agentwire.PlanEntry) {
	marks := map[string]string{"completed": "[x]", "in_progress": "[>]"}
	sameSteps := slices.EqualFunc(entries, t.plan, func(a, b agentwire.PlanEntry) bool {
		return a.Content == b.Content
	})
	lines := make([]string, 0, len(entries))
	for i, entry := range entries {
		if sameSteps && entry.Status == t.plan[i].Status {
			continue
		}
		mark, ok := marks[entry.Status]
		if !ok {
			mark = "[ ]"
		}
		lines = append(lines, mark+" "+chat.SafeLine(entry.Content))
	}
	t.plan = entries
	if len(lines) == 0 {
		if !sameSteps {
			t.block("plan", "cleared")
		}
		return
	}
	if sameSteps && len(lines) == 1 {
		t.block("plan", lines[0])
		return
	}
	t.block("plan", "")
	t.indent(strings.Join(lines, "\n"))
}

func (t *Timeline) failure(body json.RawMessage) {
	var failure struct {
		Message string `json:"message"`
	}
	if json.Unmarshal(body, &failure) == nil && failure.Message != "" {
		t.block("error", failure.Message)
	}
}

// speak adds text to the open message of the same speaker, or starts one.
func (t *Timeline) speak(label, text string) {
	text = chat.SafeText(text)
	if text == "" {
		return
	}
	if t.speaker != label {
		t.endLine()
		t.write(label + "> ")
		t.speaker = label
	}
	t.write(text)
	t.midLine = !strings.HasSuffix(text, "\n")
}

func (t *Timeline) block(label, text string) {
	t.endLine()
	t.write(strings.TrimRight(label+"> "+chat.SafeText(text), " \n") + "\n")
}

func (t *Timeline) indent(text string) {
	text = strings.TrimRight(chat.SafeText(text), " \n")
	if text == "" {
		return
	}
	lines := strings.Split(text, "\n")
	shown := lines[:min(len(lines), maxToolLines)]
	for _, line := range shown {
		t.write("    " + line + "\n")
	}
	if hidden := len(lines) - len(shown); hidden > 0 {
		t.write(fmt.Sprintf("    ... %d more lines (--json shows everything)\n", hidden))
	}
}

func (t *Timeline) endLine() {
	if t.midLine {
		t.write("\n")
	}
	t.midLine, t.speaker = false, ""
}

func (t *Timeline) write(text string) {
	if t.err == nil {
		_, t.err = io.WriteString(t.w, text)
	}
}
