package daemon

import (
	"bytes"
	"cmp"
	"context"
	"encoding/json"
	"fmt"
	"regexp"
	"slices"
	"strings"
	"sync"
	"time"
	"unicode"

	"github.com/nullify-platform/cli/internal/agentlink"
	"github.com/nullify-platform/cli/internal/agentwire"
	"github.com/oklog/ulid/v2"
)

// claudeChannelName is the MCP server name of the channel relay. Claude shows
// it in the development channels warning.
const claudeChannelName = "nullify_agent"

type claudeHookPayload struct {
	SessionID       string          `json:"session_id"`
	Prompt          string          `json:"prompt"`
	ToolName        string          `json:"tool_name"`
	ToolInput       json.RawMessage `json:"tool_input"`
	ToolUseID       string          `json:"tool_use_id"`
	AgentID         string          `json:"agent_id"`
	AgentType       string          `json:"agent_type"`
	ParentToolUseID string          `json:"parent_tool_use_id"`
	Mode            string          `json:"permission_mode"`
	ToolResponse    json.RawMessage `json:"tool_response"`
	Error           string          `json:"error"`
	Source          string          `json:"source"`
	Notification    string          `json:"notification_type"`
	LastMessage     string          `json:"last_assistant_message"`
	// BackgroundTasks are the tasks that go on after the turn ends.
	BackgroundTasks []json.RawMessage `json:"background_tasks"`
}

var channelWrapper = regexp.MustCompile(`(?s)^\s*<channel\b([^>]*)>\s*(.*?)\s*</channel>\s*$`)
var channelAttr = regexp.MustCompile(`(\w+)="([^"]*)"`)

// claudeHookUpdates maps one Claude hook call to ACP session updates.
func claudeHookUpdates(event string, raw json.RawMessage) []agentwire.SessionUpdate {
	var p claudeHookPayload
	if json.Unmarshal(raw, &p) != nil {
		return nil
	}
	switch event {
	case "UserPromptSubmit":
		text, meta := unwrapChannelPrompt(p.Prompt)
		if text == "" {
			return nil
		}
		return []agentwire.SessionUpdate{{
			SessionUpdate: agentwire.UpdateUserMessage,
			Content:       &agentwire.ContentBlock{Type: "text", Text: text},
			Meta:          meta,
		}}
	case "PreToolUse":
		if p.ToolUseID == "" {
			return nil
		}
		meta := agentwire.UpdateNullify{ToolName: p.ToolName, ParentToolCallID: p.ParentToolUseID}
		if meta.ParentToolCallID == "" && p.AgentID != "" {
			meta.ParentToolCallID = "subagent_" + p.AgentID
		}
		return []agentwire.SessionUpdate{{
			SessionUpdate: agentwire.UpdateToolCall,
			ToolCallID:    p.ToolUseID,
			Title:         claudeToolTitle(p.ToolName, p.ToolInput),
			Kind:          claudeToolKind(p.ToolName),
			Status:        agentwire.ToolPending,
			RawInput:      p.ToolInput,
			Locations:     claudeToolLocations(p.ToolInput),
			Meta:          &agentwire.UpdateMeta{Nullify: meta},
		}}
	case "PostToolUse":
		if p.ToolUseID == "" {
			return nil
		}
		u := agentwire.SessionUpdate{
			SessionUpdate: agentwire.UpdateToolCallUpdate,
			ToolCallID:    p.ToolUseID,
			Status:        agentwire.ToolCompleted,
			RawOutput:     p.ToolResponse,
		}
		if parentID := cmp.Or(p.ParentToolUseID, subagentParentID(p.AgentID)); parentID != "" {
			u.Meta = &agentwire.UpdateMeta{Nullify: agentwire.UpdateNullify{ParentToolCallID: parentID}}
		}
		return []agentwire.SessionUpdate{u}
	case "PostToolUseFailure":
		if p.ToolUseID == "" {
			return nil
		}
		u := agentwire.SessionUpdate{
			SessionUpdate: agentwire.UpdateToolCallUpdate,
			ToolCallID:    p.ToolUseID,
			Status:        agentwire.ToolFailed,
			RawOutput:     mustJSON(p.Error),
		}
		if parentID := cmp.Or(p.ParentToolUseID, subagentParentID(p.AgentID)); parentID != "" {
			u.Meta = &agentwire.UpdateMeta{Nullify: agentwire.UpdateNullify{ParentToolCallID: parentID}}
		}
		return []agentwire.SessionUpdate{u}
	case "SubagentStart":
		subID := cmp.Or(p.ToolUseID, subagentParentID(p.AgentID))
		if subID == "" {
			return nil
		}
		label := cmp.Or(strings.TrimSpace(p.AgentType), strings.TrimSpace(p.AgentID), "subagent")
		return []agentwire.SessionUpdate{{
			SessionUpdate: agentwire.UpdateToolCall,
			ToolCallID:    subID,
			Title:         "Subagent: " + cutUTF8(label, 200),
			Kind:          agentwire.ToolKindOther,
			Status:        agentwire.ToolInProgress,
			Meta: &agentwire.UpdateMeta{Nullify: agentwire.UpdateNullify{
				ToolName:         label,
				ParentToolCallID: p.ParentToolUseID,
			}},
		}}
	case "SubagentStop":
		subID := cmp.Or(p.ToolUseID, subagentParentID(p.AgentID))
		if subID == "" || (strings.TrimSpace(p.AgentType) == "" && p.ToolUseID == "") {
			return nil
		}
		return []agentwire.SessionUpdate{subagentStopUpdate(subID, p)}
	case "Stop":
		if strings.TrimSpace(p.LastMessage) == "" {
			return nil
		}
		return []agentwire.SessionUpdate{{
			SessionUpdate: agentwire.UpdateAgentMessage,
			Content:       &agentwire.ContentBlock{Type: "text", Text: p.LastMessage},
			Meta:          &agentwire.UpdateMeta{Nullify: agentwire.UpdateNullify{Complete: true}},
		}}
	case "StopFailure":
		return []agentwire.SessionUpdate{{
			SessionUpdate: agentwire.UpdateAgentMessage,
			Content:       &agentwire.ContentBlock{Type: "text", Text: p.Error},
			Meta:          &agentwire.UpdateMeta{Nullify: agentwire.UpdateNullify{Complete: true, Outcome: "failed", Reason: p.Error}},
		}}
	default:
		return nil
	}
}

// unwrapChannelPrompt removes the <channel> wrapper that Claude puts around a
// message that the channel relay delivered.
func unwrapChannelPrompt(prompt string) (string, *agentwire.UpdateMeta) {
	m := channelWrapper.FindStringSubmatch(prompt)
	if m == nil {
		return strings.TrimSpace(prompt), nil
	}
	n := agentwire.UpdateNullify{Origin: "channel"}
	for _, kv := range channelAttr.FindAllStringSubmatch(m[1], -1) {
		switch kv[1] {
		case "input_id":
			n.InputID = kv[2]
		case "device":
			n.Device = kv[2]
		}
	}
	return m[2], &agentwire.UpdateMeta{Nullify: n}
}

func claudeToolKind(name string) string {
	switch name {
	case "Bash", "BashOutput", "KillShell":
		return agentwire.ToolKindExecute
	case "Read", "NotebookRead":
		return agentwire.ToolKindRead
	case "Edit", "MultiEdit", "Write", "NotebookEdit":
		return agentwire.ToolKindEdit
	case "Grep", "Glob", "LS":
		return agentwire.ToolKindSearch
	case "WebFetch", "WebSearch":
		return agentwire.ToolKindFetch
	case "TodoWrite", "ExitPlanMode":
		return agentwire.ToolKindThink
	default:
		return agentwire.ToolKindOther
	}
}

type claudeToolInput struct {
	Command     string `json:"command"`
	Description string `json:"description"`
	FilePath    string `json:"file_path"`
	Pattern     string `json:"pattern"`
	URL         string `json:"url"`
	Query       string `json:"query"`
}

func claudeToolTitle(name string, raw json.RawMessage) string {
	var in claudeToolInput
	_ = json.Unmarshal(raw, &in)
	detail := ""
	for _, v := range []string{in.Command, in.FilePath, in.Pattern, in.URL, in.Query, in.Description} {
		if strings.TrimSpace(v) != "" {
			detail = strings.TrimSpace(v)
			break
		}
	}
	if detail == "" {
		return name
	}
	return name + ": " + cutUTF8(detail, 200)
}

func claudeToolLocations(raw json.RawMessage) []agentwire.ToolLocation {
	var in claudeToolInput
	if json.Unmarshal(raw, &in) != nil || in.FilePath == "" {
		return nil
	}
	return []agentwire.ToolLocation{{Path: in.FilePath}}
}

// claudeApprovalCall is the tool call of a Claude Code approval, with the
// complete tool input.
type claudeApprovalCall struct {
	ToolName  string          `json:"tool_name"`
	ToolUseID string          `json:"tool_use_id,omitempty"`
	ToolInput json.RawMessage `json:"tool_input,omitempty"`
	// Partial is set when the request leaves the tool input out.
	Partial bool `json:"partial,omitempty"`
	// RealPath is where a write through a symbolic link lands.
	RealPath string `json:"real_path,omitempty"`
}

// claudeTerminalTools are the tools whose question has its own answers. An
// "allow" is no answer to them, so the person answers in the terminal.
var claudeTerminalTools = []string{"AskUserQuestion", "ExitPlanMode"}

const claudeAnswersInTerminal = "Answer in Claude Code's own prompt at the terminal of the session"

// maxClaudeQuestion is how much of a command the question shows. The tool call
// of the request always has all of it.
const maxClaudeQuestion = 2000

// claudePermissionRequest returns the request for ask, and keeps in ask where
// the request says that a write lands. It carries the complete tool
// input. When the input is missing, or is over approvalMaxBytes, the request
// says so and offers only Deny.
func claudePermissionRequest(ask *claudeAsk) agentwire.Request {
	if ask.inTerminal {
		return agentwire.Request{
			RequestID: ask.id, Kind: agentwire.RequestQuestion, Title: claudeWaitsTitle,
			Question:   withNote(claudeQuestions(ask.tool, ask.input), claudeAnswersInTerminal+"."),
			AnswerType: agentwire.AnswerSingleChoice, Options: startAnsweredOptions(),
		}
	}

	var in claudeToolInput
	_ = json.Unmarshal(ask.input, &in)
	question := withNote(strings.TrimSpace(in.Description), cutUTF8(cmp.Or(in.Command, ask.path, in.URL, in.Query, in.Pattern), maxClaudeQuestion))
	if question == "" {
		question = "Allow " + ask.tool + "?"
	}
	options := []agentwire.RequestOption{
		agentlink.PermissionOption(agentlink.OptionAllowOnce, "Allow once"),
		agentlink.PermissionOption(agentlink.OptionRejectOnce, "Deny"),
	}
	call := claudeApprovalCall{ToolName: ask.tool, ToolUseID: ask.useID, ToolInput: ask.input}
	switch {
	case len(ask.input) == 0:
		call.Partial = true
		options = denyOnly(options)
		question = withNote(question, "The tool input is not here because it is too large, so this request offers only Deny. "+claudeAnswersInTerminal+" to allow it.")
	case len(ask.input) > approvalMaxBytes:
		call.ToolInput, call.Partial = nil, true
		options = denyOnly(options)
		question = withNote(question, approvalTooLarge("The tool input", len(ask.input))+" "+claudeAnswersInTerminal+" to allow it.")
	}
	if ask.path != "" {
		real, note, known := linkNote(ask.path)
		ask.realPath, call.RealPath = real, real
		question = withNote(question, note)
		if !known {
			options = denyOnly(options)
		}
	}
	return agentwire.Request{
		RequestID:  ask.id,
		Kind:       agentwire.RequestPermission,
		Title:      "Claude Code wants to use " + ask.tool,
		Question:   question,
		AnswerType: agentwire.AnswerApproveDeny,
		Options:    options,
		ToolCall:   mustJSON(call),
	}
}

// claudeQuestions returns what a tool of claudeTerminalTools asks.
func claudeQuestions(tool string, input json.RawMessage) string {
	var in struct {
		Plan      string `json:"plan"`
		Questions []struct {
			Question string `json:"question"`
			Options  []struct {
				Label string `json:"label"`
			} `json:"options"`
		} `json:"questions"`
	}
	_ = json.Unmarshal(input, &in)
	var lines []string
	for _, q := range in.Questions {
		lines = append(lines, q.Question)
		for _, option := range q.Options {
			lines = append(lines, "- "+option.Label)
		}
	}
	if in.Plan != "" {
		lines = append(lines, "Claude Code asks you to approve its plan:", in.Plan)
	}
	return cutUTF8(cmp.Or(strings.Join(lines, "\n"), "Claude Code uses "+tool+"."), approvalMaxBytes/4)
}

// claudeInputPath returns the file_path, or the notebook_path, of a tool
// input, or "".
func claudeInputPath(input json.RawMessage) string {
	var in struct {
		FilePath     string `json:"file_path"`
		NotebookPath string `json:"notebook_path"`
	}
	_ = json.Unmarshal(input, &in)
	return cmp.Or(in.FilePath, in.NotebookPath)
}

// claudeBehavior maps an answer to the decision that Claude takes.
func claudeBehavior(v agentlink.AnswerValue) (claudeDecision, error) {
	switch v.OptionID {
	case agentlink.OptionAllowOnce:
		return claudeDecision{Behavior: claudeAllow}, nil
	case agentlink.OptionRejectOnce:
		return claudeDecision{Behavior: claudeDeny, Message: withNote("The user refused this tool call.", strings.TrimSpace(v.Text))}, nil
	default:
		return claudeDecision{}, fmt.Errorf("%w: claude-code permission needs an allow or reject option, not %q", ErrInvalidAction, v.OptionID)
	}
}

// claudeRelay is the host side of the channel relay connection.
type claudeRelay interface {
	send(typ string, body any) error
}

// claudeCall is a hook call that waits for a decision. When it ends without
// one, the question stays open in the terminal.
type claudeCall interface {
	claudeRelay
	end()
}

// claudeAsk is a question of Claude for a tool call that nobody answered yet.
// It is open in the terminal and as a request.
type claudeAsk struct {
	id    string
	tool  string
	input json.RawMessage
	// useID names the tool call, or is "" when two calls are the same.
	useID string
	// inTerminal is set when only the terminal takes the answer.
	inTerminal bool
	// call takes the decision. It is nil when Claude ended the call.
	call claudeCall
	// shown is set when the terminal showed the question.
	shown bool
	// path is the file that the call changes, and realPath where the
	// request showed that it lands, "" for path itself.
	path, realPath string
}

// claudeToolUse is a tool call that Claude announced with PreToolUse and
// that has not ended.
type claudeToolUse struct {
	id    string
	tool  string
	agent string
	input json.RawMessage
	// asked is set when a question named this call.
	asked bool
}

// claudeObserver turns the hook calls and the terminal output
// of one claude-code session into reports.
type claudeObserver struct {
	s  *Server
	id string

	mu    sync.Mutex
	r     Report
	relay claudeRelay
	ready bool
	uses  []claudeToolUse
	// subagents maps an active subagent's agent_id to its tool call id.
	subagents map[string]string
	screen    strings.Builder
	acked     bool

	// noChannels is set when Claude says that it uses no channels, so the
	// relay delivers nothing.
	noChannels bool
	// channels is set when Claude took a message from the relay.
	channels bool
	// sent holds the messages that the relay got and Claude has not taken.
	// They go to the terminal when Claude says that it uses no channels.
	sent []*claudeMessage
	// idle is set while Claude waits for a message at its input box.
	idle bool
	// first is set until Claude takes the prompt that it was started with.
	first bool
	// queue holds the messages that wait until Claude can take them.
	queue []*claudeMessage
	// flushing is set while a flush runs.
	flushing bool
	// asking holds the open questions about tool calls, the oldest first.
	asking []*claudeAsk
	// settling runs checkAnswers. It is nil when no question ended.
	settling *time.Timer
	// mode is the permission mode that the last hook named.
	mode string
	// draft is set when a person left text in the terminal, and draftNoted
	// when the session says that a message waits for it.
	draft, draftNoted bool
	// typed counts the messages that the terminal got, and taken is the
	// count when Claude last took one.
	typed, taken int
	// started is set when Claude first calls a hook, worked when it used a
	// tool or ended a turn, and done when the session ended.
	started, worked, done bool
	// shown is the screen of the terminal. prompted is set when Claude takes its
	// first message. Before that, Claude can ask a question of its own on the
	// screen, with no hook.
	shown    claudeScreen
	prompted bool
	// waiting names the question on the screen that no hook call carries, and is
	// empty while there is none.
	waiting string
	// readyAt is when Claude called its first hook, or later when its question
	// left the screen. changedAt is when the terminal last changed.
	readyAt, changedAt time.Time
	// flushLater is set while a flush waits for the start of Claude.
	flushLater bool
	// background is set when Claude ended its last turn with background tasks.
	background bool
	// resting is set while checkRests waits for a quiet terminal.
	resting bool
	// toolAfter is the count of typed messages when Claude last used a tool.
	toolAfter int

	// waitMu keeps the calls that open and close waitRequest in order.
	waitMu sync.Mutex
	// waitRequest is the open request that tells that Claude waits at its
	// terminal, and waitFor the question that it is about.
	waitRequest, waitFor string

	// newID returns the id of a new request. A session that starts again on
	// another machine must not use an id twice.
	newID func(kind string) string
	write func(p []byte) error
	note  func(text string)
	// async runs a write to the terminal apart from the reader of the
	// terminal, because Claude can wait for that reader.
	async func(func())
}

func newClaudeObserver(s *Server, id string, withPrompt bool) *claudeObserver {
	return &claudeObserver{
		s: s, id: id, first: withPrompt,
		newID: func(kind string) string { return kind + "_" + ulid.Make().String() },
		write: func(p []byte) error { return s.WriteTerminal(id, p) },
		note:  func(text string) { s.noteSession(id, text) },
		async: func(f func()) { go f() },
	}
}

func (o *claudeObserver) attach(r Report) {
	o.mu.Lock()
	o.r = r
	o.mu.Unlock()
	time.AfterFunc(claudeStarts, o.checkStarted)
}

func (o *claudeObserver) report() Report {
	o.mu.Lock()
	defer o.mu.Unlock()
	return o.r
}

func (o *claudeObserver) hook(event string, raw json.RawMessage) {
	o.follow(event, raw)
	o.closeWait()
	defer o.flush()
	r := o.report()
	if r == nil {
		return
	}
	var p claudeHookPayload
	_ = json.Unmarshal(raw, &p)

	updates := claudeHookUpdates(event, raw)
	o.mu.Lock()
	if o.subagents == nil {
		o.subagents = map[string]string{}
	}
	switch event {
	case "SubagentStart":
		subID := cmp.Or(p.ToolUseID, subagentParentID(p.AgentID))
		if p.AgentID != "" && subID != "" {
			o.subagents[p.AgentID] = subID
		}
		// If Claude did not supply parent_tool_use_id, link to an open Task/Agent tool call if one exists.
		if p.ParentToolUseID == "" && len(updates) > 0 && updates[0].Meta != nil {
			for i := len(o.uses) - 1; i >= 0; i-- {
				if o.uses[i].tool == "Task" || o.uses[i].tool == "Agent" {
					updates[0].Meta.Nullify.ParentToolCallID = o.uses[i].id
					break
				}
			}
		}
	case "SubagentStop":
		if mapped := o.subagents[p.AgentID]; mapped != "" {
			if len(updates) == 0 {
				updates = []agentwire.SessionUpdate{subagentStopUpdate(mapped, p)}
			} else if p.ToolUseID == "" {
				updates[0].ToolCallID = mapped
			}
		}
		delete(o.subagents, p.AgentID)
	case "PreToolUse", "PostToolUse", "PostToolUseFailure":
		if p.AgentID != "" {
			if mapped := o.subagents[p.AgentID]; mapped != "" {
				for i := range updates {
					if updates[i].Meta == nil {
						updates[i].Meta = &agentwire.UpdateMeta{}
					}
					if updates[i].Meta.Nullify.ParentToolCallID == "" || updates[i].Meta.Nullify.ParentToolCallID == subagentParentID(p.AgentID) {
						updates[i].Meta.Nullify.ParentToolCallID = mapped
					}
				}
			}
		}
	}
	o.mu.Unlock()

	for _, u := range updates {
		r.Update(u)
	}

	switch event {
	case "PreToolUse":
		o.mu.Lock()
		o.uses = append(o.uses, claudeToolUse{id: p.ToolUseID, tool: p.ToolName, agent: p.AgentID, input: p.ToolInput})
		o.mu.Unlock()
	case "PostToolUse", "PostToolUseFailure":
		o.mu.Lock()
		o.uses = slices.DeleteFunc(o.uses, func(u claudeToolUse) bool { return u.id == p.ToolUseID })
		o.mu.Unlock()
		o.closeAsks(answeredYes, func(a *claudeAsk) bool { return a.useID != "" && a.useID == p.ToolUseID })
	case "UserPromptSubmit", "Stop", "StopFailure", "SessionEnd":
		o.mu.Lock()
		o.uses = nil
		if event == "SessionEnd" {
			clear(o.subagents)
		}
		background := o.background && event != "SessionEnd"
		o.mu.Unlock()
		o.closeAsks(notNeeded, func(*claudeAsk) bool { return !background })
	}
}

func subagentParentID(agentID string) string {
	agentID = strings.TrimSpace(agentID)
	if agentID == "" {
		return ""
	}
	return "subagent_" + agentID
}

func subagentStopUpdate(subID string, p claudeHookPayload) agentwire.SessionUpdate {
	label := cmp.Or(strings.TrimSpace(p.AgentType), strings.TrimSpace(p.AgentID), "subagent")
	status := agentwire.ToolCompleted
	outcome := ""
	if strings.TrimSpace(p.Error) != "" {
		status = agentwire.ToolFailed
		outcome = "failed"
	}
	u := agentwire.SessionUpdate{
		SessionUpdate: agentwire.UpdateToolCallUpdate,
		ToolCallID:    subID,
		Status:        status,
		Meta: &agentwire.UpdateMeta{Nullify: agentwire.UpdateNullify{
			ToolName:         label,
			ParentToolCallID: p.ParentToolUseID,
			Complete:         true,
			Outcome:          outcome,
			Reason:           p.Error,
		}},
	}
	if msg := strings.TrimSpace(p.LastMessage); msg != "" {
		u.ToolContent = []agentwire.ToolCallContent{{Type: "content", Content: &agentwire.ContentBlock{Type: "text", Text: cutUTF8(msg, 4096)}}}
	}
	return u
}

// ask opens a request for a permission question of Claude and returns the
// question. call takes the answer of a client. The same question is open in the
// terminal, and the first answer counts.
func (o *claudeObserver) ask(raw json.RawMessage, call claudeCall) *claudeAsk {
	o.follow(claudePermissionEvent, raw)
	var p claudeHookPayload
	_ = json.Unmarshal(raw, &p)
	ask := &claudeAsk{
		id: o.newID("claude_ask"), tool: p.ToolName, input: p.ToolInput, call: call, path: claudeInputPath(p.ToolInput),
		inTerminal: slices.Contains(claudeTerminalTools, p.ToolName),
	}
	r := o.report()
	if r == nil {
		call.end()
		return ask
	}

	o.mu.Lock()
	ask.useID = o.useOfLocked(p)
	o.mu.Unlock()
	req := claudePermissionRequest(ask)
	o.mu.Lock()
	o.asking = append(o.asking, ask)
	o.mu.Unlock()
	r.Ask(req, func(_ context.Context, v agentlink.AnswerValue) error { return o.answer(ask, v) })

	o.watchQuestions()
	return ask
}

// useOfLocked returns the id of the tool call that p asks about: the hook does
// not name it. It returns "" when two open calls are the same, so that the end
// of one call never closes the question of the other.
func (o *claudeObserver) useOfLocked(p claudeHookPayload) string {
	match := -1
	for i, u := range o.uses {
		if u.asked || u.tool != p.ToolName || u.agent != p.AgentID || !jsonEqual(u.input, p.ToolInput) {
			continue
		}
		if match >= 0 {
			return ""
		}
		match = i
	}
	if match < 0 {
		return ""
	}
	o.uses[match].asked = true
	return o.uses[match].id
}

// jsonEqual reports whether a and b are the same JSON text without spaces.
func jsonEqual(a, b json.RawMessage) bool {
	var ca, cb bytes.Buffer
	return json.Compact(&ca, a) == nil && json.Compact(&cb, b) == nil && bytes.Equal(ca.Bytes(), cb.Bytes())
}

// How a question of Claude ended, when no client answered it.
const (
	answeredYes = iota
	answeredNo
	notNeeded
)

// closeAsks closes the requests of the questions that match and ends their hook
// calls without a decision.
func (o *claudeObserver) closeAsks(how int, match func(*claudeAsk) bool) {
	o.mu.Lock()
	r := o.r
	var closed []*claudeAsk
	var calls []claudeCall
	o.asking = slices.DeleteFunc(o.asking, func(a *claudeAsk) bool {
		ends := match(a)
		if ends {
			closed = append(closed, a)
		}
		if ends && a.call != nil {
			calls = append(calls, a.call)
		}
		return ends
	})
	o.mu.Unlock()

	for _, call := range calls {
		call.end()
	}
	for _, a := range closed {
		switch {
		case how == notNeeded:
			r.Withdraw(a.id)
		case a.inTerminal:
			r.AnsweredAtHost(a.id, agentlink.AnswerValue{OptionID: startAnswered})
		case how == answeredYes:
			r.AnsweredAtHost(a.id, agentlink.AnswerValue{OptionID: agentlink.OptionAllowOnce})
		default:
			r.AnsweredAtHost(a.id, agentlink.AnswerValue{OptionID: agentlink.OptionRejectOnce})
		}
	}
}

// callEnded records that the hook call of ask takes no answer any more: a person
// refused the tool in the terminal, or the call failed and the question is still
// open there.
func (o *claudeObserver) callEnded(ask *claudeAsk) {
	o.mu.Lock()
	ask.call = nil
	o.mu.Unlock()
	o.watchQuestions()
}

// claudeAnswers is how long the terminal has to show that a question is
// answered. Claude draws its screen in parts.
const claudeAnswers = time.Second

// watchQuestions follows which questions the screen shows.
func (o *claudeObserver) watchQuestions() {
	o.mu.Lock()
	defer o.mu.Unlock()
	o.watchQuestionsLocked()
}

func (o *claudeObserver) watchQuestionsLocked() {
	asks, ended := o.asksLocked(), false
	for _, a := range o.asking {
		a.shown = a.shown || asks
		ended = ended || a.call == nil || a.shown && !asks
	}
	switch {
	case ended && o.settling == nil:
		o.settling = time.AfterFunc(claudeAnswers, o.checkAnswers)
	case !ended && o.settling != nil:
		o.settling.Stop()
		o.settling = nil
	}

	seen := o.waiting
	o.waiting = o.waitingLocked()
	if now := o.waiting; now != "" && now != seen {
		time.AfterFunc(claudeShows, func() {
			o.askWait("Claude Code asks a question in its terminal, and messages wait for the answer. Open the terminal of the session and answer it.",
				func() bool { return o.waiting == now && o.waitsLocked() })
		})
	}
}

// waitingLocked names the question on the screen that no hook call carries. A
// question whose answers Nullify cannot read has the name of its state alone.
func (o *claudeObserver) waitingLocked() string {
	if !o.waitsLocked() {
		return ""
	}
	if d, ok := o.shown.dialog(); ok && !o.prompted {
		return d.key()
	}
	return claudeWaitsTitle
}

// checkAnswers closes the requests of the questions that the terminal answered.
// Claude ends the hook call when a person refuses the tool, and not when the
// person allows it. When all calls ended and the screen still shows a question,
// that question stays open, but only the terminal can answer it. When the screen
// does not tell what the person chose, the request closes without an answer.
func (o *claudeObserver) checkAnswers() {
	o.mu.Lock()
	o.settling = nil
	asks, box := o.asksLocked(), o.shown.atInputBox()
	ended := func(a *claudeAsk) bool { return a.call == nil }
	lost := asks && len(o.asking) > 0 && !slices.ContainsFunc(o.asking, func(a *claudeAsk) bool { return !ended(a) })
	o.mu.Unlock()
	if lost {
		o.askWait("Nullify lost the connection to a question of Claude Code, so only the terminal takes the answer. Open the terminal of the session and answer it.",
			o.asksLocked)
		o.closeAsks(notNeeded, ended)
		o.watchQuestions()
		return
	}

	gone := func(a *claudeAsk) bool { return a.shown && !asks }
	o.closeAsks(answeredNo, func(a *claudeAsk) bool { return a.shown && ended(a) && box })
	o.closeAsks(answeredYes, func(a *claudeAsk) bool { return gone(a) && !ended(a) && !box })
	o.closeAsks(notNeeded, func(a *claudeAsk) bool { return gone(a) || ended(a) })
	o.flush()
}

func (o *claudeObserver) relayUp(relay claudeRelay, hello claudeChannelHello) {
	o.mu.Lock()
	o.relay = relay
	o.ready = hello.Ready
	o.mu.Unlock()
	o.flush()
}

func (o *claudeObserver) relayDown(relay claudeRelay) {
	o.mu.Lock()
	if o.relay == relay {
		o.relay = nil
		o.ready = false
	}
	o.mu.Unlock()
}

func (o *claudeObserver) relayReady() {
	o.mu.Lock()
	o.ready = true
	o.mu.Unlock()
	o.flush()
}

// answer gives Claude the answer of a client to ask.
func (o *claudeObserver) answer(ask *claudeAsk, v agentlink.AnswerValue) error {
	if ask.inTerminal {
		o.mu.Lock()
		defer o.mu.Unlock()
		if ask.call != nil {
			ask.call.end()
		}
		o.asking = slices.DeleteFunc(o.asking, func(a *claudeAsk) bool { return a == ask })
		o.watchQuestionsLocked()
		return nil
	}
	decision, err := claudeBehavior(v)
	if err != nil {
		return err
	}
	if decision.Behavior == claudeAllow && ask.path != "" {
		if err := linkMoved(ask.path, ask.realPath); err != nil {
			return err
		}
	}

	o.mu.Lock()
	defer o.mu.Unlock()
	switch {
	case !slices.Contains(o.asking, ask):
		return fmt.Errorf("%w: the question of Claude Code is closed", ErrInvalidAction)
	case ask.call == nil, ask.shown && !o.asksLocked():
		return fmt.Errorf("%w: Claude Code takes the answer to this question only in its terminal", ErrInvalidAction)
	}
	if err := ask.call.send(typeHookDecision, decision); err != nil {
		return fmt.Errorf("send the answer to claude-code: %w", err)
	}
	o.asking = slices.DeleteFunc(o.asking, func(a *claudeAsk) bool { return a == ask })
	o.watchQuestionsLocked()
	return nil
}

// The input box of Claude can drop an Enter, for example while Claude starts,
// and then keeps the text. claudeTakesMessage is how long Claude has to take
// the message before the next Enter, and claudeEnters is how many it gets.
const (
	claudeTakesMessage = 3 * time.Second
	claudeEnters       = 5
)

// claudeWaits is how long a message can wait before the session says so.
const claudeWaits = time.Minute

// claudeStarts is how long Claude has to call its first hook.
const claudeStarts = 30 * time.Second

// follow keeps track of whether Claude waits at its input box. At any other
// time a permission question can be open in the terminal, and the Enter that
// ends a message would answer it.
func (o *claudeObserver) follow(event string, raw json.RawMessage) {
	var p claudeHookPayload
	_ = json.Unmarshal(raw, &p)
	o.mu.Lock()
	defer o.mu.Unlock()
	if !o.started {
		o.started, o.readyAt = true, time.Now()
	}
	if note := o.modeLocked(p); note != "" {
		o.async(func() { o.note(note) })
	}
	switch event {
	case "SessionStart":
		if p.Source != "compact" {
			o.idle, o.draft, o.draftNoted = o.idle || !o.first, false, false
		}
	case "UserPromptSubmit":
		o.prompted = true
		o.idle, o.first, o.draft, o.draftNoted, o.taken = false, false, false, false, o.typed
		if _, meta := unwrapChannelPrompt(p.Prompt); meta != nil {
			o.channels, o.sent = true, nil
		}
	case "PreToolUse":
		o.idle, o.worked, o.toolAfter = false, true, o.typed
	case "Stop", "StopFailure":
		o.worked, o.background = true, len(p.BackgroundTasks) > 0
		o.idle = o.idle || !o.background
	case "Notification":
		o.idle = o.idle || p.Notification == "idle_prompt" && len(o.asking) == 0 && len(o.uses) == 0
	}
}

// claudeSelfModes are the permission modes in which Claude runs tools without a
// question.
var claudeSelfModes = []string{"acceptEdits", "auto", "bypassPermissions", "dontAsk"}

// modeLocked keeps the permission mode and returns what the session says about
// a change: a person can change it in a question of Claude. A subagent can have
// a mode of its own.
func (o *claudeObserver) modeLocked(p claudeHookPayload) string {
	before := o.mode
	if p.Mode == "" || p.AgentID != "" || p.Mode == before {
		return ""
	}
	o.mode = p.Mode
	switch {
	case before == "":
		return ""
	case slices.Contains(claudeSelfModes, p.Mode):
		return "The permission mode of Claude Code is now " + p.Mode + ": it runs the tools that this mode allows without a request in Nullify."
	}
	return "The permission mode of Claude Code is now " + p.Mode + "."
}

// terminalReport is what a terminal sends by itself: its focus, the mouse and
// the answers to the questions of a program.
var terminalReport = regexp.MustCompile(`\x1b\[<[0-9;]*[Mm]|\x1b\[[?>=]?[0-9;$]*[IORcnuy]|\x1b[\]P][^\x07\x1b]*(?:\x07|\x1b\\)`)

// keys follows the keys of a person around write, which sends them to the
// terminal. A message must not join the text that a person left in the input
// box, or press Enter in a menu that the person opened.
func (o *claudeObserver) keys(p []byte, write func() error) error {
	text := string(terminalReport.ReplaceAll(p, nil))
	o.mu.Lock()
	switch {
	case o.startAsksLocked():
		o.draft = o.draft || cleanTyped(ansiSequence.ReplaceAllString(text, "")) != "" && !o.answersStartLocked(text)
	case text == "", text == "\x03", o.asksLocked(), o.questionLocked() && !o.shown.atInputBox():
	case text == "\r" && !o.draft:
	default:
		o.draft = true
	}
	o.mu.Unlock()
	if err := write(); err != nil || text != "\x03" {
		return err
	}

	o.mu.Lock()
	o.draft, o.draftNoted = false, false
	o.mu.Unlock()
	o.async(o.flush)
	return nil
}

// asksConsent reports whether keys can answer the question of Claude about
// running with no approvals: the screen shows it, or it can still come. mayAsk
// is set for a session that Claude starts with that question.
func (o *claudeObserver) asksConsent(mayAsk bool) bool {
	o.mu.Lock()
	defer o.mu.Unlock()
	d, shown := o.shown.dialog()
	return mayAsk && !o.started || !o.prompted && shown && d.asksConsent()
}

func (o *claudeObserver) channelLocked() bool {
	return o.relay != nil && o.ready && !o.noChannels
}

func (o *claudeObserver) questionLocked() bool { return len(o.asking) > 0 }

// isClaudeCommand reports whether Claude Code reads text at its input box as
// a command: "!" runs a shell command with no question.
func isClaudeCommand(text string) bool {
	text = cleanTyped(text)
	return strings.HasPrefix(text, "!") || strings.HasPrefix(text, "/")
}

var errClaudeCommand = fmt.Errorf("%w: type a message that starts with ! or / in the terminal of the session", ErrInvalidAction)

// claudeMessage is a message for Claude. err is set when it cannot reach
// Claude.
type claudeMessage struct {
	text string
	err  error
}

var claudeChoice = regexp.MustCompile(`^\d$`)

// answers reports whether text of the person at this machine is the number of
// an answer to a question that Claude shows in its terminal: at the start,
// before Claude calls a hook, or for a tool.
func (o *claudeObserver) answers(text string) bool {
	o.mu.Lock()
	defer o.mu.Unlock()
	if o.startAsksLocked() {
		return o.answersStartLocked(text)
	}
	return claudeChoice.MatchString(text) && (!o.started || o.questionLocked() || o.waitsLocked())
}

// deliver gives Claude a message through the channel relay. Without the relay
// the message waits until Claude is idle and then goes to the terminal, where
// a command of Claude Code is refused.
func (o *claudeObserver) deliver(text string) error {
	msg := &claudeMessage{text: text}
	o.mu.Lock()
	if o.started && !o.channelLocked() && isClaudeCommand(text) {
		o.mu.Unlock()
		return errClaudeCommand
	}
	o.queue = append(o.queue, msg)
	o.mu.Unlock()
	time.AfterFunc(claudeWaits, func() { o.checkWaits(msg) })
	o.flush()

	o.mu.Lock()
	defer o.mu.Unlock()
	return msg.err
}

// flush delivers the messages that Claude can take now, and reports whether
// Claude still waits for one.
func (o *claudeObserver) flush() {
	o.deliverQueue()
	if r := o.report(); r != nil {
		r.Turn(o.rests)
	}
}

// deliverQueue delivers the messages that Claude can take now. Only one runs
// at a time, so that the messages stay in order; it also delivers a message
// that comes while it runs.
func (o *claudeObserver) deliverQueue() {
	o.mu.Lock()
	defer o.mu.Unlock()
	if o.flushing {
		return
	}
	o.flushing = true
	defer func() { o.flushing = false }()

	for len(o.queue) > 0 {
		channel := o.channelLocked()
		if wait := o.startWaitLocked(); !channel && o.idle && wait > 0 {
			o.flushAfterLocked(wait)
			return
		}
		if !channel && (!o.idle || o.draft || o.questionLocked() || o.asksLocked()) {
			o.noteDraftLocked()
			return
		}
		msg := o.queue[0]
		o.queue = o.queue[1:]
		switch {
		case channel:
			o.sendLocked(msg)
		case isClaudeCommand(msg.text):
			msg.err = errClaudeCommand
		default:
			o.typeLocked(msg)
		}
		if msg.err != nil {
			text := "A message did not reach Claude Code: " + msg.err.Error()
			o.unlocked(func() { o.note(text) })
		}
	}
}

// unlocked runs f without the lock: the terminal and the relay can wait for a
// reader that needs it.
func (o *claudeObserver) unlocked(f func()) {
	o.mu.Unlock()
	defer o.mu.Lock()
	f()
}

func (o *claudeObserver) sendLocked(msg *claudeMessage) {
	if !o.channels {
		o.sent = append(o.sent, msg)
	}
	relay := o.relay
	var err error
	o.unlocked(func() { err = relay.send(typeChannelMessage, claudeMessageBody{Content: msg.text}) })
	if err == nil {
		return
	}

	if o.relay == relay {
		o.relay, o.ready = nil, false
	}
	same := func(m *claudeMessage) bool { return m == msg }
	o.sent, o.queue = slices.DeleteFunc(o.sent, same), slices.DeleteFunc(o.queue, same)
	o.queue = append([]*claudeMessage{msg}, o.queue...)
}

// The first message waits until the terminal shows no change for claudeSettles,
// because Claude can draw a question of its own after its first hook. An
// animation can go on for longer than claudeSettlesMax.
const (
	claudeSettles    = time.Second
	claudeSettlesMax = 5 * time.Second
)

// startWaitLocked returns how long the first message still has to wait.
func (o *claudeObserver) startWaitLocked() time.Duration {
	switch {
	case o.prompted:
		return 0
	case o.startAsksLocked():
		return claudeSettles
	case time.Since(o.readyAt) >= claudeSettlesMax:
		return 0
	}
	last := o.readyAt
	if o.changedAt.After(last) {
		last = o.changedAt
	}
	return claudeSettles - time.Since(last)
}

func (o *claudeObserver) flushAfterLocked(wait time.Duration) {
	if o.flushLater {
		return
	}
	o.flushLater = true
	time.AfterFunc(wait, func() {
		o.mu.Lock()
		o.flushLater = false
		o.mu.Unlock()
		o.flush()
	})
}

func (o *claudeObserver) typeLocked(msg *claudeMessage) {
	o.idle = false
	o.typed++
	typed := o.typed
	o.unlocked(func() { msg.err = o.typeMessage(msg.text) })
	if msg.err != nil {
		return
	}
	time.AfterFunc(claudeTakesMessage, func() { o.checkTaken(typed, claudeEnters-1) })
}

// noteDraftLocked says once why a message waits for the person at the
// terminal.
func (o *claudeObserver) noteDraftLocked() {
	if !o.idle || !o.draft || o.draftNoted || o.questionLocked() {
		return
	}
	o.draftNoted = true
	o.unlocked(func() {
		o.note("A message waits, because someone typed in the terminal of the session. Send that text, or clear it with Ctrl-C.")
	})
}

var errClaudeAsks = fmt.Errorf("%w: Claude Code asked a question at the same time; answer it and send the message again", ErrInvalidAction)

// typeMessage puts text in the input box of Claude as one paste and submits
// it. Claude reads a backslash before Enter as a new line, so a space comes
// after it. When Claude asks a question at its start, checkTaken presses Enter
// after the answer.
func (o *claudeObserver) typeMessage(text string) error {
	text = cleanTyped(text)
	if strings.HasSuffix(text, "\\") {
		text += " "
	}
	if err := o.write([]byte("\x1b[200~" + text + "\x1b[201~")); err != nil {
		return err
	}

	o.mu.Lock()
	startAsks := o.startAsksLocked()
	asks := o.questionLocked() || !startAsks && o.asksLocked()
	o.mu.Unlock()
	switch {
	case asks:
		return errClaudeAsks
	case startAsks:
		return nil
	}
	return o.write([]byte("\r"))
}

const notTaken = "Claude Code did not take the last message. Open the terminal of the session to see why."

// checkTaken presses Enter again when Claude did not take the message that
// the terminal got, and says so in the session after the last turn. A turn
// presses nothing while a person or a question can get the key, or when Claude
// used a tool since: then its hook for the message is only late. While Claude
// asks a question at its start or uses a tool, no turn passes.
func (o *claudeObserver) checkTaken(typed, enters int) {
	o.mu.Lock()
	lost := o.taken < typed && !o.done
	waits := o.startAsksLocked() || !o.idle && (len(o.uses) > 0 || o.toolAfter >= typed)
	safe := !o.draft && !o.questionLocked() && !o.asksLocked() && len(o.uses) == 0 && o.toolAfter < typed
	o.mu.Unlock()
	switch {
	case !lost:
		return
	case waits:
		enters++
	case enters <= 0:
		o.note(notTaken)
		return
	case safe:
		if err := o.write([]byte("\r")); err != nil {
			o.note("A message did not reach Claude Code: " + err.Error())
			return
		}
	}
	time.AfterFunc(claudeTakesMessage, func() { o.checkTaken(typed, enters-1) })
}

// checkWaits says in the session that Claude has not taken msg: it still waits
// for its turn, or the relay got it and Claude does nothing with it.
func (o *claudeObserver) checkWaits(msg *claudeMessage) {
	o.mu.Lock()
	waits := slices.Contains(o.queue, msg) && !o.draftNoted
	sent := slices.Contains(o.sent, msg)
	idle, done := o.idle, o.done
	o.mu.Unlock()
	switch {
	case done:
	case waits:
		o.note("A message waits until Claude Code is ready for it. If Claude Code does nothing, open the terminal of the session: it can wait for an answer or for your next instruction.")
	case sent && idle:
		o.note(notTaken)
	case sent:
		time.AfterFunc(claudeWaits, func() { o.checkWaits(msg) })
	}
}

// claudeShows is how long a question of Claude stays on the screen before it
// is a request. Claude draws its screen in parts, and the daemon answers the
// channel warning at once.
const claudeShows = 2 * time.Second

// startAnswered is the only option of a request that only the terminal answers.
const startAnswered = "answered"

// startDialogLocked returns the question that Claude shows before it takes its
// first message, when Nullify can give its answers to a person.
func (o *claudeObserver) startDialogLocked() (claudeDialog, bool) {
	if o.prompted || !o.waitsLocked() {
		return claudeDialog{}, false
	}
	return o.shown.dialog()
}

// checkStarted opens a start request when Claude still waits at a question of
// its own, or does not call the hooks.
func (o *claudeObserver) checkStarted() {
	o.askWait("Claude Code did not start its work. Open the terminal of the session: it can wait for an answer. "+supportedClaude(),
		func() bool { return !o.started })
}

const claudeWaitsTitle = "Claude Code waits for an answer in its terminal"

func startAnsweredOptions() []agentwire.RequestOption {
	return []agentwire.RequestOption{{ID: startAnswered, Label: "I answered it in the terminal"}}
}

// askWait opens a request that says that Claude waits for a person at its
// terminal, when waits reports so with the lock held. When the screen shows a
// start question with a list of answers, the request offers these and the
// answer goes to the terminal. Else the answer only closes the request: it
// presses no key.
func (o *claudeObserver) askWait(question string, waits func() bool) {
	o.waitMu.Lock()
	defer o.waitMu.Unlock()
	o.mu.Lock()
	r := o.r
	if r == nil || o.done || o.waitRequest != "" || !waits() {
		o.mu.Unlock()
		return
	}
	dialog, answers := o.startDialogLocked()
	kind := "claude_wait"
	if answers && dialog.asksConsent() {
		kind = claudeConsentID
	}
	id := o.newID(kind)
	o.waitRequest, o.waitFor = id, o.waiting
	if o.waiting == "" && o.asksLocked() {
		o.waitFor = claudeWaitsTitle
	}
	o.mu.Unlock()

	closed := func() {
		if o.waitRequest == id {
			o.waitRequest = ""
		}
	}
	if answers {
		r.Ask(dialogRequest(id, dialog, o.s.consentOwner(o.id)), func(ctx context.Context, v agentlink.AnswerValue) error {
			if err := o.answerDialog(ctx, dialog, v); err != nil {
				return err
			}
			o.mu.Lock()
			closed()
			o.waiting = ""
			o.mu.Unlock()
			if dialog.asksConsent() {
				o.s.rememberConsent(v.OptionID == fmt.Sprintf("option_%d", dialog.accepts()+1))
			}
			time.AfterFunc(claudeStarts, o.checkStarted)
			return nil
		})
		return
	}
	r.Ask(agentwire.Request{
		RequestID: id, Kind: agentwire.RequestQuestion, Title: claudeWaitsTitle, Question: question,
		AnswerType: agentwire.AnswerSingleChoice, Options: startAnsweredOptions(),
	}, func(context.Context, agentlink.AnswerValue) error {
		o.mu.Lock()
		defer o.mu.Unlock()
		closed()
		return nil
	})
}

// closeWait withdraws the request of askWait when Claude no longer waits.
func (o *claudeObserver) closeWait() {
	o.waitMu.Lock()
	defer o.waitMu.Unlock()
	o.mu.Lock()
	r, id := o.r, o.waitRequest
	same := o.waitFor == o.waiting && (!o.started || o.waitsLocked())
	if id == "" || !o.done && same {
		o.mu.Unlock()
		return
	}
	o.waitRequest = ""
	o.mu.Unlock()
	r.Withdraw(id)
}

// ended says in the session how many messages Claude never took.
func (o *claudeObserver) ended() {
	o.mu.Lock()
	waiting := len(o.queue) + len(o.sent)
	o.queue, o.sent, o.done = nil, nil, true
	o.mu.Unlock()
	o.closeAsks(notNeeded, func(*claudeAsk) bool { return true })
	o.closeWait()
	if waiting > 0 {
		o.note(fmt.Sprintf("The session ended before Claude Code took %d waiting message(s).", waiting))
	}
}

// cleanTyped removes the control characters from text, so that it cannot
// press a key or end the paste.
func cleanTyped(text string) string {
	text = strings.NewReplacer("\r\n", "\n", "\r", "\n").Replace(text)
	return strings.TrimSpace(strings.Map(func(r rune) rune {
		if unicode.IsControl(r) && r != '\n' && r != '\t' {
			return -1
		}
		return r
	}, text))
}

const maxClaudeScreen = 16 << 10

func (o *claudeObserver) resize(cols, rows int) {
	o.mu.Lock()
	defer o.mu.Unlock()
	o.shown.resize(cols, rows)
}

// output watches the terminal for the development channels warning and
// presses Enter once when it lists only the Nullify channel. Claude shows the
// warning before it calls a hook: later, the same text can come from the agent
// in a question. It also watches for the text that says that Claude uses no
// channels, until the agent can write to the terminal.
func (o *claudeObserver) output(p []byte) {
	o.mu.Lock()
	asked := o.startAsksLocked()
	o.shown.write(p)
	o.changedAt = time.Now()
	o.watchQuestionsLocked()
	o.watchRestLocked(claudeRests)
	if len(o.queue) > 0 && o.idle && o.prompted {
		o.flushAfterLocked(claudeSettles)
	}
	answered := o.waitRequest != "" && o.waiting != o.waitFor
	if asked && !o.startAsksLocked() {
		o.readyAt = o.changedAt
	}
	warns := !o.started && !o.acked && !o.noChannels
	says := !o.worked && !o.channels && !o.noChannels
	if !warns && !says {
		o.mu.Unlock()
		o.closeAnswered(answered)
		return
	}
	text := addScreen(&o.screen, p)
	late := false
	if says && strings.Contains(text, "hannels") && noClaudeChannels.MatchString(screenText(text)) {
		o.noChannels, late = true, true
		o.queue, o.sent = append(o.sent, o.queue...), nil
	}
	press := warns && claudeChannelAck(text)
	if press {
		o.acked = true
		o.screen.Reset()
	}
	o.mu.Unlock()
	o.closeAnswered(answered)
	if late {
		o.async(o.flush)
	}
	if press {
		if err := o.write([]byte("\r")); err != nil {
			o.s.logf("accept claude-code channel warning for %s: %v", o.id, err)
		}
	}
}

// answersStartLocked reports whether text is the number of an option of the
// question that Claude shows at its start. In a question with no numbers Claude
// takes a number as text for the input box.
func (o *claudeObserver) answersStartLocked(text string) bool {
	return claudeChoice.MatchString(text) && claudeNumbers.MatchString(o.shown.text())
}

// closeAnswered withdraws the request of askWait when the question left the screen.
func (o *claudeObserver) closeAnswered(answered bool) {
	if answered {
		o.closeWait()
	}
}

// addScreen adds output to screen, which keeps the last maxClaudeScreen bytes,
// and returns what it holds.
func addScreen(screen *strings.Builder, output []byte) string {
	screen.Write(output)
	text := screen.String()
	if len(text) > maxClaudeScreen {
		text = text[len(text)-maxClaudeScreen:]
		screen.Reset()
		screen.WriteString(text)
	}
	return text
}

// claudeAsks matches the keys that a question of Claude Code shows, without
// the spaces, in the last claudeAsksLines lines of the screen.
var claudeAsks = regexp.MustCompile(`(?i)enterto(?:confirm|continue)|esctodecline|esctocancel`)

// claudeAsksLines leaves out the input box, which can hold the same words.
const claudeAsksLines = 2

// claudeOption matches an option of a question. The question about a plan ends
// with its options and shows no keys.
var claudeOption = regexp.MustCompile(`^[ │❯>]*\d\. \S`)

// asksLocked reports whether the screen shows a question of Claude.
func (o *claudeObserver) asksLocked() bool {
	end := o.shown.end(claudeAsksLines)
	return claudeAsks.MatchString(strings.Join(strings.Fields(strings.Join(end, "")), "")) ||
		len(end) > 0 && claudeOption.MatchString(end[len(end)-1])
}

// startAsksLocked reports whether Claude shows a question of its own before it
// takes its first message, for example about a new permission mode. Claude
// calls no hook for it, and an Enter would answer it.
func (o *claudeObserver) startAsksLocked() bool { return !o.prompted && o.asksLocked() }

// waitsLocked reports whether Claude waits at a question that no hook call
// carries: at its start, or after the hook call of the question failed.
func (o *claudeObserver) waitsLocked() bool {
	return !o.questionLocked() && (!o.prompted || !o.idle) && o.asksLocked()
}

// claudeRests is how long the terminal is quiet before the screen tells that
// Claude waits at its input box. The screen of a running tool changes each
// second.
const claudeRests = 2 * time.Second

// restsLocked reports whether the screen shows that Claude ended its turn
// without a hook: a person refused a tool or interrupted the turn. The screen
// then shows the input box, no question and no turn to interrupt.
func (o *claudeObserver) restsLocked() bool {
	return o.prompted && !o.done && !o.idle && !o.draft && !o.background && o.taken >= o.typed && !o.asksLocked() && o.shown.atInputBox()
}

func (o *claudeObserver) watchRestLocked(wait time.Duration) {
	if o.resting || !o.prompted || o.idle || o.done {
		return
	}
	o.resting = true
	time.AfterFunc(wait, o.checkRests)
}

// checkRests ends the turn when the terminal is quiet and shows that Claude
// waits. Else the next output starts a new check.
func (o *claudeObserver) checkRests() {
	o.mu.Lock()
	o.resting = false
	if wait := claudeRests - time.Since(o.changedAt); wait > 0 {
		o.watchRestLocked(wait)
		o.mu.Unlock()
		return
	}
	rests := o.restsLocked()
	if rests {
		o.idle, o.uses = true, nil
	}
	o.mu.Unlock()
	if !rests {
		return
	}
	o.closeAsks(answeredNo, func(*claudeAsk) bool { return true })
	o.flush()
}

// rests reports whether Claude ended its turn and waits at its input box with
// no message left to give it.
func (o *claudeObserver) rests() bool {
	o.mu.Lock()
	defer o.mu.Unlock()
	return o.idle && len(o.queue) == 0
}

// claudeNumbers matches the numbered options of a question.
var claudeNumbers = regexp.MustCompile(`(?m)^[ │❯>]*1\. (?s:.*)^[ │❯>]*2\. `)

var ansiSequence = regexp.MustCompile(`\x1b\[[0-9;?]*[ -/]*[@-~]|\x1b\][^\x07\x1b]*(\x07|\x1b\\)|\x1b[@-Z\\-_]`)

// screenText returns terminal output as words with one space between them.
func screenText(output string) string {
	text := ansiSequence.ReplaceAllString(output, " ")
	return strings.Join(strings.Fields(strings.ReplaceAll(text, "\u00a0", " ")), " ")
}

// noClaudeChannels matches what Claude Code shows when the account, the
// provider or the organization has no channels. The words change between
// versions.
var noClaudeChannels = regexp.MustCompile(`(?i)channels ignored \(|channels (?:aren't|are not|not) (?:currently )?(?:available|enabled)|channels are (?:off|blocked)|channels blocked`)

// claudeChannelAck reports whether terminal output shows the development
// channels warning with "local development" selected and only the Nullify
// channel listed.
func claudeChannelAck(output string) bool {
	text := screenText(output)
	i := strings.LastIndex(text, "WARNING: Loading development channels")
	if i < 0 {
		return false
	}
	text = text[i:]
	start := strings.Index(text, "Channels:")
	end := strings.Index(text, "❯ 1. I am using this for local development")
	if start < 0 || end < start || !strings.Contains(strings.ToLower(text[end:]), "enter to confirm") {
		return false
	}
	listed := strings.Fields(strings.TrimPrefix(text[start:end], "Channels:"))
	return slices.Equal(listed, []string{"server:" + claudeChannelName})
}
