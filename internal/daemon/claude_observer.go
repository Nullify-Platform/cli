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
)

// claudeChannelName is the MCP server name of the channel relay. Claude shows
// it in the development channels warning.
const claudeChannelName = "nullify_agent"

type claudeHookPayload struct {
	SessionID    string          `json:"session_id"`
	Prompt       string          `json:"prompt"`
	ToolName     string          `json:"tool_name"`
	ToolInput    json.RawMessage `json:"tool_input"`
	ToolUseID    string          `json:"tool_use_id"`
	ToolResponse json.RawMessage `json:"tool_response"`
	Error        string          `json:"error"`
	Source       string          `json:"source"`
	Notification string          `json:"notification_type"`
	LastMessage  string          `json:"last_assistant_message"`
	// BackgroundTasks are the tasks that go on after the turn ends.
	BackgroundTasks []json.RawMessage `json:"background_tasks"`
}

// claudePermission is a permission request that Claude sends to the channel
// relay.
type claudePermission struct {
	RequestID    string `json:"request_id"`
	ToolName     string `json:"tool_name"`
	Description  string `json:"description"`
	InputPreview string `json:"input_preview"`
	// ToolUseID names the call when Claude Code sends it.
	ToolUseID string `json:"tool_use_id,omitempty"`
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
		return []agentwire.SessionUpdate{{
			SessionUpdate: agentwire.UpdateToolCall,
			ToolCallID:    p.ToolUseID,
			Title:         claudeToolTitle(p.ToolName, p.ToolInput),
			Kind:          claudeToolKind(p.ToolName),
			Status:        agentwire.ToolPending,
			RawInput:      p.ToolInput,
			Locations:     claudeToolLocations(p.ToolInput),
			Meta:          &agentwire.UpdateMeta{Nullify: agentwire.UpdateNullify{ToolName: p.ToolName}},
		}}
	case "PostToolUse":
		if p.ToolUseID == "" {
			return nil
		}
		return []agentwire.SessionUpdate{{
			SessionUpdate: agentwire.UpdateToolCallUpdate,
			ToolCallID:    p.ToolUseID,
			Status:        agentwire.ToolCompleted,
			RawOutput:     p.ToolResponse,
		}}
	case "PostToolUseFailure":
		if p.ToolUseID == "" {
			return nil
		}
		return []agentwire.SessionUpdate{{
			SessionUpdate: agentwire.UpdateToolCallUpdate,
			ToolCallID:    p.ToolUseID,
			Status:        agentwire.ToolFailed,
			RawOutput:     mustJSON(p.Error),
		}}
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

// claudeApprovalCall is the tool call of a Claude Code approval: the
// channel request and the complete tool input of the same call. When the
// input is not known for certain, or is too large, the request carries the
// preview only and says so.
type claudeApprovalCall struct {
	claudePermission
	ToolInput json.RawMessage `json:"tool_input,omitempty"`
	// PreviewOnly is set when the request shows input_preview and not the
	// complete tool input.
	PreviewOnly bool `json:"preview_only,omitempty"`
	// RealPath is where a write through a symbolic link lands.
	RealPath string `json:"real_path,omitempty"`
}

// claudePermissionRequest maps a channel permission request to a request
// that carries input, the complete tool input of the same call. A request
// without input, or with an input over approvalMaxBytes, shows the preview
// only and offers only Deny.
func claudePermissionRequest(p claudePermission, input json.RawMessage) agentwire.Request {
	question := strings.TrimSpace(p.Description)
	if preview := strings.TrimSpace(p.InputPreview); preview != "" {
		question = strings.TrimSpace(question + "\n" + preview)
	}
	if question == "" {
		question = "Allow " + p.ToolName + "?"
	}
	options := []agentwire.RequestOption{
		agentlink.PermissionOption(agentlink.OptionAllowOnce, "Allow once"),
		agentlink.PermissionOption(agentlink.OptionAllowAlways, "Always allow"),
		agentlink.PermissionOption(agentlink.OptionRejectOnce, "Deny"),
		agentlink.PermissionOption(agentlink.OptionRejectAlways, "Always deny"),
	}
	call := claudeApprovalCall{claudePermission: p, ToolInput: input}
	switch {
	case len(input) == 0:
		call.PreviewOnly = true
		options = denyOnly(options)
		question = withNote(question, "This request shows a preview of the tool input only, so it offers only Deny. Answer in Claude Code's own prompt at the terminal of the session to allow it.")
	case len(input) > approvalMaxBytes:
		call.ToolInput, call.PreviewOnly = nil, true
		options = denyOnly(options)
		question = withNote(question, approvalTooLarge("The tool input", len(input))+" Answer in Claude Code's own prompt at the terminal of the session to allow it.")
	}
	if path := claudeInputPath(input); path != "" {
		real, note, known := linkNote(path)
		call.RealPath = real
		question = withNote(question, note)
		if !known {
			options = denyOnly(options)
		}
	}
	return agentwire.Request{
		RequestID:  "ch_" + p.RequestID,
		Kind:       agentwire.RequestPermission,
		Title:      "Claude Code wants to use " + p.ToolName,
		Question:   question,
		AnswerType: agentwire.AnswerApproveDeny,
		Options:    options,
		ToolCall:   mustJSON(call),
	}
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

// claudeInputMatches reports whether input is the call that preview
// describes: the compact JSON of input, or one of its string values, is
// preview. Claude Code may cut a long preview and end it with an ellipsis:
// then the value is longer than what is left and starts with it.
func claudeInputMatches(input json.RawMessage, preview string) bool {
	preview = strings.TrimSpace(preview)
	cut := strings.TrimSpace(strings.TrimSuffix(strings.TrimSuffix(preview, "…"), "..."))
	if cut == "" {
		return false
	}
	matches := func(value string) bool {
		value = strings.TrimSpace(value)
		if cut == preview {
			return value == preview
		}
		return len(value) > len(cut) && strings.HasPrefix(value, cut)
	}
	var compact bytes.Buffer
	if json.Compact(&compact, input) == nil && matches(compact.String()) {
		return true
	}
	var fields map[string]any
	_ = json.Unmarshal(input, &fields)
	for _, v := range fields {
		if text, ok := v.(string); ok && matches(text) {
			return true
		}
	}
	return false
}

// channelBehavior maps an answer to the channel verdict behaviour.
func channelBehavior(v agentlink.AnswerValue) (string, error) {
	switch v.OptionID {
	case agentlink.OptionAllowOnce, agentlink.OptionAllowAlways:
		return "allow", nil
	case agentlink.OptionRejectOnce, agentlink.OptionRejectAlways:
		return "deny", nil
	default:
		return "", fmt.Errorf("%w: claude-code permission needs an allow or reject option, not %q", ErrInvalidAction, v.OptionID)
	}
}

// claudeRelay is the host side of the channel relay connection.
type claudeRelay interface {
	send(typ string, body any) error
}

type claudeOpenRequest struct {
	toolName    string
	verdictSent bool
	// path is the file that the call changes, and realPath where the
	// request showed that it lands, "" for path itself.
	path, realPath string
}

// claudeToolUse is a tool call that Claude announced with PreToolUse and
// that has not ended.
type claudeToolUse struct {
	id    string
	tool  string
	input json.RawMessage
	// asked is set when a permission request took this input.
	asked bool
}

// claudeObserver turns the hook calls, channel requests and terminal output
// of one claude-code session into reports.
type claudeObserver struct {
	s  *Server
	id string

	mu     sync.Mutex
	r      Report
	relay  claudeRelay
	ready  bool
	open   map[string]*claudeOpenRequest
	order  []string
	uses   []claudeToolUse
	screen strings.Builder
	acked  bool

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
	// asking holds the tool calls that wait for an answer in the terminal.
	asking []claudeToolUse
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
	// startSeen is set while the screen shows a question before prompted.
	startSeen bool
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

	// startMu keeps the calls that open and close a start request in order.
	startMu sync.Mutex
	// startRequest is the open request that tells that Claude waits at its
	// start, and startRequests counts them.
	startRequest  string
	startRequests int

	write func(p []byte) error
	note  func(text string)
	// async runs a write to the terminal apart from the reader of the
	// terminal, because Claude can wait for that reader.
	async func(func())
}

func newClaudeObserver(s *Server, id string, withPrompt bool) *claudeObserver {
	return &claudeObserver{
		s: s, id: id, open: map[string]*claudeOpenRequest{}, first: withPrompt,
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
	o.closeStart()
	defer o.flush()
	r := o.report()
	if r == nil {
		return
	}
	for _, u := range claudeHookUpdates(event, raw) {
		r.Update(u)
	}

	var p claudeHookPayload
	_ = json.Unmarshal(raw, &p)
	switch event {
	case "UserPromptSubmit":
		o.mu.Lock()
		o.uses = nil
		o.mu.Unlock()
	case "PreToolUse":
		o.mu.Lock()
		o.uses = append(o.uses, claudeToolUse{id: p.ToolUseID, tool: p.ToolName, input: p.ToolInput})
		o.mu.Unlock()
	case "PostToolUse":
		o.endUse(p.ToolUseID)
		o.answeredAtHost(r, p.ToolName, agentlink.OptionAllowOnce)
	case "PostToolUseFailure":
		o.endUse(p.ToolUseID)
		o.answeredAtHost(r, p.ToolName, agentlink.OptionRejectOnce)
	case "Stop", "StopFailure", "SessionEnd":
		o.mu.Lock()
		o.uses = nil
		o.mu.Unlock()
		o.withdrawAll(r)
	}
}

// endUse forgets the tool call id.
func (o *claudeObserver) endUse(id string) {
	o.mu.Lock()
	defer o.mu.Unlock()
	o.uses = slices.DeleteFunc(o.uses, func(u claudeToolUse) bool { return u.id == id })
}

// takeInput returns the tool input of the open call that p asks about, or
// nil when it is not known for certain. A request with a tool use id takes
// that call. Else the calls of the tool that no request took yet must match
// the preview, and all that match must have the same input.
func (o *claudeObserver) takeInput(p claudePermission) json.RawMessage {
	o.mu.Lock()
	defer o.mu.Unlock()
	var match []int
	for i, u := range o.uses {
		switch {
		case u.asked || u.tool != p.ToolName:
		case p.ToolUseID != "":
			if u.id == p.ToolUseID {
				match = append(match, i)
			}
		case claudeInputMatches(u.input, p.InputPreview):
			match = append(match, i)
		}
	}
	if len(match) == 0 {
		return nil
	}
	first := o.uses[match[0]].input
	for _, i := range match[1:] {
		if !jsonEqual(o.uses[i].input, first) {
			return nil
		}
	}
	o.uses[match[0]].asked = true
	return first
}

// jsonEqual reports whether a and b are the same JSON text without spaces.
func jsonEqual(a, b json.RawMessage) bool {
	var ca, cb bytes.Buffer
	return json.Compact(&ca, a) == nil && json.Compact(&cb, b) == nil && bytes.Equal(ca.Bytes(), cb.Bytes())
}

// answeredAtHost closes the oldest open request for tool that got no verdict
// from a client: the user answered it in the Claude terminal.
func (o *claudeObserver) answeredAtHost(r Report, tool, option string) {
	o.mu.Lock()
	var id string
	for _, rid := range o.order {
		if req := o.open[rid]; req.toolName == tool {
			id = rid
			break
		}
	}
	if id == "" {
		o.mu.Unlock()
		return
	}
	verdictSent := o.open[id].verdictSent
	o.forgetLocked(id)
	o.mu.Unlock()
	if !verdictSent {
		r.AnsweredAtHost(id, agentlink.AnswerValue{OptionID: option})
	}
}

func (o *claudeObserver) withdrawAll(r Report) {
	o.mu.Lock()
	var pending []string
	for _, id := range o.order {
		if !o.open[id].verdictSent {
			pending = append(pending, id)
		}
	}
	for _, id := range slices.Clone(o.order) {
		o.forgetLocked(id)
	}
	o.mu.Unlock()
	for _, id := range pending {
		r.Withdraw(id)
	}
}

func (o *claudeObserver) forgetLocked(id string) {
	delete(o.open, id)
	o.order = slices.DeleteFunc(o.order, func(v string) bool { return v == id })
	if o.relay != nil {
		_ = o.relay.send(typeChannelForget, claudeForgetBody{RequestID: strings.TrimPrefix(id, "ch_")})
	}
}

func (o *claudeObserver) relayUp(relay claudeRelay, hello claudeChannelHello) {
	o.mu.Lock()
	o.relay = relay
	o.ready = hello.Ready
	o.mu.Unlock()
	for _, p := range hello.Open {
		o.permission(p)
	}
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

func (o *claudeObserver) permission(p claudePermission) {
	r := o.report()
	if r == nil || p.RequestID == "" {
		return
	}
	o.mu.Lock()
	_, exists := o.open["ch_"+p.RequestID]
	o.mu.Unlock()
	if exists {
		return
	}
	input := o.takeInput(p)
	req := claudePermissionRequest(p, input)
	var call claudeApprovalCall
	_ = json.Unmarshal(req.ToolCall, &call)
	o.mu.Lock()
	if _, exists := o.open[req.RequestID]; exists {
		o.mu.Unlock()
		return
	}
	o.open[req.RequestID] = &claudeOpenRequest{toolName: p.ToolName, path: claudeInputPath(input), realPath: call.RealPath}
	o.order = append(o.order, req.RequestID)
	o.mu.Unlock()

	r.Ask(req, func(_ context.Context, v agentlink.AnswerValue) error {
		return o.verdict(req.RequestID, v)
	})
}

func (o *claudeObserver) verdict(id string, v agentlink.AnswerValue) error {
	behavior, err := channelBehavior(v)
	if err != nil {
		return err
	}
	o.mu.Lock()
	req := o.open[id]
	o.mu.Unlock()
	if req == nil {
		return fmt.Errorf("%w: claude-code request %s is closed", ErrInvalidAction, id)
	}
	if behavior == "allow" && req.path != "" {
		if err := linkMoved(req.path, req.realPath); err != nil {
			return err
		}
	}
	o.mu.Lock()
	defer o.mu.Unlock()
	if o.open[id] != req {
		return fmt.Errorf("%w: claude-code request %s is closed", ErrInvalidAction, id)
	}
	if o.relay == nil {
		return fmt.Errorf("%w: the claude-code channel relay is not connected", ErrInvalidAction)
	}
	if err := o.relay.send(typeChannelVerdict, claudeVerdictBody{RequestID: strings.TrimPrefix(id, "ch_"), Behavior: behavior}); err != nil {
		return fmt.Errorf("send claude-code verdict: %w", err)
	}
	req.verdictSent = true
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
	switch event {
	case "SessionStart":
		if p.Source != "compact" {
			o.idle, o.draft, o.draftNoted = o.idle || !o.first, false, false
		}
	case "UserPromptSubmit":
		o.prompted = true
		o.idle, o.first, o.draft, o.draftNoted, o.asking, o.taken = false, false, false, false, nil, o.typed
		if _, meta := unwrapChannelPrompt(p.Prompt); meta != nil {
			o.channels, o.sent = true, nil
		}
	case "PreToolUse":
		o.idle, o.worked, o.toolAfter = false, true, o.typed
	case "PermissionRequest":
		o.asking = append(o.asking, claudeToolUse{tool: p.ToolName, input: p.ToolInput})
	case "PostToolUse", "PostToolUseFailure":
		o.asking = slices.DeleteFunc(o.asking, func(u claudeToolUse) bool {
			return u.tool == p.ToolName && jsonEqual(u.input, p.ToolInput)
		})
	case "Stop", "StopFailure":
		o.worked, o.background = true, len(p.BackgroundTasks) > 0
		if !o.background {
			o.idle, o.asking = true, nil
		}
	case "Notification":
		o.idle = o.idle || p.Notification == "idle_prompt" && len(o.asking) == 0 && len(o.uses) == 0
	}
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
	case text == "", text == "\x03", o.questionLocked():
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

func (o *claudeObserver) channelLocked() bool {
	return o.relay != nil && o.ready && !o.noChannels
}

func (o *claudeObserver) questionLocked() bool { return len(o.open)+len(o.asking) > 0 }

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
	return claudeChoice.MatchString(text) && (!o.started || len(o.asking) > 0)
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

// flush delivers the messages that Claude can take now. Only one flush runs
// at a time, so that the messages stay in order; it also delivers a message
// that comes while it runs.
func (o *claudeObserver) flush() {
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

// startAnswered is the only option of a start request.
const startAnswered = "answered"

// checkStarted opens a start request when Claude still waits at a question of
// its own, or does not call the hooks.
func (o *claudeObserver) checkStarted() {
	o.askStart("Claude Code did not start its work. Open the terminal of the session: it can wait for an answer. "+supportedClaude(),
		func() bool { return !o.started })
}

// askStart opens a request that says that Claude waits for a person at its
// terminal, when waits reports so with the lock held. The answer to it only
// closes the request: it presses no key.
func (o *claudeObserver) askStart(question string, waits func() bool) {
	o.startMu.Lock()
	defer o.startMu.Unlock()
	o.mu.Lock()
	r := o.r
	if r == nil || o.done || o.startRequest != "" || !waits() {
		o.mu.Unlock()
		return
	}
	o.startRequests++
	id := fmt.Sprintf("claude_start_%d", o.startRequests)
	o.startRequest = id
	o.mu.Unlock()

	r.Ask(agentwire.Request{
		RequestID: id, Kind: agentwire.RequestQuestion, Title: "Claude Code waits for an answer in its terminal", Question: question,
		AnswerType: agentwire.AnswerSingleChoice, Options: []agentwire.RequestOption{{ID: startAnswered, Label: "I answered it in the terminal"}},
	}, func(context.Context, agentlink.AnswerValue) error {
		o.mu.Lock()
		defer o.mu.Unlock()
		if o.startRequest == id {
			o.startRequest = ""
		}
		return nil
	})
}

// closeStart withdraws the start request when Claude no longer waits.
func (o *claudeObserver) closeStart() {
	o.startMu.Lock()
	defer o.startMu.Unlock()
	o.mu.Lock()
	r, id := o.r, o.startRequest
	if id == "" || !o.done && (!o.started || o.startAsksLocked()) {
		o.mu.Unlock()
		return
	}
	o.startRequest = ""
	o.mu.Unlock()
	r.Withdraw(id)
}

// ended says in the session how many messages Claude never took.
func (o *claudeObserver) ended() {
	o.mu.Lock()
	waiting := len(o.queue) + len(o.sent)
	o.queue, o.sent, o.done = nil, nil, true
	o.mu.Unlock()
	o.closeStart()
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

// output watches the terminal for the development channels warning and
// presses Enter once when it lists only the Nullify channel. Claude shows the
// warning before it calls a hook: later, the same text can come from the agent
// in a question. It also watches for the text that says that Claude uses no
// channels, until the agent can write to the terminal.
func (o *claudeObserver) output(p []byte) {
	o.mu.Lock()
	asked := o.startSeen
	o.shown.write(p)
	o.changedAt = time.Now()
	o.startSeen = o.startAsksLocked()
	o.watchRestLocked(claudeRests)
	if len(o.queue) > 0 && o.idle && o.prompted {
		o.flushAfterLocked(claudeSettles)
	}
	if o.startSeen && !asked {
		time.AfterFunc(claudeShows, func() {
			o.askStart("Claude Code asks a question at its start, and messages wait for the answer. Open the terminal of the session and answer it.", o.startAsksLocked)
		})
	}
	warns := !o.started && !o.acked && !o.noChannels
	says := !o.worked && !o.channels && !o.noChannels
	answered := asked && !o.startSeen
	if answered {
		o.readyAt = o.changedAt
	}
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

// closeAnswered withdraws the start request when the question left the screen.
func (o *claudeObserver) closeAnswered(answered bool) {
	if answered {
		o.closeStart()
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
var claudeAsks = regexp.MustCompile(`(?i)entertoconfirm|esctodecline|esctocancel`)

// claudeAsksLines leaves out the input box, which can hold the same words.
const claudeAsksLines = 2

// asksLocked reports whether the screen shows a question of Claude.
func (o *claudeObserver) asksLocked() bool {
	return claudeAsks.MatchString(strings.Join(strings.Fields(strings.Join(o.shown.end(claudeAsksLines), "")), ""))
}

// startAsksLocked reports whether Claude shows a question of its own before it
// takes its first message, for example about a new permission mode. Claude
// calls no hook for it, and an Enter would answer it.
func (o *claudeObserver) startAsksLocked() bool { return !o.prompted && o.asksLocked() }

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
		o.idle, o.asking, o.uses = true, nil, nil
	}
	r := o.r
	o.mu.Unlock()
	if !rests {
		return
	}
	if r != nil {
		o.withdrawAll(r)
	}
	o.flush()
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
