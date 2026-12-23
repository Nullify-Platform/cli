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
	LastMessage  string          `json:"last_assistant_message"`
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
	press  func() error
}

func newClaudeObserver(s *Server, id string) *claudeObserver {
	o := &claudeObserver{s: s, id: id, open: map[string]*claudeOpenRequest{}}
	o.press = func() error { return s.WriteTerminal(id, []byte("\r")) }
	return o
}

func (o *claudeObserver) attach(r Report) {
	o.mu.Lock()
	o.r = r
	o.mu.Unlock()
}

func (o *claudeObserver) report() Report {
	o.mu.Lock()
	defer o.mu.Unlock()
	return o.r
}

func (o *claudeObserver) hook(event string, raw json.RawMessage) {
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

// deliver sends a message to Claude through the channel relay.
func (o *claudeObserver) deliver(text string) (bool, error) {
	o.mu.Lock()
	defer o.mu.Unlock()
	if o.relay == nil || !o.ready {
		return false, nil
	}
	if err := o.relay.send(typeChannelMessage, claudeMessageBody{Content: text}); err != nil {
		return false, fmt.Errorf("send channel message: %w", err)
	}
	return true, nil
}

const maxClaudeScreen = 16 << 10

// output watches the terminal for the development channels warning and
// presses Enter once when it lists only the Nullify channel.
func (o *claudeObserver) output(p []byte) {
	o.mu.Lock()
	if o.acked {
		o.mu.Unlock()
		return
	}
	o.screen.Write(p)
	text := o.screen.String()
	if len(text) > maxClaudeScreen {
		text = text[len(text)-maxClaudeScreen:]
		o.screen.Reset()
		o.screen.WriteString(text)
	}
	press := claudeChannelAck(text)
	if press {
		o.acked = true
		o.screen.Reset()
	}
	o.mu.Unlock()
	if press {
		if err := o.press(); err != nil {
			o.s.logf("accept claude-code channel warning for %s: %v", o.id, err)
		}
	}
}

var ansiSequence = regexp.MustCompile(`\x1b\[[0-9;?]*[ -/]*[@-~]|\x1b\][^\x07\x1b]*(\x07|\x1b\\)|\x1b[@-Z\\-_]`)

// claudeChannelAck reports whether terminal output shows the development
// channels warning with "local development" selected and only the Nullify
// channel listed.
func claudeChannelAck(output string) bool {
	text := ansiSequence.ReplaceAllString(output, " ")
	text = strings.Join(strings.Fields(strings.ReplaceAll(text, "\u00a0", " ")), " ")
	i := strings.LastIndex(text, "WARNING: Loading development channels")
	if i < 0 {
		return false
	}
	text = text[i:]
	start := strings.Index(text, "Channels:")
	end := strings.Index(text, "❯ 1. I am using this for local development")
	if start < 0 || end < start || !strings.Contains(text[end:], "Enter to confirm") {
		return false
	}
	listed := strings.Fields(strings.TrimPrefix(text[start:end], "Channels:"))
	return slices.Equal(listed, []string{"server:" + claudeChannelName})
}
