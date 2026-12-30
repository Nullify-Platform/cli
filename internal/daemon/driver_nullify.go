package daemon

import (
	"cmp"
	"context"
	"fmt"
	"strings"
	"sync"

	"github.com/oklog/ulid/v2"

	"github.com/nullify-platform/cli/internal/agentlink"
	"github.com/nullify-platform/cli/internal/agentwire"
	"github.com/nullify-platform/cli/internal/chat"
	"github.com/nullify-platform/cli/internal/gatewayclient"
)

// NullifyAgent is the in-process Nullify agent of a "nullify" session: a
// chat session with Nullify. A *chat.Session is a NullifyAgent.
type NullifyAgent interface {
	Events() <-chan chat.Event
	SendMessage(ctx context.Context, m chat.Message) error
	Approve(ctx context.Context, actionID string) error
	Deny(ctx context.Context, actionID string) error
	Close()
}

// nullifyDriver maps the chat frames of the Nullify agent to session
// updates and its pending actions to requests.
type nullifyDriver struct {
	open  NullifyAgentFactory
	start NullifyStart
	// host runs the shell commands of the agent, so the session has one
	// process tree.
	host *processHost
	// ctx ends when the session stops. The Stop hooks run with it.
	ctx    context.Context
	cancel context.CancelFunc

	agent NullifyAgent
	hooks NullifyHooks
	r     Report
	done  chan struct{}

	mu      sync.Mutex
	model   string
	texts   map[string]string
	actions map[string]bool
	stopped bool
	// working holds the request id of each message that the agent works on.
	working map[string]bool
	err     error
}

func (s *Server) newNullifyDriver(req CreateSessionRequest, id string) (Driver, error) {
	if s.nullifyAI == nil {
		return nil, fmt.Errorf("%w: this daemon cannot open the Nullify agent; run `nullify auth login` and restart the daemon", ErrInvalidAction)
	}
	start := NullifyStart{
		WorkDir:         req.WorkDir,
		Model:           req.Model,
		Scope:           req.ToolScope,
		SkipPermissions: req.SkipPermissions,
		GatewaySocket:   req.Env[gatewayclient.EnvSocket],
	}
	if browser := s.sessionBrowser(id); browser != nil {
		start.Browser = browser.Browser
	}
	return newNullifyChat(s.nullifyAI, start, newProcessHost(s.self)), nil
}

func newNullifyChat(open NullifyAgentFactory, start NullifyStart, host *processHost) *nullifyDriver {
	ctx, cancel := context.WithCancel(context.Background())
	return &nullifyDriver{
		open:    open,
		start:   start,
		model:   start.Model,
		host:    host,
		ctx:     ctx,
		cancel:  cancel,
		done:    make(chan struct{}),
		texts:   map[string]string{},
		actions: map[string]bool{},
		working: map[string]bool{},
	}
}

func (d *nullifyDriver) Start(ctx context.Context, r Report) error {
	start := d.start
	start.Host = d.host.Wrap
	setup, err := d.open(ctx, start)
	if err != nil {
		d.cancel()
		return fmt.Errorf("open the Nullify agent: %w", err)
	}
	d.agent, d.hooks, d.r = setup.Agent, setup.Hooks, r
	if setup.LocalToolsOff != "" {
		d.notice(ReasonLocalToolsOff, "Running without local tools: "+setup.LocalToolsOff+". Nullify cannot read or change files or run commands on this machine in this session.")
	}
	d.notices(setup.Notices)
	go d.loop()
	return nil
}

// notice tells the users of the session about the state of the agent.
func (d *nullifyDriver) notice(reason, text string) {
	d.r.Update(agentwire.SessionUpdate{SessionUpdate: agentwire.UpdateAgentMessage, Content: &agentwire.ContentBlock{Type: "text", Text: text},
		Meta: &agentwire.UpdateMeta{Nullify: agentwire.UpdateNullify{Reason: reason}}})
	d.r.Output("\n[" + text + "]\n")
}

func (d *nullifyDriver) notices(texts []string) {
	for _, text := range texts {
		d.notice(ReasonNotice, text)
	}
}

// Send sends text to the agent after the UserPromptSubmit hooks. A hook can
// add to the text or block it.
func (d *nullifyDriver) Send(ctx context.Context, text, model string) error {
	d.mu.Lock()
	d.model = cmp.Or(model, d.model)
	model = d.model
	d.mu.Unlock()
	d.r.Update(agentwire.SessionUpdate{SessionUpdate: agentwire.UpdateUserMessage, Content: &agentwire.ContentBlock{Type: "text", Text: text}})
	d.r.Output("\n> " + text + "\n")
	requestID := ulid.Make().String()
	d.work(requestID)
	if d.hooks != nil {
		sent, notices, err := d.hooks.Submit(ctx, text)
		d.notices(notices)
		if err != nil {
			d.notice(ReasonNotice, chat.Sentence(err.Error()))
			d.rest(requestID)
			return err
		}
		text = sent
	}
	if err := d.agent.SendMessage(ctx, chat.Message{RequestID: requestID, Text: text, ModelID: model}); err != nil {
		d.rest(requestID)
		return err
	}
	return nil
}

// work records that the agent works on the message requestID.
func (d *nullifyDriver) work(requestID string) {
	d.mu.Lock()
	d.working[requestID] = true
	d.mu.Unlock()
	d.r.Turn(d.waits)
}

// rest records that the agent ended the message requestID. Nullify sends some
// failures with no id, and these end each message.
func (d *nullifyDriver) rest(requestID string) {
	d.mu.Lock()
	delete(d.working, requestID)
	if requestID == "" {
		clear(d.working)
	}
	d.mu.Unlock()
	d.r.Turn(d.waits)
}

func (d *nullifyDriver) waits() bool {
	d.mu.Lock()
	defer d.mu.Unlock()
	return len(d.working) == 0
}

// PID is the pid of the process host that runs the agent's commands, or 0
// before the first command and after the session ends.
func (d *nullifyDriver) PID() int { return d.host.PID() }

func (d *nullifyDriver) Wait() error {
	<-d.done
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.err
}

func (d *nullifyDriver) Stop(_ bool) error {
	d.mu.Lock()
	d.stopped = true
	d.mu.Unlock()
	d.cancel()
	d.agent.Close()
	d.host.Stop()
	return nil
}

func (d *nullifyDriver) loop() {
	defer close(d.done)
	defer d.host.Wait()
	defer d.host.Stop()
	defer d.cancel()
	for ev := range d.agent.Events() {
		switch e := ev.(type) {
		case chat.FrameEvent:
			d.frame(e.Frame)
		case chat.Fatal:
			d.mu.Lock()
			if !d.stopped {
				d.err = fmt.Errorf("the Nullify agent stopped: %w", e.Err)
			}
			d.mu.Unlock()
			d.withdrawAll()
			return
		case chat.Reconnecting:
			d.r.Output(fmt.Sprintf("\n[reconnecting to Nullify, attempt %d of %d]\n", e.Attempt, e.Max))
		case chat.ClockSkew:
			d.r.Output("\n[" + chat.ClockSkewNotice + "]\n")
		}
	}
	d.withdrawAll()
}

func (d *nullifyDriver) frame(f chat.Frame) {
	switch fr := f.(type) {
	case chat.ResponseFrame:
		d.response(fr)

	case chat.ToolStartFrame:
		u := agentwire.SessionUpdate{
			SessionUpdate: agentwire.UpdateToolCall,
			ToolCallID:    fr.TaskID,
			Title:         nullifyToolTitle(fr.DisplayName, fr.ToolName),
			Kind:          agentwire.ToolKindOther,
			Status:        agentwire.ToolInProgress,
			Meta:          &agentwire.UpdateMeta{Nullify: agentwire.UpdateNullify{ToolName: fr.ToolName}},
		}
		if len(fr.Params) > 0 {
			u.RawInput = mustJSON(fr.Params)
		}
		d.r.Update(u)
		d.r.Output("\n$ " + u.Title + "\n")

	case chat.ToolResultFrame:
		u := agentwire.SessionUpdate{
			SessionUpdate: agentwire.UpdateToolCallUpdate,
			ToolCallID:    fr.TaskID,
			Status:        agentwire.ToolCompleted,
			Meta:          &agentwire.UpdateMeta{Nullify: agentwire.UpdateNullify{ToolName: fr.ToolName, DurationMS: int64(fr.DurationMs)}},
		}
		if !fr.Success {
			u.Status = agentwire.ToolFailed
		}
		if fr.Summary != "" {
			u.ToolContent = []agentwire.ToolCallContent{{Type: "content", Content: &agentwire.ContentBlock{Type: "text", Text: fr.Summary}}}
		}
		d.r.Update(u)

	case chat.PendingActionFrame:
		d.pendingAction(fr)

	case chat.ActionResultFrame:
		requestID := "nx_" + fr.ActionID
		d.mu.Lock()
		open := d.actions[requestID]
		delete(d.actions, requestID)
		d.mu.Unlock()
		if open {
			d.r.Withdraw(requestID)
		}
		d.r.Output("\n[" + strings.TrimSpace(fr.ActionStatus+" "+fr.Message) + "]\n")

	case chat.ErrorFrame:
		d.r.Output("\n[Nullify error: " + fr.Message + "]\n")
		if fr.ActionID == "" && fr.CancelRequestID == "" {
			d.endTurn(fr.RequestID)
		}
	}
}

// response turns the cumulative text of a turn into message chunks.
func (d *nullifyDriver) response(fr chat.ResponseFrame) {
	d.mu.Lock()
	prev := d.texts[fr.RequestID]
	d.texts[fr.RequestID] = fr.Message
	d.mu.Unlock()

	delta := strings.TrimPrefix(fr.Message, prev)
	if !strings.HasPrefix(fr.Message, prev) {
		delta = "\n" + fr.Message
	}
	if delta != "" {
		d.r.Update(agentwire.SessionUpdate{SessionUpdate: agentwire.UpdateAgentMessage, Content: &agentwire.ContentBlock{Type: "text", Text: delta}})
		d.r.Output(delta)
	}
	if fr.Status == chat.StatusInProgress {
		d.work(fr.RequestID)
		return
	}
	d.endTurn(fr.RequestID)
}

// endTurn ends the reply to requestID and runs the Stop hooks.
func (d *nullifyDriver) endTurn(requestID string) {
	d.mu.Lock()
	delete(d.texts, requestID)
	d.mu.Unlock()
	d.r.Output("\n")
	if d.hooks != nil {
		d.notices(d.hooks.Stop(d.ctx))
	}
	d.rest(requestID)
}

func (d *nullifyDriver) pendingAction(fr chat.PendingActionFrame) {
	requestID := "nx_" + fr.ActionID
	d.mu.Lock()
	d.actions[requestID] = true
	d.mu.Unlock()

	question := fr.Description
	if fr.Severity != "" {
		question = strings.TrimSpace(question + " (severity: " + fr.Severity + ")")
	}
	options := []agentwire.RequestOption{
		agentlink.PermissionOption(agentlink.OptionAllowOnce, "Approve"),
		agentlink.PermissionOption(agentlink.OptionRejectOnce, "Deny"),
	}
	if partial, _ := fr.Params["partial"].(bool); partial {
		options = denyOnly(options)
		more, _ := fr.Params["more"].(string)
		question = withNote(question, more)
	}
	d.r.Ask(agentwire.Request{
		RequestID:  requestID,
		Kind:       agentwire.RequestPermission,
		Title:      "Nullify wants to " + strings.ToLower(nullifyToolTitle(fr.DisplayName, fr.ToolName)),
		Question:   question,
		AnswerType: agentwire.AnswerApproveDeny,
		Options:    options,
		ToolCall:   mustJSON(map[string]any{"toolName": fr.ToolName, "params": fr.Params}),
	}, func(ctx context.Context, value agentlink.AnswerValue) error {
		decide := map[string]func(context.Context, string) error{
			agentlink.OptionAllowOnce:  d.agent.Approve,
			agentlink.OptionRejectOnce: d.agent.Deny,
		}[value.OptionID]
		if decide == nil {
			return fmt.Errorf("%w: the Nullify agent does not offer %q", ErrInvalidAction, value.OptionID)
		}
		d.mu.Lock()
		delete(d.actions, requestID)
		d.mu.Unlock()
		return decide(ctx, fr.ActionID)
	})
}

func (d *nullifyDriver) withdrawAll() {
	d.mu.Lock()
	ids := make([]string, 0, len(d.actions))
	for id := range d.actions {
		ids = append(ids, id)
	}
	d.actions = map[string]bool{}
	d.mu.Unlock()
	for _, id := range ids {
		d.r.Withdraw(id)
	}
}

func nullifyToolTitle(display, name string) string {
	if display != "" {
		return display
	}
	return name
}
