package daemon

import (
	"context"
	"fmt"
	"strings"
	"sync"

	"github.com/oklog/ulid/v2"

	"github.com/nullify-platform/cli/internal/agentlink"
	"github.com/nullify-platform/cli/internal/agentwire"
	"github.com/nullify-platform/cli/internal/chat"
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
	open    NullifyAgentFactory
	workDir string
	model   string
	// host runs the shell commands of the agent, so the session has one
	// process tree.
	host *processHost

	agent NullifyAgent
	r     Report
	done  chan struct{}

	mu      sync.Mutex
	texts   map[string]string
	actions map[string]bool
	stopped bool
	err     error
}

func (s *Server) newNullifyDriver(req CreateSessionRequest, _ string) (Driver, error) {
	if s.nullifyAI == nil {
		return nil, fmt.Errorf("%w: this daemon cannot open the Nullify agent; run `nullify auth login` and restart the daemon", ErrInvalidAction)
	}
	return newNullifyChat(s.nullifyAI, req.WorkDir, req.Model, newProcessHost(s.self)), nil
}

func newNullifyChat(open NullifyAgentFactory, workDir, model string, host *processHost) *nullifyDriver {
	return &nullifyDriver{
		open:    open,
		workDir: workDir,
		model:   model,
		host:    host,
		done:    make(chan struct{}),
		texts:   map[string]string{},
		actions: map[string]bool{},
	}
}

func (d *nullifyDriver) Start(ctx context.Context, r Report) error {
	agent, off, err := d.open(ctx, d.workDir, d.model, d.host.Wrap)
	if err != nil {
		return fmt.Errorf("open the Nullify agent: %w", err)
	}
	d.agent, d.r = agent, r
	if off != "" {
		text := "Running without local tools: " + off + ". Nullify cannot read or change files or run commands on this machine in this session."
		r.Update(agentwire.SessionUpdate{SessionUpdate: agentwire.UpdateAgentMessage, Content: &agentwire.ContentBlock{Type: "text", Text: text},
			Meta: &agentwire.UpdateMeta{Nullify: agentwire.UpdateNullify{Reason: ReasonLocalToolsOff}}})
		r.Output("\n[" + text + "]\n")
	}
	go d.loop()
	return nil
}

func (d *nullifyDriver) Send(ctx context.Context, text string) error {
	d.r.Update(agentwire.SessionUpdate{SessionUpdate: agentwire.UpdateUserMessage, Content: &agentwire.ContentBlock{Type: "text", Text: text}})
	d.r.Output("\n> " + text + "\n")
	return d.agent.SendMessage(ctx, chat.Message{RequestID: ulid.Make().String(), Text: text, ModelID: d.model})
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
	d.agent.Close()
	d.host.Stop()
	return nil
}

func (d *nullifyDriver) loop() {
	defer close(d.done)
	defer d.host.Stop()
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
	if fr.Status != chat.StatusInProgress {
		d.endTurn(fr.RequestID)
	}
}

func (d *nullifyDriver) endTurn(requestID string) {
	d.mu.Lock()
	delete(d.texts, requestID)
	d.mu.Unlock()
	d.r.Output("\n")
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
	d.r.Ask(agentwire.Request{
		RequestID:  requestID,
		Kind:       agentwire.RequestPermission,
		Title:      "Nullify wants to " + strings.ToLower(nullifyToolTitle(fr.DisplayName, fr.ToolName)),
		Question:   question,
		AnswerType: agentwire.AnswerApproveDeny,
		Options: []agentwire.RequestOption{
			{ID: agentlink.OptionAllowOnce, Label: "Approve"},
			{ID: agentlink.OptionRejectOnce, Label: "Deny"},
		},
		ToolCall: mustJSON(map[string]any{"toolName": fr.ToolName, "params": fr.Params}),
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
