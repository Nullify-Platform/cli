package gateway

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"sync"
	"time"

	"github.com/oklog/ulid/v2"

	"github.com/nullify-platform/cli/internal/chat"
	"github.com/nullify-platform/cli/internal/localtools"
)

const (
	defaultGatewayModel     = "claude-sonnet-4-5"
	defaultMaxToolLoops     = 25
	defaultContextLimitByte = 2 << 20
)

// LocalToolRunner matches *localtools.Executor and tui.ToolRunner for in-process tool execution.
type LocalToolRunner interface {
	BeginTurn(requestID string)
	Handle(ctx context.Context, call localtools.Call, asker localtools.Asker, progress func(string)) localtools.Result
}

// SessionConfig configures a direct AI Gateway chat session.
type SessionConfig struct {
	Client        *Client
	Model         string
	SystemPrompt  string
	MaxTokens     int
	MaxToolLoops  int
	LocalRunner   LocalToolRunner
	LocalTools    []localtools.Definition
	PlatformTools PlatformToolExecutor
	Asker         localtools.Asker
	ToolTimeout   time.Duration
}

type historyEntry struct {
	Role        string
	Text        string
	ToolCalls   []ToolCall
	ToolResults []toolResultEntry
}

type toolResultEntry struct {
	CallID  string
	Name    string
	Output  string
	IsError bool
}

type pendingApproval struct {
	ch chan bool
}

// Session implements chatui.ChatSession and tui.AgentSession directly over the Nullify AI Gateway.
// It streams token deltas as ResponseFrame{Status: StatusInProgress} and executes local and
// platform tools in-process with zero Broadcast WebSocket or Postgres polling overhead.
type Session struct {
	cfg       SessionConfig
	id        string
	events    chan chat.Event
	quit      chan struct{}
	mu        sync.Mutex
	closed    bool
	model     string
	cancel    context.CancelFunc
	requestID string
	history   []historyEntry
	budget    BudgetStatus
	approvals map[string]*pendingApproval
	wg        sync.WaitGroup
	eventMu   sync.RWMutex
	closeOnce sync.Once
}

// NewSession constructs a live direct AI Gateway session and emits an initial Connected event.
func NewSession(cfg SessionConfig) (*Session, error) {
	if cfg.Client == nil {
		return nil, fmt.Errorf("gateway session requires Client")
	}
	if cfg.MaxToolLoops <= 0 {
		cfg.MaxToolLoops = defaultMaxToolLoops
	}
	if cfg.ToolTimeout <= 0 {
		cfg.ToolTimeout = 2 * time.Minute
	}
	model := strings.TrimSpace(cfg.Model)
	if model == "" || model == "auto" {
		model = defaultGatewayModel
	}

	s := &Session{
		cfg:       cfg,
		id:        "gateway-" + ulid.Make().String(),
		events:    make(chan chat.Event, 64),
		quit:      make(chan struct{}),
		model:     model,
		approvals: make(map[string]*pendingApproval),
	}
	s.events <- chat.Connected{}
	return s, nil
}

// Events returns the channel of chat events consumed by the TUI or print runner.
func (s *Session) Events() <-chan chat.Event { return s.events }

// ChatID returns the local session identifier.
func (s *Session) ChatID() string { return s.id }

// ClockOffset returns zero because gateway tool deadlines are local.
func (s *Session) ClockOffset() time.Duration { return 0 }

// ClockMeasured reports false because no server clock skew applies.
func (s *Session) ClockMeasured() bool { return false }

// RunsOwnTools marks Session as a tui.AgentSession so approvals open immediately mid-turn.
func (s *Session) RunsOwnTools() {}

// Model returns the currently selected model ID.
func (s *Session) Model() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.model
}

// SetModel changes the active model ID used for subsequent turns.
func (s *Session) SetModel(modelID string) {
	modelID = strings.TrimSpace(modelID)
	if modelID == "" || modelID == "auto" {
		return
	}
	s.mu.Lock()
	s.model = modelID
	s.mu.Unlock()
}

// BudgetStatus returns the latest Nullify AI Gateway budget status headers observed.
func (s *Session) BudgetStatus() BudgetStatus {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.budget
}

// ClearContext resets local conversation history when no turn is active.
func (s *Session) ClearContext() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return ErrSessionClosed
	}
	if s.cancel != nil {
		return ErrTurnInProgress
	}
	s.history = nil
	return nil
}

// ContextUsage reports the number of user turns, serialized history size, and soft context limit.
func (s *Session) ContextUsage() (turns, historyBytes, limit int) {
	s.mu.Lock()
	history := append([]historyEntry(nil), s.history...)
	s.mu.Unlock()
	if len(history) == 0 {
		return 0, 0, defaultContextLimitByte
	}
	for _, h := range history {
		if h.Role == "user" && len(h.ToolResults) == 0 {
			turns++
		}
	}
	raw, _ := json.Marshal(history)
	return turns, len(raw), defaultContextLimitByte
}

// SendMessage starts an asynchronous streaming agent turn against the AI Gateway.
func (s *Session) SendMessage(ctx context.Context, m chat.Message) error {
	if err := ctx.Err(); err != nil {
		return err
	}

	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		return ErrSessionClosed
	}
	if s.cancel != nil {
		s.mu.Unlock()
		return ErrTurnInProgress
	}
	if m.ModelID != "" && m.ModelID != "auto" {
		s.model = m.ModelID
	}
	model := s.model
	baseHistory := append([]historyEntry(nil), s.history...)
	turnCtx, cancel := context.WithCancel(context.Background())
	s.cancel = cancel
	s.requestID = m.RequestID
	s.wg.Add(1)
	s.mu.Unlock()

	go func() {
		defer s.wg.Done()
		defer cancel()
		s.runTurn(turnCtx, model, baseHistory, m)
	}()
	return nil
}

// CancelTurn cancels the currently running turn if its RequestID matches.
func (s *Session) CancelTurn(_ context.Context, requestID string) error {
	s.mu.Lock()
	if s.cancel != nil && (requestID == "" || s.requestID == requestID) {
		s.cancel()
	}
	s.mu.Unlock()
	return nil
}

// Approve grants a pending in-process local tool approval request.
func (s *Session) Approve(_ context.Context, actionID string) error {
	return s.resolveApproval(actionID, true)
}

// Deny refuses a pending in-process local tool approval request.
func (s *Session) Deny(_ context.Context, actionID string) error {
	return s.resolveApproval(actionID, false)
}

func (s *Session) resolveApproval(actionID string, allow bool) error {
	s.mu.Lock()
	p, ok := s.approvals[actionID]
	if ok {
		delete(s.approvals, actionID)
	}
	s.mu.Unlock()
	if !ok {
		return fmt.Errorf("no pending approval %q", actionID)
	}
	select {
	case p.ch <- allow:
	default:
	}
	return nil
}

// Reconnect emits a resumed Connected event without blocking.
func (s *Session) Reconnect() {
	s.emit(chat.Connected{Resumed: true, Planned: true})
}

// Close cancels any running turn, releases pending approvals, waits for goroutines, and closes Events.
func (s *Session) Close() {
	s.closeOnce.Do(func() {
		s.mu.Lock()
		s.closed = true
		close(s.quit)
		if s.cancel != nil {
			s.cancel()
		}
		for id, p := range s.approvals {
			select {
			case p.ch <- false:
			default:
			}
			delete(s.approvals, id)
		}
		s.mu.Unlock()

		s.wg.Wait()
		s.eventMu.Lock()
		close(s.events)
		s.eventMu.Unlock()
	})
}

func (s *Session) emit(ev chat.Event) {
	s.eventMu.RLock()
	defer s.eventMu.RUnlock()
	select {
	case <-s.quit:
		return
	default:
	}
	select {
	case s.events <- ev:
	case <-s.quit:
	}
}

func (s *Session) runTurn(ctx context.Context, model string, history []historyEntry, m chat.Message) {
	if s.cfg.LocalRunner != nil {
		s.cfg.LocalRunner.BeginTurn(m.RequestID)
	}

	systemPrompt := buildSystemPrompt(s.cfg.SystemPrompt, m.ExtraSystemPrompt)
	tools, localNames, platformNames := s.collectTools(m.LocalTools)
	provider := ProviderForModel(model)

	turnHistory := append(history, historyEntry{Role: "user", Text: m.Text})
	var fullText strings.Builder
	warnedBudget := false

	var turnErr error
	for step := range s.cfg.MaxToolLoops {
		if ctx.Err() != nil {
			turnErr = ctx.Err()
			break
		}

		if step > 0 && fullText.Len() > 0 && !strings.HasSuffix(fullText.String(), "\n") {
			fullText.WriteString("\n\n")
		}

		onEvent := func(ev StreamEvent) {
			if ev.Budget.Warning && !warnedBudget {
				warnedBudget = true
				s.mu.Lock()
				s.budget = ev.Budget
				s.mu.Unlock()
				if notice := ev.Budget.Notice(); notice != "" {
					s.emit(chat.FrameEvent{Frame: chat.StatusMessageFrame{
						RequestID: m.RequestID,
						Status:    chat.StatusInProgress,
						Message:   notice,
					}})
				}
			}
			if ev.Type == EventTextDelta && ev.Text != "" {
				fullText.WriteString(ev.Text)
				s.emit(chat.FrameEvent{Frame: chat.ResponseFrame{
					RequestID: m.RequestID,
					Status:    chat.StatusInProgress,
					Message:   fullText.String(),
				}})
			}
		}

		var res TurnResult
		switch provider {
		case ProviderOpenAI:
			res, turnErr = s.cfg.Client.StreamOpenAI(ctx, OpenAIRequest{
				Model:           model,
				Instructions:    systemPrompt,
				Input:           toOpenAIInput(turnHistory),
				Tools:           tools,
				MaxOutputTokens: s.cfg.MaxTokens,
			}, onEvent)
		default:
			res, turnErr = s.cfg.Client.StreamAnthropic(ctx, AnthropicRequest{
				Model:     model,
				MaxTokens: s.cfg.MaxTokens,
				System:    systemPrompt,
				Messages:  toAnthropicMessages(turnHistory),
				Tools:     tools,
			}, onEvent)
		}

		if turnErr != nil {
			break
		}

		s.mu.Lock()
		s.budget = res.Budget
		s.mu.Unlock()
		if res.Budget.Warning && !warnedBudget {
			warnedBudget = true
			if notice := res.Budget.Notice(); notice != "" {
				s.emit(chat.FrameEvent{Frame: chat.StatusMessageFrame{
					RequestID: m.RequestID,
					Status:    chat.StatusInProgress,
					Message:   notice,
				}})
			}
		}

		turnHistory = append(turnHistory, historyEntry{
			Role:      "assistant",
			Text:      res.Text,
			ToolCalls: res.ToolCalls,
		})

		if len(res.ToolCalls) == 0 {
			break
		}

		results := make([]toolResultEntry, 0, len(res.ToolCalls))
		for _, call := range res.ToolCalls {
			if ctx.Err() != nil {
				turnErr = ctx.Err()
				break
			}
			results = append(results, s.executeTool(ctx, m.RequestID, call, localNames, platformNames))
		}
		if turnErr != nil {
			break
		}

		turnHistory = append(turnHistory, historyEntry{
			Role:        "user",
			ToolResults: results,
		})
	}

	status := chat.StatusFinished
	finalMsg := fullText.String()

	s.mu.Lock()
	if turnErr != nil {
		if ctx.Err() != nil {
			status = chat.StatusCancelled
			finalMsg = "Reply stopped."
		} else {
			status = chat.StatusErrored
			finalMsg = formatGatewayError(turnErr)
		}
	} else {
		s.history = turnHistory
	}
	s.cancel = nil
	s.requestID = ""
	s.mu.Unlock()

	s.emit(chat.FrameEvent{Frame: chat.ResponseFrame{
		RequestID: m.RequestID,
		Status:    status,
		Message:   finalMsg,
	}})
}

func (s *Session) executeTool(
	ctx context.Context,
	requestID string,
	call ToolCall,
	localNames map[string]bool,
	platformNames map[string]bool,
) toolResultEntry {
	start := time.Now()
	var params map[string]any
	_ = json.Unmarshal(call.Input, &params)

	displayName := call.Name
	s.emit(chat.FrameEvent{Frame: chat.ToolStartFrame{
		RequestID:   requestID,
		Status:      chat.StatusInProgress,
		TaskID:      call.ID,
		ToolName:    call.Name,
		DisplayName: displayName,
		Params:      params,
	}})

	toolCtx, cancel := context.WithTimeout(ctx, s.cfg.ToolTimeout)
	defer cancel()

	var (
		output  string
		summary string
		ok      bool
	)

	switch {
	case localNames[call.Name] && s.cfg.LocalRunner != nil:
		asker := s.cfg.Asker
		if asker == nil {
			asker = &sessionAsker{session: s, requestID: requestID, toolName: call.Name}
		}
		res := s.cfg.LocalRunner.Handle(toolCtx, localtools.Call{
			ID:    call.ID,
			Name:  call.Name,
			Input: call.Input,
		}, asker, func(line string) {
			if line != "" {
				s.emit(chat.FrameEvent{Frame: chat.StatusMessageFrame{
					RequestID: requestID,
					Status:    chat.StatusInProgress,
					Message:   line,
				}})
			}
		})
		output = res.Output
		summary = res.Summary
		ok = res.Outcome == localtools.OutcomeOK

	case platformNames[call.Name] && s.cfg.PlatformTools != nil:
		out, err := s.cfg.PlatformTools.Execute(toolCtx, call.Name, call.Input)
		if err != nil {
			output = err.Error()
			if out != "" && out != output {
				output = out
			}
			summary = "Failed: " + chat.SafeLine(err.Error())
			ok = false
		} else {
			output = out
			summary = "Completed"
			ok = true
		}

	default:
		output = fmt.Sprintf("unknown tool %q", call.Name)
		summary = output
		ok = false
	}

	s.emit(chat.FrameEvent{Frame: chat.ToolResultFrame{
		RequestID:   requestID,
		Status:      chat.StatusInProgress,
		TaskID:      call.ID,
		ToolName:    call.Name,
		DisplayName: displayName,
		Success:     ok,
		Summary:     summary,
		DurationMs:  int(time.Since(start).Milliseconds()),
	}})

	return toolResultEntry{
		CallID:  call.ID,
		Name:    call.Name,
		Output:  output,
		IsError: !ok,
	}
}

func (s *Session) collectTools(extraLocal []chat.LocalToolDeclaration) ([]ToolDefinition, map[string]bool, map[string]bool) {
	var out []ToolDefinition
	seen := make(map[string]bool)
	localNames := make(map[string]bool)
	platformNames := make(map[string]bool)

	if s.cfg.LocalRunner != nil {
		for _, d := range s.cfg.LocalTools {
			if seen[d.Name] {
				continue
			}
			seen[d.Name] = true
			localNames[d.Name] = true
			out = append(out, ToolDefinition{
				Name:        d.Name,
				Description: d.Description,
				InputSchema: d.InputSchema,
			})
		}
		for _, d := range extraLocal {
			if seen[d.Name] {
				continue
			}
			seen[d.Name] = true
			localNames[d.Name] = true
			out = append(out, ToolDefinition{
				Name:        d.Name,
				Description: d.Description,
				InputSchema: d.InputSchema,
			})
		}
	}

	if s.cfg.PlatformTools != nil {
		for _, t := range s.cfg.PlatformTools.Tools() {
			if seen[t.Name] {
				continue
			}
			seen[t.Name] = true
			platformNames[t.Name] = true
			out = append(out, ToolDefinition(t))
		}
	}

	return out, localNames, platformNames
}

type sessionAsker struct {
	session   *Session
	requestID string
	toolName  string
}

func (a *sessionAsker) Ask(ctx context.Context, p localtools.Prompt) (localtools.Answer, error) {
	actionID := "gw-" + ulid.Make().String()
	pending := &pendingApproval{ch: make(chan bool, 1)}

	a.session.mu.Lock()
	if a.session.closed {
		a.session.mu.Unlock()
		return localtools.Answer{Allow: false}, ErrSessionClosed
	}
	a.session.approvals[actionID] = pending
	a.session.mu.Unlock()

	display := p.Preview.Label
	if display == "" {
		display = p.Preview.Title
	}
	if display == "" {
		display = a.toolName
	}

	a.session.emit(chat.FrameEvent{Frame: chat.PendingActionFrame{
		RequestID:   a.requestID,
		Status:      chat.StatusInProgress,
		ActionID:    actionID,
		ToolName:    a.toolName,
		DisplayName: display,
		Description: p.Preview.Subject,
		Params:      map[string]any{"subject": p.Preview.Subject},
	}})

	var allow bool
	select {
	case allow = <-pending.ch:
	case <-ctx.Done():
		a.session.mu.Lock()
		delete(a.session.approvals, actionID)
		a.session.mu.Unlock()
		return localtools.Answer{Allow: false}, ctx.Err()
	case <-a.session.quit:
		return localtools.Answer{Allow: false}, ErrSessionClosed
	}

	actionStatus := "denied"
	if allow {
		actionStatus = "approved"
	}
	a.session.emit(chat.FrameEvent{Frame: chat.ActionResultFrame{
		Status:       chat.StatusInProgress,
		ActionID:     actionID,
		ActionStatus: actionStatus,
	}})

	return localtools.Answer{Allow: allow}, nil
}

func buildSystemPrompt(base, extra string) string {
	base = strings.TrimSpace(base)
	extra = strings.TrimSpace(extra)
	switch {
	case base != "" && extra != "":
		return base + "\n\n" + extra
	case base != "":
		return base
	default:
		return extra
	}
}

func formatGatewayError(err error) string {
	var budgetErr *BudgetError
	if errors.As(err, &budgetErr) {
		return budgetErr.Error()
	}
	return err.Error()
}

func toAnthropicMessages(history []historyEntry) []AnthropicMessage {
	msgs := make([]AnthropicMessage, 0, len(history))
	for _, h := range history {
		var blocks []AnthropicContentBlock
		if h.Text != "" {
			blocks = append(blocks, AnthropicContentBlock{Type: "text", Text: h.Text})
		}
		for _, tc := range h.ToolCalls {
			input := tc.Input
			if len(input) == 0 {
				input = json.RawMessage(`{}`)
			}
			blocks = append(blocks, AnthropicContentBlock{
				Type:  "tool_use",
				ID:    tc.ID,
				Name:  tc.Name,
				Input: input,
			})
		}
		for _, tr := range h.ToolResults {
			blocks = append(blocks, AnthropicContentBlock{
				Type:      "tool_result",
				ToolUseID: tr.CallID,
				Content:   tr.Output,
				IsError:   tr.IsError,
			})
		}
		if len(blocks) == 0 {
			continue
		}
		msgs = append(msgs, AnthropicMessage{Role: h.Role, Content: blocks})
	}
	return msgs
}

func toOpenAIInput(history []historyEntry) []any {
	items := make([]any, 0, len(history))
	for _, h := range history {
		if h.Text != "" {
			items = append(items, map[string]any{
				"role":    h.Role,
				"content": h.Text,
			})
		}
		for _, tc := range h.ToolCalls {
			args := string(tc.Input)
			if strings.TrimSpace(args) == "" {
				args = "{}"
			}
			items = append(items, map[string]any{
				"type":      "function_call",
				"call_id":   tc.ID,
				"name":      tc.Name,
				"arguments": args,
			})
		}
		for _, tr := range h.ToolResults {
			items = append(items, map[string]any{
				"type":    "function_call_output",
				"call_id": tr.CallID,
				"output":  tr.Output,
			})
		}
	}
	return items
}
