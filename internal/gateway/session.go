package gateway

import (
	"bytes"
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
	"github.com/nullify-platform/cli/internal/permissions"
)

const (
	defaultMaxToolLoops     = 25
	defaultContextLimitByte = 2 << 20
	compactedToolMaxBytes   = 512
)

// LocalToolRunner matches *localtools.Executor and tui.ToolRunner for in-process tool execution.
type LocalToolRunner interface {
	BeginTurn(requestID string)
	Handle(ctx context.Context, call localtools.Call, asker localtools.Asker, progress func(string)) localtools.Result
}

// SessionConfig configures a direct AI Gateway chat session.
type SessionConfig struct {
	Client *Client
	// Model is the model of the session. With "" or "auto", the first turn takes the default of the gateway.
	Model             string
	SystemPrompt      string
	MaxTokens         int
	MaxToolLoops      int
	ContextLimitBytes int
	LocalRunner       LocalToolRunner
	LocalTools        []localtools.Definition
	PlatformTools     PlatformToolExecutor
	// LocalAsker optionally bridges local and mutating platform tool approvals directly to the TUI's native approval panel.
	LocalAsker localtools.Asker
	Asker      localtools.Asker
	// ToolTimeout is the longest run of a platform tool, after its approval. A local tool has its own limits.
	ToolTimeout time.Duration
}

type historyEntry struct {
	Role        string
	Text        string
	Thinking    []ThinkingBlock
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
	requestID string
	partial   bool // the request does not show all of the action
	ch        chan bool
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
	if cfg.ContextLimitBytes <= 0 {
		cfg.ContextLimitBytes = defaultContextLimitByte
	}
	if cfg.ToolTimeout <= 0 {
		cfg.ToolTimeout = 2 * time.Minute
	}
	model := strings.TrimSpace(cfg.Model)
	if model == "auto" {
		model = ""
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

// Model returns the currently selected model ID, or "" before the first turn of a session that names none.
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

// turnModel returns model, or the default of the gateway when it is empty. The session keeps that default.
func (s *Session) turnModel(ctx context.Context, model string) (string, error) {
	if model != "" {
		return model, nil
	}
	model, err := s.cfg.Client.defaultModel(ctx)
	if err != nil {
		return "", err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.model == "" {
		s.model = model
	}
	return model, nil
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
	limit = s.cfg.ContextLimitBytes
	if len(history) == 0 {
		return 0, 0, limit
	}
	for _, h := range history {
		if h.Role == "user" && len(h.ToolResults) == 0 {
			turns++
		}
	}
	raw, _ := json.Marshal(history)
	return turns, len(raw), limit
}

// SubagentRunner returns an isolated single-turn runner for /agent and /workflow background jobs.
// Subagents use only read-only tools, never share main chat history, and honor ctx cancellation.
func (s *Session) SubagentRunner() func(context.Context, string) (string, error) {
	return func(ctx context.Context, task string) (string, error) {
		return s.runSubagentTurn(ctx, s.Model(), task)
	}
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
		for id, p := range s.approvals {
			if requestID == "" || p.requestID == requestID {
				select {
				case p.ch <- false:
				default:
				}
				delete(s.approvals, id)
			}
		}
	}
	s.mu.Unlock()
	return nil
}

// Approve grants a pending approval request. It returns ErrApprovalPartial for a request that does not show all of the
// action, and that request stays open.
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
	if ok && allow && p.partial {
		s.mu.Unlock()
		return ErrApprovalPartial
	}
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
	tools, localNames, platformTools := s.collectTools(m.LocalTools, false)
	model, turnErr := s.turnModel(ctx, model)
	provider := ProviderForModel(model)

	turnHistory := append(history, historyEntry{Role: "user", Text: m.Text})
	var fullText strings.Builder
	warnedBudget := false
	completedToolRounds := 0
	committedLen := len(history)
	hitToolLimit := false

	for step := range s.cfg.MaxToolLoops {
		if turnErr != nil {
			break
		}
		if ctx.Err() != nil {
			turnErr = ctx.Err()
			break
		}

		turnHistory = compactHistory(turnHistory, s.cfg.ContextLimitBytes)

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
		res, turnErr = s.streamProviderTurn(ctx, provider, model, systemPrompt, turnHistory, tools, onEvent)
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
			Thinking:  res.ThinkingBlocks,
			ToolCalls: res.ToolCalls,
		})

		if len(res.ToolCalls) == 0 {
			committedLen = len(turnHistory)
			appendNote(&fullText, stopNote(res.StopReason))
			break
		}

		results, execErr := s.executeToolBatch(ctx, m.RequestID, res.ToolCalls, localNames, platformTools, nil)
		if execErr != nil {
			turnErr = execErr
			break
		}

		turnHistory = append(turnHistory, historyEntry{
			Role:        "user",
			ToolResults: results,
		})
		completedToolRounds++
		committedLen = len(turnHistory)

		if step == s.cfg.MaxToolLoops-1 {
			hitToolLimit = true
		}
	}

	status := chat.StatusFinished
	finalMsg := fullText.String()

	if turnErr == nil && hitToolLimit {
		limitNote := fmt.Sprintf("Reached maximum tool loop limit (%d steps). Send another message to continue.", s.cfg.MaxToolLoops)
		turnHistory = append(turnHistory, historyEntry{
			Role: "assistant",
			Text: limitNote,
		})
		if finalMsg != "" && !strings.HasSuffix(finalMsg, "\n") {
			finalMsg += "\n\n"
		}
		finalMsg += limitNote
	}

	s.mu.Lock()
	if turnErr != nil {
		if ctx.Err() != nil {
			status = chat.StatusCancelled
			finalMsg = "Reply stopped."
		} else {
			status = chat.StatusErrored
			finalMsg = formatGatewayError(turnErr)
		}
		if completedToolRounds > 0 && committedLen <= len(turnHistory) {
			preserved := append([]historyEntry(nil), turnHistory[:committedLen]...)
			if len(preserved) > 0 && preserved[len(preserved)-1].Role == "user" {
				preserved = append(preserved, historyEntry{
					Role: "assistant",
					Text: "[Turn stopped: " + finalMsg + "]",
				})
			}
			s.history = compactHistory(preserved, s.cfg.ContextLimitBytes)
		}
	} else {
		s.history = compactHistory(turnHistory, s.cfg.ContextLimitBytes)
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

func (s *Session) runSubagentTurn(ctx context.Context, model, task string) (string, error) {
	if err := ctx.Err(); err != nil {
		return "", err
	}

	model, err := s.turnModel(ctx, model)
	if err != nil {
		return "", err
	}
	systemPrompt := buildSystemPrompt(s.cfg.SystemPrompt, "Subagent mode: read-only analysis only. Do not attempt mutating actions.")
	tools, localNames, platformTools := s.collectTools(nil, true)
	provider := ProviderForModel(model)
	turnHistory := []historyEntry{{Role: "user", Text: task}}
	reqID := "sub-" + ulid.Make().String()
	var fullText strings.Builder

	for step := range s.cfg.MaxToolLoops {
		if err := ctx.Err(); err != nil {
			return "", err
		}
		turnHistory = compactHistory(turnHistory, s.cfg.ContextLimitBytes)

		res, err := s.streamProviderTurn(ctx, provider, model, systemPrompt, turnHistory, tools, nil)
		if err != nil {
			return "", err
		}
		if res.Text != "" {
			if fullText.Len() > 0 && !strings.HasSuffix(fullText.String(), "\n") {
				fullText.WriteString("\n\n")
			}
			fullText.WriteString(res.Text)
		}
		if len(res.ToolCalls) == 0 {
			appendNote(&fullText, stopNote(res.StopReason))
		}

		turnHistory = append(turnHistory, historyEntry{
			Role:      "assistant",
			Text:      res.Text,
			Thinking:  res.ThinkingBlocks,
			ToolCalls: res.ToolCalls,
		})

		if len(res.ToolCalls) == 0 {
			return fullText.String(), nil
		}

		results, err := s.executeToolBatch(ctx, reqID, res.ToolCalls, localNames, platformTools, denyAllAsker{})
		if err != nil {
			return "", err
		}

		turnHistory = append(turnHistory, historyEntry{
			Role:        "user",
			ToolResults: results,
		})
		if step == s.cfg.MaxToolLoops-1 {
			if fullText.Len() == 0 {
				return "", fmt.Errorf("subagent reached maximum tool loop limit (%d steps)", s.cfg.MaxToolLoops)
			}
			return fullText.String(), nil
		}
	}
	return fullText.String(), nil
}

// stopNote tells the user why a reply ended early, or is empty for a reply that the model ended itself.
func stopNote(reason string) string {
	switch reason {
	case "max_tokens", "max_output_tokens":
		return "The reply reached its length limit and is not complete. Send another message to continue."
	case "model_context_window_exceeded":
		return "The conversation is too long for the model, so the reply is not complete. Start a new chat to continue."
	case "incomplete":
		return "The reply ended early and is not complete. Send another message to continue."
	case "refusal", "content_filter":
		return "The model declined to answer this request."
	}
	return ""
}

func appendNote(text *strings.Builder, note string) {
	if note != "" && text.Len() > 0 {
		text.WriteString("\n\n")
	}
	text.WriteString(note)
}

// stopCutCalls keeps the incomplete tool calls of a reply that ended early from running. Their arguments can be cut and
// still be valid JSON. The length limit cuts only the last call, and the model can send that call again. After any other
// early end the model cannot continue, so the reply ends there: it keeps its text and loses its calls and its thinking.
func stopCutCalls(res *TurnResult) {
	switch {
	case stopNote(res.StopReason) == "":
	case res.StopReason == "max_tokens" || res.StopReason == "max_output_tokens":
		if last := len(res.ToolCalls) - 1; last >= 0 && res.ToolCalls[last].InputError == "" {
			res.ToolCalls[last].InputError = fmt.Sprintf("the reply reached its length limit in the arguments for %q", res.ToolCalls[last].Name)
		}
	default:
		res.ToolCalls, res.ThinkingBlocks = nil, nil
	}
}

func (s *Session) streamProviderTurn(
	ctx context.Context,
	provider Provider,
	model string,
	systemPrompt string,
	turnHistory []historyEntry,
	tools []ToolDefinition,
	onEvent func(StreamEvent),
) (res TurnResult, err error) {
	switch provider {
	case ProviderOpenAI:
		res, err = s.cfg.Client.StreamOpenAI(ctx, OpenAIRequest{
			Model:           model,
			Instructions:    systemPrompt,
			Input:           toOpenAIInput(turnHistory),
			Tools:           tools,
			MaxOutputTokens: s.cfg.MaxTokens,
		}, onEvent)
	case ProviderGemini:
		return TurnResult{}, fmt.Errorf("%w: gemini streaming is not yet supported for model %q", ErrInvalidProvider, model)
	default:
		res, err = s.cfg.Client.StreamAnthropic(ctx, AnthropicRequest{
			Model:     model,
			MaxTokens: s.cfg.MaxTokens,
			System:    systemPrompt,
			Messages:  toAnthropicMessages(turnHistory),
			Tools:     tools,
		}, onEvent)
	}
	stopCutCalls(&res)
	return res, err
}

func (s *Session) isReadOnlyCall(call ToolCall, localNames map[string]bool, platformTools map[string]PlatformTool) bool {
	if call.InputError != "" {
		return false
	}
	if localNames[call.Name] {
		return localtools.ReadOnlyTool(call.Name)
	}
	if pt, ok := platformTools[call.Name]; ok {
		return pt.ReadOnly
	}
	return false
}

func (s *Session) executeToolBatch(
	ctx context.Context,
	requestID string,
	calls []ToolCall,
	localNames map[string]bool,
	platformTools map[string]PlatformTool,
	askerOverride localtools.Asker,
) ([]toolResultEntry, error) {
	results := make([]toolResultEntry, len(calls))

	for i := 0; i < len(calls); {
		if err := ctx.Err(); err != nil {
			return nil, err
		}

		if !s.isReadOnlyCall(calls[i], localNames, platformTools) {
			results[i] = s.executeTool(ctx, requestID, calls[i], localNames, platformTools, askerOverride)
			if err := ctx.Err(); err != nil {
				return nil, err
			}
			i++
			continue
		}

		end := i + 1
		for end < len(calls) && s.isReadOnlyCall(calls[end], localNames, platformTools) {
			end++
		}

		if end-i == 1 {
			results[i] = s.executeTool(ctx, requestID, calls[i], localNames, platformTools, askerOverride)
		} else {
			var wg sync.WaitGroup
			for idx := i; idx < end; idx++ {
				wg.Add(1)
				go func(pos int, c ToolCall) {
					defer wg.Done()
					results[pos] = s.executeTool(ctx, requestID, c, localNames, platformTools, askerOverride)
				}(idx, calls[idx])
			}
			wg.Wait()
		}

		if err := ctx.Err(); err != nil {
			return nil, err
		}
		i = end
	}

	return results, nil
}

func (s *Session) effectiveAsker(requestID, toolName string, override localtools.Asker) localtools.Asker {
	if override != nil {
		return override
	}
	if s.cfg.LocalAsker != nil {
		return s.cfg.LocalAsker
	}
	if s.cfg.Asker != nil {
		return s.cfg.Asker
	}
	return &sessionAsker{session: s, requestID: requestID, toolName: toolName}
}

func (s *Session) executeTool(
	ctx context.Context,
	requestID string,
	call ToolCall,
	localNames map[string]bool,
	platformTools map[string]PlatformTool,
	askerOverride localtools.Asker,
) toolResultEntry {
	start := time.Now()
	emitFrames := askerOverride == nil

	if call.InputError != "" || (len(bytesTrimSpace(call.Input)) > 0 && !json.Valid(call.Input)) {
		errMsg := call.InputError
		if errMsg == "" {
			errMsg = fmt.Sprintf("truncated or invalid JSON tool arguments for %q", call.Name)
		}
		if emitFrames {
			s.emit(chat.FrameEvent{Frame: chat.ToolStartFrame{
				RequestID:   requestID,
				Status:      chat.StatusInProgress,
				TaskID:      call.ID,
				ToolName:    call.Name,
				DisplayName: call.Name,
			}})
			s.emit(chat.FrameEvent{Frame: chat.ToolResultFrame{
				RequestID:   requestID,
				Status:      chat.StatusInProgress,
				TaskID:      call.ID,
				ToolName:    call.Name,
				DisplayName: call.Name,
				Success:     false,
				Summary:     "Invalid tool arguments",
				DurationMs:  int(time.Since(start).Milliseconds()),
			}})
		}
		return toolResultEntry{
			CallID:  call.ID,
			Name:    call.Name,
			Output:  errMsg + ". Retry with a complete valid JSON object.",
			IsError: true,
		}
	}

	var params map[string]any
	_ = json.Unmarshal(call.Input, &params)

	displayName := call.Name
	if emitFrames {
		s.emit(chat.FrameEvent{Frame: chat.ToolStartFrame{
			RequestID:   requestID,
			Status:      chat.StatusInProgress,
			TaskID:      call.ID,
			ToolName:    call.Name,
			DisplayName: displayName,
			Params:      params,
		}})
	}

	var (
		output  string
		summary string
		ok      bool
	)

	switch {
	case localNames[call.Name] && s.cfg.LocalRunner != nil:
		asker := s.effectiveAsker(requestID, call.Name, askerOverride)
		res := s.cfg.LocalRunner.Handle(ctx, localtools.Call{
			ID:    call.ID,
			Name:  call.Name,
			Input: call.Input,
		}, asker, func(line string) {
			if emitFrames && line != "" {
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

	case platformTools[call.Name].Name != "" && s.cfg.PlatformTools != nil:
		pt := platformTools[call.Name]
		if !pt.ReadOnly {
			asker := s.effectiveAsker(requestID, call.Name, askerOverride)
			title := "Run platform tool"
			reason := fmt.Sprintf("Platform tool %q may modify state and requires your approval.", call.Name)
			if pt.Destructive {
				title = "Run destructive platform tool"
				reason = fmt.Sprintf("Platform tool %q is destructive and requires your approval.", call.Name)
			}
			ans, askErr := asker.Ask(ctx, localtools.Prompt{
				Preview: localtools.Preview{
					Kind:        localtools.PreviewShell,
					Title:       title,
					Subject:     formatPlatformToolSubject(call.Name, call.Input),
					Description: pt.Description,
					Label:       call.Name + "()",
				},
				Decision: permissions.Decision{
					Behavior: permissions.Ask,
					Reason:   reason,
				},
			})
			switch {
			case askErr != nil:
				output = "Approval cancelled or failed: " + askErr.Error()
				summary = "Approval cancelled"
				ok = false
			case !ans.Allow:
				output = "The user declined this action."
				if fb := strings.TrimSpace(ans.Feedback); fb != "" {
					output += "\nUser's instructions: " + fb
				}
				summary = "Declined"
				ok = false
			default:
				output, summary, ok = s.runPlatformTool(ctx, call)
			}
		} else {
			output, summary, ok = s.runPlatformTool(ctx, call)
		}

	default:
		output = fmt.Sprintf("unknown tool %q", call.Name)
		summary = output
		ok = false
	}

	if emitFrames {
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
	}

	return toolResultEntry{
		CallID:  call.ID,
		Name:    call.Name,
		Output:  output,
		IsError: !ok,
	}
}

func (s *Session) runPlatformTool(ctx context.Context, call ToolCall) (output, summary string, ok bool) {
	ctx, cancel := context.WithTimeout(ctx, s.cfg.ToolTimeout)
	defer cancel()

	out, err := s.cfg.PlatformTools.Execute(ctx, call.Name, call.Input)
	if err != nil {
		output = err.Error()
		if out != "" && out != output {
			output = out
		}
		summary = "Failed: " + chat.SafeLine(err.Error())
		return output, summary, false
	}
	return out, "Completed", true
}

// formatPlatformToolSubject returns the call with its whole input, so that the user approves what runs.
func formatPlatformToolSubject(name string, input json.RawMessage) string {
	var compact bytes.Buffer
	if err := json.Compact(&compact, input); err != nil || compact.String() == "{}" {
		return name
	}
	return name + " " + chat.SafeText(compact.String())
}

func bytesTrimSpace(raw json.RawMessage) []byte {
	return []byte(strings.TrimSpace(string(raw)))
}

var bareLocalToolReplacer = strings.NewReplacer(
	"local_read", "read",
	"local_write", "write",
	"local_edit", "edit",
	"local_glob", "glob",
	"local_grep", "grep",
	"local_shell", "shell",
)

func normalizeLocalToolDescription(name, desc string) string {
	if strings.HasPrefix(name, "local_") {
		return desc
	}
	return bareLocalToolReplacer.Replace(desc)
}

func (s *Session) collectTools(extraLocal []chat.LocalToolDeclaration, readOnlyOnly bool) ([]ToolDefinition, map[string]bool, map[string]PlatformTool) {
	var out []ToolDefinition
	seen := make(map[string]bool)
	localNames := make(map[string]bool)
	platformTools := make(map[string]PlatformTool)

	if s.cfg.LocalRunner != nil {
		for _, d := range s.cfg.LocalTools {
			if readOnlyOnly && !localtools.ReadOnlyTool(d.Name) {
				continue
			}
			if seen[d.Name] {
				continue
			}
			seen[d.Name] = true
			localNames[d.Name] = true
			out = append(out, ToolDefinition{
				Name:        d.Name,
				Description: normalizeLocalToolDescription(d.Name, d.Description),
				InputSchema: d.InputSchema,
			})
		}
		for _, d := range extraLocal {
			if readOnlyOnly && !localtools.ReadOnlyTool(d.Name) {
				continue
			}
			if seen[d.Name] {
				continue
			}
			seen[d.Name] = true
			localNames[d.Name] = true
			out = append(out, ToolDefinition{
				Name:        d.Name,
				Description: normalizeLocalToolDescription(d.Name, d.Description),
				InputSchema: d.InputSchema,
			})
		}
	}

	if s.cfg.PlatformTools != nil {
		for _, t := range s.cfg.PlatformTools.Tools() {
			if readOnlyOnly && !t.ReadOnly {
				continue
			}
			if seen[t.Name] {
				continue
			}
			seen[t.Name] = true
			platformTools[t.Name] = t
			out = append(out, ToolDefinition{
				Name:        t.Name,
				Description: t.Description,
				InputSchema: t.InputSchema,
			})
		}
	}

	return out, localNames, platformTools
}

type denyAllAsker struct{}

func (denyAllAsker) Ask(_ context.Context, _ localtools.Prompt) (localtools.Answer, error) {
	return localtools.Answer{Allow: false, Feedback: "Subagents run in read-only mode and cannot request approvals."}, nil
}

type sessionAsker struct {
	session   *Session
	requestID string
	toolName  string
}

func (a *sessionAsker) Ask(ctx context.Context, p localtools.Prompt) (localtools.Answer, error) {
	actionID := "gw-" + ulid.Make().String()
	params := approvalParams(p.Preview)
	partial, _ := params["partial"].(bool)
	pending := &pendingApproval{requestID: a.requestID, partial: partial, ch: make(chan bool, 1)}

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
		Description: cutText(p.Preview.Subject, approvalSummaryBytes),
		Params:      params,
	}})

	var allow bool
	select {
	case allow = <-pending.ch:
	case <-ctx.Done():
	case <-a.session.quit:
		return localtools.Answer{Allow: false}, ErrSessionClosed
	}
	if err := ctx.Err(); err != nil {
		a.session.mu.Lock()
		delete(a.session.approvals, actionID)
		a.session.mu.Unlock()
		a.session.emit(chat.FrameEvent{Frame: chat.ActionResultFrame{
			Status:       chat.StatusInProgress,
			ActionID:     actionID,
			ActionStatus: chat.ActionCancelled,
			Message:      "The reply stopped before an answer.",
		}})
		return localtools.Answer{Allow: false}, err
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

	answer := localtools.Answer{Allow: allow}
	if !allow && partial {
		answer.Feedback = partialDenied
	}
	return answer, nil
}

// partialDenied tells the model why a request that was too long to show was denied.
const partialDenied = "The request was too long to show in full, so it could only be declined. " +
	"Split it into smaller requests, so that the user can see all of each one."

const (
	// approvalMaxBytes bounds the change or the tool input that an approval shows.
	approvalMaxBytes = 1 << 20
	// approvalSummaryBytes bounds the one-line question of an approval. The longest shell command fits.
	approvalSummaryBytes = 2000
)

// cutText returns at most limit bytes of s, and marks a cut.
func cutText(s string, limit int) string {
	if len(s) <= limit {
		return s
	}
	return strings.ToValidUTF8(s[:limit], "") + "…"
}

// approvalParams returns what an approval shows: the whole subject, and for an
// edit or a new file the change itself, as a unified diff or as the new
// content. A long change is cut: "more" says how many lines are not shown,
// and "partial" is true so that no client offers to approve it.
func approvalParams(p localtools.Preview) map[string]any {
	params := map[string]any{"subject": cutText(p.Subject, approvalMaxBytes)}
	if len(p.Subject) > approvalMaxBytes {
		params["more"] = "The request is too long to show, so it offers only Deny."
		params["partial"] = true
	}
	var lines []string
	key := ""
	switch {
	case p.Diff != nil:
		key, lines = "diff", diffLines(p.Diff)
	case p.Body != "" && (p.Kind == localtools.PreviewWrite || p.Kind == localtools.PreviewEdit):
		key, lines = "content", strings.Split(strings.TrimSuffix(p.Body, "\n"), "\n")
	default:
		return params
	}

	shown, size := 0, 0
	for shown < len(lines) && size+len(lines[shown])+1 <= approvalMaxBytes {
		size += len(lines[shown]) + 1
		shown++
	}
	params[key] = strings.Join(lines[:shown], "\n")
	more := len(lines) - shown
	if p.Diff != nil {
		more += p.Diff.Omitted
	}
	if more > 0 {
		params["more"] = fmt.Sprintf("%d more lines are not shown, so this request offers only Deny.", more)
		params["partial"] = true
	}
	return params
}

// diffLines returns d as the lines of a unified diff.
func diffLines(d *localtools.Diff) []string {
	lines := []string{"--- " + d.Path, "+++ " + d.Path}
	prefix := map[localtools.DiffLineKind]string{localtools.DiffContext: " ", localtools.DiffAdd: "+", localtools.DiffDel: "-"}
	for _, h := range d.Hunks {
		lines = append(lines, fmt.Sprintf("@@ -%d +%d @@", h.FromLine, h.ToLine))
		for _, l := range h.Lines {
			lines = append(lines, prefix[l.Kind]+l.Text)
		}
	}
	return lines
}

func compactHistory(history []historyEntry, limitBytes int) []historyEntry {
	if limitBytes <= 0 || len(history) == 0 {
		return history
	}
	threshold := (limitBytes * 4) / 5
	if threshold <= 0 {
		threshold = limitBytes
	}
	if historySizeBytes(history) <= threshold {
		return history
	}

	// Copy slices so compaction never mutates shared backing arrays.
	out := make([]historyEntry, len(history))
	for i, h := range history {
		out[i] = h
		if len(h.ToolResults) > 0 {
			out[i].ToolResults = append([]toolResultEntry(nil), h.ToolResults...)
		}
	}

	// Pass 1: compact oldest large tool results while keeping the most recent 2 tool-result entries intact.
	var toolResultIndices []int
	for i, h := range out {
		if len(h.ToolResults) > 0 {
			toolResultIndices = append(toolResultIndices, i)
		}
	}
	keepRecent := 2
	compactable := len(toolResultIndices) - keepRecent
	if compactable < 0 {
		compactable = 0
	}
	for k := 0; k < compactable && historySizeBytes(out) > threshold; k++ {
		idx := toolResultIndices[k]
		for j := range out[idx].ToolResults {
			tr := &out[idx].ToolResults[j]
			if len(tr.Output) > compactedToolMaxBytes {
				tr.Output = fmt.Sprintf("[compacted tool output: %d bytes omitted]", len(tr.Output))
			}
		}
	}

	// If still over the hard limit, also compact even the recent tool results.
	if historySizeBytes(out) > limitBytes {
		for _, idx := range toolResultIndices {
			if historySizeBytes(out) <= limitBytes {
				break
			}
			for j := range out[idx].ToolResults {
				tr := &out[idx].ToolResults[j]
				if len(tr.Output) > compactedToolMaxBytes {
					tr.Output = fmt.Sprintf("[compacted tool output: %d bytes omitted]", len(tr.Output))
				}
			}
		}
	}

	// Pass 2: drop oldest complete user turns at clean prompt boundaries so tool_results are never orphaned.
	for historySizeBytes(out) > limitBytes {
		nextTurn := -1
		for i := 1; i < len(out); i++ {
			if out[i].Role == "user" && len(out[i].ToolResults) == 0 {
				nextTurn = i
				break
			}
		}
		if nextTurn <= 0 {
			break
		}
		out = out[nextTurn:]
	}

	return out
}

func historySizeBytes(history []historyEntry) int {
	raw, err := json.Marshal(history)
	if err != nil {
		return 0
	}
	return len(raw)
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
		for _, tb := range h.Thinking {
			switch tb.Type {
			case "redacted_thinking":
				blocks = append(blocks, AnthropicContentBlock{
					Type: "redacted_thinking",
					Data: tb.Data,
				})
			case "thinking":
				blocks = append(blocks, AnthropicContentBlock{
					Type:      "thinking",
					Thinking:  tb.Thinking,
					Signature: tb.Signature,
				})
			}
		}
		if h.Text != "" {
			blocks = append(blocks, AnthropicContentBlock{Type: "text", Text: h.Text})
		}
		for _, tc := range h.ToolCalls {
			input := tc.Input
			if len(input) == 0 || !json.Valid(input) {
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
			if strings.TrimSpace(args) == "" || !json.Valid(tc.Input) {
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
			out := tr.Output
			if tr.IsError {
				if out == "" {
					out = "ERROR: tool execution failed"
				} else if !strings.HasPrefix(out, "ERROR:") {
					out = "ERROR: " + out
				}
			}
			items = append(items, map[string]any{
				"type":    "function_call_output",
				"call_id": tr.CallID,
				"output":  out,
			})
		}
	}
	return items
}
