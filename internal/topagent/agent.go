package topagent

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"sync"
	"time"
)

const (
	defaultMaxIterations = 16
	defaultSystemPrompt  = `You are the Nullify CLI top-level client agent.
You help developers and security engineers inspect and drive the Nullify CLI, manage agent sessions across cloud sandboxes, linked hosts, and the local daemon, check machines and action items, and query Nullify APIs.

Rules:
- Keep answers crisp, direct, and easy to scan in a terminal or listen to in voice mode.
- When attached to an interactive TUI, use read_screen, navigate_view, and run_slash_command to inspect or navigate panels on the user's behalf.
- Prefer dedicated tools (list_agent_sessions, get_agent_session, start_agent_session, send_agent_message, control_agent_session, answer_agent_request, list_machines, list_action_items, list_local_sessions, start_local_session) before falling back to call_nullify_api.
- Never fabricate session IDs, host IDs, findings, or command outputs; report tool errors clearly.`
)

// EventKind identifies a live progress event emitted during a turn.
type EventKind string

const (
	EventThinking  EventKind = "thinking"
	EventToolStart EventKind = "tool_start"
	EventToolEnd   EventKind = "tool_end"
	EventReply     EventKind = "reply"
)

// Event reports live progress from Agent.Send for terminal or TUI status display.
type Event struct {
	Kind      EventKind
	ToolName  string
	ToolInput string
	Duration  time.Duration
	IsError   bool
	Summary   string
}

// ToolTrace records one executed tool call inside a TurnResult.
type ToolTrace struct {
	ID       string          `json:"id"`
	Name     string          `json:"name"`
	Input    json.RawMessage `json:"input,omitempty"`
	Output   string          `json:"output,omitempty"`
	IsError  bool            `json:"isError,omitempty"`
	Duration time.Duration   `json:"duration"`
}

// TurnResult summarizes one completed user turn.
type TurnResult struct {
	Text       string      `json:"text"`
	Model      string      `json:"model,omitempty"`
	StopReason string      `json:"stopReason,omitempty"`
	ToolCalls  []ToolTrace `json:"toolCalls,omitempty"`
	Usage      Usage       `json:"usage"`
}

// AgentConfig configures a stateless in-memory Agent.
type AgentConfig struct {
	Client        MessagesClient
	Tools         *ToolRegistry
	SystemPrompt  string
	Model         string
	MaxTokens     int
	MaxIterations int
}

// Agent runs a stateless, in-memory multi-turn tool-calling conversation against
// the Nullify AI Gateway.
type Agent struct {
	client        MessagesClient
	tools         *ToolRegistry
	systemPrompt  string
	model         string
	maxTokens     int
	maxIterations int

	mu       sync.Mutex
	gen      uint64
	messages []Message
}

// NewAgent builds an Agent from cfg.
func NewAgent(cfg AgentConfig) (*Agent, error) {
	if cfg.Client == nil {
		return nil, errors.New("topagent requires a MessagesClient")
	}
	systemPrompt := strings.TrimSpace(cfg.SystemPrompt)
	if systemPrompt == "" {
		systemPrompt = defaultSystemPrompt
	}
	maxIter := cfg.MaxIterations
	if maxIter <= 0 {
		maxIter = defaultMaxIterations
	}
	maxTokens := cfg.MaxTokens
	if maxTokens <= 0 {
		maxTokens = defaultMaxTokens
	}
	tools := cfg.Tools
	if tools == nil {
		tools = NewToolRegistry()
	}

	return &Agent{
		client:        cfg.Client,
		tools:         tools,
		systemPrompt:  systemPrompt,
		model:         strings.TrimSpace(cfg.Model),
		maxTokens:     maxTokens,
		maxIterations: maxIter,
	}, nil
}

// Reset clears the in-memory conversation immediately.
func (a *Agent) Reset() {
	a.mu.Lock()
	a.gen++
	a.messages = nil
	a.mu.Unlock()
}

// History returns a shallow copy of the current in-memory conversation messages.
func (a *Agent) History() []Message {
	a.mu.Lock()
	defer a.mu.Unlock()
	out := make([]Message, len(a.messages))
	copy(out, a.messages)
	return out
}

// Send runs one multi-turn user prompt through the AI Gateway, executing any
// requested tools until the model emits a final text answer or ctx is cancelled.
func (a *Agent) Send(ctx context.Context, prompt string, onEvent func(Event)) (TurnResult, error) {
	prompt = strings.TrimSpace(prompt)
	if prompt == "" {
		return TurnResult{}, errors.New("prompt cannot be empty")
	}
	if err := ctx.Err(); err != nil {
		return TurnResult{}, err
	}

	a.mu.Lock()
	gen := a.gen
	working := make([]Message, len(a.messages), len(a.messages)+1)
	copy(working, a.messages)
	a.mu.Unlock()

	working = append(working, Message{
		Role:    "user",
		Content: []ContentBlock{{Type: "text", Text: prompt}},
	})

	emit := func(ev Event) {
		if onEvent != nil {
			onEvent(ev)
		}
	}

	specs := a.tools.Specs()
	var (
		totalUsage Usage
		traces     []ToolTrace
		lastModel  string
		stopReason string
	)

	for iter := 0; iter < a.maxIterations; iter++ {
		if err := ctx.Err(); err != nil {
			return TurnResult{}, err
		}

		emit(Event{Kind: EventThinking, Summary: "thinking…"})
		resp, err := a.client.CreateMessage(ctx, MessagesRequest{
			Model:     a.model,
			MaxTokens: a.maxTokens,
			System:    a.systemPrompt,
			Messages:  working,
			Tools:     specs,
		})
		if err != nil {
			return TurnResult{}, err
		}

		lastModel = resp.Model
		stopReason = resp.StopReason
		totalUsage.InputTokens += resp.Usage.InputTokens
		totalUsage.OutputTokens += resp.Usage.OutputTokens

		if len(resp.Content) > 0 {
			working = append(working, Message{
				Role:    "assistant",
				Content: resp.Content,
			})
		}

		var toolUses []ContentBlock
		for _, block := range resp.Content {
			if block.Type == "tool_use" {
				toolUses = append(toolUses, block)
			}
		}

		if len(toolUses) == 0 {
			reply := extractAssistantText(resp.Content)
			a.mu.Lock()
			if a.gen == gen {
				a.messages = working
			}
			a.mu.Unlock()
			emit(Event{Kind: EventReply, Summary: reply})
			return TurnResult{
				Text:       reply,
				Model:      lastModel,
				StopReason: stopReason,
				ToolCalls:  traces,
				Usage:      totalUsage,
			}, nil
		}

		results := make([]ContentBlock, 0, len(toolUses))
		for _, call := range toolUses {
			if err := ctx.Err(); err != nil {
				return TurnResult{}, err
			}
			emit(Event{
				Kind:      EventToolStart,
				ToolName:  call.Name,
				ToolInput: compactRawJSON(call.Input),
				Summary:   fmt.Sprintf("running %s…", call.Name),
			})
			started := time.Now()
			output, execErr := a.tools.Execute(ctx, call.Name, call.Input)
			dur := time.Since(started)

			isErr := execErr != nil
			content := output
			if isErr {
				content = execErr.Error()
			}
			traces = append(traces, ToolTrace{
				ID:       call.ID,
				Name:     call.Name,
				Input:    call.Input,
				Output:   content,
				IsError:  isErr,
				Duration: dur,
			})
			results = append(results, ContentBlock{
				Type:      "tool_result",
				ToolUseID: call.ID,
				Content:   content,
				IsError:   isErr,
			})
			emit(Event{
				Kind:     EventToolEnd,
				ToolName: call.Name,
				Duration: dur,
				IsError:  isErr,
				Summary:  fmt.Sprintf("%s (%s)", call.Name, dur.Round(time.Millisecond)),
			})
		}

		working = append(working, Message{
			Role:    "user",
			Content: results,
		})
	}

	return TurnResult{
		Model:      lastModel,
		StopReason: "max_iterations",
		ToolCalls:  traces,
		Usage:      totalUsage,
	}, fmt.Errorf("agent exceeded maximum tool iterations (%d)", a.maxIterations)
}

func extractAssistantText(blocks []ContentBlock) string {
	var parts []string
	for _, b := range blocks {
		if b.Type == "text" {
			if t := strings.TrimSpace(b.Text); t != "" {
				parts = append(parts, t)
			}
		}
	}
	return strings.Join(parts, "\n\n")
}

func compactRawJSON(raw json.RawMessage) string {
	if len(raw) == 0 {
		return "{}"
	}
	return compactOrRawJSON(raw)
}
