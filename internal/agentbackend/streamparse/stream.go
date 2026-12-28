// Package streamparse reads the print-mode stream output of external coding
// CLIs and maps it to ACP session updates.
package streamparse

import (
	"bufio"
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
)

// ToolEvent describes a structured tool invocation or completion parsed from an external CLI stream.
type ToolEvent struct {
	ID      string
	Name    string
	Input   map[string]any
	Done    bool
	Success bool
	Summary string
}

// StreamUpdate carries an incremental output update parsed from an external CLI stream.
type StreamUpdate struct {
	TextDelta string
	FullText  string
	Status    string
	SessionID string
	Tool      *ToolEvent
}

// RunResult holds the final answer and optional session continuity ID returned by a provider.
type RunResult struct {
	Answer    string
	SessionID string
}

// Parser reads the print-mode output of one CLI turn, one line at a time.
type Parser interface {
	FeedLine(line string) error
	Finalize() (RunResult, error)
	APIErrorStatus() int
}

// New returns the parser of the named backend. It calls onUpdate for each
// update that it reads.
func New(name string, onUpdate func(StreamUpdate)) Parser {
	switch name {
	case "claude-code":
		return &claudeStreamParser{onUpdate: onUpdate}
	case "codex":
		return &codexStreamParser{onUpdate: onUpdate}
	case "cursor-agent":
		return &cursorStreamParser{onUpdate: onUpdate}
	case "antigravity":
		return &antigravityStreamParser{onUpdate: onUpdate}
	case "devin":
		return &antigravityStreamParser{onUpdate: onUpdate, name: "devin"}
	default:
		return &adapterStreamParser{}
	}
}

// DecodeOutput returns the answer in the whole output of one turn.
func DecodeOutput(name string, data []byte) (string, error) {
	if name == "adapter" {
		answer := string(data)
		if strings.TrimSpace(answer) == "" {
			return "", fmt.Errorf("%s returned no answer", name)
		}
		return answer, nil
	}

	p := New(name, nil)
	br := bufio.NewReader(bytes.NewReader(data))
	for {
		line, err := br.ReadString('\n')
		if len(line) > 0 {
			if feedErr := p.FeedLine(strings.TrimRight(line, "\r\n")); feedErr != nil {
				return "", feedErr
			}
		}
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return "", err
		}
	}

	res, err := p.Finalize()
	if err != nil {
		return "", err
	}
	if strings.TrimSpace(res.Answer) == "" {
		return "", fmt.Errorf("%s returned no answer", name)
	}
	return res.Answer, nil
}

// claudeStreamParser parses JSONL frames from `claude -p --output-format stream-json --include-partial-messages`
// as well as single-object `{"type":"result",...}` responses.
type claudeStreamParser struct {
	onUpdate       func(StreamUpdate)
	text           strings.Builder
	streamedDeltas bool
	resultText     string
	sawResult      bool
	isError        bool
	apiErrorStatus int
	sessionID      string
	sawValidJSON   bool
	parseErr       error
	toolNames      map[string]string
	startedTools   map[string]bool
}

func (p *claudeStreamParser) APIErrorStatus() int { return p.apiErrorStatus }

func (p *claudeStreamParser) emit(u StreamUpdate) {
	if p.onUpdate != nil {
		p.onUpdate(u)
	}
}

func (p *claudeStreamParser) recordToolStart(id, name string, input map[string]any) {
	if name == "" {
		return
	}
	if p.toolNames == nil {
		p.toolNames = make(map[string]string)
	}
	if p.startedTools == nil {
		p.startedTools = make(map[string]bool)
	}
	if id != "" {
		p.toolNames[id] = name
		if p.startedTools[id] {
			return
		}
		p.startedTools[id] = true
	}
	p.emit(StreamUpdate{
		Status:    "Running " + name + "…",
		SessionID: p.sessionID,
		Tool: &ToolEvent{
			ID:    id,
			Name:  name,
			Input: input,
		},
	})
}

func (p *claudeStreamParser) FeedLine(line string) error {
	trimmed := strings.TrimSpace(line)
	if trimmed == "" {
		return nil
	}

	var frame struct {
		Type           string `json:"type"`
		Subtype        string `json:"subtype"`
		Result         string `json:"result"`
		IsError        bool   `json:"is_error"`
		APIErrorStatus int    `json:"api_error_status"`
		StatusCode     int    `json:"status_code"`
		SessionID      string `json:"session_id"`
		Delta          struct {
			Type string `json:"type"`
			Text string `json:"text"`
		} `json:"delta"`
		Event struct {
			Type  string `json:"type"`
			Delta struct {
				Type string `json:"type"`
				Text string `json:"text"`
			} `json:"delta"`
			ContentBlock struct {
				Type string `json:"type"`
				ID   string `json:"id"`
				Name string `json:"name"`
			} `json:"content_block"`
		} `json:"event"`
		Message struct {
			Content []struct {
				Type      string          `json:"type"`
				ID        string          `json:"id"`
				Text      string          `json:"text"`
				Name      string          `json:"name"`
				Input     map[string]any  `json:"input"`
				ToolUseID string          `json:"tool_use_id"`
				Content   json.RawMessage `json:"content"`
				IsError   bool            `json:"is_error"`
			} `json:"content"`
		} `json:"message"`
	}
	if err := json.Unmarshal([]byte(trimmed), &frame); err != nil {
		if p.parseErr == nil {
			p.parseErr = err
		}
		return nil
	}
	p.sawValidJSON = true

	if frame.SessionID != "" && frame.SessionID != p.sessionID {
		p.sessionID = frame.SessionID
		p.emit(StreamUpdate{SessionID: frame.SessionID})
	}
	if frame.APIErrorStatus != 0 {
		p.apiErrorStatus = frame.APIErrorStatus
	} else if frame.StatusCode != 0 {
		p.apiErrorStatus = frame.StatusCode
	}

	switch frame.Type {
	case "stream_event":
		switch frame.Event.Type {
		case "content_block_delta":
			if frame.Event.Delta.Type == "text_delta" && frame.Event.Delta.Text != "" {
				p.streamedDeltas = true
				p.text.WriteString(frame.Event.Delta.Text)
				p.emit(StreamUpdate{
					TextDelta: frame.Event.Delta.Text,
					FullText:  p.text.String(),
					SessionID: p.sessionID,
				})
			}
		case "content_block_start":
			if frame.Event.ContentBlock.Type == "tool_use" && frame.Event.ContentBlock.Name != "" {
				p.recordToolStart(frame.Event.ContentBlock.ID, frame.Event.ContentBlock.Name, nil)
			}
		}

	case "content_block_delta":
		if frame.Delta.Type == "text_delta" && frame.Delta.Text != "" {
			p.streamedDeltas = true
			p.text.WriteString(frame.Delta.Text)
			p.emit(StreamUpdate{
				TextDelta: frame.Delta.Text,
				FullText:  p.text.String(),
				SessionID: p.sessionID,
			})
		}

	case "assistant":
		var msgText strings.Builder
		for _, block := range frame.Message.Content {
			switch block.Type {
			case "text":
				msgText.WriteString(block.Text)
			case "tool_use":
				p.recordToolStart(block.ID, block.Name, block.Input)
			}
		}
		if !p.streamedDeltas && msgText.Len() > 0 {
			if p.text.Len() > 0 && !strings.HasSuffix(p.text.String(), "\n") {
				p.text.WriteString("\n\n")
			}
			p.text.WriteString(msgText.String())
			p.emit(StreamUpdate{
				TextDelta: msgText.String(),
				FullText:  p.text.String(),
				SessionID: p.sessionID,
			})
		}

	case "user":
		for _, block := range frame.Message.Content {
			if block.Type == "tool_result" {
				name := p.toolNames[block.ToolUseID]
				summary := "Completed"
				if block.IsError {
					summary = "Failed"
				}
				p.emit(StreamUpdate{
					SessionID: p.sessionID,
					Tool: &ToolEvent{
						ID:      block.ToolUseID,
						Name:    name,
						Done:    true,
						Success: !block.IsError,
						Summary: summary,
					},
				})
			}
		}

	case "result":
		p.sawResult = true
		p.isError = frame.IsError
		if frame.Result != "" {
			p.resultText = frame.Result
			if frame.IsError && p.apiErrorStatus == 0 {
				if inferred := InferAPIStatus(frame.Result); inferred != 0 {
					p.apiErrorStatus = inferred
				}
			}
		}
	}

	return nil
}

func (p *claudeStreamParser) Finalize() (RunResult, error) {
	if !p.sawValidJSON || !p.sawResult || p.isError {
		return RunResult{}, fmt.Errorf("claude-code returned an invalid or failed result")
	}
	answer := p.resultText
	if answer == "" {
		answer = p.text.String()
	}
	if strings.TrimSpace(answer) == "" {
		return RunResult{}, fmt.Errorf("claude-code returned no answer")
	}
	return RunResult{Answer: answer, SessionID: p.sessionID}, nil
}

// codexStreamParser parses JSONL frames from `codex exec --json`.
type codexStreamParser struct {
	onUpdate       func(StreamUpdate)
	text           strings.Builder
	answer         string
	completed      bool
	failed         bool
	apiErrorStatus int
	sessionID      string
}

func (p *codexStreamParser) APIErrorStatus() int { return p.apiErrorStatus }

func (p *codexStreamParser) emit(u StreamUpdate) {
	if p.onUpdate != nil {
		p.onUpdate(u)
	}
}

func (p *codexStreamParser) FeedLine(line string) error {
	trimmed := strings.TrimSpace(line)
	if trimmed == "" {
		return nil
	}

	var event struct {
		Type       string `json:"type"`
		ThreadID   string `json:"thread_id"`
		Delta      string `json:"delta"`
		Text       string `json:"text"`
		Message    string `json:"message"`
		StatusCode int    `json:"status_code"`
		Error      *struct {
			Message    string `json:"message"`
			StatusCode int    `json:"status_code"`
			Status     int    `json:"status"`
		} `json:"error"`
		Item struct {
			ID       string         `json:"id"`
			Type     string         `json:"type"`
			Text     string         `json:"text"`
			Command  string         `json:"command"`
			Tool     string         `json:"tool"`
			Status   string         `json:"status"`
			ExitCode *int           `json:"exit_code"`
			Args     map[string]any `json:"arguments"`
		} `json:"item"`
	}
	if err := json.Unmarshal([]byte(trimmed), &event); err != nil {
		return fmt.Errorf("codex returned invalid JSON: %w", err)
	}

	if event.ThreadID != "" && event.ThreadID != p.sessionID {
		p.sessionID = event.ThreadID
		p.emit(StreamUpdate{SessionID: event.ThreadID})
	}

	switch event.Type {
	case "turn.failed", "error":
		p.failed = true
		if event.StatusCode != 0 {
			p.apiErrorStatus = event.StatusCode
		} else if event.Error != nil && event.Error.StatusCode != 0 {
			p.apiErrorStatus = event.Error.StatusCode
		} else if event.Error != nil && event.Error.Status != 0 {
			p.apiErrorStatus = event.Error.Status
		} else {
			errMsg := event.Message
			if event.Error != nil && event.Error.Message != "" {
				errMsg = event.Error.Message
			}
			if inferred := InferAPIStatus(errMsg); inferred != 0 {
				p.apiErrorStatus = inferred
			}
		}
		return fmt.Errorf("codex reported a failed turn")

	case "turn.completed":
		p.completed = true

	case "item.delta", "item.agent_message.delta", "agent_message_delta":
		delta := event.Delta
		if delta == "" {
			delta = event.Text
		}
		if delta == "" {
			delta = event.Item.Text
		}
		if delta != "" {
			p.text.WriteString(delta)
			p.answer = p.text.String()
			p.emit(StreamUpdate{
				TextDelta: delta,
				FullText:  p.answer,
				SessionID: p.sessionID,
			})
		}

	case "item.started", "item.updated":
		switch event.Item.Type {
		case "command_execution":
			if event.Item.Command != "" {
				p.emit(StreamUpdate{
					Status:    "Running command…",
					SessionID: p.sessionID,
					Tool: &ToolEvent{
						ID:    event.Item.ID,
						Name:  "shell",
						Input: map[string]any{"command": event.Item.Command},
					},
				})
			}
		case "mcp_tool_call":
			toolName := event.Item.Tool
			label := "Running MCP tool…"
			if toolName != "" {
				label = "Running " + toolName + "…"
			} else {
				toolName = "mcp_tool"
			}
			p.emit(StreamUpdate{
				Status:    label,
				SessionID: p.sessionID,
				Tool: &ToolEvent{
					ID:    event.Item.ID,
					Name:  toolName,
					Input: event.Item.Args,
				},
			})
		}

	case "item.completed":
		switch event.Item.Type {
		case "agent_message":
			if event.Item.Text != "" {
				p.answer = event.Item.Text
				p.text.Reset()
				p.text.WriteString(event.Item.Text)
				p.emit(StreamUpdate{
					FullText:  p.answer,
					SessionID: p.sessionID,
				})
			}
		case "command_execution":
			ok := event.Item.Status != "failed" && (event.Item.ExitCode == nil || *event.Item.ExitCode == 0)
			summary := "Completed"
			if !ok {
				summary = "Failed"
			}
			p.emit(StreamUpdate{
				SessionID: p.sessionID,
				Tool: &ToolEvent{
					ID:      event.Item.ID,
					Name:    "shell",
					Done:    true,
					Success: ok,
					Summary: summary,
				},
			})
		case "mcp_tool_call":
			toolName := event.Item.Tool
			if toolName == "" {
				toolName = "mcp_tool"
			}
			ok := event.Item.Status != "failed"
			summary := "Completed"
			if !ok {
				summary = "Failed"
			}
			p.emit(StreamUpdate{
				SessionID: p.sessionID,
				Tool: &ToolEvent{
					ID:      event.Item.ID,
					Name:    toolName,
					Done:    true,
					Success: ok,
					Summary: summary,
				},
			})
		}
	}
	return nil
}

func (p *codexStreamParser) Finalize() (RunResult, error) {
	if p.failed {
		return RunResult{}, fmt.Errorf("codex reported a failed turn")
	}
	if !p.completed {
		return RunResult{}, fmt.Errorf("codex did not complete the turn")
	}
	if strings.TrimSpace(p.answer) == "" {
		return RunResult{}, fmt.Errorf("codex returned no answer")
	}
	return RunResult{Answer: p.answer, SessionID: p.sessionID}, nil
}

// cursorStreamParser parses JSONL frames from `cursor-agent --print --output-format stream-json`.
type cursorStreamParser struct {
	onUpdate       func(StreamUpdate)
	text           strings.Builder
	streamedDeltas bool
	resultText     string
	sawResult      bool
	isError        bool
	apiErrorStatus int
	sawValidJSON   bool
	sessionID      string
}

func (p *cursorStreamParser) APIErrorStatus() int { return p.apiErrorStatus }

func (p *cursorStreamParser) emit(u StreamUpdate) {
	if p.onUpdate != nil {
		p.onUpdate(u)
	}
}

func (p *cursorStreamParser) FeedLine(line string) error {
	trimmed := strings.TrimSpace(line)
	if trimmed == "" {
		return nil
	}

	var frame struct {
		Type           string `json:"type"`
		Subtype        string `json:"subtype"`
		Result         string `json:"result"`
		Text           string `json:"text"`
		Delta          string `json:"delta"`
		IsError        bool   `json:"is_error"`
		APIErrorStatus int    `json:"api_error_status"`
		StatusCode     int    `json:"status_code"`
		SessionID      string `json:"session_id"`
		Error          any    `json:"error"`
		CallID         string `json:"call_id"`
		ToolCall       struct {
			ID      string         `json:"id"`
			Name    string         `json:"name"`
			Input   map[string]any `json:"input"`
			Success *bool          `json:"success"`
		} `json:"tool_call"`
		Event struct {
			Type  string `json:"type"`
			Delta struct {
				Type string `json:"type"`
				Text string `json:"text"`
			} `json:"delta"`
		} `json:"event"`
		Message struct {
			Content []struct {
				Type string `json:"type"`
				Text string `json:"text"`
			} `json:"content"`
		} `json:"message"`
	}
	if err := json.Unmarshal([]byte(trimmed), &frame); err != nil {
		return fmt.Errorf("cursor-agent returned invalid JSON: %w", err)
	}
	p.sawValidJSON = true
	cursorNamedToolCall(trimmed, &frame.ToolCall.ID, &frame.ToolCall.Name, &frame.ToolCall.Input, &frame.ToolCall.Success)
	if frame.ToolCall.ID == "" {
		frame.ToolCall.ID = frame.CallID
	}

	if frame.SessionID != "" && frame.SessionID != p.sessionID {
		p.sessionID = frame.SessionID
		p.emit(StreamUpdate{SessionID: frame.SessionID})
	}
	if frame.APIErrorStatus != 0 {
		p.apiErrorStatus = frame.APIErrorStatus
	} else if frame.StatusCode != 0 {
		p.apiErrorStatus = frame.StatusCode
	}

	switch frame.Type {
	case "error":
		p.isError = true
		if p.apiErrorStatus == 0 {
			p.apiErrorStatus = InferAPIStatus(fmt.Sprint(frame.Error) + " " + frame.Text + " " + frame.Result)
		}
		return fmt.Errorf("cursor-agent reported a failed turn")

	case "stream_event":
		if frame.Event.Type == "content_block_delta" && frame.Event.Delta.Type == "text_delta" && frame.Event.Delta.Text != "" {
			p.streamedDeltas = true
			p.text.WriteString(frame.Event.Delta.Text)
			p.emit(StreamUpdate{TextDelta: frame.Event.Delta.Text, FullText: p.text.String(), SessionID: p.sessionID})
		}

	case "text_delta", "delta":
		chunk := frame.Delta
		if chunk == "" {
			chunk = frame.Text
		}
		if chunk != "" {
			p.streamedDeltas = true
			p.text.WriteString(chunk)
			p.emit(StreamUpdate{TextDelta: chunk, FullText: p.text.String(), SessionID: p.sessionID})
		}

	case "tool_call":
		name := frame.ToolCall.Name
		if name == "" {
			name = "tool"
		}
		if frame.Subtype == "completed" || frame.Subtype == "result" {
			ok := frame.ToolCall.Success == nil || *frame.ToolCall.Success
			summary := "Completed"
			if !ok {
				summary = "Failed"
			}
			p.emit(StreamUpdate{
				SessionID: p.sessionID,
				Tool: &ToolEvent{
					ID:      frame.ToolCall.ID,
					Name:    name,
					Done:    true,
					Success: ok,
					Summary: summary,
				},
			})
		} else {
			label := "Running " + name + "…"
			p.emit(StreamUpdate{
				Status:    label,
				SessionID: p.sessionID,
				Tool: &ToolEvent{
					ID:    frame.ToolCall.ID,
					Name:  name,
					Input: frame.ToolCall.Input,
				},
			})
		}

	case "tool_result":
		name := frame.ToolCall.Name
		if name == "" {
			name = "tool"
		}
		ok := !frame.IsError && (frame.ToolCall.Success == nil || *frame.ToolCall.Success)
		summary := "Completed"
		if !ok {
			summary = "Failed"
		}
		p.emit(StreamUpdate{
			SessionID: p.sessionID,
			Tool: &ToolEvent{
				ID:      frame.ToolCall.ID,
				Name:    name,
				Done:    true,
				Success: ok,
				Summary: summary,
			},
		})

	case "assistant":
		var msg strings.Builder
		if frame.Text != "" {
			msg.WriteString(frame.Text)
		}
		for _, block := range frame.Message.Content {
			if block.Type == "text" {
				msg.WriteString(block.Text)
			}
		}
		if !p.streamedDeltas && msg.Len() > 0 {
			p.text.WriteString(msg.String())
			p.emit(StreamUpdate{TextDelta: msg.String(), FullText: p.text.String(), SessionID: p.sessionID})
		}

	case "result":
		p.sawResult = true
		p.isError = frame.IsError
		if frame.Result != "" {
			p.resultText = frame.Result
			if frame.IsError && p.apiErrorStatus == 0 {
				p.apiErrorStatus = InferAPIStatus(frame.Result)
			}
		}
	}
	return nil
}

// cursorNamedToolCall reads the current cursor-agent tool call form,
// {"tool_call":{"readToolCall":{"args":{...},"result":{"success":{...}}}}},
// into the fields of the older flat form when those are empty.
func cursorNamedToolCall(line string, id, name *string, input *map[string]any, success **bool) {
	var frame struct {
		ToolCall map[string]json.RawMessage `json:"tool_call"`
	}
	if json.Unmarshal([]byte(line), &frame) != nil || *name != "" {
		return
	}
	for key, raw := range frame.ToolCall {
		if !strings.HasSuffix(key, "ToolCall") {
			continue
		}
		var call struct {
			ID     string                     `json:"id"`
			Args   map[string]any             `json:"args"`
			Result map[string]json.RawMessage `json:"result"`
		}
		if json.Unmarshal(raw, &call) != nil {
			continue
		}
		*name = strings.TrimSuffix(key, "ToolCall")
		if *id == "" {
			*id = call.ID
		}
		if *input == nil {
			*input = call.Args
		}
		if call.Result != nil {
			_, failed := call.Result["error"]
			ok := !failed
			*success = &ok
		}
		return
	}
}

func (p *cursorStreamParser) Finalize() (RunResult, error) {
	if p.isError || !p.sawValidJSON {
		return RunResult{}, fmt.Errorf("cursor-agent returned an invalid or failed result")
	}
	answer := p.resultText
	if answer == "" {
		answer = p.text.String()
	}
	if strings.TrimSpace(answer) == "" {
		return RunResult{}, fmt.Errorf("cursor-agent returned no answer")
	}
	return RunResult{Answer: answer, SessionID: p.sessionID}, nil
}

// antigravityStreamParser parses JSONL streaming frames or plain-text streaming lines from `antigravity` / `agy`.
type antigravityStreamParser struct {
	name           string
	onUpdate       func(StreamUpdate)
	text           strings.Builder
	streamedDeltas bool
	resultText     string
	isError        bool
	apiErrorStatus int
	sessionID      string
}

func (p *antigravityStreamParser) label() string {
	if p.name != "" {
		return p.name
	}
	return "antigravity"
}

func (p *antigravityStreamParser) APIErrorStatus() int { return p.apiErrorStatus }

func (p *antigravityStreamParser) emit(u StreamUpdate) {
	if p.onUpdate != nil {
		p.onUpdate(u)
	}
}

func (p *antigravityStreamParser) FeedLine(line string) error {
	trimmed := strings.TrimSpace(line)
	if trimmed == "" {
		return nil
	}

	if !strings.HasPrefix(trimmed, "{") {
		if p.text.Len() > 0 {
			p.text.WriteByte('\n')
		}
		p.text.WriteString(line)
		p.emit(StreamUpdate{TextDelta: line, FullText: p.text.String(), SessionID: p.sessionID})
		return nil
	}

	if handled, err := p.feedEvent(trimmed); handled {
		return err
	}

	var frame struct {
		Type           string         `json:"type"`
		Result         string         `json:"result"`
		Text           string         `json:"text"`
		Delta          string         `json:"delta"`
		Status         string         `json:"status"`
		MessageText    string         `json:"message"`
		IsError        bool           `json:"is_error"`
		APIErrorStatus int            `json:"api_error_status"`
		StatusCode     int            `json:"status_code"`
		SessionID      string         `json:"session_id"`
		ConversationID string         `json:"conversation_id"`
		ToolID         string         `json:"tool_id"`
		ToolName       string         `json:"tool_name"`
		ToolInput      map[string]any `json:"input"`
		Error          any            `json:"error"`
		Event          struct {
			Type  string `json:"type"`
			Delta struct {
				Type string `json:"type"`
				Text string `json:"text"`
			} `json:"delta"`
		} `json:"event"`
		Content []struct {
			Type string `json:"type"`
			Text string `json:"text"`
		} `json:"content"`
	}
	if err := json.Unmarshal([]byte(trimmed), &frame); err != nil {
		if p.text.Len() > 0 {
			p.text.WriteByte('\n')
		}
		p.text.WriteString(line)
		p.emit(StreamUpdate{TextDelta: line, FullText: p.text.String(), SessionID: p.sessionID})
		return nil
	}

	sid := frame.SessionID
	if sid == "" {
		sid = frame.ConversationID
	}
	if sid != "" && sid != p.sessionID {
		p.sessionID = sid
		p.emit(StreamUpdate{SessionID: sid})
	}
	if frame.APIErrorStatus != 0 {
		p.apiErrorStatus = frame.APIErrorStatus
	} else if frame.StatusCode != 0 {
		p.apiErrorStatus = frame.StatusCode
	}

	switch frame.Type {
	case "error":
		p.isError = true
		if p.apiErrorStatus == 0 {
			p.apiErrorStatus = InferAPIStatus(fmt.Sprint(frame.Error) + " " + frame.MessageText + " " + frame.Result)
		}
		return fmt.Errorf("%s reported a failed turn", p.label())

	case "stream_event":
		if frame.Event.Type == "content_block_delta" && frame.Event.Delta.Type == "text_delta" && frame.Event.Delta.Text != "" {
			p.streamedDeltas = true
			p.text.WriteString(frame.Event.Delta.Text)
			p.emit(StreamUpdate{TextDelta: frame.Event.Delta.Text, FullText: p.text.String(), SessionID: p.sessionID})
		}

	case "text_delta", "delta", "content_block_delta":
		chunk := frame.Delta
		if chunk == "" {
			chunk = frame.Text
		}
		if chunk != "" {
			p.streamedDeltas = true
			p.text.WriteString(chunk)
			p.emit(StreamUpdate{TextDelta: chunk, FullText: p.text.String(), SessionID: p.sessionID})
		}

	case "status":
		statusMsg := frame.Status
		if statusMsg == "" {
			statusMsg = frame.MessageText
		}
		if statusMsg != "" {
			p.emit(StreamUpdate{Status: statusMsg, SessionID: p.sessionID})
		}

	case "tool_call":
		name := frame.ToolName
		if name == "" {
			name = "tool"
		}
		p.emit(StreamUpdate{
			Status:    "Running " + name + "…",
			SessionID: p.sessionID,
			Tool: &ToolEvent{
				ID:    frame.ToolID,
				Name:  name,
				Input: frame.ToolInput,
			},
		})

	case "tool_result":
		name := frame.ToolName
		if name == "" {
			name = "tool"
		}
		ok := !frame.IsError
		summary := "Completed"
		if !ok {
			summary = "Failed"
		}
		p.emit(StreamUpdate{
			SessionID: p.sessionID,
			Tool: &ToolEvent{
				ID:      frame.ToolID,
				Name:    name,
				Done:    true,
				Success: ok,
				Summary: summary,
			},
		})

	case "assistant":
		var msg strings.Builder
		if frame.Text != "" {
			msg.WriteString(frame.Text)
		}
		for _, block := range frame.Content {
			if block.Type == "text" {
				msg.WriteString(block.Text)
			}
		}
		if !p.streamedDeltas && msg.Len() > 0 {
			p.text.WriteString(msg.String())
			p.emit(StreamUpdate{TextDelta: msg.String(), FullText: p.text.String(), SessionID: p.sessionID})
		}

	case "result":
		p.isError = frame.IsError
		if frame.Result != "" {
			p.resultText = frame.Result
			if frame.IsError && p.apiErrorStatus == 0 {
				p.apiErrorStatus = InferAPIStatus(frame.Result)
			}
		}
	}
	return nil
}

// feedEvent reads the stream-json form of agy 1.6, which names each line
// with "event": init, step_update and result. It reports false for a line in
// another form.
func (p *antigravityStreamParser) feedEvent(line string) (bool, error) {
	var frame struct {
		Event string `json:"event"`
		Init  struct {
			ConversationID string `json:"conversation_id"`
		} `json:"init"`
		ConversationID string `json:"conversation_id"`
		StepUpdate     struct {
			ConversationID string `json:"conversation_id"`
			StepType       string `json:"step_type"`
			TextDelta      string `json:"text_delta"`
		} `json:"step_update"`
		Result struct {
			ConversationID string `json:"conversation_id"`
			Status         string `json:"status"`
			Response       string `json:"response"`
		} `json:"result"`
	}
	if json.Unmarshal([]byte(line), &frame) != nil || frame.Event == "" {
		return false, nil
	}
	for _, sid := range []string{frame.ConversationID, frame.Init.ConversationID, frame.StepUpdate.ConversationID, frame.Result.ConversationID} {
		if sid != "" && sid != p.sessionID {
			p.sessionID = sid
			p.emit(StreamUpdate{SessionID: sid})
		}
	}
	switch frame.Event {
	case "step_update":
		if frame.StepUpdate.StepType == "agent_response" && frame.StepUpdate.TextDelta != "" {
			p.streamedDeltas = true
			p.text.WriteString(frame.StepUpdate.TextDelta)
			p.emit(StreamUpdate{TextDelta: frame.StepUpdate.TextDelta, FullText: p.text.String(), SessionID: p.sessionID})
		}
	case "result":
		p.resultText = frame.Result.Response
		p.isError = frame.Result.Status != "SUCCESS"
	}
	return true, nil
}

func (p *antigravityStreamParser) Finalize() (RunResult, error) {
	if p.isError {
		return RunResult{}, fmt.Errorf("%s returned a failed result", p.label())
	}
	answer := p.resultText
	if answer == "" {
		answer = p.text.String()
	}
	if strings.TrimSpace(answer) == "" {
		return RunResult{}, fmt.Errorf("%s returned no answer", p.label())
	}
	return RunResult{Answer: answer, SessionID: p.sessionID}, nil
}

type adapterStreamParser struct {
	buf strings.Builder
}

func (p *adapterStreamParser) APIErrorStatus() int { return 0 }

func (p *adapterStreamParser) FeedLine(line string) error {
	p.buf.WriteString(line)
	return nil
}

func (p *adapterStreamParser) Finalize() (RunResult, error) {
	answer := p.buf.String()
	if strings.TrimSpace(answer) == "" {
		return RunResult{}, fmt.Errorf("adapter returned no answer")
	}
	return RunResult{Answer: answer}, nil
}

// InferAPIStatus returns HTTP 402 when text reports a spent AI budget, or 0.
func InferAPIStatus(text string) int {
	lower := strings.ToLower(text)
	if strings.Contains(lower, "ai budget limit reached") ||
		strings.Contains(lower, "budget exceeded") ||
		(strings.Contains(lower, "402") && (strings.Contains(lower, "payment required") || strings.Contains(lower, "budget") || strings.Contains(lower, "limit") || strings.Contains(lower, "quota"))) {
		return http.StatusPaymentRequired
	}
	return 0
}
