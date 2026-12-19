package agentbackend

import (
	"bufio"
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strings"
)

// StreamUpdate carries an incremental output update parsed from an external CLI stream.
type StreamUpdate struct {
	TextDelta string
	FullText  string
	Status    string
	SessionID string
}

// RunResult holds the final answer and optional session continuity ID returned by a provider.
type RunResult struct {
	Answer    string
	SessionID string
}

type streamParser interface {
	FeedLine(line string) error
	Finalize() (RunResult, error)
	APIErrorStatus() int
}

func newStreamParser(name string, onUpdate func(StreamUpdate)) streamParser {
	switch name {
	case "claude-code":
		return &claudeStreamParser{onUpdate: onUpdate}
	case "codex":
		return &codexStreamParser{onUpdate: onUpdate}
	case "cursor-agent":
		return &cursorStreamParser{onUpdate: onUpdate}
	case "antigravity":
		return &antigravityStreamParser{onUpdate: onUpdate}
	default:
		return &adapterStreamParser{}
	}
}

func decodeOutput(name string, data []byte) (string, error) {
	if name == "adapter" {
		answer := string(data)
		if strings.TrimSpace(answer) == "" {
			return "", fmt.Errorf("%s returned no answer", name)
		}
		return answer, nil
	}

	p := newStreamParser(name, nil)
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
}

func (p *claudeStreamParser) APIErrorStatus() int { return p.apiErrorStatus }

func (p *claudeStreamParser) emit(u StreamUpdate) {
	if p.onUpdate != nil {
		p.onUpdate(u)
	}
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
				Name string `json:"name"`
			} `json:"content_block"`
		} `json:"event"`
		Message struct {
			Content []struct {
				Type string `json:"type"`
				Text string `json:"text"`
				Name string `json:"name"`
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
				p.emit(StreamUpdate{
					Status:    "Running " + frame.Event.ContentBlock.Name + "…",
					SessionID: p.sessionID,
				})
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
				if block.Name != "" {
					p.emit(StreamUpdate{Status: "Running " + block.Name + "…", SessionID: p.sessionID})
				}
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

	case "result":
		p.sawResult = true
		p.isError = frame.IsError
		if frame.Result != "" {
			p.resultText = frame.Result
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
	onUpdate  func(StreamUpdate)
	text      strings.Builder
	answer    string
	completed bool
	failed    bool
	sessionID string
}

func (p *codexStreamParser) APIErrorStatus() int { return 0 }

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
		Type     string `json:"type"`
		ThreadID string `json:"thread_id"`
		Delta    string `json:"delta"`
		Text     string `json:"text"`
		Item     struct {
			Type    string `json:"type"`
			Text    string `json:"text"`
			Command string `json:"command"`
			Tool    string `json:"tool"`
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
				p.emit(StreamUpdate{Status: "Running command…", SessionID: p.sessionID})
			}
		case "mcp_tool_call":
			label := "Running MCP tool…"
			if event.Item.Tool != "" {
				label = "Running " + event.Item.Tool + "…"
			}
			p.emit(StreamUpdate{Status: label, SessionID: p.sessionID})
		}

	case "item.completed":
		if event.Item.Type == "agent_message" && event.Item.Text != "" {
			p.answer = event.Item.Text
			p.text.Reset()
			p.text.WriteString(event.Item.Text)
			p.emit(StreamUpdate{
				FullText:  p.answer,
				SessionID: p.sessionID,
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
	sawValidJSON   bool
	sessionID      string
}

func (p *cursorStreamParser) APIErrorStatus() int { return 0 }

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
		Type      string `json:"type"`
		Subtype   string `json:"subtype"`
		Result    string `json:"result"`
		Text      string `json:"text"`
		Delta     string `json:"delta"`
		IsError   bool   `json:"is_error"`
		SessionID string `json:"session_id"`
		ToolCall  struct {
			Name string `json:"name"`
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

	if frame.SessionID != "" && frame.SessionID != p.sessionID {
		p.sessionID = frame.SessionID
		p.emit(StreamUpdate{SessionID: frame.SessionID})
	}

	switch frame.Type {
	case "error":
		p.isError = true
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
		label := "Running tool…"
		if frame.ToolCall.Name != "" {
			label = "Running " + frame.ToolCall.Name + "…"
		}
		p.emit(StreamUpdate{Status: label, SessionID: p.sessionID})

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
		}
	}
	return nil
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
	onUpdate       func(StreamUpdate)
	text           strings.Builder
	streamedDeltas bool
	resultText     string
	isError        bool
	sessionID      string
}

func (p *antigravityStreamParser) APIErrorStatus() int { return 0 }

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

	var frame struct {
		Type           string `json:"type"`
		Result         string `json:"result"`
		Text           string `json:"text"`
		Delta          string `json:"delta"`
		Status         string `json:"status"`
		MessageText    string `json:"message"`
		IsError        bool   `json:"is_error"`
		SessionID      string `json:"session_id"`
		ConversationID string `json:"conversation_id"`
		ToolName       string `json:"tool_name"`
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

	switch frame.Type {
	case "error":
		p.isError = true
		return fmt.Errorf("antigravity reported a failed turn")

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
		label := "Running tool…"
		if frame.ToolName != "" {
			label = "Running " + frame.ToolName + "…"
		}
		p.emit(StreamUpdate{Status: label, SessionID: p.sessionID})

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
		}
	}
	return nil
}

func (p *antigravityStreamParser) Finalize() (RunResult, error) {
	if p.isError {
		return RunResult{}, fmt.Errorf("antigravity returned a failed result")
	}
	answer := p.resultText
	if answer == "" {
		answer = p.text.String()
	}
	if strings.TrimSpace(answer) == "" {
		return RunResult{}, fmt.Errorf("antigravity returned no answer")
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
