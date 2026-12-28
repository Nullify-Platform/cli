package topagent

import (
	"context"
	"encoding/json"
	"errors"
	"sync"
	"testing"

	"github.com/stretchr/testify/require"
)

type scriptMessagesClient struct {
	mu      sync.Mutex
	calls   []MessagesRequest
	replies []func(ctx context.Context, req MessagesRequest) (MessagesResponse, error)
}

func (s *scriptMessagesClient) CreateMessage(ctx context.Context, req MessagesRequest) (MessagesResponse, error) {
	s.mu.Lock()
	idx := len(s.calls)
	s.calls = append(s.calls, req)
	var fn func(context.Context, MessagesRequest) (MessagesResponse, error)
	if idx < len(s.replies) {
		fn = s.replies[idx]
	}
	s.mu.Unlock()
	if fn == nil {
		return MessagesResponse{}, errors.New("unexpected CreateMessage call")
	}
	return fn(ctx, req)
}

func TestAgentMultiTurnToolLoopAndReset(t *testing.T) {
	reg := NewToolRegistry(
		Tool{
			Spec: ToolSpec{
				Name:        "echo_upper",
				Description: "Returns uppercase text.",
				InputSchema: json.RawMessage(`{"type":"object","properties":{"text":{"type":"string"}}}`),
			},
			Handler: func(_ context.Context, raw json.RawMessage) (string, error) {
				var in struct {
					Text string `json:"text"`
				}
				require.NoError(t, json.Unmarshal(raw, &in))
				return "UPPER:" + in.Text, nil
			},
		},
		Tool{
			Spec: ToolSpec{
				Name:        "failing_tool",
				Description: "Always fails.",
				InputSchema: json.RawMessage(`{"type":"object"}`),
			},
			Handler: func(context.Context, json.RawMessage) (string, error) {
				return "", errors.New("permission denied")
			},
		},
	)

	client := &scriptMessagesClient{
		replies: []func(context.Context, MessagesRequest) (MessagesResponse, error){
			func(_ context.Context, req MessagesRequest) (MessagesResponse, error) {
				require.Len(t, req.Messages, 1)
				require.Len(t, req.Tools, 2)
				return MessagesResponse{
					Model:      "claude-haiku-4-5",
					StopReason: "tool_use",
					Content: []ContentBlock{
						{Type: "tool_use", ID: "tu_1", Name: "echo_upper", Input: json.RawMessage(`{"text":"hello"}`)},
						{Type: "tool_use", ID: "tu_2", Name: "failing_tool", Input: json.RawMessage(`{}`)},
					},
					Usage: Usage{InputTokens: 20, OutputTokens: 10},
				}, nil
			},
			func(_ context.Context, req MessagesRequest) (MessagesResponse, error) {
				require.Len(t, req.Messages, 3)
				toolResults := req.Messages[2].Content
				require.Len(t, toolResults, 2)
				require.Equal(t, "tu_1", toolResults[0].ToolUseID)
				require.Equal(t, "UPPER:hello", toolResults[0].Content)
				require.False(t, toolResults[0].IsError)
				require.Equal(t, "tu_2", toolResults[1].ToolUseID)
				require.True(t, toolResults[1].IsError)
				require.Contains(t, toolResults[1].Content, "permission denied")
				return MessagesResponse{
					Model:      "claude-haiku-4-5",
					StopReason: "end_turn",
					Content:    []ContentBlock{{Type: "text", Text: "Echo succeeded; second tool failed."}},
					Usage:      Usage{InputTokens: 35, OutputTokens: 15},
				}, nil
			},
			func(_ context.Context, req MessagesRequest) (MessagesResponse, error) {
				// Follow-up turn retains in-memory history (4 previous messages + 1 new user message).
				require.Len(t, req.Messages, 5)
				return MessagesResponse{
					Model:      "claude-haiku-4-5",
					StopReason: "end_turn",
					Content:    []ContentBlock{{Type: "text", Text: "Remembered turn 1."}},
				}, nil
			},
			func(_ context.Context, req MessagesRequest) (MessagesResponse, error) {
				// After Reset(), conversation starts fresh with only 1 message.
				require.Len(t, req.Messages, 1)
				return MessagesResponse{
					Model:      "claude-haiku-4-5",
					StopReason: "end_turn",
					Content:    []ContentBlock{{Type: "text", Text: "Fresh start."}},
				}, nil
			},
		},
	}

	agent, err := NewAgent(AgentConfig{Client: client, Tools: reg})
	require.NoError(t, err)

	var events []EventKind
	res, err := agent.Send(context.Background(), "run both tools", func(ev Event) {
		events = append(events, ev.Kind)
	})
	require.NoError(t, err)
	require.Equal(t, "Echo succeeded; second tool failed.", res.Text)
	require.Len(t, res.ToolCalls, 2)
	require.Equal(t, 55, res.Usage.InputTokens)
	require.Equal(t, 25, res.Usage.OutputTokens)
	require.Contains(t, events, EventToolStart)
	require.Contains(t, events, EventToolEnd)
	require.Contains(t, events, EventReply)
	require.Len(t, agent.History(), 4)

	res2, err := agent.Send(context.Background(), "follow up", nil)
	require.NoError(t, err)
	require.Equal(t, "Remembered turn 1.", res2.Text)
	require.Len(t, agent.History(), 6)

	agent.Reset()
	require.Empty(t, agent.History())

	res3, err := agent.Send(context.Background(), "new conversation", nil)
	require.NoError(t, err)
	require.Equal(t, "Fresh start.", res3.Text)
	require.Len(t, agent.History(), 2)
}

func TestAgentContextCancellationKeepsHistoryClean(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())

	client := &scriptMessagesClient{
		replies: []func(context.Context, MessagesRequest) (MessagesResponse, error){
			func(callCtx context.Context, _ MessagesRequest) (MessagesResponse, error) {
				cancel()
				return MessagesResponse{}, callCtx.Err()
			},
		},
	}

	agent, err := NewAgent(AgentConfig{Client: client})
	require.NoError(t, err)

	_, err = agent.Send(ctx, "hello", nil)
	require.ErrorIs(t, err, context.Canceled)
	require.Empty(t, agent.History())
}

func TestAgentResetDuringActiveToolCallDoesNotDeadlock(t *testing.T) {
	toolStarted := make(chan struct{})
	releaseTool := make(chan struct{})

	reg := NewToolRegistry(Tool{
		Spec: ToolSpec{
			Name:        "blocking_tool",
			Description: "Blocks until released.",
			InputSchema: json.RawMessage(`{"type":"object"}`),
		},
		Handler: func(context.Context, json.RawMessage) (string, error) {
			close(toolStarted)
			<-releaseTool
			return "ok", nil
		},
	})

	client := &scriptMessagesClient{
		replies: []func(context.Context, MessagesRequest) (MessagesResponse, error){
			func(context.Context, MessagesRequest) (MessagesResponse, error) {
				return MessagesResponse{
					Model:      "claude-haiku-4-5",
					StopReason: "tool_use",
					Content:    []ContentBlock{{Type: "tool_use", ID: "tu_1", Name: "blocking_tool", Input: json.RawMessage(`{}`)}},
				}, nil
			},
			func(context.Context, MessagesRequest) (MessagesResponse, error) {
				return MessagesResponse{
					Model:      "claude-haiku-4-5",
					StopReason: "end_turn",
					Content:    []ContentBlock{{Type: "text", Text: "Finished after reset."}},
				}, nil
			},
		},
	}

	agent, err := NewAgent(AgentConfig{Client: client, Tools: reg})
	require.NoError(t, err)

	done := make(chan error, 1)
	go func() {
		_, sendErr := agent.Send(context.Background(), "run tool", nil)
		done <- sendErr
	}()

	<-toolStarted
	// Reset must not deadlock while Send is inside tool execution.
	agent.Reset()
	close(releaseTool)

	require.NoError(t, <-done)
	// Because Reset bumped the generation mid-turn, the stale turn must not overwrite history.
	require.Empty(t, agent.History())
}
