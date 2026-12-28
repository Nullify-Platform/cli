package cmd

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"strings"
	"sync"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/nullify-platform/cli/internal/topagent"
)

type fakeTalkMessagesClient struct {
	mu      sync.Mutex
	calls   int
	replies []topagent.MessagesResponse
}

func (f *fakeTalkMessagesClient) CreateMessage(_ context.Context, _ topagent.MessagesRequest) (topagent.MessagesResponse, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	idx := f.calls
	f.calls++
	if idx < len(f.replies) {
		return f.replies[idx], nil
	}
	return topagent.MessagesResponse{
		Model:      "claude-haiku-4-5",
		StopReason: "end_turn",
		Content:    []topagent.ContentBlock{{Type: "text", Text: "default reply"}},
	}, nil
}

type fakeTalkSpeaker struct {
	mu       sync.Mutex
	speaking bool
	spoken   []string
	stops    int
}

func (f *fakeTalkSpeaker) Backend() string { return "say" }
func (f *fakeTalkSpeaker) Speak(_ context.Context, text string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.speaking = true
	f.spoken = append(f.spoken, text)
	return nil
}
func (f *fakeTalkSpeaker) Stop() {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.speaking = false
	f.stops++
}
func (f *fakeTalkSpeaker) Speaking() bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.speaking
}
func (f *fakeTalkSpeaker) Wait(context.Context) error {
	f.mu.Lock()
	f.speaking = false
	f.mu.Unlock()
	return nil
}

type fakeTalkListener struct {
	results []string
	err     error
	idx     int
}

func (f *fakeTalkListener) Listen(context.Context) (string, error) {
	if f.err != nil {
		return "", f.err
	}
	if f.idx >= len(f.results) {
		return "", errors.New("no more utterances")
	}
	out := f.results[f.idx]
	f.idx++
	return out, nil
}

func TestTalkSingleTurnAndJSON(t *testing.T) {
	orig := talkRuntimeFactory
	t.Cleanup(func() { talkRuntimeFactory = orig })

	mockClient := &fakeTalkMessagesClient{
		replies: []topagent.MessagesResponse{
			{
				Model:      "claude-haiku-4-5",
				StopReason: "end_turn",
				Content:    []topagent.ContentBlock{{Type: "text", Text: "You have 2 running sessions."}},
				Usage:      topagent.Usage{InputTokens: 10, OutputTokens: 6},
			},
		},
	}
	agent, err := topagent.NewAgent(topagent.AgentConfig{Client: mockClient})
	require.NoError(t, err)

	talkRuntimeFactory = func(context.Context, talkOptions) (*talkRuntime, error) {
		return &talkRuntime{agent: agent}, nil
	}

	var out bytes.Buffer
	cmd := newTalkCmd()
	cmd.SetOut(&out)
	cmd.SetErr(&bytes.Buffer{})
	cmd.SetArgs([]string{"list my sessions", "--json"})
	require.NoError(t, cmd.ExecuteContext(context.Background()))

	var parsed topagent.TurnResult
	require.NoError(t, json.Unmarshal(out.Bytes(), &parsed))
	require.Equal(t, "You have 2 running sessions.", parsed.Text)
	require.Equal(t, "claude-haiku-4-5", parsed.Model)
}

func TestTalkREPLVoiceBargeInClearAndSTTFallback(t *testing.T) {
	orig := talkRuntimeFactory
	t.Cleanup(func() { talkRuntimeFactory = orig })

	mockClient := &fakeTalkMessagesClient{
		replies: []topagent.MessagesResponse{
			{
				Model:      "claude-haiku-4-5",
				StopReason: "end_turn",
				Content:    []topagent.ContentBlock{{Type: "text", Text: "First **voice** answer."}},
			},
			{
				Model:      "claude-haiku-4-5",
				StopReason: "end_turn",
				Content:    []topagent.ContentBlock{{Type: "text", Text: "Second dictated answer."}},
			},
		},
	}
	agent, err := topagent.NewAgent(topagent.AgentConfig{Client: mockClient})
	require.NoError(t, err)

	spk := &fakeTalkSpeaker{}
	listener := &fakeTalkListener{results: []string{"dictated prompt"}}
	talkRuntimeFactory = func(context.Context, talkOptions) (*talkRuntime, error) {
		return &talkRuntime{agent: agent, speaker: spk, listener: listener}, nil
	}

	// Turn 1: typed prompt -> speaks reply;
	// Turn 2: empty Enter triggers barge-in stop + STT capture ("dictated prompt");
	// Turn 3: /clear resets memory;
	// Turn 4: /exit leaves REPL cleanly.
	script := strings.Join([]string{
		"hello agent",
		"",
		"/clear",
		"/voice off",
		"/exit",
		"",
	}, "\n")

	var out, errOut bytes.Buffer
	cmd := newTalkCmd()
	cmd.SetIn(strings.NewReader(script))
	cmd.SetOut(&out)
	cmd.SetErr(&errOut)
	cmd.SetArgs([]string{"--voice"})
	require.NoError(t, cmd.ExecuteContext(context.Background()))

	require.Contains(t, out.String(), "First **voice** answer.")
	require.Contains(t, out.String(), "heard> dictated prompt")
	require.Contains(t, out.String(), "Second dictated answer.")
	require.Contains(t, out.String(), "Conversation cleared.")
	require.Contains(t, out.String(), "Voice mode is off.")
	require.Len(t, spk.spoken, 2)
	require.GreaterOrEqual(t, spk.stops, 2, "barge-in and /clear should stop active playback")
	require.Empty(t, agent.History(), "/clear should reset in-memory conversation")
}

func TestTalkCommandRegisteredOnRoot(t *testing.T) {
	found, _, err := rootCmd.Find([]string{"talk"})
	require.NoError(t, err)
	require.Equal(t, "talk", found.Name())
	require.NotNil(t, found.Flags().Lookup("voice"))
	require.NotNil(t, found.Flags().Lookup("stt-cmd"))
	require.NotNil(t, found.Flags().Lookup("tts-voice"))
	require.NotNil(t, found.Flags().Lookup("tts-rate"))
	require.NotNil(t, found.Flags().Lookup("model"))
	require.NotNil(t, found.Flags().Lookup("json"))
}
