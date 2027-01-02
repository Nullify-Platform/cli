package tui

import (
	"context"
	"testing"
	"time"

	tea "charm.land/bubbletea/v2"
	"github.com/stretchr/testify/require"

	"github.com/nullify-platform/cli/internal/voice"
)

type testVoiceRunner struct {
	stubAssistantRunner
	started bool
}

func (r *testVoiceRunner) RunVoice(ctx context.Context, opts voice.Options) error {
	r.started = true
	text := <-opts.Text
	opts.Transcript("You", text)
	return nil
}

func TestVoiceConsentAndTypedTurn(t *testing.T) {
	runner := &testVoiceRunner{}
	opts := chatOnly(t)
	opts.Assistant = runner
	var messages []voiceMsg
	m := newModel(t.Context(), opts, &backgroundWork{send: func(msg tea.Msg) { messages = append(messages, msg.(voiceMsg)) }})
	m.input.SetValue("ordinary chat draft")
	m.width, m.height = 90, 22
	m, _ = m.toggleVoice()
	require.True(t, m.assistantVisible())
	require.Contains(t, m.screen(), "Send microphone audio")
	require.Empty(t, m.drawer.lines)
	require.Nil(t, m.voice.cancel)
	require.False(t, runner.started)
	next, _ := m.handleKey(tea.KeyPressMsg{Code: tea.KeyEsc})
	require.Empty(t, next.(model).voiceStatus())
	require.NotContains(t, next.(model).screen(), "Send microphone audio")

	next, run := m.handleKey(tea.KeyPressMsg{Code: tea.KeyF8})
	m = next.(model)
	require.NotNil(t, m.voice.cancel)
	m, _ = runAssistant(m, "Summarize jobs")
	require.Len(t, m.voice.text, 1)
	done := run().(voiceMsg)
	require.True(t, runner.started)
	require.Len(t, messages, 1)
	m, _ = m.handleVoice(messages[0])
	require.Contains(t, m.drawer.lines, "You  Summarize jobs")
	require.Equal(t, "ordinary chat draft", m.input.Value())
	m, _ = m.handleVoice(done)
	require.Nil(t, m.voice.cancel)
	require.Empty(t, runner.prompts)
}

func TestVoiceConsentRequiresDistinctConfirmation(t *testing.T) {
	opts := chatOnly(t)
	opts.Assistant = &testVoiceRunner{}
	now := time.Now()
	opts.Now = func() time.Time { return now }
	m := newModel(t.Context(), opts, &backgroundWork{})
	press := func(code rune) {
		next, _ := m.handleKey(tea.KeyPressMsg{Code: code})
		m = next.(model)
	}

	press(tea.KeyF8)
	require.Nil(t, m.voice.cancel)
	press(tea.KeyF7)
	require.Contains(t, m.voiceStatus(), "F8")
	now = now.Add(time.Second)
	press(tea.KeyF7)
	require.Nil(t, m.voice.cancel)
	now = now.Add(11 * time.Second)
	press(tea.KeyF8)
	require.Nil(t, m.voice.cancel)

	press(tea.KeyF7)
	press(tea.KeyEsc)
	press(tea.KeyF8)
	require.Nil(t, m.voice.cancel)
	press(tea.KeyF7)
	press(tea.KeyF8)
	require.NotNil(t, m.voice.cancel)
	press(tea.KeyF7)
	require.Nil(t, m.voice.cancel)

	shortcut := tea.KeyPressMsg{Code: tea.KeySpace, Mod: tea.ModCtrl}
	next, _ := m.Update(shortcut)
	shortcut.IsRepeat = true
	next, _ = next.Update(shortcut)
	require.True(t, next.(model).voiceConsentPending())
	now = now.Add(12 * time.Second)
	next, _ = next.Update(voicePromptExpiredMsg{})
	require.False(t, next.(model).voiceConsentPending())
	next, _ = next.Update(shortcut)
	m = next.(model)
	require.False(t, m.voiceConsentPending())
	press(tea.KeyF8)
	require.Nil(t, m.voice.cancel)
}

func TestVoiceReviewAndSessionIsolation(t *testing.T) {
	opts := chatOnly(t)
	opts.Assistant = &testVoiceRunner{}
	m := newModel(t.Context(), opts, &backgroundWork{})
	m.width, m.height = 100, 24
	m, _ = runVoice(m, "start")
	first := m.voice.text
	request := &assistantConfirmMsg{tool: "send_agent_message", args: `{"session_id":"alpha","message":"Pause"}`, reply: make(chan bool, 1)}
	m, _ = m.handleVoice(voiceMsg{session: first, request: request})
	require.Contains(t, m.screen(), "send_agent_message")
	m, _ = m.assistantKey(tea.KeyPressMsg{Code: tea.KeyEsc}, true)
	require.Len(t, request.reply, 1)
	require.False(t, <-request.reply)
	m, _ = m.handleVoice(voiceMsg{session: first, dismissed: request.reply})
	require.Nil(t, m.assistant)
	m, _ = runVoice(m, "stop")
	require.Nil(t, m.voice.cancel)
	m, _ = runVoice(m, "start")
	defer m.stopVoice()
	m, _ = m.handleVoice(voiceMsg{session: first, done: true})
	require.NotNil(t, m.voice.cancel)
	require.NotEqual(t, first, m.voice.text)
}
