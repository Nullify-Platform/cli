package tui

import (
	"context"
	"errors"
	"strings"
	"time"

	tea "charm.land/bubbletea/v2"

	"github.com/nullify-platform/cli/internal/chat"
	"github.com/nullify-platform/cli/internal/voice"
)

type voiceRunner interface {
	RunVoice(context.Context, voice.Options) error
}

type voicePromptExpiredMsg struct{}

type voiceState struct {
	holdEligible bool
	armedUntil   time.Time
	cancel       context.CancelFunc
	text         chan string
	status       string
	review       chan bool
}

type voiceMsg struct {
	session               chan string
	status, speaker, line string
	request               *assistantConfirmMsg
	dismissed             chan bool
	done                  bool
	err                   error
}

func (m *model) cancelVoiceConsent() {
	m.voice.holdEligible = false
	m.voice.armedUntil = time.Time{}
}

func (m model) voiceConsentPending() bool {
	return !m.voice.armedUntil.IsZero() && m.now().Before(m.voice.armedUntil)
}

func (m model) voiceStatus() string {
	if m.voice.cancel != nil {
		if m.voice.review != nil {
			return "Mic live · Alt+V stop · Ctrl+Space review"
		}
		return m.voice.status + " · Alt+V stop"
	}
	if m.voiceConsentPending() {
		return "/voice start or F8 · 12s · Esc cancel"
	}
	return ""
}

func (m model) voiceLine(speaker, text string) (model, tea.Cmd) {
	text = chat.SafeLine(text)
	m.recordAssistantLine(speaker, text)
	return m, m.println(m.theme.Accent.Render(speaker+"  ") + text)
}

func runVoice(m model, args string) (model, tea.Cmd) {
	switch strings.TrimSpace(args) {
	case "":
		return m.toggleVoice()
	case "start":
		if m.voice.cancel != nil {
			return m, nil
		}
		return m.startVoice()
	case "stop":
		m.cancelVoiceConsent()
		if m.voice.cancel != nil {
			return m.toggleVoice()
		}
		return m, nil
	default:
		return m.voiceLine("Voice", "Use /voice start or /voice stop.")
	}
}

func (m model) toggleVoice() (model, tea.Cmd) {
	if m.voice.cancel != nil {
		m.stopVoice()
		return m.voiceLine("Voice", "Microphone off.")
	}
	if m.assistant != nil {
		return m.voiceLine("Voice", "Finish the Assistant turn before starting voice.")
	}
	if m.voiceConsentPending() {
		return m, nil
	}

	const window = 12 * time.Second
	m.voice.armedUntil = m.now().Add(window)
	m.drawer.offset = 0
	expire := tea.Tick(window, func(time.Time) tea.Msg { return voicePromptExpiredMsg{} })
	if m.assistantVisible() {
		return m, expire
	}
	m, open := m.openAssistant()
	return m, tea.Batch(open, expire)
}

func (m *model) stopVoice() {
	if m.voice.cancel != nil {
		m.voice.cancel()
	}
	if m.voice.review != nil {
		m.assistant = nil
	}
	m.voice = voiceState{}
}

func (m model) startVoice() (model, tea.Cmd) {
	m.cancelVoiceConsent()
	runner, ok := m.opts.Assistant.(voiceRunner)
	if !ok || !m.assistantAllowed() || m.assistant != nil {
		return m.voiceLine("Voice", "Voice unavailable here. Finish any open Assistant turn or approval first.")
	}

	parent, cancel := context.WithCancel(m.baseCtx())
	text := make(chan string, 4)
	m.voice = voiceState{cancel: cancel, text: text, status: "Connecting"}
	rt := m.rt
	return m, rt.track(func() tea.Msg {
		defer cancel()
		err := runner.RunVoice(parent, voice.Options{
			Text:       text,
			Status:     func(s string) { rt.post(voiceMsg{session: text, status: s}) },
			Transcript: func(speaker, line string) { rt.post(voiceMsg{session: text, speaker: speaker, line: line}) },
			Confirm: func(ctx context.Context, name, input string) bool {
				reply := make(chan bool, 1)
				rt.post(voiceMsg{session: text, request: &assistantConfirmMsg{tool: name, args: input, reply: reply}})
				defer rt.post(voiceMsg{session: text, dismissed: reply})
				select {
				case yes := <-reply:
					return yes && ctx.Err() == nil
				case <-ctx.Done():
					return false
				}
			},
		})
		return voiceMsg{session: text, done: true, err: err}
	})
}

func (m model) sendVoiceText(text string) (model, tea.Cmd) {
	if len(text) > chat.MaxMessageBytes {
		return m.voiceLine("Voice", "Message too long. Shorten your question.")
	}
	select {
	case m.voice.text <- text:
		return m, nil
	default:
		return m.voiceLine("Voice", "Could not send. Wait for the current voice turn and try again.")
	}
}

func (m model) handleVoice(msg voiceMsg) (model, tea.Cmd) {
	if m.voice.cancel == nil || msg.session != m.voice.text {
		return m, nil
	}
	switch {
	case msg.done:
		m.stopVoice()
		if msg.err != nil && !errors.Is(msg.err, context.Canceled) {
			return m.voiceLine("Voice", msg.err.Error())
		}
		return m.voiceLine("Voice", "Microphone off.")
	case msg.request != nil:
		if m.assistant != nil || !m.assistantAllowed() {
			msg.request.reply <- false
			return m, nil
		}
		m.lastKey = m.now()
		m.voice.review = msg.request.reply
		m.assistant = &assistantRun{confirm: msg.request, status: "Review voice action", cancel: m.voice.cancel}
		return m.openAssistant()
	case msg.dismissed != nil:
		if m.voice.review == msg.dismissed {
			m.assistant = nil
			m.voice.review = nil
		}
	case msg.status != "":
		m.voice.status = msg.status
	case msg.line != "":
		return m.voiceLine(msg.speaker, msg.line)
	}
	return m, nil
}
