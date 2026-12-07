package tui

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
	"unicode/utf8"

	tea "charm.land/bubbletea/v2"
	"github.com/stretchr/testify/require"

	"github.com/nullify-platform/cli/internal/chat"
	"github.com/nullify-platform/cli/internal/localtools"
	"github.com/nullify-platform/cli/internal/logger"
	"github.com/nullify-platform/cli/internal/permissions"
)

// stubSession is a chat session that records what the model asks of it.
type stubSession struct {
	id         string
	events     chan chat.Event
	reconnects int
}

func newStubSession(id string) *stubSession {
	return &stubSession{id: id, events: make(chan chat.Event)}
}

func (s *stubSession) Events() <-chan chat.Event                       { return s.events }
func (s *stubSession) ChatID() string                                  { return s.id }
func (s *stubSession) SendMessage(context.Context, chat.Message) error { return nil }
func (s *stubSession) CancelTurn(context.Context, string) error        { return nil }
func (s *stubSession) Approve(context.Context, string) error           { return nil }
func (s *stubSession) Deny(context.Context, string) error              { return nil }
func (s *stubSession) Reconnect()                                      { s.reconnects++ }
func (s *stubSession) Close()                                          {}

func TestModelWritesToTheChatLog(t *testing.T) {
	tests := []struct {
		name  string
		event chat.Event
		want  string
	}{
		{name: "lost connection", event: chat.Fatal{Err: errors.New("reconnects exhausted")}, want: "chat connection lost"},
		{name: "reconnect attempt", event: chat.Reconnecting{Attempt: 2, Max: 6, Err: errors.New("read: EOF")}, want: "chat reconnecting"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "chat.log")
			ctx, err := logger.ConfigureFileLogger(context.Background(), "debug", path)
			require.ErrorIs(t, err, nil)
			session := newStubSession("c1")
			opts := chatOnly(t)
			opts.Session = session
			var m tea.Model = newModel(ctx, opts, &backgroundWork{})

			m.Update(sessionEventMsg{session: session, event: tt.event})
			logger.Close(ctx)

			data, err := os.ReadFile(path)
			require.ErrorIs(t, err, nil)
			require.Contains(t, string(data), tt.want)
		})
	}
}

func TestUserCommandStops(t *testing.T) {
	tests := []struct {
		name string
		stop func(m tea.Model)
	}{
		{name: "esc", stop: func(m tea.Model) { m.Update(tea.KeyPressMsg{Code: tea.KeyEscape}) }},
		{name: "ctrl+c", stop: func(m tea.Model) { m.Update(tea.KeyPressMsg{Code: 'c', Mod: tea.ModCtrl}) }},
		{name: "exit", stop: func(m tea.Model) { m.(model).shutdown() }},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var m tea.Model = newModel(context.Background(), trusted(permissions.ModeDefault)(t), &backgroundWork{})
			m, _ = m.Update(tea.WindowSizeMsg{Width: 90, Height: 30})
			m, _ = m.Update(tea.PasteMsg{Content: "!sleep 30"})
			m, run := m.Update(tea.KeyPressMsg{Code: tea.KeyEnter})
			done := make(chan tea.Msg, 1)
			go func() { done <- run() }()

			tt.stop(m)

			var got tea.Msg
			select {
			case got = <-done:
			case <-time.After(10 * time.Second):
			}
			require.Equal(t, "Interrupted", got.(userCommandMsg).result.Summary)
		})
	}
}

func TestUserCommandOutputIsKeptForTheNextMessage(t *testing.T) {
	output := strings.Repeat("é", userOutputBytes) + "a"
	tests := []struct {
		name string
		then tea.Msg
		want bool
	}{
		{name: "kept on the same chat", then: reopenedMsg{session: newStubSession("c1")}, want: true},
		{name: "dropped by clear", then: reopenedMsg{session: newStubSession("c2"), clear: true}},
		{name: "dropped by resume of another chat", then: reopenedMsg{session: newStubSession("c3")}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			opts := trusted(permissions.ModeDefault)(t)
			opts.Session = newStubSession("c1")
			var m tea.Model = newModel(context.Background(), opts, &backgroundWork{})
			m, _ = m.Update(userCommandMsg{command: "cat words.txt", result: localtools.Result{Output: output, Outcome: localtools.OutcomeOK}})
			kept := m.(model).userCommand

			m, _ = m.Update(tt.then)

			require.True(t, utf8.ValidString(kept))
			require.Equal(t, tt.want, m.(model).userCommand != "")
		})
	}
}

func TestStalledReplyReconnects(t *testing.T) {
	tests := []struct {
		name           string
		after          time.Duration
		wantReconnects int
	}{
		{name: "frames are late but within the limit", after: 119 * time.Second},
		{name: "no frame for two minutes", after: 120 * time.Second, wantReconnects: 1},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			now := viewNow
			session := newStubSession("c1")
			opts := chatOnly(t)
			opts.Session = session
			opts.Now = func() time.Time { return now }
			var m tea.Model = newModel(context.Background(), opts, &backgroundWork{})
			m, _ = m.Update(tea.WindowSizeMsg{Width: 90, Height: 30})
			m, _ = m.Update(tea.PasteMsg{Content: "what are my critical findings?"})
			m, _ = m.Update(tea.KeyPressMsg{Code: tea.KeyEnter})

			now = now.Add(tt.after)
			m.Update(tickMsg{})

			require.Equal(t, tt.wantReconnects, session.reconnects)
		})
	}
}
