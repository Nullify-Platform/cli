package tui

import (
	"context"
	"fmt"
	"testing"

	tea "charm.land/bubbletea/v2"
	"github.com/stretchr/testify/require"
)

func TestCtrlRSearchesThePromptHistory(t *testing.T) {
	ctrlR := tea.KeyPressMsg{Code: 'r', Mod: tea.ModCtrl}
	tests := []struct {
		name      string
		keys      []tea.KeyPressMsg
		wantInput string
	}{
		{name: "the newest match goes into the input", keys: append(append([]tea.KeyPressMsg{ctrlR}, typed("sql")...), tea.KeyPressMsg{Code: tea.KeyEnter}),
			wantInput: "explain the sql finding"},
		{name: "ctrl+r again finds an older match", keys: append(append([]tea.KeyPressMsg{ctrlR}, typed("sql")...), ctrlR, tea.KeyPressMsg{Code: tea.KeyEnter}),
			wantInput: "fix the SQL injection in api/users.go"},
		{name: "esc puts the input back", keys: append(append([]tea.KeyPressMsg{ctrlR}, typed("sql")...), tea.KeyPressMsg{Code: tea.KeyEscape}),
			wantInput: ""},
		{name: "no match keeps the input", keys: append(append([]tea.KeyPressMsg{ctrlR}, typed("zzz")...), tea.KeyPressMsg{Code: tea.KeyEnter}),
			wantInput: ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			c := &clock{now: viewNow}
			opts := chatOnly(t)
			opts.Session, opts.Now = newStubSession("c1"), c.Now
			var m tea.Model = newModel(context.Background(), opts, &backgroundWork{})
			m, _ = m.Update(tea.WindowSizeMsg{Width: 90, Height: 30})
			for _, prompt := range []string{"fix the SQL injection in api/users.go", "list my findings", "explain the sql finding", "/version"} {
				m, _ = send(m, prompt)
			}

			for _, k := range tt.keys {
				m, _ = m.Update(k)
			}

			require.Equal(t, tt.wantInput, m.(model).input.Value())
		})
	}
}

func TestEscEscOnAnEmptyPromptOpensRewind(t *testing.T) {
	esc := tea.KeyPressMsg{Code: tea.KeyEscape}
	tests := []struct {
		name  string
		draft string
		keys  []tea.KeyPressMsg
		want  string
	}{
		{name: "two presses", keys: []tea.KeyPressMsg{esc, esc}, want: "Rewind is not available"},
		{name: "two presses that the terminal sent together", keys: []tea.KeyPressMsg{{Code: tea.KeyEscape, Mod: tea.ModAlt}}, want: "Rewind is not available"},
		{name: "one press does nothing", keys: []tea.KeyPressMsg{esc}, want: "[]"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			c := &clock{now: viewNow}
			opts := chatOnly(t)
			opts.Session, opts.Now = newStubSession("c1"), c.Now
			var m tea.Model = newModel(context.Background(), opts, &backgroundWork{})
			m, _ = m.Update(tea.WindowSizeMsg{Width: 90, Height: 30})

			var msgs []tea.Msg
			for _, k := range tt.keys {
				var cmd tea.Cmd
				m, cmd = m.Update(k)
				msgs = append(msgs, drain(cmd)...)
			}

			require.Contains(t, fmt.Sprint(msgs), tt.want)
		})
	}
}

// TestF07MultiLineDraftAndEscEsc covers e2e finding F-07: a terminal can send two presses of esc as one alt+esc, and a
// slash command on the first line of a multi-line draft must not run with the other lines as its arguments.
func TestF07MultiLineDraftAndEscEsc(t *testing.T) {
	tests := []struct {
		name         string
		draft        string
		keys         []tea.KeyPressMsg
		wantInput    string
		wantStopping bool
		wantSent     int
	}{
		{name: "esc esc sent together during a reply clears the draft and stops the reply", draft: "line one\nline two",
			keys: []tea.KeyPressMsg{{Code: tea.KeyEscape, Mod: tea.ModAlt}}, wantStopping: true, wantSent: 1},
		{name: "a command with more lines is kept and not run", draft: "/clear\nline two",
			keys: []tea.KeyPressMsg{{Code: tea.KeyEnter}}, wantInput: "/clear\nline two", wantSent: 1},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			c := &clock{now: viewNow}
			session := newStubSession("c1")
			opts := chatOnly(t)
			opts.Session, opts.Now = session, c.Now
			var m tea.Model = newModel(context.Background(), opts, &backgroundWork{})
			m, _ = m.Update(tea.WindowSizeMsg{Width: 90, Height: 30})
			m, _ = send(m, "list the files here")
			m, _ = m.Update(tea.PasteMsg{Content: tt.draft})

			for _, k := range tt.keys {
				m, _ = m.Update(k)
			}

			turn := m.(model).state.Turn
			require.Equal(t, tt.wantInput, m.(model).input.Value())
			require.Equal(t, tt.wantStopping, turn != nil && turn.Cancelling)
			require.Len(t, session.sent, tt.wantSent)
			require.NotContains(t, m.(model).footerView(), "\n")
		})
	}
}
