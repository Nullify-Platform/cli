package tui

import (
	"context"
	"testing"
	"time"

	tea "charm.land/bubbletea/v2"
	"github.com/stretchr/testify/require"

	"github.com/nullify-platform/cli/internal/localtools"
	"github.com/nullify-platform/cli/internal/permissions"
)

func TestLocalApprovalKeys(t *testing.T) {
	suggestion := editPrompt.Decision.Suggestions[0]
	tests := []struct {
		name   string
		prompt localtools.Prompt
		step   time.Duration
		keys   []tea.KeyPressMsg
		want   []localtools.Answer
		panel  bool
	}{
		{name: "keys in the first 400 ms are ignored", prompt: editPrompt, step: 100 * time.Millisecond, keys: []tea.KeyPressMsg{{Code: tea.KeyEnter}}, panel: true},
		{name: "enter allows once", prompt: editPrompt, step: time.Second, keys: []tea.KeyPressMsg{{Code: tea.KeyEnter}}, want: []localtools.Answer{{Allow: true}}},
		{name: "a number picks a suggestion", prompt: editPrompt, step: time.Second, keys: []tea.KeyPressMsg{{Code: '2', Text: "2"}}, want: []localtools.Answer{{Allow: true, Suggestion: &suggestion}}},
		{name: "esc refuses", prompt: editPrompt, step: time.Second, keys: []tea.KeyPressMsg{{Code: tea.KeyEscape}}, want: []localtools.Answer{{Allow: false}}},
		{
			name:   "tab sends feedback with the refusal",
			prompt: editPrompt,
			step:   time.Second,
			keys:   []tea.KeyPressMsg{{Code: tea.KeyTab}, {Code: 'u', Text: "u"}, {Code: 's', Text: "s"}, {Code: 'e', Text: "e"}, {Code: tea.KeyEnter}},
			want:   []localtools.Answer{{Allow: false, Feedback: "use"}},
		},
		{name: "a panel taller than the window ignores enter", prompt: shellPrompt, step: time.Second, keys: []tea.KeyPressMsg{{Code: tea.KeyEnter}, {Code: '1', Text: "1"}}, panel: true},
		{name: "a panel taller than the window refuses on esc", prompt: shellPrompt, step: time.Second, keys: []tea.KeyPressMsg{{Code: tea.KeyEscape}}, want: []localtools.Answer{{Allow: false}}},
		{name: "ctrl+c refuses", prompt: editPrompt, step: time.Second, keys: []tea.KeyPressMsg{{Code: 'c', Mod: tea.ModCtrl}}, want: []localtools.Answer{{Allow: false}}},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var ticks time.Duration
			opts := trusted(permissions.ModeDefault)(t)
			opts.Now = func() time.Time {
				ticks += tt.step
				return viewNow.Add(ticks)
			}
			reply := make(chan localtools.Answer, 1)
			var m tea.Model = newModel(context.Background(), opts, &backgroundWork{})
			m, _ = m.Update(tea.WindowSizeMsg{Width: 90, Height: 30})
			m, _ = m.Update(askMsg{prompt: tt.prompt, reply: reply})

			for _, k := range tt.keys {
				m, _ = m.Update(k)
			}
			close(reply)
			var got []localtools.Answer
			for a := range reply {
				got = append(got, a)
			}

			require.Equal(t, tt.want, got)
			require.Equal(t, tt.panel, m.(model).localPanel != nil)
		})
	}
}
