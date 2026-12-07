package tui

import (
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
		name  string
		step  time.Duration
		keys  []tea.KeyPressMsg
		want  []localtools.Answer
		panel bool
	}{
		{name: "keys in the first 400 ms are ignored", step: 100 * time.Millisecond, keys: []tea.KeyPressMsg{{Code: tea.KeyEnter}}, panel: true},
		{name: "enter allows once", step: time.Second, keys: []tea.KeyPressMsg{{Code: tea.KeyEnter}}, want: []localtools.Answer{{Allow: true}}},
		{name: "a number picks a suggestion", step: time.Second, keys: []tea.KeyPressMsg{{Code: '2', Text: "2"}}, want: []localtools.Answer{{Allow: true, Suggestion: &suggestion}}},
		{name: "esc refuses", step: time.Second, keys: []tea.KeyPressMsg{{Code: tea.KeyEscape}}, want: []localtools.Answer{{Allow: false}}},
		{
			name: "tab sends feedback with the refusal",
			step: time.Second,
			keys: []tea.KeyPressMsg{{Code: tea.KeyTab}, {Code: 'u', Text: "u"}, {Code: 's', Text: "s"}, {Code: 'e', Text: "e"}, {Code: tea.KeyEnter}},
			want: []localtools.Answer{{Allow: false, Feedback: "use"}},
		},
		{name: "ctrl+c refuses", step: time.Second, keys: []tea.KeyPressMsg{{Code: 'c', Mod: tea.ModCtrl}}, want: []localtools.Answer{{Allow: false}}},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var ticks time.Duration
			opts := viewOptions(t, localTrusted, permissions.ModeDefault)
			opts.Now = func() time.Time {
				ticks += tt.step
				return viewNow.Add(ticks)
			}
			reply := make(chan localtools.Answer, 1)
			var m tea.Model = newModel(opts, &backgroundWork{})
			m, _ = m.Update(askMsg{prompt: editPrompt, reply: reply})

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
