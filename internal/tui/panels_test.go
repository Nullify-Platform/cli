package tui

import (
	"context"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	tea "charm.land/bubbletea/v2"
	"github.com/charmbracelet/x/ansi"
	"github.com/stretchr/testify/require"

	"github.com/nullify-platform/cli/internal/chat"
	"github.com/nullify-platform/cli/internal/localtools"
	"github.com/nullify-platform/cli/internal/permissions"
	"github.com/nullify-platform/cli/internal/tui/transcript"
)

func TestLocalApprovalKeys(t *testing.T) {
	suggestion := editPrompt.Decision.Suggestions[0]
	dontAsk := editPrompt.Decision.Suggestions[1]
	tests := []struct {
		name   string
		prompt localtools.Prompt
		before time.Duration
		step   time.Duration
		keys   []tea.KeyPressMsg
		pause  time.Duration
		after  []tea.KeyPressMsg
		want   []localtools.Answer
		panel  bool
	}{
		{name: "typed ok does not move the selection", prompt: editPrompt, step: 120 * time.Millisecond,
			keys: append(typed("ok"), tea.KeyPressMsg{Code: tea.KeyEnter}), pause: 1600 * time.Millisecond,
			after: []tea.KeyPressMsg{{Code: tea.KeyEnter}}, want: []localtools.Answer{{Allow: false}}},
		{name: "typed kk does not move the selection", prompt: editPrompt, step: 120 * time.Millisecond,
			keys: append(typed("kk"), tea.KeyPressMsg{Code: tea.KeyEnter}), pause: 1600 * time.Millisecond,
			after: []tea.KeyPressMsg{{Code: tea.KeyEnter}}, want: []localtools.Answer{{Allow: false}}},
		{name: "a quiet k does not move the selection", prompt: editPrompt, step: 2 * time.Second,
			keys: []tea.KeyPressMsg{{Code: 'k', Text: "k"}, {Code: tea.KeyEnter}}, want: []localtools.Answer{{Allow: false}}},
		{name: "kill it typed after a pause does not move the selection", prompt: editPrompt, before: 2 * time.Second, step: 120 * time.Millisecond,
			keys: typed("kill it"), pause: 2 * time.Second, after: []tea.KeyPressMsg{{Code: tea.KeyEnter}}, want: []localtools.Answer{{Allow: false}}},
		{name: "ignored typing puts the selection back on no", prompt: editPrompt, step: 120 * time.Millisecond,
			keys: []tea.KeyPressMsg{{Code: tea.KeyDown}, {Code: 'x', Text: "x"}}, pause: 2 * time.Second,
			after: []tea.KeyPressMsg{{Code: tea.KeyEnter}}, want: []localtools.Answer{{Allow: false}}},
		{name: "an up arrow while typing puts the selection back on no", prompt: editPrompt, step: 120 * time.Millisecond,
			keys: append(typed("o"), tea.KeyPressMsg{Code: tea.KeyUp}), pause: 1600 * time.Millisecond,
			after: []tea.KeyPressMsg{{Code: tea.KeyEnter}}, want: []localtools.Answer{{Allow: false}}},
		{name: "an up arrow for the input history as the panel opens does not pick don't ask again", prompt: editPrompt,
			step: 100 * time.Millisecond, keys: []tea.KeyPressMsg{{Code: tea.KeyUp}}, pause: 2 * time.Second,
			after: []tea.KeyPressMsg{{Code: tea.KeyEnter}}, want: []localtools.Answer{{Allow: false}}},
		{name: "a quiet up arrow picks yes once, not don't ask again", prompt: editPrompt, step: time.Second,
			keys: []tea.KeyPressMsg{{Code: tea.KeyUp}, {Code: tea.KeyEnter}}, want: []localtools.Answer{{Allow: true}}},
		{name: "two quiet up arrows still pick yes once", prompt: editPrompt, step: time.Second,
			keys: []tea.KeyPressMsg{{Code: tea.KeyUp}, {Code: tea.KeyUp}, {Code: tea.KeyEnter}}, want: []localtools.Answer{{Allow: true}}},
		{name: "up stops at yes", prompt: editPrompt, step: time.Second,
			keys: append(slices.Repeat([]tea.KeyPressMsg{{Code: tea.KeyUp}}, 4), tea.KeyPressMsg{Code: tea.KeyEnter}),
			want: []localtools.Answer{{Allow: true}}},
		{name: "keys in the first 400 ms are ignored", prompt: editPrompt, step: 100 * time.Millisecond, keys: []tea.KeyPressMsg{{Code: tea.KeyEnter}}, panel: true},
		{name: "enter refuses, because no is selected", prompt: editPrompt, step: time.Second, keys: []tea.KeyPressMsg{{Code: tea.KeyEnter}}, want: []localtools.Answer{{Allow: false}}},
		{name: "1 is yes and allows once", prompt: editPrompt, step: time.Second, keys: []tea.KeyPressMsg{{Code: '1', Text: "1"}}, want: []localtools.Answer{{Allow: true}}},
		{name: "2 is no and refuses", prompt: editPrompt, step: time.Second, keys: []tea.KeyPressMsg{{Code: '2', Text: "2"}}, want: []localtools.Answer{{Allow: false}}},
		{name: "down stays on no, and enter refuses", prompt: editPrompt, step: time.Second, keys: []tea.KeyPressMsg{{Code: tea.KeyDown}, {Code: tea.KeyEnter}}, want: []localtools.Answer{{Allow: false}}},
		{name: "feedback typed at speed is kept", prompt: editPrompt, step: 120 * time.Millisecond,
			keys: slices.Concat([]tea.KeyPressMsg{{Code: tea.KeyTab}}, typed("please use rg"), []tea.KeyPressMsg{{Code: tea.KeyEnter}}),
			want: []localtools.Answer{{Allow: false, Feedback: "please use rg"}}},
		{name: "enter right after an arrow is ignored", prompt: editPrompt, before: time.Second, step: 300 * time.Millisecond,
			keys: []tea.KeyPressMsg{{Code: tea.KeyUp}, {Code: tea.KeyEnter}}, panel: true},
		{name: "after ignored typing a short pause does not answer", prompt: editPrompt, step: 500 * time.Millisecond,
			keys: []tea.KeyPressMsg{{Code: 'x', Text: "x"}, {Code: '1', Text: "1"}, {Code: tea.KeyEnter}}, panel: true},
		{name: "after ignored typing a long pause answers", prompt: editPrompt, step: 1600 * time.Millisecond,
			keys: []tea.KeyPressMsg{{Code: 'x', Text: "x"}, {Code: '1', Text: "1"}}, want: []localtools.Answer{{Allow: true}}},
		{name: "after ignored typing feedback still works", prompt: editPrompt, step: 500 * time.Millisecond,
			keys: slices.Concat(typed("x"), []tea.KeyPressMsg{{Code: tea.KeyTab}}, typed("no"), []tea.KeyPressMsg{{Code: tea.KeyEnter}}),
			want: []localtools.Answer{{Allow: false, Feedback: "no"}}},
		{name: "keys typed without a pause never answer", prompt: editPrompt, step: 150 * time.Millisecond, keys: []tea.KeyPressMsg{
			{Code: 'h', Text: "h"}, {Code: 'i', Text: "i"}, {Code: ' ', Text: " "}, {Code: '1', Text: "1"}, {Code: tea.KeyEnter}, {Code: '1', Text: "1"},
		}, panel: true},
		{name: "3 picks the first suggestion", prompt: editPrompt, step: time.Second, keys: []tea.KeyPressMsg{{Code: '3', Text: "3"}}, want: []localtools.Answer{{Allow: true, Suggestion: &suggestion}}},
		{name: "4 picks don't ask again", prompt: editPrompt, step: time.Second, keys: []tea.KeyPressMsg{{Code: '4', Text: "4"}}, want: []localtools.Answer{{Allow: true, Suggestion: &dontAsk}}},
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
		{name: "1 works after scrolling to the end of a tall panel", prompt: shellPrompt, step: time.Second,
			keys: []tea.KeyPressMsg{{Code: tea.KeyPgDown}, {Code: tea.KeyPgDown}, {Code: '1', Text: "1"}}, want: []localtools.Answer{{Allow: true}}},
		{name: "end goes to the options of a tall panel", prompt: shellPrompt, step: time.Second,
			keys: []tea.KeyPressMsg{{Code: tea.KeyEnd}, {Code: '1', Text: "1"}}, want: []localtools.Answer{{Allow: true}}},
		{name: "home goes back to the start of a tall panel, where the options do not work", prompt: shellPrompt, step: time.Second,
			keys: []tea.KeyPressMsg{{Code: tea.KeyPgDown}, {Code: tea.KeyPgDown}, {Code: tea.KeyHome}, {Code: '1', Text: "1"}}, panel: true},
		{name: "down scrolls a tall panel before it moves between the options", prompt: shellPrompt, step: time.Second,
			keys: append(slices.Repeat([]tea.KeyPressMsg{{Code: tea.KeyDown}}, 4), tea.KeyPressMsg{Code: tea.KeyEnter}),
			want: []localtools.Answer{{Allow: false}}},
		{name: "long feedback keeps enter and backspace working", prompt: editPrompt, step: time.Second,
			keys: slices.Concat([]tea.KeyPressMsg{{Code: tea.KeyTab}}, slices.Repeat([]tea.KeyPressMsg{{Code: 'x', Text: "x"}}, 1500),
				[]tea.KeyPressMsg{{Code: tea.KeyBackspace}, {Code: tea.KeyEnter}}),
			want: []localtools.Answer{{Allow: false, Feedback: strings.Repeat("x", 1499)}}},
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

			ticks += tt.before
			for _, k := range tt.keys {
				m, _ = m.Update(k)
			}
			ticks += tt.pause
			for _, k := range tt.after {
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

// typed returns the key presses that type text.
func typed(text string) []tea.KeyPressMsg {
	var keys []tea.KeyPressMsg
	for _, r := range text {
		keys = append(keys, tea.KeyPressMsg{Code: r, Text: string(r)})
	}
	return keys
}

// longReply is sixty lines of reply text that the model wrote before it asked for a tool.
var longReply = strings.Repeat("The handler builds the query from the request.\n", 60)

// tallAction is a server action whose description is taller than a window of 30 lines.
var tallAction = chat.ChatAction{ActionID: "a1", DisplayName: "Create Jira ticket", Description: strings.Repeat("step\n", 40)}

// wideEditPrompt asks to change a line of 30 emoji joined by zero-width joiners.
var wideEditPrompt = localtools.Prompt{
	Preview: localtools.Preview{
		Kind:    localtools.PreviewEdit,
		Title:   "Update(README.md)",
		Subject: "README.md",
		Diff: &localtools.Diff{Path: "README.md", Added: 1, Removed: 1, Hunks: []localtools.Hunk{{
			FromLine: 1, ToLine: 1, Lines: []localtools.DiffLine{
				{Kind: localtools.DiffDel, Text: "team"},
				{Kind: localtools.DiffAdd, Text: strings.Repeat("\U0001F468\u200d\U0001F469\u200d\U0001F467", 30) + " team"},
			},
		}}},
	},
	Decision: permissions.Decision{Behavior: permissions.Ask},
}

// emojiEditPrompt asks to add a line of 60 emoji with a variation selector, each one cell for a terminal that counts
// runes and two cells for a terminal that counts grapheme clusters.
var emojiEditPrompt = localtools.Prompt{
	Preview: localtools.Preview{
		Kind:    localtools.PreviewEdit,
		Title:   "Update(README.md)",
		Subject: "README.md",
		Diff: &localtools.Diff{Path: "README.md", Added: 1, Hunks: []localtools.Hunk{{
			FromLine: 1, ToLine: 1, Lines: []localtools.DiffLine{{Kind: localtools.DiffAdd, Text: strings.Repeat("\u263a\ufe0f", 60)}},
		}}},
	},
	Decision: permissions.Decision{Behavior: permissions.Ask},
}

// longestCommand is the widest preview of a command that the shell tool accepts: 2000 bytes of a letter outside
// ASCII, each shown as an eight-cell mark.
var longestCommand = localtools.Prompt{
	Preview: localtools.Preview{
		Kind:    localtools.PreviewShell,
		Title:   "Bash command",
		Subject: strings.Repeat("‹U+00E9›", 1000),
	},
	Decision: permissions.Decision{Behavior: permissions.Ask},
}

func TestLongestCommandCanBeReadAndApprovedIn80By24(t *testing.T) {
	var ticks time.Duration
	opts := trusted(permissions.ModeDefault)(t)
	opts.Now = func() time.Time {
		ticks += time.Second
		return viewNow.Add(ticks)
	}
	reply := make(chan localtools.Answer, 1)
	var m tea.Model = newModel(context.Background(), opts, &backgroundWork{})
	m, _ = m.Update(tea.WindowSizeMsg{Width: 80, Height: 24})
	m, _ = m.Update(askMsg{prompt: longestCommand, reply: reply})

	var seen strings.Builder
	for range 200 {
		seen.WriteString(m.View().Content)
		m, _ = m.Update(tea.KeyPressMsg{Code: tea.KeyPgDown})
	}
	m, _ = m.Update(tea.KeyPressMsg{Code: '1', Text: "1"})

	for _, row := range commandRows(longestCommand.Preview.Subject, 76) {
		require.Contains(t, seen.String(), row)
	}
	require.Equal(t, localtools.Answer{Allow: true}, <-reply)
	require.Nil(t, m.(model).localPanel)
}

// numberedLines returns n lines "line 001", "line 002" and so on.
func numberedLines(n int) []string {
	lines := make([]string, n)
	for i := range lines {
		lines[i] = fmt.Sprintf("line %03d", i+1)
	}
	return lines
}

func TestChangePreviewShowsEveryLine(t *testing.T) {
	added := []localtools.DiffLine{}
	for _, line := range numberedLines(300) {
		added = append(added, localtools.DiffLine{Kind: localtools.DiffAdd, Text: line})
	}
	tests := []struct {
		name    string
		preview localtools.Preview
		want    []string
	}{
		{name: "a new file of 300 lines",
			preview: localtools.Preview{Kind: localtools.PreviewWrite, Title: "Create file", Subject: "big.txt",
				Body: strings.Join(numberedLines(300), "\n")},
			want: numberedLines(300)},
		{name: "an edit that adds 300 lines",
			preview: localtools.Preview{Kind: localtools.PreviewEdit, Title: "Edit file", Subject: "big.txt",
				Diff: &localtools.Diff{Path: "big.txt", Added: 300, Hunks: []localtools.Hunk{{FromLine: 1, ToLine: 1, Lines: added}}}},
			want: numberedLines(300)},
		{name: "a diff cut at its limit says how many lines are not shown",
			preview: localtools.Preview{Kind: localtools.PreviewWrite, Title: "Overwrite file", Subject: "big.txt",
				Diff: &localtools.Diff{Path: "big.txt", Added: 2500, Omitted: 2200, Hunks: []localtools.Hunk{{FromLine: 1, ToLine: 1, Lines: added}}}},
			want: append(numberedLines(300), "[Not shown: 2200 more lines of this change]")},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var ticks time.Duration
			opts := trusted(permissions.ModeDefault)(t)
			opts.Now = func() time.Time {
				ticks += time.Second
				return viewNow.Add(ticks)
			}
			reply := make(chan localtools.Answer, 1)
			var m tea.Model = newModel(context.Background(), opts, &backgroundWork{})
			m, _ = m.Update(tea.WindowSizeMsg{Width: 90, Height: 30})
			m, _ = m.Update(askMsg{prompt: localtools.Prompt{Preview: tt.preview, Decision: permissions.Decision{Behavior: permissions.Ask}}, reply: reply})

			var seen strings.Builder
			for range 40 {
				seen.WriteString(m.View().Content)
				m, _ = m.Update(tea.KeyPressMsg{Code: tea.KeyPgDown})
			}
			m, _ = m.Update(tea.KeyPressMsg{Code: '1', Text: "1"})

			for _, line := range tt.want {
				require.Contains(t, seen.String(), line)
			}
			require.Equal(t, localtools.Answer{Allow: true}, <-reply)
			require.Nil(t, m.(model).localPanel)
		})
	}
}

func TestCommandRows(t *testing.T) {
	tests := []struct {
		name    string
		command string
		want    []string
	}{
		{name: "a space at a wrap point starts the next row", command: "rm -rf abc ~", want: []string{"  rm -rf abc", "↪  ~"}},
		{name: "no space at a wrap point", command: "rm -rf abc~", want: []string{"  rm -rf abc", "↪ ~"}},
		{name: "a newline at a wrap point", command: "rm -rf abc\n~", want: []string{"  rm -rf abc", "  ~"}},
		{name: "spaces at the end of a line show", command: "ls \\  \nrm x", want: []string{"  ls \\··", "  rm x"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			require.Equal(t, tt.want, commandRows(tt.command, 12))
		})
	}
}

func TestWrapText(t *testing.T) {
	tests := []struct {
		name  string
		text  string
		width int
		want  []string
	}{
		{name: "each line keeps its own indent", text: "  a\nb", width: 10, want: []string{"  a", "b"}},
		{name: "a word wider than the row is cut into rows", text: strings.Repeat("\u263a\ufe0f", 3), width: 4,
			want: []string{"\u263a\ufe0f\u263a\ufe0f", "\u263a\ufe0f"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			require.Equal(t, tt.want, wrapText(tt.text, tt.width))
		})
	}
}

func TestApprovalPanelFits(t *testing.T) {
	tests := []struct {
		name   string
		width  int
		height int
		stream string
		msg    tea.Msg
		want   bool
	}{
		{name: "edit after a long reply in 30 lines", width: 90, height: 30, stream: longReply,
			msg: askMsg{prompt: editPrompt, reply: make(chan localtools.Answer, 1)}, want: true},
		{name: "edit after a long reply in 40 lines", width: 90, height: 40, stream: longReply,
			msg: askMsg{prompt: editPrompt, reply: make(chan localtools.Answer, 1)}, want: true},
		{name: "shell command in 30 columns", width: 30, height: 60,
			msg: askMsg{prompt: shellPrompt, reply: make(chan localtools.Answer, 1)}, want: true},
		{name: "shell command taller than the window", width: 90, height: 30,
			msg: askMsg{prompt: shellPrompt, reply: make(chan localtools.Answer, 1)}, want: false},
		{name: "shell command in a window too narrow to wrap it", width: 6, height: 200,
			msg: askMsg{prompt: shellPrompt, reply: make(chan localtools.Answer, 1)}, want: false},
		{name: "edit with wide characters", width: 90, height: 40,
			msg: askMsg{prompt: wideEditPrompt, reply: make(chan localtools.Answer, 1)}, want: true},
		{name: "server action after a long reply", width: 90, height: 30, stream: longReply,
			msg: approvalsMsg{actions: []chat.ChatAction{{ActionID: "a1", DisplayName: "Close finding"}}}, want: true},
		{name: "server action taller than the window", width: 90, height: 30,
			msg: approvalsMsg{actions: []chat.ChatAction{tallAction}}, want: false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var m tea.Model = newModel(context.Background(), trusted(permissions.ModeDefault)(t), &backgroundWork{})
			m, _ = m.Update(tea.WindowSizeMsg{Width: tt.width, Height: tt.height})
			withTurn := m.(model)
			withTurn.state.Turn = &transcript.Turn{RequestID: "r1", Stream: tt.stream}
			m, _ = withTurn.Update(tt.msg)

			require.Equal(t, tt.want, m.(model).approvalFits())
		})
	}
}

func TestServerApprovalKeys(t *testing.T) {
	closeFinding := chat.ChatAction{ActionID: "a1", DisplayName: "Close finding"}
	tests := []struct {
		name   string
		action chat.ChatAction
		height int
		before time.Duration
		step   time.Duration
		keys   []tea.KeyPressMsg
		pause  time.Duration
		after  []tea.KeyPressMsg
		panel  bool
		hint   string
	}{
		{name: "typed ok does not move the selection", action: closeFinding, height: 30, step: 120 * time.Millisecond,
			keys: append(typed("ok"), tea.KeyPressMsg{Code: tea.KeyEnter}), pause: 1600 * time.Millisecond,
			after: []tea.KeyPressMsg{{Code: tea.KeyEnter}}, panel: false, hint: decideLaterHint},
		{name: "just do it typed after a pause does not approve", action: closeFinding, height: 30, before: 2 * time.Second, step: 120 * time.Millisecond,
			keys: typed("just do it"), pause: 2 * time.Second, after: []tea.KeyPressMsg{{Code: tea.KeyEnter}}, panel: false, hint: decideLaterHint},
		{name: "keep going typed after a pause does not deny", action: closeFinding, height: 30, before: 2 * time.Second, step: 120 * time.Millisecond,
			keys: typed("keep going"), pause: 2 * time.Second, after: []tea.KeyPressMsg{{Code: tea.KeyEnter}}, panel: false, hint: decideLaterHint},
		{name: "a number answers a panel that fits", action: closeFinding, height: 30, step: time.Second,
			keys: []tea.KeyPressMsg{{Code: '1', Text: "1"}}, panel: false},
		{name: "enter decides later, because decide later is selected", action: closeFinding, height: 30, step: time.Second,
			keys: []tea.KeyPressMsg{{Code: tea.KeyEnter}}, panel: false, hint: decideLaterHint},
		{name: "keys typed without a pause never answer", action: closeFinding, height: 30, step: 150 * time.Millisecond,
			keys: []tea.KeyPressMsg{{Code: 'o', Text: "o"}, {Code: 'k', Text: "k"}, {Code: '1', Text: "1"}, {Code: tea.KeyEnter}, {Code: '1', Text: "1"}}, panel: true},
		{name: "after ignored typing a short pause does not answer", action: closeFinding, height: 30, step: 500 * time.Millisecond,
			keys: []tea.KeyPressMsg{{Code: 'x', Text: "x"}, {Code: '1', Text: "1"}, {Code: tea.KeyEnter}}, panel: true},
		{name: "after ignored typing a long pause answers", action: closeFinding, height: 30, step: 1600 * time.Millisecond,
			keys: []tea.KeyPressMsg{{Code: 'x', Text: "x"}, {Code: '1', Text: "1"}}, panel: false},
		{name: "enter right after an arrow is ignored", action: closeFinding, height: 30, before: time.Second, step: 300 * time.Millisecond,
			keys: []tea.KeyPressMsg{{Code: tea.KeyUp}, {Code: tea.KeyEnter}}, panel: true},
		{name: "up stops at approve", action: closeFinding, height: 30, step: time.Second,
			keys: []tea.KeyPressMsg{{Code: tea.KeyUp}, {Code: tea.KeyUp}, {Code: tea.KeyUp}, {Code: tea.KeyEnter}}, panel: false},
		{name: "a panel taller than the window ignores a number", action: tallAction, height: 30, step: time.Second,
			keys: []tea.KeyPressMsg{{Code: '1', Text: "1"}}, panel: true},
		{name: "a number answers a panel taller than the window after scrolling to its end", action: tallAction, height: 30, step: time.Second,
			keys: []tea.KeyPressMsg{{Code: tea.KeyPgDown}, {Code: tea.KeyPgDown}, {Code: '1', Text: "1"}}, panel: false},
		{name: "a panel taller than the window closes on esc", action: tallAction, height: 30, step: time.Second,
			keys: []tea.KeyPressMsg{{Code: tea.KeyEscape}}, panel: false, hint: decideLaterHint},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var ticks time.Duration
			opts := chatOnly(t)
			opts.Now = func() time.Time {
				ticks += tt.step
				return viewNow.Add(ticks)
			}
			var m tea.Model = newModel(context.Background(), opts, &backgroundWork{})
			m, _ = m.Update(tea.WindowSizeMsg{Width: 90, Height: tt.height})
			m, _ = m.Update(approvalsMsg{actions: []chat.ChatAction{tt.action}})

			ticks += tt.before
			for _, k := range tt.keys {
				m, _ = m.Update(k)
			}
			ticks += tt.pause
			for _, k := range tt.after {
				m, _ = m.Update(k)
			}

			require.Equal(t, tt.panel, m.(model).serverPanel != nil)
			require.Equal(t, tt.hint, m.(model).hint)
		})
	}
}

func TestServerApprovalOffersWhatTheRequestShows(t *testing.T) {
	whole := map[string]any{"subject": "create_ticket {}"}
	cut := map[string]any{"subject": "create_ticket {}", "more": "The request is too long to show, so it offers only Deny.", "partial": true}
	tests := []struct {
		name        string
		params      map[string]any
		key         tea.KeyPressMsg
		wantOptions []string
		wantAnswers []string
		wantHint    string
	}{
		{name: "1 approves a whole request", params: whole, key: tea.KeyPressMsg{Code: '1', Text: "1"},
			wantOptions: []string{"Approve", "Deny", "Decide later"}, wantAnswers: []string{"approve a1"}},
		{name: "2 denies a whole request", params: whole, key: tea.KeyPressMsg{Code: '2', Text: "2"},
			wantOptions: []string{"Approve", "Deny", "Decide later"}, wantAnswers: []string{"deny a1"}},
		{name: "1 denies a cut request", params: cut, key: tea.KeyPressMsg{Code: '1', Text: "1"},
			wantOptions: []string{"Deny", "Decide later"}, wantAnswers: []string{"deny a1"}},
		{name: "enter leaves a cut request for later", params: cut, key: tea.KeyPressMsg{Code: tea.KeyEnter},
			wantOptions: []string{"Deny", "Decide later"}, wantHint: decideLaterHint},
		{name: "esc leaves a cut request for later", params: cut, key: tea.KeyPressMsg{Code: tea.KeyEscape},
			wantOptions: []string{"Deny", "Decide later"}, wantHint: decideLaterHint},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			session := quietSession("c1")
			opts := chatOnly(t)
			opts.Session = agentSession(session)
			m, c := newTestModel(t, opts)
			m, _ = send(m, "open a ticket")
			action := chat.PendingActionFrame{RequestID: m.(model).state.Turn.RequestID, Status: chat.StatusInProgress, ActionID: "a1", DisplayName: "create_ticket()", Params: tt.params}
			m, _ = m.Update(sessionEventMsg{session: opts.Session, event: chat.FrameEvent{Frame: action}})
			options := m.(model).serverPanel.options
			c.now = c.now.Add(time.Minute)

			m, cmd := m.Update(tt.key)
			drain(cmd)

			require.Equal(t, tt.wantOptions, options)
			require.Nil(t, m.(model).serverPanel)
			require.Equal(t, tt.wantAnswers, session.answers)
			require.Equal(t, tt.wantHint, m.(model).hint)
		})
	}
}

func TestAgentTurnOutlastsAQuietToolAndADeferredApproval(t *testing.T) {
	start := chat.ToolStartFrame{RequestID: "r1", Status: chat.StatusInProgress, TaskID: "t1", ToolName: "shell", DisplayName: "shell"}
	end := chat.ToolResultFrame{RequestID: "r1", Status: chat.StatusInProgress, TaskID: "t1", ToolName: "shell", DisplayName: "shell", Success: true}
	action := chat.PendingActionFrame{RequestID: "r1", Status: chat.StatusInProgress, ActionID: "a1", DisplayName: "create_ticket()"}
	settled := chat.ActionResultFrame{Status: chat.StatusInProgress, ActionID: "a1", ActionStatus: chat.ActionCancelled}
	enter := tea.KeyPressMsg{Code: tea.KeyEnter}
	tests := []struct {
		name        string
		frames      []chat.Frame
		keys        []tea.KeyPressMsg
		after       []chat.Frame
		wantRunning bool
		wantPanel   bool
		wantHint    string
	}{
		{name: "a tool runs without output", frames: []chat.Frame{start}, wantRunning: true, wantHint: "No actions wait for your approval."},
		{name: "the model is quiet after its tool", frames: []chat.Frame{start, end}, wantHint: "No actions wait for your approval."},
		{name: "an approval left for later opens again", frames: []chat.Frame{action}, keys: []tea.KeyPressMsg{enter}, wantRunning: true, wantPanel: true},
		{name: "an approval left for later was settled", frames: []chat.Frame{action}, keys: []tea.KeyPressMsg{enter}, after: []chat.Frame{settled},
			wantHint: "No actions wait for your approval."},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			opts := chatOnly(t)
			opts.Session = agentSession(quietSession("c1"))
			m, c := newTestModel(t, opts)
			m, _ = send(m, "open a ticket")
			m.(model).state.Turn.RequestID = "r1"
			receive := func(frames []chat.Frame) {
				for _, frame := range frames {
					m, _ = m.Update(sessionEventMsg{session: opts.Session, event: chat.FrameEvent{Frame: frame}})
				}
			}
			receive(tt.frames)
			c.now = c.now.Add(time.Minute)
			for _, key := range tt.keys {
				m, _ = m.Update(key)
			}
			receive(tt.after)

			c.now = c.now.Add(chat.StallLimit)
			m, _ = m.Update(tickMsg{})
			running := m.(model).state.Turn != nil
			m, _ = send(m, "/approvals")

			require.Equal(t, tt.wantRunning, running)
			require.Equal(t, tt.wantPanel, m.(model).serverPanel != nil)
			require.Equal(t, tt.wantHint, m.(model).hint)
		})
	}
}

func TestViewIsNeverWiderThanTheWindow(t *testing.T) {
	tests := []struct {
		name   string
		open   int
		width  int
		height int
		msg    tea.Msg
	}{
		{name: "shell command in 30 columns", open: 30, width: 30, height: 60, msg: askMsg{prompt: shellPrompt, reply: make(chan localtools.Answer, 1)}},
		{name: "shell command in 30 columns and 20 lines", open: 30, width: 30, height: 20, msg: askMsg{prompt: shellPrompt, reply: make(chan localtools.Answer, 1)}},
		{name: "edit with wide characters", open: 90, width: 90, height: 40, msg: askMsg{prompt: wideEditPrompt, reply: make(chan localtools.Answer, 1)}},
		{name: "edit in 24 columns", open: 24, width: 24, height: 60, msg: askMsg{prompt: editPrompt, reply: make(chan localtools.Answer, 1)}},
		{name: "edit drawn at 120 columns and then in 24 columns", open: 120, width: 24, height: 60,
			msg: askMsg{prompt: editPrompt, reply: make(chan localtools.Answer, 1)}},
		{name: "server action in 30 columns", open: 30, width: 30, height: 60, msg: approvalsMsg{actions: []chat.ChatAction{
			{ActionID: "a1", DisplayName: "Create Jira ticket", Description: "Open SEC ticket " + strings.Repeat("x", 80)},
		}}},
		{name: "edit with emoji that a grapheme terminal draws wider", open: 90, width: 90, height: 40,
			msg: askMsg{prompt: emojiEditPrompt, reply: make(chan localtools.Answer, 1)}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var m tea.Model = newModel(context.Background(), trusted(permissions.ModeDefault)(t), &backgroundWork{})
			m, _ = m.Update(tea.WindowSizeMsg{Width: tt.open, Height: tt.height})
			m, _ = m.Update(tt.msg)
			m.View()
			m, _ = m.Update(tea.WindowSizeMsg{Width: tt.width, Height: tt.height})

			for _, line := range strings.Split(m.View().Content, "\n") {
				require.LessOrEqual(t, ansi.StringWidthWc(line), tt.width, line)
				require.LessOrEqual(t, ansi.StringWidth(line), tt.width, line)
			}
		})
	}
}

func TestTrustPanelKeys(t *testing.T) {
	tests := []struct {
		name      string
		before    time.Duration
		step      time.Duration
		keys      []tea.KeyPressMsg
		pause     time.Duration
		after     []tea.KeyPressMsg
		wantLocal bool
	}{
		{name: "1 trusts the folder", step: time.Second, keys: typed("1"), wantLocal: true},
		{name: "just look typed after a pause does not trust", before: 2 * time.Second, step: 120 * time.Millisecond,
			keys: typed("just look"), pause: 2 * time.Second, after: []tea.KeyPressMsg{{Code: tea.KeyEnter}}},
		{name: "keep going typed after a pause does not trust", before: 2 * time.Second, step: 120 * time.Millisecond,
			keys: typed("keep going"), pause: 2 * time.Second, after: []tea.KeyPressMsg{{Code: tea.KeyEnter}}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var ticks time.Duration
			opts := untrusted(t)
			opts.Now = func() time.Time {
				ticks += tt.step
				return viewNow.Add(ticks)
			}
			var m tea.Model = newModel(context.Background(), opts, &backgroundWork{})
			m, _ = m.Update(tea.WindowSizeMsg{Width: 90, Height: 30})

			ticks += tt.before
			for _, k := range tt.keys {
				m, _ = m.Update(k)
			}
			ticks += tt.pause
			for _, k := range tt.after {
				m, _ = m.Update(k)
			}

			require.Nil(t, m.(model).trust)
			require.Equal(t, tt.wantLocal, m.(model).localOn)
		})
	}
}

func BenchmarkNewFilePreviewFrame(b *testing.B) {
	for _, n := range []int{2000, 50000, 500000} {
		b.Run(fmt.Sprintf("%d lines", n), func(b *testing.B) {
			body := strings.Repeat("\tvalue := compute(input, options) // a line of a new file\n", n)
			prompt := localtools.Prompt{
				Preview:  localtools.Preview{Kind: localtools.PreviewWrite, Title: "Create file", Subject: "big.go", Body: body},
				Decision: permissions.Decision{Behavior: permissions.Ask},
			}
			var m tea.Model = newModel(context.Background(), chatOnly(nil), &backgroundWork{})
			m, _ = m.Update(tea.WindowSizeMsg{Width: 120, Height: 40})
			m, _ = m.Update(askMsg{prompt: prompt, reply: make(chan localtools.Answer, 1)})
			m.View()

			for b.Loop() {
				m, _ = m.Update(tea.KeyPressMsg{Code: tea.KeyPgDown})
				m.View()
			}
		})
	}
}
