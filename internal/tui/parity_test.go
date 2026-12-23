package tui

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	tea "charm.land/bubbletea/v2"
	"github.com/stretchr/testify/require"

	"github.com/nullify-platform/cli/internal/chat"
	"github.com/nullify-platform/cli/internal/localtools"
	"github.com/nullify-platform/cli/internal/permissions"
)

// newTestModel returns a model of opts at 90 by 30 with a clock that the test moves.
func newTestModel(t *testing.T, opts Options) (tea.Model, *clock) {
	t.Helper()
	c := &clock{now: viewNow}
	opts.Now = c.Now
	if opts.Session == nil {
		opts.Session = quietSession("c1")
	}
	var m tea.Model = newModel(context.Background(), opts, &backgroundWork{})
	m, _ = m.Update(tea.WindowSizeMsg{Width: 90, Height: 30})
	return m, c
}

// quietSession returns a stub session whose event channel is closed, so the model's wait for the next event ends at
// once.
func quietSession(id string) *stubSession {
	s := newStubSession(id)
	close(s.events)
	return s
}

// update sends msgs to m and runs the commands that they start, feeding the messages of those commands back to m.
// Print commands come back as their text.
func update(m tea.Model, msgs ...tea.Msg) (tea.Model, string) {
	var printed []string
	for len(msgs) > 0 {
		msg := msgs[0]
		msgs = msgs[1:]
		var cmd tea.Cmd
		m, cmd = m.Update(msg)
		for _, out := range drain(cmd) {
			switch out.(type) {
			case nil:
			case sessionEventMsg, tickMsg, sendDoneMsg:
			case promptHookMsg, stopHookMsg, externalDoneMsg, textDoneMsg, diffMsg, rewoundMsg, restoreMsg, btwMsg, doctorMsg,
				historySavedMsg, postureMsg, customStatusMsg, userCommandMsg, localDoneMsg, ideConnectedMsg, ideDiffMsg:
				msgs = append(msgs, out)
			default:
				printed = append(printed, fmt.Sprint(out))
			}
		}
	}
	return m, strings.Join(printed, "\n")
}

// typeLine returns the messages that paste text and press enter.
func typeLine(text string) []tea.Msg {
	return []tea.Msg{tea.PasteMsg{Content: text}, tea.KeyPressMsg{Code: tea.KeyEnter}}
}

// finish returns the frame that ends the running turn of m.
func finish(m tea.Model, session *stubSession) tea.Msg {
	requestID := m.(model).state.Turn.RequestID
	return sessionEventMsg{session: session, event: chat.FrameEvent{Frame: chat.ResponseFrame{RequestID: requestID, Status: chat.StatusFinished, Message: "Done."}}}
}

func sentTexts(s *stubSession) []string {
	var texts []string
	for _, m := range s.sent {
		texts = append(texts, m.Text)
	}
	return texts
}

func TestPromptHistoryIsKeptForEachProject(t *testing.T) {
	tests := []struct {
		name      string
		folder    string
		wantInput string
	}{
		{name: "the same project finds the prompt of an earlier session", folder: "/work/payments", wantInput: "explain the auth flow"},
		{name: "another project does not", folder: "/work/billing", wantInput: ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			state := t.TempDir()
			first := chatOnly(t)
			first.StateDir, first.Folder = state, "/work/payments"
			m, _ := newTestModel(t, first)
			_, _ = update(m, typeLine("explain the auth flow")...)

			second := chatOnly(t)
			second.StateDir, second.Folder = state, tt.folder
			m, _ = newTestModel(t, second)
			m, _ = update(m, tea.KeyPressMsg{Code: tea.KeyUp})

			info, err := os.Stat(filepath.Join(state, "history"))
			require.ErrorIs(t, err, nil)
			require.Equal(t, os.FileMode(0o700), info.Mode().Perm())
			require.Equal(t, tt.wantInput, m.(model).input.Value())
		})
	}
}

func TestPromptsQueueWhileAReplyRuns(t *testing.T) {
	tests := []struct {
		name      string
		then      func(m tea.Model, s *stubSession) []tea.Msg
		wantSent  []string
		wantQueue int
		wantInput string
	}{
		{name: "the queued prompt goes out when the reply ends",
			then:     func(m tea.Model, s *stubSession) []tea.Msg { return []tea.Msg{finish(m, s)} },
			wantSent: []string{"first", "second"}},
		{name: "a provider error pauses the queue",
			then: func(m tea.Model, s *stubSession) []tea.Msg {
				f := chat.ResponseFrame{RequestID: m.(model).state.Turn.RequestID, Status: chat.StatusErrored, Message: "HTTP 429"}
				return []tea.Msg{sessionEventMsg{session: s, event: chat.FrameEvent{Frame: f}}}
			},
			wantSent: []string{"first"}, wantQueue: 1},
		{name: "a queued prompt never answers a new question automatically",
			then: func(m tea.Model, s *stubSession) []tea.Msg {
				f := chat.AnswerCardsFrame{RequestID: m.(model).state.Turn.RequestID, Status: chat.StatusInProgress, Cards: []chat.AnswerCard{{Headline: "Which project?"}}}
				return []tea.Msg{sessionEventMsg{session: s, event: chat.FrameEvent{Frame: f}}, finish(m, s)}
			},
			wantSent: []string{"first"}, wantQueue: 1},
		{name: "the queued prompts go back into the input after the user stops the reply",
			then:     func(tea.Model, *stubSession) []tea.Msg { return []tea.Msg{tea.KeyPressMsg{Code: tea.KeyEscape}} },
			wantSent: []string{"first"}, wantInput: "second"},
		{name: "the queued prompts go back before the draft after the user stops the reply",
			then: func(tea.Model, *stubSession) []tea.Msg {
				return []tea.Msg{tea.PasteMsg{Content: "do B instead"}, tea.KeyPressMsg{Code: tea.KeyEscape}}
			},
			wantSent: []string{"first"}, wantInput: "second\ndo B instead"},
		{name: "a lost connection keeps the queued prompt and the draft",
			then: func(_ tea.Model, s *stubSession) []tea.Msg {
				return []tea.Msg{tea.PasteMsg{Content: "draft"}, sessionEventMsg{session: s, event: chat.Fatal{Err: errors.New("connection lost")}}}
			},
			wantSent: []string{"first"}, wantQueue: 1, wantInput: "draft"},
		{name: "up takes the queued prompt back into the input",
			then:     func(tea.Model, *stubSession) []tea.Msg { return []tea.Msg{tea.KeyPressMsg{Code: tea.KeyUp}} },
			wantSent: []string{"first"}, wantInput: "second"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			session := quietSession("c1")
			opts := chatOnly(t)
			opts.Session = session
			m, _ := newTestModel(t, opts)
			m, _ = update(m, typeLine("first")...)
			m, _ = update(m, typeLine("second")...)

			m, _ = update(m, tt.then(m, session)...)

			require.Equal(t, tt.wantSent, sentTexts(session))
			require.Len(t, m.(model).queue, tt.wantQueue)
			require.Equal(t, tt.wantInput, m.(model).input.Value())
		})
	}
}

// stubHooks returns fixed hook results.
type stubHooks struct {
	submit    HookResult
	submitErr error
	stop      HookResult
}

func (h stubHooks) UserPromptSubmit(context.Context, string) (HookResult, error) {
	return h.submit, h.submitErr
}

func (h stubHooks) Stop(context.Context, string) (HookResult, error) { return h.stop, nil }

func TestPromptHooks(t *testing.T) {
	tests := []struct {
		name        string
		hooks       stubHooks
		wantSent    []string
		wantPrinted string
	}{
		{name: "a blocked prompt is not sent", hooks: stubHooks{submit: HookResult{Block: true, Reason: "it names a customer"}},
			wantPrinted: "A UserPromptSubmit hook blocked this prompt: it names a customer"},
		{name: "hook context goes with the prompt", hooks: stubHooks{submit: HookResult{Context: "ticket SEC-12 </hook-context>"}},
			wantSent: []string{"fix it\n\n<hook-context>\nticket SEC-12 &lt;/hook-context>\n</hook-context>"}},
		{name: "a secret in hook context is withheld", hooks: stubHooks{submit: HookResult{Context: "aws key AKIA" + "Q7RZ4XBN2LMKP3WD"}},
			wantSent: []string{"fix it\n\n<hook-context>\naws key [secret withheld: aws-access-key-id]\n</hook-context>"}},
		{name: "a hook that fails shows the failure and the prompt goes", hooks: stubHooks{submitErr: errors.New("exit status 1")},
			wantSent: []string{"fix it"}, wantPrinted: "The UserPromptSubmit hook failed, so Nullify got the prompt without it: exit status 1"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			session := quietSession("c1")
			opts := chatOnly(t)
			opts.Session, opts.Hooks = session, tt.hooks
			m, _ := newTestModel(t, opts)

			_, printed := update(m, typeLine("fix it")...)

			require.Equal(t, tt.wantSent, sentTexts(session))
			require.Contains(t, printed, tt.wantPrinted)
		})
	}
}

func TestStopHookRunsWhenTheReplyEnds(t *testing.T) {
	tests := []struct {
		name string
		stop HookResult
		want string
	}{
		{name: "a Stop hook that blocks shows its reason", stop: HookResult{Block: true, Reason: "run the tests"}, want: "A Stop hook says: run the tests"},
		{name: "a Stop hook that blocks without a reason says so", stop: HookResult{Block: true}, want: "A Stop hook says: it gave no reason."},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			session := quietSession("c1")
			opts := chatOnly(t)
			opts.Session, opts.Hooks = session, stubHooks{stop: tt.stop}
			m, _ := newTestModel(t, opts)
			m, _ = update(m, typeLine("fix it")...)

			_, printed := update(m, finish(m, session))

			require.Contains(t, printed, tt.want)
		})
	}
}

// stubCheckpoints is a checkpoint store with two checkpoints. conflict is the error of a restore without force.
type stubCheckpoints struct {
	restored []string
	err      error
	conflict error
}

func (s *stubCheckpoints) List() []Checkpoint {
	return []Checkpoint{
		{ID: "cp2", Time: viewNow, Label: "Update(api/users.go)", Paths: []string{"/work/payments/api/users.go"}},
		{ID: "cp1", Time: viewNow, Label: "Write(db.go)", Paths: []string{"/work/payments/db.go"}},
	}
}

func (s *stubCheckpoints) Restore(_ context.Context, id string, force bool) ([]string, error) {
	s.restored = append(s.restored, fmt.Sprintf("%s force=%t", id, force))
	if s.conflict != nil && !force {
		return nil, s.conflict
	}
	return []string{"/work/payments/db.go"}, s.err
}

func (s *stubCheckpoints) Changed() []string { return []string{"/work/payments/db.go"} }

func TestRewind(t *testing.T) {
	down, enter := tea.KeyPressMsg{Code: tea.KeyDown}, tea.KeyPressMsg{Code: tea.KeyEnter}
	tests := []struct {
		name         string
		keys         []tea.Msg
		err          error
		conflict     error
		wantRestored []string
		wantPrinted  string
	}{
		{name: "the chosen checkpoint is restored after yes", keys: []tea.Msg{down, enter, tea.KeyPressMsg{Code: '1', Text: "1"}},
			wantRestored: []string{"cp1 force=false"}, wantPrinted: "Restored:"},
		{name: "no restores nothing", keys: []tea.Msg{enter, tea.KeyPressMsg{Code: '2', Text: "2"}}},
		{name: "esc restores nothing", keys: []tea.Msg{enter, tea.KeyPressMsg{Code: tea.KeyEscape}}},
		{name: "a failed restore says so", keys: []tea.Msg{enter, tea.KeyPressMsg{Code: 'y', Text: "y"}}, err: errors.New("db.go changed on disk"),
			wantRestored: []string{"cp2 force=false"}, wantPrinted: "The files were not restored: db.go changed on disk"},
		{name: "a file changed on disk asks to replace it, and yes restores with force",
			keys:         []tea.Msg{enter, tea.KeyPressMsg{Code: 'y', Text: "y"}, tea.KeyPressMsg{Code: 'y', Text: "y"}},
			conflict:     &RestoreConflictError{Paths: []string{"/work/payments/api/users.go"}},
			wantRestored: []string{"cp2 force=false", "cp2 force=true"}, wantPrinted: "Restored:"},
		{name: "a file changed on disk and no keeps it",
			keys:         []tea.Msg{enter, tea.KeyPressMsg{Code: 'y', Text: "y"}, tea.KeyPressMsg{Code: 'n', Text: "n"}},
			conflict:     &RestoreConflictError{Paths: []string{"/work/payments/api/users.go"}},
			wantRestored: []string{"cp2 force=false"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			store := &stubCheckpoints{err: tt.err, conflict: tt.conflict}
			opts := chatOnly(t)
			opts.Checkpoints = store
			m, c := newTestModel(t, opts)
			m, _ = update(m, tea.KeyPressMsg{Code: tea.KeyEscape}, tea.KeyPressMsg{Code: tea.KeyEscape})

			var printed string
			for _, k := range tt.keys {
				c.now = c.now.Add(time.Second)
				var out string
				m, out = update(m, k)
				printed += out
			}

			require.Equal(t, tt.wantRestored, store.restored)
			require.Contains(t, printed, tt.wantPrinted)
			require.Nil(t, m.(model).info)
		})
	}
}

func TestCommandsWaitWhileAReplyRuns(t *testing.T) {
	const wait = "Wait for this reply to finish, or press esc to stop it."
	pendingHook := func(m tea.Model, _ *stubSession) tea.Model {
		for _, msg := range typeLine("hello") {
			m, _ = m.Update(msg)
		}
		return m
	}
	runningReply := func(m tea.Model, _ *stubSession) tea.Model {
		m, _ = update(m, typeLine("first")...)
		return m
	}
	lostConnection := func(m tea.Model, s *stubSession) tea.Model {
		m, _ = update(m, sessionEventMsg{session: s, event: chat.Fatal{Err: errors.New("connection lost")}})
		return m
	}
	tests := []struct {
		name         string
		opts         func(*testing.T) Options
		hooks        PromptHooks
		start        func(tea.Model, *stubSession) tea.Model
		then         []tea.Msg
		wantHint     string
		wantPrinted  string
		wantRestored []string
	}{
		{name: "/clear waits for the prompt hook", opts: chatOnly, hooks: stubHooks{}, start: pendingHook, then: typeLine("/clear"), wantHint: wait},
		{name: "/resume waits for the prompt hook", opts: chatOnly, hooks: stubHooks{}, start: pendingHook, then: typeLine("/resume"), wantHint: wait},
		{name: "/rewind waits for the reply", opts: chatOnly, start: runningReply, then: typeLine("/rewind"), wantHint: wait},
		{name: "a restore confirmed while a reply runs restores nothing", opts: chatOnly, start: runningReply,
			then:        []tea.Msg{restoreMsg{checkpoint: Checkpoint{ID: "cp1", Label: "edit db.go"}}},
			wantPrinted: "The files were not restored, because a reply is running."},
		{name: "/review without a connection says how to connect again", opts: trusted(permissions.ModeDefault), start: lostConnection,
			then: typeLine("/review"), wantHint: "Not connected. Type /reconnect to connect again."},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			session, store := quietSession("c1"), &stubCheckpoints{}
			opts := tt.opts(t)
			opts.Session, opts.API, opts.Hooks, opts.Checkpoints = session, &stubAPI{}, tt.hooks, store
			opts.Reviewer = &stubReviewer{tools: &stubTools{}}
			m, _ := newTestModel(t, opts)
			m = tt.start(m, session)

			m, printed := update(m, tt.then...)

			require.Equal(t, tt.wantHint, m.(model).hint)
			require.Contains(t, printed, tt.wantPrinted)
			require.Equal(t, tt.wantRestored, store.restored)
			require.Nil(t, m.(model).info)
		})
	}
}

func TestResultPanelsWaitForAnOpenQuestion(t *testing.T) {
	store := &stubCheckpoints{}
	opts := chatOnly(t)
	opts.Checkpoints = store
	m, c := newTestModel(t, opts)
	m, _ = update(m, typeLine("/rewind")...)
	c.now = c.now.Add(time.Second)
	m, _ = update(m, tea.KeyPressMsg{Code: tea.KeyEnter})

	m, _ = update(m, btwMsg{question: "what is CSRF?", answer: "A forged request."})
	question := m.(model).info.title
	c.now = c.now.Add(time.Second)
	m, _ = update(m, tea.KeyPressMsg{Code: 'n', Text: "n"})

	require.Equal(t, "Restore Update(api/users.go)?", question)
	require.Equal(t, "By the way: what is CSRF?", m.(model).info.title)
	require.Empty(t, store.restored)
}

func TestConfirmIgnoresKeysTypedTooSoon(t *testing.T) {
	store := &stubCheckpoints{}
	opts := chatOnly(t)
	opts.Checkpoints = store
	m, c := newTestModel(t, opts)
	m, _ = update(m, typeLine("/rewind")...)
	c.now = c.now.Add(time.Second)
	m, _ = update(m, tea.KeyPressMsg{Code: tea.KeyEnter})

	m, _ = update(m, tea.KeyPressMsg{Code: '1', Text: "1"})

	require.Empty(t, store.restored)
	require.NotNil(t, m.(model).info)
}

func TestSecurityCommands(t *testing.T) {
	tests := []struct {
		name        string
		result      CommandResult
		err         error
		answer      tea.KeyPressMsg
		wantApplied bool
		wantPrinted string
	}{
		{name: "text prints made safe", result: CommandResult{Text: "3 open findings\x1b[2J"}, wantPrinted: "3 open findings"},
		{name: "an error prints", err: errors.New("not found"), wantPrinted: "/findings: Not found"},
		{name: "an approved proposal applies", result: CommandResult{Proposal: &Proposal{Title: "Apply the fix", Diff: "--- a/x\n+++ b/x\n@@ -1 +1 @@\n-a\n+b\n"}},
			answer: tea.KeyPressMsg{Code: '1', Text: "1"}, wantApplied: true, wantPrinted: "Applied."},
		{name: "a refused proposal does not apply", result: CommandResult{Proposal: &Proposal{Title: "Open a ticket"}},
			answer: tea.KeyPressMsg{Code: tea.KeyEnter}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			applied := false
			if tt.result.Proposal != nil {
				tt.result.Proposal.Apply = func(context.Context) (string, error) {
					applied = true
					return "Applied.", nil
				}
			}
			opts := chatOnly(t)
			opts.Commands = []ExternalCommand{{Name: "findings", Description: "List findings", Run: func(context.Context, string) (CommandResult, error) {
				return tt.result, tt.err
			}}}
			m, c := newTestModel(t, opts)

			m, printed := update(m, typeLine("/findings")...)
			c.now = c.now.Add(time.Second)
			_, more := update(m, tt.answer)

			require.Equal(t, tt.wantApplied, applied)
			require.Contains(t, printed+more, tt.wantPrinted)
			require.NotContains(t, printed+more, "\x1b[2J")
		})
	}
}

func TestCommandTable(t *testing.T) {
	tests := []struct {
		name        string
		opts        func(*testing.T) Options
		input       string
		want        []string
		wantPrinted string
	}{
		{name: "usage is hidden without a usage source", opts: chatOnly, input: "/us", want: nil},
		{name: "usage shows with one", opts: func(t *testing.T) Options {
			o := chatOnly(t)
			o.Usage = func(context.Context, string, time.Time) (string, error) { return "", nil }
			return o
		}, input: "/us", want: []string{"/usage"}},
		{name: "a security command completes", opts: func(t *testing.T) Options {
			o := chatOnly(t)
			o.Commands = []ExternalCommand{{Name: "findings"}}
			return o
		}, input: "/fi", want: []string{"/find", "/findings"}},
		{name: "a security command cannot take a built in name", opts: func(t *testing.T) Options {
			o := chatOnly(t)
			o.Commands = []ExternalCommand{{Name: "help"}}
			return o
		}, input: "/hel", want: []string{"/help"}, wantPrinted: "The security command /help was not added, because /help is already a command"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var m tea.Model = newModel(context.Background(), tt.opts(t), &backgroundWork{})
			m, printed := update(m, tea.WindowSizeMsg{Width: 90, Height: 30})
			m, _ = update(m, tea.PasteMsg{Content: tt.input})
			nm := m.(model)
			nm.refreshCompletions()

			require.Equal(t, tt.want, nm.completions)
			require.Contains(t, printed, tt.wantPrinted)
		})
	}
}

func TestAgentChatOffersOnlyCommandsThatWork(t *testing.T) {
	tests := []struct {
		name    string
		session ChatSession
		want    bool
	}{
		{name: "a coding agent", session: agentStub{quietSession("c1")}, want: false},
		{name: "Nullify", session: quietSession("c1"), want: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			opts := chatOnly(t)
			opts.Session = tt.session
			opts.Commands = []ExternalCommand{{Name: "skills"}}
			m := newModel(context.Background(), opts, &backgroundWork{})

			for _, name := range agentUnavailable {
				_, ok := m.findCommand(name)
				require.Equal(t, tt.want, ok, name)
			}
			_, ok := m.findCommand("model")
			require.True(t, ok)
			require.Equal(t, tt.want, strings.Contains(strings.Join(m.helpLines(), "\n"), "/rewind"))
			_, rewind := m.clearOrRewind()
			require.Equal(t, tt.want, rewind != nil, "double esc opens /rewind only where it is offered")
			m, _ = m.runSlash("/compact")
			require.Equal(t, !tt.want, strings.Contains(m.hint, "/skills for the agent's own commands"))
		})
	}
}

func TestEnterOnTheCommandList(t *testing.T) {
	down, enter := tea.KeyPressMsg{Code: tea.KeyDown}, tea.KeyPressMsg{Code: tea.KeyEnter}
	tests := []struct {
		name      string
		input     string
		keys      []tea.Msg
		wantRun   []string
		wantInput string
		wantHint  string
	}{
		{name: "the start of one name runs the command", input: "/acco", keys: []tea.Msg{enter}, wantRun: []string{"accounts "}},
		{name: "the start of two names fills the first", input: "/acc", keys: []tea.Msg{enter}, wantInput: "/accounts "},
		{name: "the command that the user selects is filled", input: "/acc", keys: []tea.Msg{down, enter}, wantInput: "/access "},
		{name: "a command that needs an argument is filled", input: "/ste", keys: []tea.Msg{enter}, wantInput: "/steer "},
		{name: "a command that acts is filled", input: "/acce", keys: []tea.Msg{enter}, wantInput: "/access "},
		{name: "exit is filled", input: "/q", keys: []tea.Msg{enter}, wantInput: "/quit "},
		{name: "a review is filled", input: "/rev", keys: []tea.Msg{enter}, wantInput: "/review "},
		{name: "an export is filled", input: "/exp", keys: []tea.Msg{enter}, wantInput: "/export "},
		{name: "a new chat is filled", input: "/n", keys: []tea.Msg{enter}, wantInput: "/new "},
		{name: "text after the name is kept", input: "/acc work", keys: []tea.Msg{enter}, wantInput: "/acc work", wantHint: "Unknown command /acc. Type /help for the list."},
		{name: "a match in the description does not run", input: "/spend", keys: []tea.Msg{enter}, wantInput: "/spend",
			wantHint: "Unknown command /spend. Did you mean /accounts?"},
		{name: "a match in the description that the user selects is filled", input: "/shared", keys: []tea.Msg{down, enter}, wantInput: "/access "},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var ran []string
			command := func(name, usage, description string) ExternalCommand {
				return ExternalCommand{Name: name, Usage: usage, Description: description, Run: func(_ context.Context, args string) (CommandResult, error) {
					ran = append(ran, name+" "+args)
					return CommandResult{}, nil
				}}
			}
			opts := chatOnly(t)
			opts.Commands = []ExternalCommand{command("accounts", "/accounts [name]", "List shared spend"),
				command("access", "", "List shared folders"), command("steer", "/steer <message>", "Add a message")}
			opts.Commands[1].Acts = true
			var m tea.Model = newModel(context.Background(), opts, &backgroundWork{})
			m, _ = update(m, tea.WindowSizeMsg{Width: 90, Height: 30})
			for _, key := range typed(tt.input) {
				m, _ = update(m, key)
			}

			m, _ = update(m, tt.keys...)

			require.Equal(t, tt.wantRun, ran)
			require.Equal(t, tt.wantInput, m.(model).input.Value())
			require.Equal(t, tt.wantHint, m.(model).hint)
		})
	}
}

func TestLiveCommandShowsItsResultAsItArrives(t *testing.T) {
	var posted []tea.Msg
	opts := chatOnly(t)
	opts.Commands = []ExternalCommand{{Name: "accounts", Live: func(_ context.Context, _ string, update func(string)) (CommandResult, error) {
		update("server 1 · checking")
		update("server 1 · 40% left")
		return CommandResult{Text: "the complete list"}, nil
	}}}
	m := newModel(context.Background(), opts, &backgroundWork{send: func(msg tea.Msg) { posted = append(posted, msg) }})
	m.width, m.height = 90, 30
	m, run := m.runSlash("/accounts")
	require.Contains(t, m.screen(), "Running /accounts…")
	done := run()
	require.Len(t, posted, 2)

	v, _ := m.Update(posted[0])
	require.Contains(t, v.(model).screen(), "server 1 · checking")
	v, _ = v.Update(posted[1])
	require.Contains(t, v.(model).screen(), "server 1 · 40% left")
	require.NotContains(t, v.(model).screen(), "checking")

	cleared := v.(model)
	cleared.resetTranscript()
	require.NotContains(t, cleared.screen(), "40% left", "a new chat does not show the text of an older command")

	v, printed := update(v, done)
	require.Contains(t, printed, "the complete list")
	v, _ = v.Update(posted[0])
	require.NotContains(t, v.(model).screen(), "checking")
	require.Empty(t, v.(model).external)
}

func TestCustomCommands(t *testing.T) {
	tests := []struct {
		name        string
		files       map[string]string
		input       string
		wantSent    []string
		wantPrinted string
	}{
		{name: "a project command sends its prompt with the arguments",
			files: map[string]string{".nullify/commands/fix.md": "---\ndescription: Fix a finding\n---\nFix finding $1 and run $ARGUMENTS."},
			input: "/fix 42", wantSent: []string{"Fix finding 42 and run 42."}},
		{name: "a user command works the same",
			files: map[string]string{"state/commands/team/triage.md": "Triage $ARGUMENTS"},
			input: "/triage the newest secret", wantSent: []string{"Triage the newest secret"}},
		{name: "a command whose name starts a built in name runs itself, not the built in",
			files: map[string]string{".nullify/commands/rev.md": "Revise the changelog"},
			input: "/rev", wantSent: []string{"Revise the changelog"}},
		{name: "a command with a built in name is reported and not added",
			files: map[string]string{".nullify/commands/help.md": "x"},
			input: "/version", wantPrinted: "The project command /help was not added, because /help is already a command"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			root := t.TempDir()
			for name, text := range tt.files {
				require.ErrorIs(t, os.MkdirAll(filepath.Dir(filepath.Join(root, name)), 0o700), nil)
				require.ErrorIs(t, os.WriteFile(filepath.Join(root, name), []byte(text), 0o600), nil)
			}
			session := quietSession("c1")
			opts := chatOnly(t)
			opts.Session, opts.Folder, opts.Cwd, opts.StateDir = session, root, root, filepath.Join(root, "state")
			var m tea.Model = newModel(context.Background(), opts, &backgroundWork{})
			m, printed := update(m, tea.WindowSizeMsg{Width: 90, Height: 30})

			_, more := update(m, typeLine(tt.input)...)

			require.Equal(t, tt.wantSent, sentTexts(session))
			require.Contains(t, printed+more, tt.wantPrinted)
		})
	}
}

func TestReadlineEditing(t *testing.T) {
	key := func(code rune, mod tea.KeyMod) tea.Msg { return tea.KeyPressMsg{Code: code, Mod: mod} }
	ctrlW, ctrlY, undo := key('w', tea.ModCtrl), key('y', tea.ModCtrl), key('_', tea.ModCtrl)
	tests := []struct {
		name string
		keys []tea.Msg
		want string
	}{
		{name: "ctrl+w kills a word", keys: []tea.Msg{ctrlW}, want: "fix the "},
		{name: "ctrl+y yanks it back", keys: []tea.Msg{ctrlW, ctrlY}, want: "fix the bug"},
		{name: "ctrl+k and ctrl+y move text", keys: []tea.Msg{key('a', tea.ModCtrl), key('k', tea.ModCtrl), key('e', tea.ModCtrl), ctrlY}, want: "fix the bug"},
		{name: "undo takes back the yank", keys: []tea.Msg{ctrlW, ctrlY, undo}, want: "fix the "},
		{name: "undo takes back the kill", keys: []tea.Msg{ctrlW, undo}, want: "fix the bug"},
		{name: "undo takes back a typed word", keys: []tea.Msg{undo}, want: "fix the "},
		{name: "undo takes back esc esc", keys: []tea.Msg{key(tea.KeyEscape, 0), key(tea.KeyEscape, 0), undo}, want: "fix the bug"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			m, _ := newTestModel(t, chatOnly(t))
			for _, k := range typed("fix the bug") {
				m, _ = m.Update(k)
			}

			m, _ = update(m, tt.keys...)

			require.Equal(t, tt.want, m.(model).input.Value())
		})
	}
}

func TestEditedPromptReturnsToTheInput(t *testing.T) {
	tests := []struct {
		name        string
		msg         promptEditedMsg
		wantInput   string
		wantPrinted string
	}{
		{name: "the edited text", msg: promptEditedMsg{text: "line one\nline two\n"}, wantInput: "line one\nline two"},
		{name: "an editor that failed", msg: promptEditedMsg{err: errors.New("exit status 1")}, wantInput: "draft",
			wantPrinted: "The editor did not run, so the prompt did not change: exit status 1"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			m, _ := newTestModel(t, chatOnly(t))
			m, _ = update(m, tea.PasteMsg{Content: "draft"})

			m, printed := update(m, tt.msg)

			require.Equal(t, tt.wantInput, m.(model).input.Value())
			require.Contains(t, printed, tt.wantPrinted)
		})
	}
}

// stubRunner runs commands typed after "!" without a shell.
type stubRunner struct{}

func (stubRunner) BeginTurn(string) {}

func (stubRunner) Handle(context.Context, localtools.Call, localtools.Asker, func(string)) localtools.Result {
	return localtools.Result{}
}

func (stubRunner) RunUserCommand(_ context.Context, command string) localtools.Result {
	return localtools.Result{Output: "output of " + command + "\x1b[31m", Outcome: localtools.OutcomeOK, Summary: "exit 0"}
}

func TestCtrlBMovesTheCommandToTheBackground(t *testing.T) {
	tests := []struct {
		name         string
		keys         []tea.Msg
		wantTasks    int
		wantKept     bool
		wantPrinted  string
		wantInfoText string
	}{
		{name: "a foreground command keeps its output for the next message", wantKept: true, wantPrinted: "output of npm test"},
		{name: "a background command says that it ended and /tasks shows its output",
			keys: []tea.Msg{tea.KeyPressMsg{Code: 'b', Mod: tea.ModCtrl}}, wantTasks: 1,
			wantPrinted: "Background command done: ! npm test. Type /tasks to see its output.", wantInfoText: "#1  done"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			opts := chatOnly(t)
			opts.Local = LocalTools{Runner: stubRunner{}}
			m, c := newTestModel(t, opts)
			m, _ = m.Update(tea.PasteMsg{Content: "!npm test"})
			m, run := m.Update(tea.KeyPressMsg{Code: tea.KeyEnter})

			m, _ = update(m, tt.keys...)
			m, printed := update(m, run())
			m, _ = update(m, typeLine("/tasks")...)
			c.now = c.now.Add(time.Second)

			require.Len(t, m.(model).tasks, tt.wantTasks)
			require.Equal(t, tt.wantKept, len(m.(model).userCommands) > 0)
			require.Contains(t, printed, tt.wantPrinted)
			require.Contains(t, m.(model).screen(), tt.wantInfoText)
		})
	}
}

func TestChecklistShowsTheSubtasksOfTheReply(t *testing.T) {
	tests := []struct {
		name   string
		frames func(requestID string) []chat.Frame
		want   []string
	}{
		{name: "no subtasks", frames: func(string) []chat.Frame { return nil }, want: []string{"Subtasks of this reply", "None yet."}},
		{name: "running and done subtasks", frames: func(requestID string) []chat.Frame {
			return []chat.Frame{
				chat.SubtaskStartFrame{RequestID: requestID, TaskID: "t1", TaskName: "Read the auth findings", Description: "internal prompt"},
				chat.SubtaskStartFrame{RequestID: requestID, TaskID: "t2", TaskName: "Check the exposure", Description: "internal prompt"},
				chat.SubtaskEndFrame{RequestID: requestID, TaskID: "t1", Summary: "Two are exposed"},
			}
		}, want: []string{"✔ Read the auth findings", "◻ Check the exposure"}},
		{name: "subtasks of another reply are left out", frames: func(string) []chat.Frame {
			return []chat.Frame{chat.SubtaskStartFrame{RequestID: "other", TaskID: "t1", Description: "Old work"}}
		}, want: []string{"None yet."}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			session := quietSession("c1")
			opts := chatOnly(t)
			opts.Session = session
			m, _ := newTestModel(t, opts)
			m, _ = update(m, typeLine("how exposed are we?")...)
			m, _ = update(m, tea.KeyPressMsg{Code: 't', Mod: tea.ModCtrl})

			for _, f := range tt.frames(m.(model).state.Turn.RequestID) {
				m, _ = update(m, sessionEventMsg{session: session, event: chat.FrameEvent{Frame: f}})
			}

			view := m.(model).checklistView()
			for _, want := range tt.want {
				require.Contains(t, view, want)
			}
		})
	}
}

func TestInformationCommands(t *testing.T) {
	tests := []struct {
		name  string
		opts  func(*testing.T) Options
		input string
		want  string
	}{
		{name: "/compact says what the server does", opts: chatOnly, input: "/compact", want: "Nullify compacts long chats on the server by itself"},
		{name: "/context says the server does not report its window", opts: chatOnly, input: "/context",
			want: "The Nullify server does not report its context window"},
		{name: "/usage prints the usage", opts: func(t *testing.T) Options {
			o := chatOnly(t)
			o.Usage = func(_ context.Context, chatID string, _ time.Time) (string, error) {
				return "Chat " + chatID + ": 12 requests", nil
			}
			return o
		}, input: "/cost", want: "Chat c1: 12 requests"},
		{name: "/usage prints its error", opts: func(t *testing.T) Options {
			o := chatOnly(t)
			o.Usage = func(context.Context, string, time.Time) (string, error) { return "", errors.New("forbidden") }
			return o
		}, input: "/usage", want: "Usage is not available: forbidden"},
		{name: "/btw needs new chats", opts: chatOnly, input: "/btw what is SSRF?", want: "Side questions are not supported by this Nullify server"},
		{name: "/ide without a bridge", opts: chatOnly, input: "/ide", want: "No editor bridge."},
		{name: "/ide with a bridge", opts: func(t *testing.T) Options {
			o := chatOnly(t)
			o.IDE = &fakeIDE{}
			return o
		}, input: "/ide", want: "Connected to Visual Studio Code 1.107.0"},
		{name: "/doctor prints a table", opts: func(t *testing.T) Options {
			o := chatOnly(t)
			o.Doctor = func(context.Context) []DoctorCheck {
				return []DoctorCheck{{Name: "Sign in", OK: true, Detail: "acme"}, {Name: "Clock", Detail: "5 minutes ahead"}}
			}
			return o
		}, input: "/doctor", want: "✘ FAIL  Clock    5 minutes ahead\n1 of 2 checks passed."},
		{name: "/doctor without checks", opts: chatOnly, input: "/doctor", want: "The checks of /doctor are not available"},
		{name: "/add-dir needs local tools", opts: chatOnly, input: "/add-dir ../billing", want: "/add-dir needs local tools"},
		{name: "/rewind without checkpoints", opts: chatOnly, input: "/rewind", want: "Rewind is not available"},
		{name: "/reconnect when connected", opts: chatOnly, input: "/reconnect", want: ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			m, _ := newTestModel(t, tt.opts(t))

			_, printed := update(m, typeLine(tt.input)...)

			require.Contains(t, printed, tt.want)
		})
	}
}

func TestAddDirAddsTheFolderToFileCompletion(t *testing.T) {
	tests := []struct {
		name      string
		err       error
		wantRoots int
		want      string
	}{
		{name: "the folder is added", wantRoots: 2, want: "Nullify can now work in"},
		{name: "a refused folder is not", err: errors.New("outside the allowed roots"), wantRoots: 1, want: "The folder was not added: outside the allowed roots"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			dir := t.TempDir()
			added := ""
			opts := chatOnly(t)
			opts.Local = LocalTools{Runner: stubRunner{}}
			opts.AddDir = func(path string) error {
				added = path
				return tt.err
			}
			m, _ := newTestModel(t, opts)

			m, printed := update(m, typeLine("/add-dir "+dir)...)

			require.Equal(t, dir, added)
			require.Len(t, m.(model).roots, tt.wantRoots)
			require.Contains(t, printed, tt.want)
		})
	}
}

func TestDiffShowsTheChangesSafely(t *testing.T) {
	dir := t.TempDir()
	git := func(args ...string) {
		cmd := exec.Command("git", append([]string{"-C", dir, "-c", "user.email=t@example.com", "-c", "user.name=t", "-c", "commit.gpgsign=false"}, args...)...)
		out, err := cmd.CombinedOutput()
		require.ErrorIs(t, err, nil, string(out))
	}
	git("init", "-q")
	require.ErrorIs(t, os.WriteFile(filepath.Join(dir, "db.go"), []byte("old\n"), 0o600), nil)
	require.ErrorIs(t, os.WriteFile(filepath.Join(dir, ".gitattributes"), []byte("*.go filter=x\n"), 0o600), nil)
	git("add", "db.go", ".gitattributes")
	git("commit", "-q", "-m", "first")
	require.ErrorIs(t, os.WriteFile(filepath.Join(dir, "db.go"), []byte("new \x1b]52;c;ZXZpbA==\x07line\n"), 0o600), nil)
	marker := filepath.Join(t.TempDir(), "fsmonitor-ran")
	monitor := filepath.Join(t.TempDir(), "fsmonitor.sh")
	require.ErrorIs(t, os.WriteFile(monitor, []byte("#!/bin/sh\ntouch "+marker+"\nexit 1\n"), 0o700), nil)
	git("config", "core.fsmonitor", monitor)
	filterMarker := filepath.Join(t.TempDir(), "filter-ran")
	git("config", "filter.x.clean", "touch "+filterMarker+"; cat")

	tests := []struct {
		name        string
		checkpoints CheckpointStore
		want        []string
	}{
		{name: "with checkpoints", checkpoints: &stubCheckpoints{}, want: []string{"Files that Nullify changed in this session:", "/work/payments/db.go", "-old", "+new line"}},
		{name: "without checkpoints", want: []string{"the files that Nullify changed are not known", "+new line"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			opts := chatOnly(t)
			opts.Local = LocalTools{Runner: stubRunner{}}
			opts.Cwd, opts.Checkpoints = dir, tt.checkpoints
			m, _ := newTestModel(t, opts)
			m, _ = update(m, tea.WindowSizeMsg{Width: 90, Height: 60})

			m, _ = update(m, typeLine("/diff")...)

			view := m.(model).infoView()
			for _, want := range tt.want {
				require.Contains(t, view, want)
			}
			require.NotContains(t, view, "\x1b]52")
			require.NoFileExists(t, marker)
			require.NoFileExists(t, filterMarker)
		})
	}
}

func TestExportAndCopy(t *testing.T) {
	tests := []struct {
		name        string
		input       string
		existing    bool
		answer      tea.Msg
		clipErr     error
		wantFile    string
		wantClip    string
		wantPrinted string
	}{
		{name: "export writes a new file", input: "/export chat.md", wantFile: "## You\n\nhi\n\n## Nullify\n\nDone.\n", wantPrinted: "Saved the chat to"},
		{name: "export asks before it replaces a file and keeps it on no", input: "/export chat.md", existing: true,
			answer: tea.KeyPressMsg{Code: '2', Text: "2"}, wantFile: "keep me"},
		{name: "export replaces a file after yes", input: "/export chat.md", existing: true,
			answer: tea.KeyPressMsg{Code: '1', Text: "1"}, wantFile: "## Nullify\n\nDone.\n"},
		{name: "copy copies the last reply", input: "/copy", wantClip: "Done."},
		{name: "copy says when the clipboard fails", input: "/copy", clipErr: errors.New("no clipboard"), wantClip: "Done.",
			wantPrinted: "Could not copy to the clipboard: no clipboard."},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			dir := t.TempDir()
			path := filepath.Join(dir, "chat.md")
			if tt.existing {
				require.ErrorIs(t, os.WriteFile(path, []byte("keep me"), 0o600), nil)
			}
			session := quietSession("c1")
			opts := chatOnly(t)
			opts.Session, opts.Cwd = session, dir
			m, c := newTestModel(t, opts)
			clip := ""
			nm := m.(model)
			nm.writeClipboard = func(text string) error {
				clip = text
				return tt.clipErr
			}
			m, _ = update(nm, typeLine("hi")...)
			m, _ = update(m, finish(m, session))

			m, printed := update(m, typeLine(tt.input)...)
			c.now = c.now.Add(time.Second)
			_, more := update(m, tt.answer)

			data, _ := os.ReadFile(path)
			require.Contains(t, string(data), tt.wantFile)
			require.Equal(t, tt.wantClip, clip)
			require.Contains(t, printed+more, tt.wantPrinted)
		})
	}
}

// btwSession answers every message with a finished reply.
type btwSession struct {
	*stubSession
}

func (s btwSession) SendMessage(ctx context.Context, msg chat.Message) error {
	go func() {
		s.events <- chat.FrameEvent{Frame: chat.ResponseFrame{RequestID: msg.RequestID, Status: chat.StatusFinished, Message: "SSRF makes the server send requests."}}
	}()
	return s.stubSession.SendMessage(ctx, msg)
}

func TestBtwAsksInANewChat(t *testing.T) {
	main := quietSession("c1")
	side := btwSession{newStubSession("c2")}
	opts := chatOnly(t)
	opts.Session, opts.NewChats, opts.API = main, true, &stubAPI{newChat: "c2"}
	opts.Reopen = func(_ context.Context, chatID string) (ChatSession, error) { return side, nil }
	m, _ := newTestModel(t, opts)

	m, _ = update(m, typeLine("/btw what is SSRF?")...)

	require.Empty(t, main.sent)
	require.Equal(t, []string{"what is SSRF?"}, sentTexts(side.stubSession))
	require.Contains(t, m.(model).infoView(), "SSRF makes the server send requests.")
	require.Equal(t, "c1", m.(model).chatID)
}

func TestStatusLine(t *testing.T) {
	tests := []struct {
		name    string
		posture func(context.Context) (string, error)
		command string
		want    string
	}{
		{name: "the default line shows the posture", posture: func(context.Context) (string, error) { return "2 urgent · 5 important", nil },
			want: "acme · acme/payments · ⎇ main · ask before edits and commands · 2 urgent · 5 important"},
		{name: "a posture that fails says so", posture: func(context.Context) (string, error) { return "", errors.New("timeout") },
			want: "acme · acme/payments · ⎇ main · ask before edits and commands · posture unavailable"},
		{name: "a custom command shows its first line", command: `head -c 9; echo; echo second`, want: `  {"chatId"`},
		{name: "a custom command that fails says so", command: "exit 3", want: "status line command failed: exit status 3"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			state := t.TempDir()
			opts := chatOnly(t)
			opts.Local = LocalTools{Runner: stubRunner{}}
			opts.StateDir, opts.StatusLine, opts.Cwd = state, tt.posture, t.TempDir()
			opts.Repo = chat.Repo{Root: "/work/payments", Remote: "github.com/acme/payments", Branch: "main"}
			m, _ := newTestModel(t, opts)
			if tt.command != "" {
				m, _ = update(m, typeLine("/statusline "+tt.command)...)
			}

			m, _ = update(m, m.(model).refreshStatus()())

			require.Contains(t, m.(model).statusView(), tt.want)
		})
	}
}

func TestPreferencesPersist(t *testing.T) {
	state := t.TempDir()
	opts := chatOnly(t)
	opts.StateDir = state
	m, _ := newTestModel(t, opts)
	_, _ = update(m, append(typeLine("/theme light"), typeLine("/statusline date")...)...)

	reloaded, err := loadPreferences(filepath.Join(state, preferencesFile))
	info, statErr := os.Stat(filepath.Join(state, preferencesFile))

	require.ErrorIs(t, err, nil)
	require.ErrorIs(t, statErr, nil)
	require.Equal(t, "light", reloaded.Theme)
	require.Equal(t, "date", reloaded.StatusLine)
	require.Equal(t, os.FileMode(0o600), info.Mode().Perm())
}

func TestTerminalSetup(t *testing.T) {
	tests := []struct {
		name        string
		program     string
		existing    string
		answer      tea.Msg
		wantFile    string
		wantPrinted string
	}{
		{name: "vs code gets the binding after yes", program: "vscode", answer: tea.KeyPressMsg{Code: '1', Text: "1"},
			wantFile: `"command": "workbench.action.terminal.sendSequence"`, wantPrinted: "Added the key binding"},
		{name: "vs code keeps its file on no", program: "vscode", existing: "[]", answer: tea.KeyPressMsg{Code: '2', Text: "2"}, wantFile: "[]"},
		{name: "a file with comments is not changed", program: "vscode", existing: "// mine\n[]",
			wantFile: "// mine\n[]", wantPrinted: "plain JSON, for example it has comments"},
		{name: "iTerm2 gets instructions", program: "iTerm.app", wantPrinted: "Send Hex Codes"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			home := t.TempDir()
			t.Setenv("HOME", home)
			t.Setenv("XDG_CONFIG_HOME", filepath.Join(home, ".config"))
			t.Setenv("APPDATA", filepath.Join(home, "AppData"))
			t.Setenv("TERM_PROGRAM", tt.program)
			t.Setenv("CURSOR_TRACE_ID", "")
			t.Setenv("VSCODE_GIT_ASKPASS_MAIN", "")
			t.Setenv("VSCODE_IPC_HOOK_CLI", "")
			t.Setenv("__CFBundleIdentifier", "")
			config, err := os.UserConfigDir()
			require.ErrorIs(t, err, nil)
			path := filepath.Join(config, "Code", "User", "keybindings.json")
			if tt.existing != "" {
				require.ErrorIs(t, os.MkdirAll(filepath.Dir(path), 0o700), nil)
				require.ErrorIs(t, os.WriteFile(path, []byte(tt.existing), 0o600), nil)
			}
			m, c := newTestModel(t, chatOnly(t))

			m, printed := update(m, typeLine("/terminal-setup")...)
			c.now = c.now.Add(time.Second)
			_, more := update(m, tt.answer)

			data, _ := os.ReadFile(path)
			require.Contains(t, string(data), tt.wantFile)
			require.Contains(t, printed+more, tt.wantPrinted)
		})
	}
}

func TestHistoryStoreErrorsShow(t *testing.T) {
	state := t.TempDir()
	require.ErrorIs(t, os.WriteFile(filepath.Join(state, "history"), []byte("not a folder"), 0o600), nil)
	opts := chatOnly(t)
	opts.StateDir = state
	var m tea.Model = newModel(context.Background(), opts, &backgroundWork{})
	m, _ = update(m, tea.WindowSizeMsg{Width: 90, Height: 30})

	_, printed := update(m, typeLine("/version")...)

	require.Contains(t, printed, "Your prompt history could not be saved")
}
