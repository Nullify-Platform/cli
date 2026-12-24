package tui

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	tea "charm.land/bubbletea/v2"
	"github.com/stretchr/testify/require"

	"github.com/nullify-platform/cli/internal/auth"
	"github.com/nullify-platform/cli/internal/chat"
	"github.com/nullify-platform/cli/internal/localtools"
	"github.com/nullify-platform/cli/internal/permissions"
	"github.com/nullify-platform/cli/internal/review"
)

// stubAPI is a chat REST API that records the calls of the model.
type stubAPI struct {
	general chat.General
	newChat string
	history []chat.HistoryMessage
	pending []chat.ChatAction

	mu      sync.Mutex
	calls   []string
	outputs []string
}

func (a *stubAPI) record(call string) {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.calls = append(a.calls, call)
}

func (a *stubAPI) EnsureGeneral(context.Context) (chat.General, error) {
	a.record("EnsureGeneral")
	return a.general, nil
}

func (a *stubAPI) NewChat(context.Context) (string, error) {
	a.record("NewChat")
	return a.newChat, nil
}

func (a *stubAPI) SubmitResult(_ context.Context, _, callID string, result chat.LocalToolResult) error {
	a.record("SubmitResult " + callID)
	a.mu.Lock()
	defer a.mu.Unlock()
	a.outputs = append(a.outputs, result.Output)
	return nil
}

func (a *stubAPI) ListSessions(context.Context, int, string) ([]chat.SessionSummary, string, error) {
	a.record("ListSessions")
	return nil, "", nil
}

func (a *stubAPI) History(context.Context, string, int) ([]chat.HistoryMessage, error) {
	a.record("History")
	return a.history, nil
}

func (a *stubAPI) HistoryPage(_ context.Context, chatID string, page, size int) ([]chat.HistoryMessage, bool, error) {
	a.record(fmt.Sprintf("HistoryPage %s %d %d", chatID, page, size))
	return a.history, true, nil
}

func (a *stubAPI) PendingActions(context.Context, string) ([]chat.ChatAction, error) {
	a.record("PendingActions")
	return a.pending, nil
}

// applyEach updates m with each message of type T in msgs and runs the commands that the updates return.
func applyEach[T tea.Msg](m tea.Model, msgs []tea.Msg) tea.Model {
	for _, msg := range msgs {
		if typed, ok := msg.(T); ok {
			var cmd tea.Cmd
			m, cmd = m.Update(typed)
			drain(cmd)
		}
	}
	return m
}

// drain runs cmd and every command that it batches or sequences, and returns their messages.
func drain(cmd tea.Cmd) []tea.Msg {
	if cmd == nil {
		return nil
	}
	msg := cmd()
	v := reflect.ValueOf(msg)
	if v.Kind() == reflect.Slice && v.Type().Elem() == reflect.TypeFor[tea.Cmd]() {
		var out []tea.Msg
		for i := range v.Len() {
			out = append(out, drain(v.Index(i).Interface().(tea.Cmd))...)
		}
		return out
	}
	return []tea.Msg{msg}
}

// clock is a time that a test moves.
type clock struct{ now time.Time }

func (c *clock) Now() time.Time { return c.now }

// send types text and presses enter, and runs the commands that this starts.
func send(m tea.Model, text string) (tea.Model, []tea.Msg) {
	m, _ = m.Update(tea.PasteMsg{Content: text})
	m, cmd := m.Update(tea.KeyPressMsg{Code: tea.KeyEnter})
	return m, drain(cmd)
}

func TestMessagesCarryTheRepositoryAndTheProjectInstructions(t *testing.T) {
	repo := &chat.LocalRepository{Remote: "github.com/acme/payments", Branch: "main"}
	tests := []struct {
		name       string
		opts       func(*testing.T) Options
		repo       *chat.LocalRepository
		resumed    bool
		session    func(*stubSession) ChatSession
		wantRepo   *chat.LocalRepository
		wantMemory bool
	}{
		{name: "a server with local tools gets the repository and the project instructions once",
			opts: trusted(permissions.ModeDefault), repo: repo, session: plainSession, wantRepo: repo, wantMemory: true},
		{name: "a chat without local tools gets no project instructions", opts: chatOnly, session: plainSession},
		{name: "a resumed chat gets no project instructions again", opts: trusted(permissions.ModeDefault), repo: repo, resumed: true, session: plainSession, wantRepo: repo},
		{name: "an agent reads the project instructions itself", opts: trusted(permissions.ModeDefault), repo: repo, session: agentSession, wantRepo: repo},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			dir := t.TempDir()
			require.NoError(t, os.WriteFile(filepath.Join(dir, "NULLIFY.md"), []byte("Run go test ./... before you finish."), 0o644))
			session := newStubSession("c1")
			chatSession := tt.session(session)
			opts := tt.opts(t)
			opts.Session, opts.Folder, opts.Cwd = chatSession, dir, dir
			opts.LocalRepository, opts.Resumed = tt.repo, tt.resumed
			var m tea.Model = newModel(context.Background(), opts, &backgroundWork{})
			m, _ = m.Update(tea.WindowSizeMsg{Width: 90, Height: 30})

			m, _ = send(m, "first")
			requestID := m.(model).state.Turn.RequestID
			m, _ = m.Update(sessionEventMsg{session: chatSession, event: chat.FrameEvent{Frame: chat.ResponseFrame{RequestID: requestID, Status: chat.StatusFinished}}})
			_, _ = send(m, "second")

			require.Len(t, session.sent, 2)
			require.Equal(t, tt.wantRepo, session.sent[0].LocalRepository)
			require.Equal(t, tt.wantRepo, session.sent[1].LocalRepository)
			require.Equal(t, tt.wantMemory, strings.Contains(session.sent[0].Text, "<project-instructions>"))
			require.Equal(t, tt.wantMemory, strings.Contains(session.sent[0].Text, "Run go test ./... before you finish."))
			require.True(t, strings.HasSuffix(session.sent[0].Text, "first"))
			require.Equal(t, "second", session.sent[1].Text)
			require.NotContains(t, session.sent[0].ExtraSystemPrompt, "NULLIFY.md")
			require.NotContains(t, session.sent[0].ExtraSystemPrompt, "repo=")
		})
	}
}

func TestProjectInstructionsKeepTheirRoomInTheMessage(t *testing.T) {
	const (
		tooLate   = "The project instructions did not fit"
		cutResult = "Some command results did not fit"
	)
	result := strings.Repeat("a", userOutputBytes)
	tests := []struct {
		name        string
		backend     string
		prompt      string
		want        []bool
		wantResults int
		wantLimit   int
		wantNotices []bool
	}{
		{name: "a short prompt takes everything", prompt: "first", want: []bool{true, false}, wantResults: 3, wantLimit: chat.MaxMessageBytes, wantNotices: []bool{false, false}},
		{name: "command results give way to the instructions", prompt: strings.Repeat("p", 36<<10), want: []bool{true, false}, wantResults: 1, wantLimit: chat.MaxMessageBytes, wantNotices: []bool{false, true}},
		{name: "a prompt without room for the instructions leaves them for the next one", prompt: strings.Repeat("p", chat.MaxMessageBytes-10), want: []bool{false, true},
			wantLimit: chat.MaxMessageBytes, wantNotices: []bool{true, true}},
		{name: "the gateway takes everything with a prompt of the largest size", backend: auth.BackendGateway, prompt: strings.Repeat("p", chat.MaxMessageBytes-10), want: []bool{true, false}, wantResults: 3,
			wantLimit: 1 << 20, wantNotices: []bool{false, false}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			dir := t.TempDir()
			require.ErrorIs(t, os.WriteFile(filepath.Join(dir, "NULLIFY.md"), []byte(strings.Repeat("i", chat.MaxProjectMemoryBytes)), 0o644), nil)
			session := quietSession("c1")
			opts := trusted(permissions.ModeDefault)(t)
			opts.Backend, opts.Session, opts.Folder, opts.Cwd = tt.backend, session, dir, dir
			m, _ := newTestModel(t, opts)
			for range 3 {
				m, _ = m.Update(userCommandMsg{command: "ls", result: localtools.Result{Output: result, Outcome: localtools.OutcomeOK}})
			}

			m, out := send(m, tt.prompt)
			requestID := m.(model).state.Turn.RequestID
			m, _ = m.Update(sessionEventMsg{session: session, event: chat.FrameEvent{Frame: chat.ResponseFrame{RequestID: requestID, Status: chat.StatusFinished}}})
			_, _ = send(m, "second")

			require.Len(t, session.sent, 2)
			first, second := session.sent[0].Text, session.sent[1].Text
			require.Equal(t, tt.want, []bool{strings.Contains(first, "<project-instructions>"), strings.Contains(second, "<project-instructions>")})
			require.Equal(t, tt.wantResults, strings.Count(first, "<local-command "))
			require.Equal(t, tt.wantNotices, []bool{strings.Contains(fmt.Sprint(out), tooLate), strings.Contains(fmt.Sprint(out), cutResult)})
			require.True(t, strings.HasSuffix(first, tt.prompt))
			require.LessOrEqual(t, len(first), tt.wantLimit)
		})
	}
}

func plainSession(s *stubSession) ChatSession { return s }
func agentSession(s *stubSession) ChatSession { return agentStub{s} }

func TestExitStopsTheRunningReplyOfAChatOnly(t *testing.T) {
	tests := []struct {
		name        string
		session     func(*stubSession) ChatSession
		wantCancels int
	}{
		{name: "a chat stops its running reply", session: plainSession, wantCancels: 1},
		{name: "an agent keeps working", session: agentSession},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			session := newStubSession("c1")
			var m tea.Model = newModel(context.Background(), Options{Session: tt.session(session), Cwd: t.TempDir()}, &backgroundWork{})
			m, _ = m.Update(tea.WindowSizeMsg{Width: 90, Height: 30})
			m, _ = send(m, "first")

			m.(model).shutdown()

			require.Len(t, session.cancels, tt.wantCancels)
		})
	}
}

func TestResumedChatOpensItsPendingApprovals(t *testing.T) {
	ticket := chat.ChatAction{ActionID: "a1", DisplayName: "Create ticket for finding F1"}
	tests := []struct {
		name      string
		resumed   bool
		pending   []chat.ChatAction
		wantCalls []string
		wantPanel bool
	}{
		{name: "a resumed chat opens the card of its pending action", resumed: true, pending: []chat.ChatAction{ticket},
			wantCalls: []string{"PendingActions"}, wantPanel: true},
		{name: "a resumed chat with nothing pending says nothing", resumed: true, wantCalls: []string{"PendingActions"}},
		{name: "a new chat does not ask", pending: []chat.ChatAction{ticket}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			api := &stubAPI{pending: tt.pending}
			opts := chatOnly(t)
			opts.Session, opts.API, opts.Resumed = newStubSession("c1"), api, tt.resumed
			var m tea.Model = newModel(context.Background(), opts, &backgroundWork{})

			m, cmd := m.Update(tea.WindowSizeMsg{Width: 90, Height: 30})
			m = applyEach[approvalsMsg](m, drain(cmd))

			require.Equal(t, tt.wantCalls, api.calls)
			require.Equal(t, tt.wantPanel, m.(model).serverPanel != nil)
			require.Equal(t, "", m.(model).hint)
		})
	}
}

func TestServerFailureWithoutARequestIDEndsTheTurn(t *testing.T) {
	tests := []struct {
		name     string
		frame    chat.ErrorFrame
		wantTurn bool
	}{
		{name: "a failure that names no turn", frame: chat.ErrorFrame{Status: chat.StatusErrored, Message: "Nullify could not answer this message."}},
		{name: "a failure of another turn", frame: chat.ErrorFrame{RequestID: "other", Status: chat.StatusErrored}, wantTurn: true},
		{name: "an approval failure", frame: chat.ErrorFrame{ActionID: "a1", Status: chat.StatusErrored}, wantTurn: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			session := newStubSession("c1")
			opts := chatOnly(t)
			opts.Session = session
			var m tea.Model = newModel(context.Background(), opts, &backgroundWork{})
			m, _ = m.Update(tea.WindowSizeMsg{Width: 90, Height: 30})
			m, _ = send(m, "hi")

			m, _ = m.Update(sessionEventMsg{session: session, event: chat.FrameEvent{Frame: tt.frame}})

			require.Equal(t, tt.wantTurn, m.(model).state.Turn != nil)
		})
	}
}

func TestStopReturnsControlWhenNullifyDoesNotConfirmIt(t *testing.T) {
	tests := []struct {
		name     string
		after    time.Duration
		wantTurn bool
	}{
		{name: "Nullify may still confirm the stop", after: 4 * time.Second, wantTurn: true},
		{name: "no confirmation after five seconds", after: 5 * time.Second},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			c := &clock{now: viewNow}
			opts := chatOnly(t)
			opts.Session, opts.Now = newStubSession("c1"), c.Now
			var m tea.Model = newModel(context.Background(), opts, &backgroundWork{})
			m, _ = m.Update(tea.WindowSizeMsg{Width: 90, Height: 30})
			m, _ = send(m, "hi")
			m, _ = m.Update(tea.KeyPressMsg{Code: tea.KeyEscape})

			c.now = c.now.Add(tt.after)
			m, _ = m.Update(tickMsg{})

			require.Equal(t, tt.wantTurn, m.(model).state.Turn != nil)
		})
	}
}

func TestQuietReplyReadsTheStoredReply(t *testing.T) {
	asked := chat.HistoryMessage{Body: "hi", CreatedAt: viewNow.Format(time.RFC3339)}
	tests := []struct {
		name     string
		history  []chat.HistoryMessage
		wantTurn bool
	}{
		{name: "a stored reply ends the turn", history: []chat.HistoryMessage{asked, {Body: "Nullify could not finish this reply.", IsNullify: true}}},
		{name: "no stored reply keeps waiting", history: []chat.HistoryMessage{asked}, wantTurn: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			c := &clock{now: viewNow}
			api := &stubAPI{history: tt.history}
			opts := chatOnly(t)
			opts.Session, opts.Now, opts.API = newStubSession("c1"), c.Now, api
			var m tea.Model = newModel(context.Background(), opts, &backgroundWork{})
			m, _ = m.Update(tea.WindowSizeMsg{Width: 90, Height: 30})
			m, _ = send(m, "hi")

			c.now = c.now.Add(chat.ProbeAfter)
			m, cmd := m.Update(tickMsg{})
			for _, msg := range drain(cmd) {
				if probe, ok := msg.(historyProbeMsg); ok {
					m, _ = m.Update(probe)
				}
			}

			require.Equal(t, []string{"History"}, api.calls)
			require.Equal(t, tt.wantTurn, m.(model).state.Turn != nil)
		})
	}
}

func TestStalledReplySaysThatNullifyDidNotAnswer(t *testing.T) {
	tests := []struct {
		name        string
		want        []string
		wantMissing string
	}{
		{name: "no frame for two minutes", want: []string{"Nullify did not answer within 2 minutes", "Chat c1, request ", "/work/chat.log"}, wantMissing: "connection dropped"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			c := &clock{now: viewNow}
			opts := chatOnly(t)
			opts.Session, opts.Now = newStubSession("c1"), c.Now
			var m tea.Model = newModel(context.Background(), opts, &backgroundWork{})
			m, _ = m.Update(tea.WindowSizeMsg{Width: 90, Height: 30})
			m, _ = send(m, "hi")

			c.now = c.now.Add(chat.StallLimit)
			m, cmd := m.Update(tickMsg{})
			printed := fmt.Sprint(drain(cmd))

			for _, want := range tt.want {
				require.Contains(t, printed, want)
			}
			require.NotContains(t, printed, tt.wantMissing)
			require.Nil(t, m.(model).state.Turn)
		})
	}
}

func TestSlashCommandsIncludeReviewInitAndMemory(t *testing.T) {
	tests := []struct {
		input string
		want  string
	}{
		{input: "/rev", want: "/review"},
		{input: "/sec", want: "/security-review"},
		{input: "/in", want: "/init"},
		{input: "/mem", want: "/memory"},
	}
	for _, tt := range tests {
		t.Run(tt.input, func(t *testing.T) {
			m := newModel(context.Background(), chatOnly(t), &backgroundWork{})

			m.input.SetValue(tt.input)
			m.refreshCompletions()

			require.Equal(t, []string{tt.want}, m.completions)
		})
	}
}

func TestMultiLineInputIsNotACommand(t *testing.T) {
	tests := []struct {
		name      string
		input     string
		wantHint  string
		wantInput string
		wantTurn  bool
	}{
		{name: "a command with more lines is refused and kept for editing", input: "/clear\nline two",
			wantHint: "A command must be on one line. Type it on its own to run it.", wantInput: "/clear\nline two"},
		{name: "a path with more lines is a message", input: "/etc/hosts\nwhat is in it?", wantTurn: true},
		{name: "an unknown command shows on one line", input: "/nope", wantInput: "/nope", wantHint: "Unknown command /nope. Type /help for the list."},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			opts := chatOnly(t)
			opts.Session = newStubSession("c1")
			var m tea.Model = newModel(context.Background(), opts, &backgroundWork{})
			m, _ = m.Update(tea.WindowSizeMsg{Width: 90, Height: 30})

			m, _ = send(m, tt.input)

			require.Equal(t, tt.wantHint, m.(model).hint)
			require.Equal(t, tt.wantInput, m.(model).input.Value())
			require.Equal(t, tt.wantTurn, m.(model).state.Turn != nil)
			require.NotContains(t, m.(model).footerView(), "\n")
		})
	}
}

func TestEscEscClearsTheInput(t *testing.T) {
	tests := []struct {
		name         string
		first        string
		escs         int
		wantInput    string
		wantHint     string
		wantStopping bool
	}{
		{name: "one esc stops the reply and keeps the input", first: "hi", escs: 1, wantInput: "line one\nline two", wantStopping: true},
		{name: "a second esc clears the input while the reply stops", first: "hi", escs: 2, wantStopping: true},
		{name: "one esc with no reply asks for a second esc", first: "/version", escs: 1, wantInput: "line one\nline two",
			wantHint: "Press esc again to clear the input."},
		{name: "a second esc clears the input and the hint", first: "/version", escs: 2},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			c := &clock{now: viewNow}
			opts := chatOnly(t)
			opts.Session, opts.Now = newStubSession("c1"), c.Now
			var m tea.Model = newModel(context.Background(), opts, &backgroundWork{})
			m, _ = m.Update(tea.WindowSizeMsg{Width: 90, Height: 30})
			m, _ = send(m, tt.first)
			m, _ = m.Update(tea.PasteMsg{Content: "line one\nline two"})

			for range tt.escs {
				m, _ = m.Update(tea.KeyPressMsg{Code: tea.KeyEscape})
			}

			turn := m.(model).state.Turn
			require.Equal(t, tt.wantInput, m.(model).input.Value())
			require.Equal(t, tt.wantHint, m.(model).hint)
			require.Equal(t, tt.wantStopping, turn != nil && turn.Cancelling)
		})
	}
}

func TestTrustQuestionDefault(t *testing.T) {
	tests := []struct {
		name        string
		opts        func(*testing.T) Options
		wantLocalOn bool
	}{
		{name: "enter trusts a git repository", opts: untrustedRepository, wantLocalOn: true},
		{name: "enter does not trust a folder outside a repository", opts: untrusted},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var m tea.Model = newModel(context.Background(), tt.opts(t), &backgroundWork{})
			m, _ = m.Update(tea.WindowSizeMsg{Width: 90, Height: 30})

			m, _ = m.Update(tea.KeyPressMsg{Code: tea.KeyEnter})

			require.Nil(t, m.(model).trust)
			require.Equal(t, tt.wantLocalOn, m.(model).localOn)
		})
	}
}

func TestClearStartsANewChatOnlyWhenTheServerCan(t *testing.T) {
	tests := []struct {
		name            string
		newChats        bool
		wantCalls       []string
		wantMsg         tea.Msg
		wantDescription string
	}{
		{name: "a server that starts new chats", newChats: true, wantCalls: []string{"NewChat"}, wantMsg: newChatMsg{chatID: "c2"},
			wantDescription: "Start a new chat"},
		{name: "a server that keeps one chat", wantCalls: []string{"EnsureGeneral"}, wantMsg: generalMsg{general: chat.General{ChatID: "c1"}},
			wantDescription: "Clear the screen (Nullify keeps this chat's context)"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			api := &stubAPI{general: chat.General{ChatID: "c1"}, newChat: "c2"}
			opts := chatOnly(t)
			opts.Session, opts.API, opts.NewChats = newStubSession("c1"), api, tt.newChats
			var m tea.Model = newModel(context.Background(), opts, &backgroundWork{})
			m, _ = m.Update(tea.WindowSizeMsg{Width: 90, Height: 30})

			m, _ = m.Update(tea.PasteMsg{Content: "/clear"})
			m, cmd := m.Update(tea.KeyPressMsg{Code: tea.KeyEnter})
			msg := cmd()
			clear, _ := m.(model).findCommand("clear")

			require.Equal(t, tt.wantMsg, msg)
			require.Equal(t, tt.wantCalls, api.calls)
			require.Equal(t, tt.wantDescription, m.(model).describe(clear))
		})
	}
}

func TestClearOnAServerThatKeepsOneChatSaysSo(t *testing.T) {
	tests := []struct {
		name string
		want string
	}{
		{name: "the same chat comes back", want: "Nullify keeps this chat's context"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			opts := chatOnly(t)
			opts.Session = newStubSession("c1")
			var m tea.Model = newModel(context.Background(), opts, &backgroundWork{})
			m, _ = m.Update(tea.WindowSizeMsg{Width: 90, Height: 30})

			_, cmd := m.Update(generalMsg{general: chat.General{ChatID: "c1"}})

			require.Contains(t, fmt.Sprint(drain(cmd)), tt.want)
		})
	}
}

// stubReviewer prepares a review with stubTools.
type stubReviewer struct {
	err   error
	tools *stubTools
	calls int
}

func (r *stubReviewer) Prepare(context.Context, string, string) (ReviewTurn, error) {
	r.calls++
	if r.err != nil {
		return ReviewTurn{}, r.err
	}
	return ReviewTurn{Text: "Review this change.", Tools: r.tools}, nil
}

// stubTools are review tools that record the calls they run.
type stubTools struct {
	mu      sync.Mutex
	handled []string
}

func (s *stubTools) Declarations() []chat.LocalToolDeclaration {
	return []chat.LocalToolDeclaration{{Name: "diff"}, {Name: "review_finding"}, {Name: "review_finish"}}
}

func (s *stubTools) Handles(tool string) bool {
	return tool == "diff" || tool == "review_finding" || tool == "review_finish"
}

func (s *stubTools) Handle(_ context.Context, call chat.LocalToolCallFrame) chat.LocalToolOutcome {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.handled = append(s.handled, call.CallID)
	return chat.LocalToolOutcome{Outcome: chat.OutcomeOK, Output: "accepted", Summary: "Finding 1 accepted", Ran: true}
}

func (s *stubTools) Report() (string, error) {
	return "1. HIGH SQL injection · api/users.go:42\x1b[2J", nil
}

func TestReviewCommand(t *testing.T) {
	tests := []struct {
		name        string
		opts        func(*testing.T) Options
		reviewMode  bool
		prepareErr  error
		wantCalls   int
		wantHint    string
		wantSent    int
		wantMode    string
		wantTools   []string
		wantMissing string
	}{
		{name: "a server with review mode gets a review turn", opts: trusted(permissions.ModeDefault), reviewMode: true, wantCalls: 1, wantSent: 1,
			wantMode: chat.ModeReview, wantTools: []string{"read", "grep", "diff", "review_finding", "review_finish"}},
		{name: "an older server gets a normal turn", opts: trusted(permissions.ModeDefault), wantCalls: 1, wantSent: 1,
			wantTools: []string{"read", "grep", "diff", "review_finding", "review_finish"}},
		{name: "accept-edits mode still declares no tool that changes files or runs commands", opts: trusted(permissions.ModeAcceptEdits),
			reviewMode: true, wantCalls: 1, wantSent: 1, wantMode: chat.ModeReview, wantTools: []string{"read", "grep", "diff", "review_finding", "review_finish"}},
		{name: "no changes sends nothing", opts: trusted(permissions.ModeDefault), prepareErr: review.ErrNoChanges, wantCalls: 1,
			wantHint: "Nothing to review: there are no changes in this repository."},
		{name: "local tools off sends nothing", opts: chatOnly,
			wantHint: "Reviews need local tools, which are off: an API token is in use, so only chat is available"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			session := newStubSession("c1")
			reviewer := &stubReviewer{err: tt.prepareErr, tools: &stubTools{}}
			api := &stubAPI{}
			opts := tt.opts(t)
			opts.Session, opts.API, opts.Reviewer, opts.ReviewMode = session, api, reviewer, tt.reviewMode
			opts.Local.Declarations = []chat.LocalToolDeclaration{{Name: "read"}, {Name: "write"}, {Name: "edit"}, {Name: "grep"}, {Name: "shell"}}
			var m tea.Model = newModel(context.Background(), opts, &backgroundWork{})
			m, _ = m.Update(tea.WindowSizeMsg{Width: 90, Height: 30})

			m, msgs := send(m, "/review")
			for _, msg := range msgs {
				if prepared, ok := msg.(reviewPreparedMsg); ok {
					var cmd tea.Cmd
					m, cmd = m.Update(prepared)
					drain(cmd)
				}
			}

			require.Equal(t, tt.wantCalls, reviewer.calls)
			require.Equal(t, tt.wantHint, m.(model).hint)
			require.Len(t, session.sent, tt.wantSent)
			require.Empty(t, api.calls)
			var tools []string
			mode := ""
			for _, sent := range session.sent {
				mode = sent.Mode
				for _, d := range sent.LocalTools {
					tools = append(tools, d.Name)
				}
			}
			require.Equal(t, tt.wantMode, mode)
			require.Equal(t, tt.wantTools, tools)
		})
	}
}

func TestReviewToolCallsGoToTheReviewTools(t *testing.T) {
	tests := []struct {
		name        string
		tool        string
		wantHandled []string
		wantOutput  string
	}{
		{name: "a finding goes to the review tools", tool: "review_finding", wantHandled: []string{"c1"}, wantOutput: "accepted"},
		{name: "a read runs with the normal tools", tool: "read", wantOutput: "file_path is required"},
		{name: "a write is refused in a review", tool: "write", wantOutput: `The tool "write" was not offered in this turn.`},
		{name: "a shell command is refused in a review", tool: "shell", wantOutput: `The tool "shell" was not offered in this turn.`},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			session := newStubSession("c1")
			tools := &stubTools{}
			opts := trusted(permissions.ModeDefault)(t)
			api := &stubAPI{}
			opts.Session, opts.API, opts.Reviewer, opts.ReviewMode = session, api, &stubReviewer{tools: tools}, true
			opts.Local.Declarations = []chat.LocalToolDeclaration{{Name: "read"}, {Name: "write"}, {Name: "shell"}}
			var m tea.Model = newModel(context.Background(), opts, &backgroundWork{})
			m, _ = m.Update(tea.WindowSizeMsg{Width: 90, Height: 30})
			m, msgs := send(m, "/review")
			for _, msg := range msgs {
				if prepared, ok := msg.(reviewPreparedMsg); ok {
					m, _ = m.Update(prepared)
				}
			}
			requestID := m.(model).state.Turn.RequestID

			call := chat.LocalToolCallFrame{RequestID: requestID, CallID: "c1", ToolName: tt.tool, Input: json.RawMessage(`{"path":"main.go"}`),
				Deadline: time.Now().Add(10 * time.Minute).Format(time.RFC3339)}
			next, cmd := m.(model).handleSessionEvent(chat.FrameEvent{Frame: call})
			for _, msg := range drain(cmd) {
				if done, ok := msg.(localDoneMsg); ok {
					var submit tea.Cmd
					m, submit = next.Update(done)
					drain(submit)
				}
			}
			next, cmd = m.(model).handleSessionEvent(chat.FrameEvent{Frame: chat.ResponseFrame{RequestID: requestID, Status: chat.StatusFinished, Message: "One finding."}})
			printed := fmt.Sprint(drain(cmd))

			require.Equal(t, tt.wantHandled, tools.handled)
			require.Contains(t, fmt.Sprint(api.outputs), tt.wantOutput)
			require.Contains(t, printed, "1. HIGH SQL injection · api/users.go:42")
			require.NotContains(t, printed, "\x1b[2J")
			require.Nil(t, next.review)
		})
	}
}

func TestRelativeTime(t *testing.T) {
	now := time.Date(2026, 12, 6, 10, 0, 0, 0, time.UTC)
	tests := []struct {
		at   string
		want string
	}{
		{at: "2026-12-06T09:59:40Z", want: "just now"},
		{at: "2026-12-06T09:55:00Z", want: "5 minutes ago"},
		{at: "2026-12-06T09:00:00Z", want: "1 hour ago"},
		{at: "2026-12-04T10:00:00Z", want: "2 days ago"},
		{at: "not a time\x1b[2J", want: "not a time"},
	}
	for _, tt := range tests {
		t.Run(tt.at, func(t *testing.T) {
			require.Equal(t, tt.want, relativeTime(now, tt.at))
		})
	}
}

func TestResumeListsTheChatsOfThisFolderFirst(t *testing.T) {
	tests := []struct {
		name string
		here map[string]bool
		want []string
	}{
		{name: "chats of this folder first", here: map[string]bool{"c3": true}, want: []string{"c3", "c1", "c2"}},
		{name: "no record keeps the order", want: []string{"c1", "c2", "c3"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			opened, _ := runResume(newModel(context.Background(), chatOnly(t), &backgroundWork{}), "")

			m, _ := opened.Update(sessionsMsg{picker: opened.picker, done: true, here: tt.here, SessionUpdate: SessionUpdate{Sessions: []chat.SessionSummary{{ID: "c1"}, {ID: "c2"}, {ID: "c3"}}}})

			var got []string
			for _, s := range m.(model).picker.sessions {
				got = append(got, s.ID)
			}
			require.Equal(t, tt.want, got)
		})
	}
}

func TestInitWritesNullifyMd(t *testing.T) {
	tests := []struct {
		name     string
		existing string
		args     string
		want     string
		wantFile string
	}{
		{name: "a new file", want: "Created ", wantFile: chat.NullifyTemplate},
		{name: "an existing file is kept", existing: "mine", want: "already exists", wantFile: "mine"},
		{name: "force replaces it", existing: "mine", args: "force", want: "Created ", wantFile: chat.NullifyTemplate},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			dir := t.TempDir()
			if tt.existing != "" {
				require.NoError(t, os.WriteFile(filepath.Join(dir, "NULLIFY.md"), []byte(tt.existing), 0o644))
			}
			opts := chatOnly(t)
			opts.Folder = dir

			m := newModel(context.Background(), opts, &backgroundWork{})
			m.width = 0

			m.localOn = true
			_, cmd := runInit(m, tt.args)

			require.Contains(t, fmt.Sprint(cmd()), tt.want)
			data, err := os.ReadFile(filepath.Join(dir, "NULLIFY.md"))
			require.NoError(t, err)
			require.Equal(t, tt.wantFile, string(data))
		})
	}
}

func TestMemoryListsTheProjectInstructions(t *testing.T) {
	tests := []struct {
		name  string
		files map[string]string
		want  []string
	}{
		{name: "a NULLIFY.md and an AGENTS.md below it", files: map[string]string{"NULLIFY.md": "root", "api/AGENTS.md": "api"},
			want: []string{"NULLIFY.md", "(4 bytes)", "api/AGENTS.md", "(3 bytes)", "Edit "}},
		{name: "no files", want: []string{"(none) Type /init to create NULLIFY.md."}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Setenv("VISUAL", "")
			t.Setenv("EDITOR", "")
			dir := t.TempDir()
			require.NoError(t, os.MkdirAll(filepath.Join(dir, "api"), 0o755))
			for name, text := range tt.files {
				require.NoError(t, os.WriteFile(filepath.Join(dir, name), []byte(text), 0o644))
			}
			opts := trusted(permissions.ModeDefault)(t)
			opts.Folder, opts.Cwd = dir, filepath.Join(dir, "api")
			m := newModel(context.Background(), opts, &backgroundWork{})
			m.width = 0

			_, cmd := runMemory(m, "")

			printed := fmt.Sprint(cmd())
			for _, want := range tt.want {
				require.Contains(t, printed, want)
			}
		})
	}
}

func TestHintIsOneLine(t *testing.T) {
	tests := []struct {
		text string
		want string
	}{
		{text: "Unknown command /clear\nline. Type /help for the list.", want: "Unknown command /clear line. Type /help for the list."},
		{text: "Not connected.\x1b[2J", want: "Not connected."},
	}
	for _, tt := range tests {
		t.Run(tt.want, func(t *testing.T) {
			m := newModel(context.Background(), chatOnly(t), &backgroundWork{})

			m.setHint(tt.text)

			require.Equal(t, tt.want, m.hint)
		})
	}
}

func TestChatIsRecordedWhenAMessageIsSent(t *testing.T) {
	tests := []struct {
		name     string
		messages []string
		want     []string
	}{
		{name: "a chat that is left with no message is not recorded"},
		{name: "a sent message records the chat", messages: []string{"hello"}, want: []string{"c1"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			recent := chat.NewRecentChats(t.TempDir(), time.Now)
			opts := chatOnly(t)
			opts.Session, opts.API, opts.Recent, opts.Folder = newStubSession("c1"), &stubAPI{}, recent, "/work/payments"
			var m tea.Model = newModel(context.Background(), opts, &backgroundWork{})
			m, _ = m.Update(tea.WindowSizeMsg{Width: 90, Height: 30})

			for _, text := range tt.messages {
				var msgs []tea.Msg
				m, msgs = send(m, text)
				m = applyEach[sendDoneMsg](m, msgs)
			}

			got, err := recent.In("/work/payments")
			require.ErrorIs(t, err, nil)
			require.Equal(t, tt.want, got)
		})
	}
}

func TestReviewTurnReadsNoChatHistory(t *testing.T) {
	tests := []struct {
		name        string
		input       string
		wantHistory bool
	}{
		{name: "a quiet chat turn reads the history", input: "hi", wantHistory: true},
		{name: "a quiet review turn waits for its review tools", input: "/review"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			c := &clock{now: viewNow}
			api := &stubAPI{}
			opts := trusted(permissions.ModeDefault)(t)
			opts.Session, opts.Now, opts.API, opts.Reviewer = newStubSession("c1"), c.Now, api, &stubReviewer{tools: &stubTools{}}
			var m tea.Model = newModel(context.Background(), opts, &backgroundWork{})
			m, _ = m.Update(tea.WindowSizeMsg{Width: 90, Height: 30})
			m, msgs := send(m, tt.input)
			m = applyEach[reviewPreparedMsg](m, msgs)

			c.now = c.now.Add(chat.ProbeAfter)
			_, cmd := m.Update(tickMsg{})
			drain(cmd)

			require.Equal(t, tt.wantHistory, slices.Contains(api.calls, "History"))
		})
	}
}
