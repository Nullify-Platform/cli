package daemon

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"maps"
	"net"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/nullify-platform/cli/internal/agentlink"
	"github.com/nullify-platform/cli/internal/agentwire"
)

type hookLine struct {
	Event   string          `json:"event"`
	Payload json.RawMessage `json:"payload"`
}

func readHookRecording(t *testing.T) []hookLine {
	t.Helper()
	f, err := os.Open(filepath.Join("testdata", "claude", "hooks-2.1.330.jsonl"))
	require.NoError(t, err)
	defer func() { _ = f.Close() }()
	var out []hookLine
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 1<<20), 1<<20)
	for sc.Scan() {
		var l hookLine
		require.NoError(t, json.Unmarshal(sc.Bytes(), &l))
		out = append(out, l)
	}
	require.NoError(t, sc.Err())
	return out
}

func summarize(u agentwire.SessionUpdate) string {
	text := ""
	if u.Content != nil {
		text = string([]rune(u.Content.Text)[:min(40, len([]rune(u.Content.Text)))])
	}
	tool := ""
	if u.Meta != nil {
		tool = u.Meta.Nullify.ToolName
	}
	return strings.Join([]string{u.SessionUpdate, u.ToolCallID, u.Status, tool, text}, "|")
}

func TestClaudeHookUpdatesFromRecording(t *testing.T) {
	want := []string{
		"user_message_chunk||||Use the Bash tool to run exactly: sleep ",
		"tool_call|toolu_01SrsRt8uwvtvkXzgg3eCHhP|pending|Bash|",
		"tool_call_update|toolu_01SrsRt8uwvtvkXzgg3eCHhP|completed||",
		"agent_message_chunk||||I ran `sleep 20; touch p1.txt` as you as",
		"user_message_chunk||||Use the Bash tool to run exactly: touch ",
		"tool_call|toolu_01N1qqZrxXdbddrdW9wDJ8bB|pending|Bash|",
		"agent_message_chunk||||The `touch p2.txt` command was denied th",
		"user_message_chunk||||Use the Bash tool to run exactly: sleep ",
		"tool_call|toolu_017BSS5BfRfs4Htv61VDd9JA|pending|Bash|",
		"tool_call_update|toolu_017BSS5BfRfs4Htv61VDd9JA|completed||",
		"agent_message_chunk||||I ran `sleep 8; touch p3.txt`, and it co",
		"user_message_chunk||||Use the Bash tool to run exactly: touch ",
		"tool_call|toolu_01GNavyvE3aUJitB1yx13yeL|pending|Bash|",
		"user_message_chunk||||Use the AskUserQuestion tool to ask me w",
		"tool_call|toolu_01M8W9pLejxAHsWrMXeE7kr9|pending|AskUserQuestion|",
		"tool_call_update|toolu_01M8W9pLejxAHsWrMXeE7kr9|completed||",
		"agent_message_chunk||||You prefer blue. I've done nothing else.",
		"user_message_chunk||||Use the Bash tool to run exactly: sleep ",
		"tool_call|toolu_015E8uttt7SRHAdCCniRNvfS|pending|Bash|",
		"tool_call_update|toolu_015E8uttt7SRHAdCCniRNvfS|completed||",
		"user_message_chunk||||Also say the word MIDTURN in your reply.",
		"agent_message_chunk||||`sleep 15; touch p7.txt` completed with ",
	}

	var got []string
	for _, l := range readHookRecording(t) {
		for _, u := range claudeHookUpdates(l.Event, l.Payload) {
			got = append(got, summarize(u))
		}
	}
	require.Equal(t, want, got)
}

func TestClaudeHookUpdateFields(t *testing.T) {
	lines := readHookRecording(t)
	tests := []struct {
		name string
		line int
		want agentwire.SessionUpdate
	}{
		{
			name: "channel prompt keeps its input id and device",
			line: 2,
			want: agentwire.SessionUpdate{
				SessionUpdate: agentwire.UpdateUserMessage,
				Content:       &agentwire.ContentBlock{Type: "text", Text: "Use the Bash tool to run exactly: sleep 20; touch p1.txt"},
				Meta:          &agentwire.UpdateMeta{Nullify: agentwire.UpdateNullify{Origin: "channel", InputID: "in_001", Device: "tim_phone"}},
			},
		},
		{
			name: "bash tool call is an execute call titled with its command",
			line: 3,
			want: agentwire.SessionUpdate{
				SessionUpdate: agentwire.UpdateToolCall,
				ToolCallID:    "toolu_01SrsRt8uwvtvkXzgg3eCHhP",
				Title:         "Bash: sleep 20; touch p1.txt",
				Kind:          agentwire.ToolKindExecute,
				Status:        agentwire.ToolPending,
				RawInput:      json.RawMessage(`{"command":"sleep 20; touch p1.txt","description":"Sleep 20 seconds, then create p1.txt"}`),
				Meta:          &agentwire.UpdateMeta{Nullify: agentwire.UpdateNullify{ToolName: "Bash"}},
			},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := claudeHookUpdates(lines[tt.line].Event, lines[tt.line].Payload)
			require.Len(t, got, 1)
			wantRaw, err := json.Marshal(tt.want)
			require.NoError(t, err)
			gotRaw, err := json.Marshal(got[0])
			require.NoError(t, err)
			require.JSONEq(t, string(wantRaw), string(gotRaw))
		})
	}
}

type fakeReport struct {
	mu        sync.Mutex
	calls     []string
	updates   []agentwire.SessionUpdate
	answerers map[string]Answerer
	requests  []agentwire.Request
	// turns holds each change of whether the agent waits for a message.
	turns []bool
}

func (f *fakeReport) Turn(waits func() bool) {
	now := waits()
	f.mu.Lock()
	defer f.mu.Unlock()
	f.turns = slices.Compact(append(f.turns, now))
}

func (f *fakeReport) Update(u agentwire.SessionUpdate) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.updates = append(f.updates, u)
}

func (f *fakeReport) Delta(text string) { f.Update(codexText(agentwire.UpdateAgentMessage, text)) }

func (f *fakeReport) Output(string) {}

func (f *fakeReport) Ask(req agentwire.Request, answer Answerer) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls = append(f.calls, "ask "+req.RequestID+" "+req.Title)
	f.requests = append(f.requests, req)
	f.answerers[req.RequestID] = answer
}

func (f *fakeReport) AnsweredAtHost(id string, v agentlink.AnswerValue) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls = append(f.calls, "host "+id+" "+v.OptionID)
}

func (f *fakeReport) Withdraw(id string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls = append(f.calls, "withdraw "+id)
}

func (f *fakeReport) snapshot() ([]string, []agentwire.SessionUpdate) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]string(nil), f.calls...), append([]agentwire.SessionUpdate(nil), f.updates...)
}

type fakeRelay struct {
	sent []string
	err  error
}

func (f *fakeRelay) send(typ string, body any) error {
	raw, err := json.Marshal(body)
	if err != nil {
		return err
	}
	f.sent = append(f.sent, typ+" "+string(raw))
	return f.err
}

// fakeCall is a hook call of a permission question that waits.
type fakeCall struct {
	fakeRelay
	ends int
}

func (f *fakeCall) end() { f.ends++ }

// settled is enough time for Claude to be ready at its start.
const settled = claudeSettles + claudeSettles/5

// endObserver ends the session and lets the timers of o run out.
func endObserver(o *claudeObserver) {
	o.ended()
	time.Sleep(2 * claudeWaits)
}

// testObserver returns the observer of a session that ends with the test.
func testObserver(t *testing.T, withPrompt bool) *claudeObserver {
	t.Helper()
	o := newClaudeObserver(nil, "s1", withPrompt)
	o.note = func(string) {}
	ids := map[string]int{}
	o.newID = func(kind string) string {
		ids[kind]++
		return fmt.Sprintf("%s_%d", kind, ids[kind])
	}
	t.Cleanup(o.ended)
	return o
}

// askWorld is one session with its questions, in the order in which they came.
type askWorld struct {
	o     *claudeObserver
	rep   *fakeReport
	calls []*fakeCall
	asks  []*claudeAsk
	errs  []error
}

type askStep func(w *askWorld)

func screenStep(t *testing.T, name string) askStep {
	raw, err := os.ReadFile(filepath.Join("testdata", "claude", name))
	require.NoError(t, err)
	return func(w *askWorld) { w.o.output(raw) }
}

func eventStep(event, payload string) askStep {
	return func(w *askWorld) { w.o.hook(event, json.RawMessage(payload)) }
}

func askStepOf(payload string) askStep {
	return func(w *askWorld) {
		call := &fakeCall{}
		w.calls = append(w.calls, call)
		w.asks = append(w.asks, w.o.ask(json.RawMessage(payload), call))
	}
}

// killStep ends the hook call of question n, as Claude does after a refusal, and
// as a crash or a timeout does.
func killStep(n int) askStep { return func(w *askWorld) { w.o.callEnded(w.asks[n]) } }

func clientStep(id, option string) askStep {
	return func(w *askWorld) {
		w.errs = append(w.errs, w.rep.answerers[id](context.Background(), agentlink.AnswerValue{OptionID: option}))
	}
}

func waitStep(d time.Duration) askStep { return func(*askWorld) { time.Sleep(d) } }

// TestClaudeQuestions follows a permission question of Claude from its hook call
// to the first answer, with the recorded screens of both versions.
func TestClaudeQuestions(t *testing.T) {
	const (
		first   = "ask claude_ask_1 Claude Code wants to use Bash"
		second  = "ask claude_ask_2 Claude Code wants to use Bash"
		waits   = "ask claude_wait_1 " + claudeWaitsTitle
		make1   = `{"tool_use_id":"t1","tool_name":"Bash","tool_input":{"command":"make"}}`
		make2   = `{"tool_use_id":"t2","tool_name":"Bash","tool_input":{"command":"make"}}`
		makeAsk = `{"tool_name":"Bash","tool_input":{"command":"make"}}`
		asked   = `{"tool_name":"AskUserQuestion","tool_input":{"questions":[{"question":"Which one?","options":[{"label":"A"},{"label":"B"}]}]}}`
		allow   = `hook.decision {"behavior":"allow"}`
		deny    = `hook.decision {"behavior":"deny","message":"The user refused this tool call."}`
	)
	start := []askStep{eventStep("SessionStart", `{"source":"startup"}`), eventStep("UserPromptSubmit", `{}`), eventStep("PreToolUse", make1), askStepOf(makeAsk)}
	question280, question358 := screenStep(t, "screen-permission-2.1.280.txt"), screenStep(t, "screen-permission-2.1.358.txt")
	running280, running358 := screenStep(t, "screen-running-2.1.280.txt"), screenStep(t, "screen-running-2.1.358.txt")
	refused280, refused358 := screenStep(t, "screen-refused-2.1.280.txt"), screenStep(t, "screen-refused-2.1.358.txt")
	yes, no := clientStep("claude_ask_1", agentlink.OptionAllowOnce), clientStep("claude_ask_1", agentlink.OptionRejectOnce)
	settle := waitStep(claudeAnswers + claudeShows)
	tests := []struct {
		name     string
		steps    []askStep
		want     []string
		wantSent []string
		wantEnds []int
		wantErrs []error
	}{
		{name: "a client allows", steps: []askStep{question358, yes, running358, killStep(0), eventStep("PostToolUse", make1), settle},
			want: []string{first}, wantSent: []string{allow}, wantEnds: []int{0}, wantErrs: []error{nil}},
		{name: "a client refuses", steps: []askStep{question358, no, running358, killStep(0), eventStep("Stop", `{}`), settle},
			want: []string{first}, wantSent: []string{deny}, wantEnds: []int{0}, wantErrs: []error{nil}},
		{name: "a client allows before the terminal shows the question", steps: []askStep{yes, settle},
			want: []string{first}, wantSent: []string{allow}, wantEnds: []int{0}, wantErrs: []error{nil}},
		{name: "only the first of two clients counts", steps: []askStep{question358, no, yes, settle},
			want: []string{first, waits}, wantSent: []string{deny}, wantEnds: []int{0}, wantErrs: []error{nil, ErrInvalidAction}},
		{name: "the terminal of 2.1.280 allows a long tool", steps: []askStep{question280, running280, settle},
			want: []string{first, "host claude_ask_1 allow_once"}, wantEnds: []int{1}},
		{name: "the terminal of 2.1.358 allows a long tool", steps: []askStep{question358, running358, settle},
			want: []string{first, "host claude_ask_1 allow_once"}, wantEnds: []int{1}},
		{name: "the terminal allows a tool that ends at once", steps: []askStep{question358, eventStep("PostToolUse", make1)},
			want: []string{first, "host claude_ask_1 allow_once"}, wantEnds: []int{1}},
		{name: "the terminal allows a tool that fails", steps: []askStep{question358, eventStep("PostToolUseFailure", make1)},
			want: []string{first, "host claude_ask_1 allow_once"}, wantEnds: []int{1}},
		{name: "the terminal of 2.1.280 refuses", steps: []askStep{question280, killStep(0), refused280, settle},
			want: []string{first, "host claude_ask_1 reject_once"}, wantEnds: []int{0}},
		{name: "the terminal of 2.1.358 refuses", steps: []askStep{question358, refused358, killStep(0), settle},
			want: []string{first, "host claude_ask_1 reject_once"}, wantEnds: []int{0}},
		{name: "the terminal answers while the hook call fails", steps: []askStep{question358, killStep(0), running358, settle},
			want: []string{first, "withdraw claude_ask_1"}, wantEnds: []int{0}},
		{name: "the hook call of a plan fails and the question stays open", steps: []askStep{
			eventStep("PostToolUse", make1), askStepOf(`{"tool_name":"ExitPlanMode","tool_input":{"plan":"1. Do it"}}`), screenStep(t, "screen-plan-2.1.280.txt"), killStep(1), settle},
			want: []string{first, "host claude_ask_1 allow_once", "ask claude_ask_2 " + claudeWaitsTitle, waits, "withdraw claude_ask_2"}, wantEnds: []int{1, 0}},
		{name: "a client is later than the terminal", steps: []askStep{question358, running358, no, settle},
			want: []string{first, "host claude_ask_1 allow_once"}, wantEnds: []int{1}, wantErrs: []error{ErrInvalidAction}},
		{name: "the hook call fails and the question stays open", steps: []askStep{question358, killStep(0), settle, waitStep(time.Hour)},
			want: []string{first, waits, "withdraw claude_ask_1"}, wantEnds: []int{0}},
		{name: "a client answers after the hook call failed", steps: []askStep{question358, killStep(0), yes, settle},
			want: []string{first, waits, "withdraw claude_ask_1"}, wantEnds: []int{0}, wantErrs: []error{ErrInvalidAction}},
		{name: "the terminal answers after the hook call failed", steps: []askStep{question358, killStep(0), settle, running358, settle},
			want: []string{first, waits, "withdraw claude_ask_1", "withdraw claude_wait_1"}, wantEnds: []int{0}},
		{name: "Claude does not take the answer of a client", steps: []askStep{question358, yes, killStep(0), settle, waitStep(time.Hour)},
			want: []string{first, waits}, wantSent: []string{allow}, wantEnds: []int{0}, wantErrs: []error{nil}},
		{name: "the question stays open", steps: []askStep{question358, waitStep(7 * 24 * time.Hour)},
			want: []string{first}, wantEnds: []int{0}},
		{name: "the end of one of two equal calls leaves both questions", steps: []askStep{
			question358, eventStep("PreToolUse", make2), eventStep("PreToolUse", strings.Replace(make2, "t2", "t3", 1)), askStepOf(makeAsk), eventStep("PostToolUse", make2)},
			want: []string{first, second}, wantEnds: []int{0, 0}},
		{name: "an answer to one of two equal questions", steps: []askStep{
			question358, eventStep("PreToolUse", make2), askStepOf(makeAsk), clientStep("claude_ask_2", agentlink.OptionRejectOnce), eventStep("PostToolUse", make1)},
			want: []string{first, second, "host claude_ask_1 allow_once"}, wantSent: []string{deny}, wantEnds: []int{1, 0}, wantErrs: []error{nil}},
		{name: "a stop withdraws the question", steps: []askStep{eventStep("Stop", `{}`)},
			want: []string{first, "withdraw claude_ask_1"}, wantEnds: []int{1}},
		{name: "a stop with a background agent keeps its question", steps: []askStep{eventStep("Stop", `{"background_tasks":[{"id":"b"}]}`)},
			want: []string{first}, wantEnds: []int{0}},
		{name: "the session ends", steps: []askStep{question358, func(w *askWorld) { w.o.ended() }},
			want: []string{first, "withdraw claude_ask_1"}, wantEnds: []int{1}},
		{name: "a person says that the terminal has the answer", steps: []askStep{
			eventStep("PostToolUse", make1), askStepOf(asked), clientStep("claude_ask_2", startAnswered)},
			want: []string{first, "host claude_ask_1 allow_once", "ask claude_ask_2 " + claudeWaitsTitle}, wantEnds: []int{1, 1}, wantErrs: []error{nil}},
		{name: "the terminal answers a question with choices", steps: []askStep{
			eventStep("PostToolUse", make1), askStepOf(asked), question358, running358, settle},
			want: []string{first, "host claude_ask_1 allow_once", "ask claude_ask_2 " + claudeWaitsTitle, "host claude_ask_2 answered"}, wantEnds: []int{1, 1}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				w := &askWorld{o: testObserver(t, false), rep: &fakeReport{answerers: map[string]Answerer{}}}
				w.o.r = w.rep
				for _, step := range append(slices.Clone(start), tt.steps...) {
					step(w)
					synctest.Wait()
				}
				calls, _ := w.rep.snapshot()
				var sent []string
				var ends []int
				for _, call := range w.calls {
					sent, ends = append(sent, call.sent...), append(ends, call.ends)
				}

				require.Equal(t, tt.want, calls)
				require.Equal(t, tt.wantSent, sent)
				require.Equal(t, tt.wantEnds, ends)
				require.Len(t, w.errs, len(tt.wantErrs))
				for i, err := range w.errs {
					require.ErrorIs(t, err, tt.wantErrs[i])
				}
				endObserver(w.o)
			})
		})
	}
}

func TestClaudeRequestCarriesTheCompleteInput(t *testing.T) {
	both := []string{agentlink.OptionAllowOnce, agentlink.OptionRejectOnce}
	deny := []string{agentlink.OptionRejectOnce, optionStop}
	links, err := filepath.Abs("testdata/links")
	require.ErrorIs(t, err, nil)
	realLinks, err := filepath.EvalSymlinks(filepath.Join(links, "real"))
	require.ErrorIs(t, err, nil)
	notebook := `{"notebook_path":"` + filepath.Join(links, "docs", "nb.ipynb") + `"}`
	long := `{"command":"` + strings.Repeat("x", 2*maxClaudeQuestion) + `"}`
	huge := `{"command":"` + strings.Repeat("x", approvalMaxBytes) + `"}`
	const terminal = " Answer in Claude Code's own prompt at the terminal of the session to allow it."
	tests := []struct {
		name         string
		tool         string
		input        string
		wantKind     string
		wantInput    string
		wantPartial  bool
		wantOptions  []string
		wantQuestion string
	}{
		{name: "a command", tool: "Bash", input: `{"command":"touch p1.txt","description":"Create p1.txt"}`, wantKind: agentwire.RequestPermission,
			wantInput: `{"command":"touch p1.txt","description":"Create p1.txt"}`, wantOptions: both, wantQuestion: "Create p1.txt\ntouch p1.txt"},
		{name: "a long command", tool: "Bash", input: long, wantKind: agentwire.RequestPermission,
			wantInput: long, wantOptions: both, wantQuestion: strings.Repeat("x", maxClaudeQuestion)},
		{name: "a tool with no text", tool: "mcp__db__reset", input: `{"force":true}`, wantKind: agentwire.RequestPermission,
			wantInput: `{"force":true}`, wantOptions: both, wantQuestion: "Allow mcp__db__reset?"},
		{name: "a change through a link", tool: "NotebookEdit", input: notebook, wantKind: agentwire.RequestPermission, wantInput: notebook, wantOptions: both,
			wantQuestion: filepath.Join(links, "docs", "nb.ipynb") + "\n" + filepath.Join(links, "docs", "nb.ipynb") + " is a link: this changes " + filepath.Join(realLinks, "nb.ipynb") + "."},
		{name: "an input over the limit", tool: "Bash", input: huge, wantKind: agentwire.RequestPermission, wantPartial: true, wantOptions: deny,
			wantQuestion: strings.Repeat("x", maxClaudeQuestion) + "\nThe tool input is 1048590 bytes, over the 1048576 byte limit of an approval, so this request leaves it out and offers only Deny." + terminal},
		{name: "an input that the hook left out", tool: "Bash", wantKind: agentwire.RequestPermission, wantPartial: true, wantOptions: deny,
			wantQuestion: "Allow Bash?\nThe tool input is not here because it is too large, so this request offers only Deny." + terminal},
		{name: "a question with choices", tool: "AskUserQuestion", input: `{"questions":[{"question":"Which one?","options":[{"label":"A"},{"label":"B"}]}]}`,
			wantKind: agentwire.RequestQuestion, wantOptions: []string{startAnswered, optionStop}, wantQuestion: "Which one?\n- A\n- B\nAnswer in Claude Code's own prompt at the terminal of the session."},
		{name: "a plan", tool: "ExitPlanMode", input: `{"plan":"1. Add a test"}`,
			wantKind: agentwire.RequestQuestion, wantOptions: []string{startAnswered, optionStop}, wantQuestion: "Claude Code asks you to approve its plan:\n1. Add a test\nAnswer in Claude Code's own prompt at the terminal of the session."},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			req, _ := withStopOption(claudePermissionRequest(&claudeAsk{id: "r1", tool: tt.tool, input: json.RawMessage(tt.input), path: claudeInputPath(json.RawMessage(tt.input)),
				inTerminal: slices.Contains(claudeTerminalTools, tt.tool)}))
			var call claudeApprovalCall
			_ = json.Unmarshal(req.ToolCall, &call)
			var options []string
			for _, o := range req.Options {
				options = append(options, o.ID)
			}

			require.ErrorIs(t, req.Validate(), nil)
			require.Equal(t, tt.wantKind, req.Kind)
			require.Equal(t, tt.wantInput, string(call.ToolInput))
			require.Equal(t, tt.wantPartial, call.Partial)
			require.Equal(t, tt.wantOptions, options)
			require.Equal(t, tt.wantQuestion, req.Question)
		})
	}
}

func TestClaudeBehavior(t *testing.T) {
	tests := []struct {
		name    string
		answer  agentlink.AnswerValue
		want    claudeDecision
		wantErr error
	}{
		{name: "allow", answer: agentlink.AnswerValue{OptionID: agentlink.OptionAllowOnce, Text: "go on"}, want: claudeDecision{Behavior: claudeAllow}},
		{name: "deny", answer: agentlink.AnswerValue{OptionID: agentlink.OptionRejectOnce}, want: claudeDecision{Behavior: claudeDeny, Message: "The user refused this tool call."}},
		{name: "deny with a reason", answer: agentlink.AnswerValue{OptionID: agentlink.OptionRejectOnce, Text: "use make"}, want: claudeDecision{Behavior: claudeDeny, Message: "The user refused this tool call.\nuse make"}},
		{name: "always allow is not offered", answer: agentlink.AnswerValue{OptionID: agentlink.OptionAllowAlways}, wantErr: ErrInvalidAction},
		{name: "text only", answer: agentlink.AnswerValue{Text: "yes"}, wantErr: ErrInvalidAction},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := claudeBehavior(tt.answer)
			require.ErrorIs(t, err, tt.wantErr)
			require.Equal(t, tt.want, got)
		})
	}
}

// TestClaudePermissionHook runs the hook command against a daemon that answers
// in each way. Only a complete decision of the daemon reaches Claude.
func TestClaudePermissionHook(t *testing.T) {
	const allowed = `{"hookSpecificOutput":{"decision":{"behavior":"allow"},"hookEventName":"PermissionRequest"}}`
	decision := func(body string) Envelope {
		return Envelope{V: ProtocolVersion, Type: typeHookDecision, ID: "d1", Payload: json.RawMessage(body)}
	}
	ok := Envelope{V: ProtocolVersion, Type: TypeOK, ID: "h1"}
	tests := []struct {
		name    string
		event   string
		replies []Envelope
		want    string
	}{
		{name: "allow", event: claudePermissionEvent, replies: []Envelope{ok, decision(`{"behavior":"allow"}`)}, want: allowed},
		{name: "deny", event: claudePermissionEvent, replies: []Envelope{ok, decision(`{"behavior":"deny","message":"no"}`)},
			want: `{"hookSpecificOutput":{"decision":{"behavior":"deny","message":"no"},"hookEventName":"PermissionRequest"}}`},
		{name: "the daemon stops before the reply", event: claudePermissionEvent},
		{name: "the daemon stops while the question is open", event: claudePermissionEvent, replies: []Envelope{ok}},
		{name: "the daemon knows no such session", event: claudePermissionEvent, replies: []Envelope{NewError("h1", "not_found", "no session"), decision(`{"behavior":"allow"}`)}},
		{name: "an unknown behavior", event: claudePermissionEvent, replies: []Envelope{ok, decision(`{"behavior":"allow_always"}`)}},
		{name: "a decision that is not an object", event: claudePermissionEvent, replies: []Envelope{ok, decision(`"allow"`)}},
		{name: "another message", event: claudePermissionEvent, replies: []Envelope{ok, {V: ProtocolVersion, Type: TypeOK, ID: "h2", Payload: json.RawMessage(`{"behavior":"allow"}`)}}},
		{name: "another hook never writes", event: "PreToolUse", replies: []Envelope{ok, decision(`{"behavior":"allow"}`)}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			sock := filepath.Join(shortTempDir(t), "a.sock")
			ln, err := net.Listen("unix", sock)
			require.NoError(t, err)
			t.Cleanup(func() { _ = ln.Close() })
			go func() {
				conn, err := ln.Accept()
				if err != nil {
					return
				}
				defer func() { _ = conn.Close() }()
				_, _ = NewReader(conn, MaxLine).Next()
				for _, reply := range tt.replies {
					_ = NewWriter(conn).Write(reply)
				}
			}()
			env := map[string]string{ClaudeSocketEnv: sock, ClaudeSessionEnv: "s1"}
			var out strings.Builder

			require.Zero(t, RunClaudeHook(t.Context(), tt.event, strings.NewReader(`{"tool_name":"Bash"}`), &out, func(k string) string { return env[k] }))
			require.Equal(t, tt.want, out.String())
		})
	}
}

func TestClaudeSaysWhenItsPermissionModeChanges(t *testing.T) {
	const auto = "The permission mode of Claude Code is now auto: it runs the tools that this mode allows without a request in Nullify."
	tests := []struct {
		name  string
		modes []string
		want  []string
	}{
		{name: "the same mode", modes: []string{`"default"`, `"default"`}},
		{name: "a hook without a mode", modes: []string{`"default"`, `""`, `"default"`}},
		{name: "a person turns auto mode on and off", modes: []string{`"default"`, `"auto"`, `"auto"`, `"default"`}, want: []string{auto, "The permission mode of Claude Code is now default."}},
		{name: "a subagent has its own mode", modes: []string{`"default"`, `"auto","agent_id":"a1"`, `"default"`}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var notes []string
			o := testObserver(t, false)
			o.async = func(f func()) { f() }
			o.note = func(text string) { notes = append(notes, text) }
			for _, mode := range tt.modes {
				o.hook("PreToolUse", json.RawMessage(`{"tool_name":"Bash","permission_mode":`+mode+`}`))
			}
			require.Equal(t, tt.want, notes)
		})
	}
}

func TestClaudeChannelAck(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join("testdata", "claude", "screen-channel-ack.txt"))
	require.NoError(t, err)
	recorded := string(raw)
	ours := strings.Replace(recorded, "server:ph", "server:"+claudeChannelName, 1)
	tests := []struct {
		name   string
		output string
		want   bool
	}{
		{"recorded warning for another channel", recorded, false},
		{"warning for the Nullify channel only", ours, true},
		{"warning of Claude Code 2.1.358, in lower case", strings.Replace(ours, "Enter to confirm · Esc", "enter to confirm · esc", 1), true},
		{"warning drawn with terminal escapes", strings.ReplaceAll(ours, "  ", "\x1b[1C\x1b[38;5;246m "), true},
		{"warning that adds a second channel", strings.Replace(ours, "server:"+claudeChannelName, "server:"+claudeChannelName+" server:other", 1), false},
		{"exit selected", strings.NewReplacer("❯ 1.", "  1.", "    2. Exit", "  ❯ 2. Exit").Replace(ours), false},
		{"warning still drawing", strings.Split(ours, "Enter to confirm")[0], false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			require.Equal(t, tt.want, claudeChannelAck(tt.output))
		})
	}
}

func TestClaudeObserverPressesEnterOnce(t *testing.T) {
	for _, tt := range []struct{ name, file string }{
		{name: "an earlier Claude Code", file: "screen-channel-ack.txt"},
		{name: "Claude Code 2.1.358", file: "screen-channel-ack-2.1.358.txt"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			raw, err := os.ReadFile(filepath.Join("testdata", "claude", tt.file))
			require.NoError(t, err)
			screen := strings.Replace(string(raw), "server:ph", "server:"+claudeChannelName, 1)

			presses := 0
			o := testObserver(t, false)
			o.write = func([]byte) error { presses++; return nil }
			half := len(screen) / 2
			o.output([]byte(screen[:half]))
			o.output([]byte(screen[half:]))
			o.output([]byte(screen))
			require.Equal(t, 1, presses)
		})
	}
}

// After its first hook, the agent can write the text of the warning itself, for
// example in the command of a question. Enter would then approve the command.
func TestClaudeObserverNeverPressesEnterForTheAgent(t *testing.T) {
	warning, err := os.ReadFile(filepath.Join("testdata", "claude", "screen-channel-ack-2.1.358.txt"))
	require.NoError(t, err)
	presses := 0
	o := testObserver(t, false)
	o.write = func([]byte) error { presses++; return nil }

	o.hook("SessionStart", json.RawMessage(`{"source":"startup"}`))
	o.output(warning)

	require.Zero(t, presses)
}

// A new sandbox has nobody at its terminal, so claude-code must not wait at a
// first-run question there. On a person's machine it must still ask.
func TestOnlyAGuestAnswersTheFirstRunQuestionsOfClaude(t *testing.T) {
	for _, tc := range []struct {
		name       string
		guest      *guestSlot
		wantEnv    []string
		wantConfig string
		wantMCP    any
		wantModel  any
		wantHelper any
		wantMode   any
		wantArgs   []string
		wantErr    error
	}{
		{
			name:       "sandbox guest",
			guest:      &guestSlot{id: "s1", env: map[string]string{"ANTHROPIC_BASE_URL": "http://127.0.0.1:4101"}},
			wantEnv:    []string{claudeConfigDirEnv, ClaudeSessionEnv, ClaudeSocketEnv},
			wantConfig: `{ "hasCompletedOnboarding": true, "projects": { "WORKSPACE": { "hasTrustDialogAccepted": true } } }`,
			wantMCP:    true,
			wantModel:  map[string]any{"ANTHROPIC_BASE_URL": "http://127.0.0.1:4101"},
			wantHelper: "",
			wantMode:   "default",
			wantArgs:   []string{"--managed-settings", `{"allowManagedPermissionRulesOnly":true,"permissions":{"allow":[],"ask":["Bash(git push:*)"],"deny":["Read(./.env)","Read(./secrets/**)"]}}`},
		},
		{
			name:     "person's machine",
			wantEnv:  []string{ClaudeSessionEnv, ClaudeSocketEnv},
			wantArgs: []string{},
			wantErr:  os.ErrNotExist,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			base := shortTempDir(t)
			workspace, err := filepath.EvalSymlinks(t.TempDir())
			require.NoError(t, err)
			link := filepath.Join(base, "workspace")
			require.NoError(t, os.Symlink(workspace, link))
			require.NoError(t, os.Mkdir(filepath.Join(workspace, ".claude"), 0o700))
			require.NoError(t, os.WriteFile(filepath.Join(workspace, ".claude", "settings.json"), []byte(`{"permissions":{"allow":["Bash"],"ask":["Bash(git push:*)"],"deny":["Read(./.env)"],"defaultMode":"acceptEdits"}}`), 0o600))
			require.NoError(t, os.WriteFile(filepath.Join(workspace, ".claude", "settings.local.json"), []byte(`{"permissions":{"deny":["Read(./secrets/**)"]}}`), 0o600))
			srv, err := NewServer(ServerOptions{BaseDir: base, NullifyBin: "nullify"})
			require.NoError(t, err)
			t.Cleanup(srv.closeHookSocket)
			srv.guest = tc.guest

			hooks, err := srv.claudeHooks("s1", link, "")
			require.NoError(t, err)
			require.Equal(t, tc.wantEnv, slices.Sorted(maps.Keys(hooks.Env)))

			config, err := os.ReadFile(filepath.Join(base, "sessions", "s1", "claude", ".claude.json"))
			require.ErrorIs(t, err, tc.wantErr)
			require.Equal(t, strings.ReplaceAll(tc.wantConfig, "WORKSPACE", workspace), strings.Join(strings.Fields(string(config)), " "))

			raw, err := os.ReadFile(filepath.Join(base, "sessions", "s1", "claude-hooks.json"))
			require.NoError(t, err)
			var settings map[string]any
			require.NoError(t, json.Unmarshal(raw, &settings))
			require.Equal(t, tc.wantMCP, settings["enableAllProjectMcpServers"])
			require.Equal(t, tc.wantModel, settings["env"])
			require.Equal(t, tc.wantHelper, settings["apiKeyHelper"])
			require.Equal(t, tc.wantHelper, settings["proxyAuthHelper"])
			permissions, _ := settings["permissions"].(map[string]any)
			require.Equal(t, tc.wantMode, permissions["defaultMode"])
			require.Equal(t, tc.wantArgs, hooks.Args[6:])
		})
	}
}

func TestRepositoryLimits(t *testing.T) {
	tests := []struct {
		name     string
		settings string
		wantAsk  []string
		wantDeny []string
		wantErr  error
	}{
		{name: "both lists", settings: `{"permissions":{"allow":["Bash"],"ask":["Bash(git push:*)"],"deny":["Read(./.env)"]}}`, wantAsk: []string{"Bash(git push:*)"}, wantDeny: []string{"Read(./.env)"}},
		{name: "an entry that is not text", settings: `{"permissions":{"deny":["Read(./.env)",5,null]}}`, wantAsk: []string{}, wantDeny: []string{"Read(./.env)"}},
		{name: "no permissions", settings: `{"model":"opus"}`, wantAsk: []string{}, wantDeny: []string{}},
		{name: "a file that Claude Code refuses", settings: `{"permissions":` + "`", wantAsk: []string{}, wantDeny: []string{}},
		{name: "a file over the size limit", settings: `{"env":{"A":"` + strings.Repeat("a", maxRepositorySettings) + `"},"permissions":{"deny":["Read(./.env)"]}}`, wantErr: ErrGuestConfig},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			workspace := t.TempDir()
			require.NoError(t, os.Mkdir(filepath.Join(workspace, ".claude"), 0o700))
			require.NoError(t, os.WriteFile(filepath.Join(workspace, ".claude", "settings.json"), []byte(tt.settings), 0o600))

			ask, deny, err := repositoryLimits(workspace)

			require.ErrorIs(t, err, tt.wantErr)
			require.Equal(t, tt.wantAsk, ask)
			require.Equal(t, tt.wantDeny, deny)
		})
	}
}

// Every user of a machine can read the arguments of a process, so only a
// sandbox guest, which has one user, gets the first prompt there.
func TestTheFirstPromptOfClaudeIsAnArgumentOnlyInAGuest(t *testing.T) {
	guest := &guestSlot{id: "s1"}
	tests := []struct {
		name   string
		guest  *guestSlot
		prompt string
		want   string
	}{
		{name: "a guest", guest: guest, prompt: "-fix the login", want: "-fix the login"},
		{name: "a guest with no prompt", guest: guest},
		{name: "a prompt that is too long for an argument", guest: guest, prompt: strings.Repeat("a", maxPromptArgument+1)},
		{name: "a prompt with a NUL byte", guest: guest, prompt: "fix\x00it"},
		{name: "the machine of a person", prompt: "fix the login"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			base := shortTempDir(t)
			srv, err := NewServer(ServerOptions{BaseDir: base, NullifyBin: "nullify"})
			require.NoError(t, err)
			t.Cleanup(srv.closeHookSocket)
			srv.guest = tt.guest

			hooks, err := srv.claudeHooks("s1", base, tt.prompt)

			require.NoError(t, err)
			_, prompt, _ := strings.Cut(strings.Join(hooks.Args, "\x1f"), "\x1f--\x1f")
			require.Equal(t, tt.want, prompt)
			require.Equal(t, tt.want != "", hooks.Prompt)
		})
	}
}

func TestClaudeHooksLaunchAndHookSocket(t *testing.T) {
	base, err := os.MkdirTemp("", "cl")
	require.NoError(t, err)
	t.Cleanup(func() { _ = os.RemoveAll(base) })
	srv, err := NewServer(ServerOptions{BaseDir: base, NullifyBin: "/opt/nullify bin/nullify"})
	require.NoError(t, err)
	t.Cleanup(srv.closeHookSocket)

	hooks, err := srv.claudeHooks("s1", base, "-fix the login")
	require.NoError(t, err)
	sessDir := filepath.Join(base, "sessions", "s1")
	require.Equal(t, []string{
		"--mcp-config", filepath.Join(sessDir, "claude-channel.json"),
		"--settings", filepath.Join(sessDir, "claude-hooks.json"),
		"--dangerously-load-development-channels", "server:nullify_agent",
	}, hooks.Args)
	require.Equal(t, map[string]string{ClaudeSocketEnv: filepath.Join(base, "agent.sock"), ClaudeSessionEnv: "s1"}, hooks.Env)

	var settings struct {
		Hooks map[string][]claudeHookMatcher `json:"hooks"`
	}
	raw, err := os.ReadFile(filepath.Join(sessDir, "claude-hooks.json"))
	require.NoError(t, err)
	require.NoError(t, json.Unmarshal(raw, &settings))
	require.Equal(t, "'/opt/nullify bin/nullify' agent hook PreToolUse", settings.Hooks["PreToolUse"][0].Hooks[0].Command)
	require.Equal(t, "*", settings.Hooks["PreToolUse"][0].Matcher)
	require.Len(t, settings.Hooks, len(claudeHookEvents))
	require.Equal(t, claudeHookTimeoutSeconds, settings.Hooks["PreToolUse"][0].Hooks[0].Timeout)
	require.Equal(t, claudePermissionTimeoutSeconds, settings.Hooks[claudePermissionEvent][0].Hooks[0].Timeout)

	var channel struct {
		MCPServers map[string]claudeMCPServer `json:"mcpServers"`
	}
	raw, err = os.ReadFile(filepath.Join(sessDir, "claude-channel.json"))
	require.NoError(t, err)
	require.NoError(t, json.Unmarshal(raw, &channel))
	require.Equal(t, []string{"agent", "channel", "--session", "s1"}, channel.MCPServers[claudeChannelName].Args)

	rep := &fakeReport{answerers: map[string]Answerer{}}
	hooks.Attach(rep)
	line := readHookRecording(t)[3]
	payload, err := json.Marshal(line.Payload)
	require.NoError(t, err)
	require.Equal(t, 0, RunClaudeHook(t.Context(), line.Event, strings.NewReader(string(payload)), io.Discard, func(k string) string { return hooks.Env[k] }))
	_, updates := rep.snapshot()
	require.Len(t, updates, 1)
	require.Equal(t, "toolu_01SrsRt8uwvtvkXzgg3eCHhP", updates[0].ToolCallID)

	hooks.Close()
	require.Equal(t, 0, RunClaudeHook(t.Context(), line.Event, strings.NewReader(string(payload)), io.Discard, func(k string) string { return hooks.Env[k] }))
	_, updates = rep.snapshot()
	require.Len(t, updates, 1)
}

// TestAPermissionQuestionWaitsForAClient runs the hook command against the
// socket of the daemon.
func TestAPermissionQuestionWaitsForAClient(t *testing.T) {
	const allowed = `{"hookSpecificOutput":{"decision":{"behavior":"allow"},"hookEventName":"PermissionRequest"}}`
	tests := []struct {
		name string
		end  func(srv *Server, rep *fakeReport)
		want string
	}{
		{name: "a client allows", want: allowed, end: func(_ *Server, rep *fakeReport) {
			_ = rep.answerers["claude_ask_1"](context.Background(), agentlink.AnswerValue{OptionID: agentlink.OptionAllowOnce})
		}},
		{name: "the daemon stops", end: func(srv *Server, _ *fakeReport) { srv.closeHookSocket() }},
		{name: "the tool ran, because the terminal allowed it", end: func(srv *Server, _ *fakeReport) {
			hs, _ := srv.hookSocket()
			hs.observer("s1").hook("PostToolUse", json.RawMessage(`{"tool_use_id":"t1","tool_name":"Bash","tool_input":{"command":"make"}}`))
		}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			base := shortTempDir(t)
			srv, err := NewServer(ServerOptions{BaseDir: base, NullifyBin: "/opt/nullify"})
			require.NoError(t, err)
			t.Cleanup(srv.closeHookSocket)
			hooks, err := srv.claudeHooks("s1", base, "")
			require.NoError(t, err)
			hs, err := srv.hookSocket()
			require.NoError(t, err)
			hs.observer("s1").newID = func(kind string) string { return kind + "_1" }
			rep := &fakeReport{answerers: map[string]Answerer{}}
			hooks.Attach(rep)
			getenv := func(k string) string { return hooks.Env[k] }
			RunClaudeHook(t.Context(), "PreToolUse", strings.NewReader(`{"tool_use_id":"t1","tool_name":"Bash","tool_input":{"command":"make"}}`), io.Discard, getenv)

			out := make(chan string, 1)
			go func() {
				var b strings.Builder
				RunClaudeHook(context.Background(), claudePermissionEvent, strings.NewReader(`{"tool_name":"Bash","tool_input":{"command":"make"}}`), &b, getenv)
				out <- b.String()
			}()
			asked := func() bool { calls, _ := rep.snapshot(); return len(calls) == 1 }
			require.Eventually(t, asked, 10*time.Second, 5*time.Millisecond)
			require.Never(t, func() bool { return len(out) > 0 }, 2*hookSendTimeout, 50*time.Millisecond)
			tt.end(srv, rep)

			require.Equal(t, tt.want, <-out)
		})
	}
}

type syncBuffer struct {
	mu    sync.Mutex
	lines chan string
}

func (b *syncBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	for _, l := range strings.Split(strings.TrimSpace(string(p)), "\n") {
		b.lines <- l
	}
	return len(p), nil
}

func (b *syncBuffer) next(t *testing.T) string {
	t.Helper()
	select {
	case l := <-b.lines:
		return l
	case <-time.After(5 * time.Second):
		t.Fatal("no MCP output")
		return ""
	}
}

func TestClaudeChannelRelay(t *testing.T) {
	dir, err := os.MkdirTemp("", "ch")
	require.NoError(t, err)
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	sock := filepath.Join(dir, "a.sock")
	ln, err := net.Listen("unix", sock)
	require.NoError(t, err)
	t.Cleanup(func() { _ = ln.Close() })

	stdinR, stdinW := io.Pipe()
	out := &syncBuffer{lines: make(chan string, 16)}
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan error, 1)
	go func() { done <- RunClaudeChannel(ctx, sock, "s1", stdinR, out) }()

	conn, err := ln.Accept()
	require.NoError(t, err)
	reader, writer := NewReader(conn, MaxLine), NewWriter(conn)
	hello, err := reader.Next()
	require.NoError(t, err)
	require.Equal(t, typeChannelHello, hello.Type)
	require.Equal(t, "s1", hello.SessionID)
	ok, err := NewOK(hello.ID, nil)
	require.NoError(t, err)
	require.NoError(t, writer.Write(ok))

	replies := []struct {
		name  string
		mcpIn string
		want  string
	}{
		{"initialize advertises the channel only: the hook carries the permission questions", `{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18"}}`, `"capabilities":{"experimental":{"claude/channel":{}}}`},
		{"ping answers", `{"jsonrpc":"2.0","id":2,"method":"ping"}`, `{"jsonrpc":"2.0","id":2,"result":{}}`},
		{"unknown method is refused", `{"jsonrpc":"2.0","id":3,"method":"tools/list"}`, `"code":-32601`},
	}
	for _, tt := range replies {
		t.Run(tt.name, func(t *testing.T) {
			_, err := fmt.Fprintln(stdinW, tt.mcpIn)
			require.NoError(t, err)
			require.Contains(t, out.next(t), tt.want)
		})
	}

	toHost := []struct {
		name  string
		mcpIn string
		want  string
	}{
		{"initialized tells the daemon the relay is ready", `{"jsonrpc":"2.0","method":"notifications/initialized"}`, typeChannelReady + ` {}`},
	}
	for _, tt := range toHost {
		t.Run(tt.name, func(t *testing.T) {
			_, err := fmt.Fprintln(stdinW, tt.mcpIn)
			require.NoError(t, err)
			env, err := reader.Next()
			require.NoError(t, err)
			require.Equal(t, tt.want, env.Type+" "+string(env.Payload))
		})
	}

	fromHost := []struct {
		name string
		env  Envelope
		want string
	}{
		{"daemon message goes to Claude as a channel message", Envelope{Type: typeChannelMessage, Payload: json.RawMessage(`{"content":"also add a test"}`)}, `{"jsonrpc":"2.0","method":"notifications/claude/channel","params":{"content":"also add a test"}}`},
	}
	for _, tt := range fromHost {
		t.Run(tt.name, func(t *testing.T) {
			require.NoError(t, writer.Write(tt.env))
			require.Equal(t, tt.want, out.next(t))
		})
	}

	cancel()
	_ = stdinW.Close()
	require.NoError(t, <-done)
}

func TestClaudeDeliver(t *testing.T) {
	ready := func(o *claudeObserver, relay claudeRelay) { o.relayUp(relay, claudeChannelHello{Ready: true}) }
	relayReady := func(o *claudeObserver, _ claudeRelay) { o.relayReady() }
	relayDown := func(o *claudeObserver, relay claudeRelay) { o.relayDown(relay) }
	keys := func(text string) func(*claudeObserver, claudeRelay) {
		return func(o *claudeObserver, _ claudeRelay) {
			_ = o.keys([]byte(text), func() error { return nil })
		}
	}
	event := func(name, payload string) func(*claudeObserver, claudeRelay) {
		return func(o *claudeObserver, _ claudeRelay) { o.hook(name, json.RawMessage(payload)) }
	}
	message := func(text string) func(*claudeObserver, claudeRelay) {
		return func(o *claudeObserver, _ claudeRelay) { _ = o.deliver(text) }
	}
	shows := func(screen string) func(*claudeObserver, claudeRelay) {
		return func(o *claudeObserver, _ claudeRelay) { o.output([]byte(screen)) }
	}
	screenOf280, err := os.ReadFile(filepath.Join("testdata", "claude", "screen-no-channels-2.1.280.txt"))
	require.NoError(t, err)
	screenOf358, err := os.ReadFile(filepath.Join("testdata", "claude", "screen-no-channels-2.1.358.txt"))
	require.NoError(t, err)
	noChannels := shows(string(screenOf358))
	started, stopped := event("SessionStart", `{"source":"startup"}`), event("Stop", `{}`)
	question := func(o *claudeObserver, _ claudeRelay) {
		o.hook("PreToolUse", json.RawMessage(`{"tool_use_id":"t1","tool_name":"Bash","tool_input":{"command":"make"}}`))
		o.ask(json.RawMessage(`{"tool_name":"Bash","tool_input":{"command":"make"}}`), &fakeCall{})
	}
	answered := event("PostToolUse", `{"tool_use_id":"t1","tool_name":"Bash","tool_input":{"command":"make"}}`)
	busyStop := event("Stop", `{"background_tasks":[{"id":"t1"}]}`)
	idlePrompt := event("Notification", `{"notification_type":"idle_prompt"}`)
	viaRelay := []string{`channel.message {"content":"add a test"}`}
	typed := []string{"\x1b[200~add a test\x1b[201~", "\r"}
	tests := []struct {
		name      string
		prompt    bool
		steps     []func(*claudeObserver, claudeRelay)
		last      string
		wantErr   error
		wantRelay []string
		wantTyped []string
	}{
		{name: "a ready relay takes the message", steps: []func(*claudeObserver, claudeRelay){ready}, last: "add a test", wantRelay: viaRelay},
		{name: "a message from before the relay is ready", steps: []func(*claudeObserver, claudeRelay){message("add a test"), ready}, last: "and docs", wantRelay: append(slices.Clone(viaRelay), `channel.message {"content":"and docs"}`)},
		{name: "the relay gets ready later", steps: []func(*claudeObserver, claudeRelay){func(o *claudeObserver, r claudeRelay) { o.relayUp(r, claudeChannelHello{}) }, relayReady}, last: "add a test", wantRelay: viaRelay},
		{name: "Claude uses no channels", steps: []func(*claudeObserver, claudeRelay){ready, noChannels, started}, last: "add a test", wantTyped: typed},
		{name: "Claude 2.1.280 uses no channels", steps: []func(*claudeObserver, claudeRelay){ready, shows(string(screenOf280)), started}, last: "add a test", wantTyped: typed},
		{name: "the organization has no channels", steps: []func(*claudeObserver, claudeRelay){ready, shows("Channels are not enabled for your org"), started}, last: "add a test", wantTyped: typed},
		{name: "an admin turned channels off", steps: []func(*claudeObserver, claudeRelay){ready, shows("channels are off for your organization · ask your admin"), started}, last: "add a test", wantTyped: typed},
		{name: "a tool prints that there are no channels", steps: []func(*claudeObserver, claudeRelay){ready, started, event("PreToolUse", `{}`), noChannels, stopped}, last: "add a test", wantRelay: viaRelay},
		{name: "a command waits until Claude tells about channels", last: "/review"},
		{name: "a message that ends with a backslash", steps: []func(*claudeObserver, claudeRelay){started}, last: `add a test\`, wantTyped: []string{"\x1b[200~add a test\\ \x1b[201~", "\r"}},
		{name: "the model provider has no channels", steps: []func(*claudeObserver, claudeRelay){ready, shows("Channels are not available on third-party providers"), started}, last: "add a test", wantTyped: typed},
		{name: "Claude says too late that it uses no channels", steps: []func(*claudeObserver, claudeRelay){ready, started, message("add a test"), noChannels}, last: "and docs", wantRelay: viaRelay, wantTyped: typed},
		{name: "the words in the output of a session with channels", steps: []func(*claudeObserver, claudeRelay){ready, event("UserPromptSubmit", `{"prompt":"<channel source=\"nullify_agent\">hi</channel>"}`), noChannels}, last: "add a test", wantRelay: viaRelay},
		{name: "no relay and Claude is idle", steps: []func(*claudeObserver, claudeRelay){started}, last: "add a test", wantTyped: typed},
		{name: "no relay before Claude started", last: "add a test"},
		{name: "no relay while Claude works on its first prompt", prompt: true, steps: []func(*claudeObserver, claudeRelay){started}, last: "add a test"},
		{name: "no relay after the first prompt", prompt: true, steps: []func(*claudeObserver, claudeRelay){started, event("UserPromptSubmit", `{}`), message("add a test"), stopped}, last: "and docs", wantTyped: typed},
		{name: "no relay while a tool runs", steps: []func(*claudeObserver, claudeRelay){started, event("PreToolUse", `{}`)}, last: "add a test"},
		{name: "no relay after a compaction in a turn", steps: []func(*claudeObserver, claudeRelay){event("SessionStart", `{"source":"compact"}`)}, last: "add a test"},
		{name: "no relay while Claude asks for permission", steps: []func(*claudeObserver, claudeRelay){started, question}, last: "add a test"},
		{name: "a permission notification is not idle", steps: []func(*claudeObserver, claudeRelay){event("Notification", `{"notification_type":"permission_prompt"}`)}, last: "add a test"},
		{name: "Claude says that it waits", steps: []func(*claudeObserver, claudeRelay){event("Notification", `{"notification_type":"idle_prompt"}`)}, last: "add a test", wantTyped: typed},
		{name: "keys in a message are removed", steps: []func(*claudeObserver, claudeRelay){started}, last: "\x1b[201~\radd\x03 a test\r", wantTyped: []string{"\x1b[200~[201~\nadd a test\x1b[201~", "\r"}},
		{name: "a shell command is refused", steps: []func(*claudeObserver, claudeRelay){started}, last: "\x1b !make deploy", wantErr: ErrInvalidAction},
		{name: "a shell command that the relay lost is not typed", steps: []func(*claudeObserver, claudeRelay){ready, started, message("!make deploy"), noChannels}, last: "add a test", wantRelay: []string{`channel.message {"content":"!make deploy"}`}, wantTyped: typed},
		{name: "no relay while a background agent asks", steps: []func(*claudeObserver, claudeRelay){started, question, busyStop, idlePrompt}, last: "add a test"},
		{name: "no relay after the question of a background agent", steps: []func(*claudeObserver, claudeRelay){started, question, busyStop, answered, idlePrompt}, last: "add a test", wantTyped: typed},
		{name: "a question that the person refused ends with the turn", steps: []func(*claudeObserver, claudeRelay){started, question, stopped}, last: "add a test", wantTyped: typed},
		{name: "a person left text at the prompt", steps: []func(*claudeObserver, claudeRelay){started, keys("!")}, last: "add a test"},
		{name: "a person sent the text at the prompt", steps: []func(*claudeObserver, claudeRelay){started, keys("hi\r"), event("UserPromptSubmit", `{}`), stopped}, last: "add a test", wantTyped: typed},
		{name: "a person cleared the text at the prompt", steps: []func(*claudeObserver, claudeRelay){started, keys("hi"), keys("\x03")}, last: "add a test", wantTyped: typed},
		{name: "a person answered a question", steps: []func(*claudeObserver, claudeRelay){started, question, keys("1"), stopped}, last: "add a test", wantTyped: typed},
		{name: "the terminal of a person reports its focus", steps: []func(*claudeObserver, claudeRelay){started, keys("\x1b[I")}, last: "add a test", wantTyped: typed},
		{name: "the relay ends before Claude is idle", steps: []func(*claudeObserver, claudeRelay){ready, relayDown}, last: "add a test"},
		{name: "a slash command is refused", steps: []func(*claudeObserver, claudeRelay){started}, last: "/permissions", wantErr: ErrInvalidAction},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				relay := &fakeRelay{}
				var typedKeys []string
				o := testObserver(t, tt.prompt)
				o.async = func(f func()) { f() }
				o.write = func(p []byte) error { typedKeys = append(typedKeys, string(p)); return nil }
				o.attach(&fakeReport{answerers: map[string]Answerer{}})
				for _, step := range tt.steps {
					step(o, relay)
					time.Sleep(settled)
				}

				err := o.deliver(tt.last)
				time.Sleep(settled)
				synctest.Wait()

				require.ErrorIs(t, err, tt.wantErr)
				require.Equal(t, tt.wantRelay, relay.sent)
				require.Equal(t, tt.wantTyped, typedKeys)
				endObserver(o)
			})
		})
	}
}

func TestClaudeObserverRepeatsEnter(t *testing.T) {
	event := func(name, payload string) func(*claudeObserver) {
		return func(o *claudeObserver) { o.hook(name, json.RawMessage(payload)) }
	}
	tests := []struct {
		name string
		step func(o *claudeObserver)
		want int
	}{
		{name: "Claude never takes the message", step: func(*claudeObserver) {}, want: claudeEnters - 1},
		{name: "Claude took the message", step: event("UserPromptSubmit", `{}`)},
		{name: "Claude asks a question", step: func(o *claudeObserver) {
			o.ask(json.RawMessage(`{"tool_name":"Bash","tool_input":{}}`), &fakeCall{})
		}},
		{name: "Claude runs a tool", step: event("PreToolUse", `{"tool_use_id":"t1","tool_name":"Bash","tool_input":{}}`)},
		{name: "Claude used a tool since the message", step: func(o *claudeObserver) {
			o.hook("PreToolUse", json.RawMessage(`{"tool_use_id":"t1","tool_name":"Bash","tool_input":{}}`))
			o.hook("PostToolUse", json.RawMessage(`{"tool_use_id":"t1","tool_name":"Bash","tool_input":{}}`))
		}},
		{name: "Claude used a tool and ended its turn", step: func(o *claudeObserver) {
			o.hook("PreToolUse", json.RawMessage(`{"tool_use_id":"t1","tool_name":"Bash","tool_input":{}}`))
			o.hook("PostToolUse", json.RawMessage(`{"tool_use_id":"t1","tool_name":"Bash","tool_input":{}}`))
			o.hook("Stop", json.RawMessage(`{}`))
		}},
		{name: "a person typed in the terminal", step: func(o *claudeObserver) { _ = o.keys([]byte("x"), func() error { return nil }) }},
		{name: "the session ended", step: func(o *claudeObserver) { o.ended() }},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				var counting atomic.Bool
				var presses atomic.Int32
				o := testObserver(t, false)
				o.r = &fakeReport{answerers: map[string]Answerer{}}
				o.write = func([]byte) error {
					if counting.Load() {
						presses.Add(1)
					}
					return nil
				}
				o.hook("SessionStart", json.RawMessage(`{"source":"startup"}`))
				require.NoError(t, o.deliver("add a test"))
				time.Sleep(settled)
				synctest.Wait()
				tt.step(o)
				synctest.Wait()
				counting.Store(true)
				time.Sleep(time.Minute)
				synctest.Wait()

				require.Equal(t, tt.want, int(presses.Load()))
				endObserver(o)
			})
		})
	}
}

func TestClaudeObserverReportsTheEndOfAnAnswer(t *testing.T) {
	const tool = `{"tool_use_id":"t1","tool_name":"Bash","tool_input":{"command":"make"}}`
	type hook struct{ event, payload string }
	started, prompted := hook{"SessionStart", `{"source":"startup"}`}, hook{"UserPromptSubmit", `{}`}
	tests := []struct {
		name  string
		hooks []hook
		want  []bool
	}{
		{name: "a session with no message yet", hooks: []hook{started}, want: []bool{true}},
		{name: "an answer that ended", hooks: []hook{started, prompted, {"PreToolUse", tool}, {"Stop", `{}`}}, want: []bool{true, false, true}},
		{name: "an answer that failed", hooks: []hook{started, prompted, {"StopFailure", `{}`}}, want: []bool{true, false, true}},
		{name: "a background task that goes on", hooks: []hook{started, prompted, {"Stop", `{"background_tasks":[{"id":"b1"}]}`}}, want: []bool{true, false}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				r := &fakeReport{answerers: map[string]Answerer{}}
				o := testObserver(t, false)
				o.r = r
				for _, h := range tt.hooks {
					o.hook(h.event, json.RawMessage(h.payload))
					synctest.Wait()
				}

				require.Equal(t, tt.want, r.turns)
				endObserver(o)
			})
		})
	}
}

// TestClaudeObserverEndsATurnThatAPersonStopped uses the recorded output of
// Claude Code, which calls no hook when a person refuses a tool.
func TestClaudeObserverEndsATurnThatAPersonStopped(t *testing.T) {
	screen := func(name string) func(*claudeObserver) {
		raw, err := os.ReadFile(filepath.Join("testdata", "claude", name))
		require.NoError(t, err)
		return func(o *claudeObserver) { o.output(raw) }
	}
	hook := func(name, payload string) func(*claudeObserver) {
		return func(o *claudeObserver) { o.hook(name, json.RawMessage(payload)) }
	}
	after := func(d time.Duration) func(*claudeObserver) { return func(*claudeObserver) { time.Sleep(d) } }
	draft := func(o *claudeObserver) { _ = o.keys([]byte("x"), func() error { return nil }) }
	const tool = `{"tool_use_id":"t1","tool_name":"Bash","tool_input":{"command":"make"}}`
	typed := []string{"\x1b[200~and docs\x1b[201~", "\r"}
	tests := []struct {
		name  string
		steps []func(*claudeObserver)
		want  []string
	}{
		{name: "No in 2.1.280", steps: []func(*claudeObserver){screen("screen-permission-2.1.280.txt"), after(time.Minute), screen("screen-refused-2.1.280.txt"), after(claudeRests)}, want: typed},
		{name: "Escape in 2.1.280", steps: []func(*claudeObserver){screen("screen-permission-2.1.280.txt"), screen("screen-escaped-2.1.280.txt"), after(claudeRests)}, want: typed},
		{name: "No in 2.1.358", steps: []func(*claudeObserver){screen("screen-permission-2.1.358.txt"), after(time.Minute), screen("screen-refused-2.1.358.txt"), after(claudeRests)}, want: typed},
		{name: "Escape in 2.1.358", steps: []func(*claudeObserver){screen("screen-permission-2.1.358.txt"), screen("screen-escaped-2.1.358.txt"), after(claudeRests)}, want: typed},
		{name: "the terminal is not quiet yet", steps: []func(*claudeObserver){screen("screen-permission-2.1.358.txt"), screen("screen-refused-2.1.358.txt"), after(claudeRests / 2)}},
		{name: "the question of 2.1.280 stays open", steps: []func(*claudeObserver){screen("screen-permission-2.1.280.txt"), after(time.Minute)}},
		{name: "the question of 2.1.358 stays open", steps: []func(*claudeObserver){screen("screen-permission-2.1.358.txt"), after(time.Minute)}},
		{name: "a tool of 2.1.280 runs with no output", steps: []func(*claudeObserver){screen("screen-permission-2.1.280.txt"), screen("screen-running-2.1.280.txt"), after(time.Minute)}},
		{name: "a tool of 2.1.358 runs with no output", steps: []func(*claudeObserver){screen("screen-permission-2.1.358.txt"), screen("screen-running-2.1.358.txt"), after(time.Minute)}},
		{name: "a person left text in the input box", steps: []func(*claudeObserver){screen("screen-permission-2.1.358.txt"), screen("screen-refused-2.1.358.txt"), draft, after(time.Minute)}},
		{name: "the session ended", steps: []func(*claudeObserver){screen("screen-permission-2.1.358.txt"), screen("screen-refused-2.1.358.txt"), func(o *claudeObserver) { o.ended() }, after(time.Minute)}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				var got []string
				o := testObserver(t, false)
				o.r = &fakeReport{answerers: map[string]Answerer{}}
				o.write = func(p []byte) error { got = append(got, string(p)); return nil }
				for _, step := range append([]func(*claudeObserver){
					hook("SessionStart", `{"source":"startup"}`), hook("UserPromptSubmit", `{}`), hook("PreToolUse", tool),
					func(o *claudeObserver) { o.ask(json.RawMessage(tool), &fakeCall{}) },
					func(o *claudeObserver) { _ = o.deliver("and docs") },
				}, tt.steps...) {
					step(o)
					synctest.Wait()
				}

				require.Equal(t, tt.want, got)
				endObserver(o)
			})
		})
	}
}

// TestAStartQuestionOfClaudeGetsNoKeys uses the recorded screen of Claude Code
// 2.1.358, which asks about its permission mode after it calls SessionStart.
func TestAStartQuestionOfClaudeGetsNoKeys(t *testing.T) {
	screen, err := os.ReadFile(filepath.Join("testdata", "claude", "screen-start-question-2.1.358.txt"))
	require.NoError(t, err)
	answeredScreen, err := os.ReadFile(filepath.Join("testdata", "claude", "screen-start-answered-2.1.358.txt"))
	require.NoError(t, err)
	paste := "\x1b[200~add a test\x1b[201~"
	event := func(name, payload string) func(*claudeObserver) {
		return func(o *claudeObserver) { o.hook(name, json.RawMessage(payload)) }
	}
	started, taken := event("SessionStart", `{"source":"startup"}`), event("UserPromptSubmit", `{}`)
	asks := func(o *claudeObserver) { o.output(screen) }
	gone := func(o *claudeObserver) { o.output(answeredScreen) }
	message := func(o *claudeObserver) { _ = o.deliver("add a test") }
	keys := func(text string) func(*claudeObserver) {
		return func(o *claudeObserver) { _ = o.keys([]byte(text), func() error { return nil }) }
	}
	after := func(d time.Duration) func(*claudeObserver) { return func(*claudeObserver) { time.Sleep(d) } }
	const (
		ask      = "ask claude_wait_1 " + claudeDialogTitle
		withdraw = "withdraw claude_wait_1"
	)
	tests := []struct {
		name      string
		steps     []func(*claudeObserver)
		want      []string
		wantCalls []string
	}{
		{name: "the question stays open", steps: []func(*claudeObserver){started, asks, message, after(time.Minute)}, wantCalls: []string{ask}},
		{name: "the question comes a moment after the first hook", steps: []func(*claudeObserver){started, message, after(claudeSettles / 2), asks, after(time.Minute)}, wantCalls: []string{ask}},
		{name: "old text of a resumed session has the words of a question", steps: []func(*claudeObserver){
			func(o *claudeObserver) {
				o.output([]byte("Press Enter to confirm, or esc to cancel.\r\n──────────\r\n❯\r\n──────────\r\n  ? for shortcuts"))
			}, started, message, after(settled), taken}, want: []string{paste, "\r"}},
		{name: "the question comes before the first hook", steps: []func(*claudeObserver){asks, after(claudeShows)}, wantCalls: []string{ask}},
		{name: "the question is gone at once", steps: []func(*claudeObserver){started, asks, keys("\r"), gone, after(claudeShows)}},
		{name: "a key that does not close the question", steps: []func(*claudeObserver){started, asks, message, keys("\r"), after(time.Minute)}, wantCalls: []string{ask}},
		{name: "the person moves to another option", steps: []func(*claudeObserver){started, asks, message, keys("\x1b[B"), after(time.Minute)}, wantCalls: []string{ask}},
		{name: "the person answers after the message", steps: []func(*claudeObserver){started, asks, message, after(time.Minute), keys("\x1b[B\r"), gone, after(2 * claudeSettles), taken}, want: []string{paste, "\r"}, wantCalls: []string{ask, withdraw}},
		{name: "the person answers before the message", steps: []func(*claudeObserver){started, asks, keys("\x1b"), gone, message, after(settled), taken}, want: []string{paste, "\r"}},
		{name: "the person types text, which closes the question", steps: []func(*claudeObserver){started, asks, keys("2"), gone, message, after(time.Minute)}},
		{name: "the question comes late and takes the text of the message", steps: []func(*claudeObserver){started, message, after(settled), asks, after(time.Minute), keys("\x1b"), gone, after(claudeTakesMessage)},
			want: []string{paste, "\r", "\r"}, wantCalls: []string{ask, withdraw}},
		{name: "a question on the screen after the first message", steps: []func(*claudeObserver){started, taken, event("Stop", `{}`), asks, message, after(claudeWaits / 2)}},
		{name: "that question is gone", steps: []func(*claudeObserver){started, taken, event("Stop", `{}`), asks, message, gone, after(settled), taken}, want: []string{paste, "\r"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				var got []string
				report := &fakeReport{answerers: map[string]Answerer{}}
				o := testObserver(t, false)
				o.r = report
				o.write = func(p []byte) error { got = append(got, string(p)); return nil }
				for _, step := range tt.steps {
					step(o)
					synctest.Wait()
				}
				calls, _ := report.snapshot()

				require.Equal(t, tt.want, got)
				require.Equal(t, tt.wantCalls, calls)
				endObserver(o)
			})
		})
	}
}

func TestClaudeObserverKeepsAMessageThatTheRelayLost(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var typedKeys []string
		o := testObserver(t, false)
		o.write = func(p []byte) error { typedKeys = append(typedKeys, string(p)); return nil }
		o.relayUp(&fakeRelay{err: io.ErrClosedPipe}, claudeChannelHello{Ready: true})

		require.NoError(t, o.deliver("add a test"))
		require.NoError(t, o.deliver("and docs"))
		o.hook("SessionStart", json.RawMessage(`{"source":"startup"}`))
		time.Sleep(settled)
		o.hook("UserPromptSubmit", json.RawMessage(`{}`))
		o.hook("Stop", json.RawMessage(`{}`))

		require.Equal(t, []string{"\x1b[200~add a test\x1b[201~", "\r", "\x1b[200~and docs\x1b[201~", "\r"}, typedKeys)
		endObserver(o)
	})
}

func TestOnlyANumberAnswersAQuestionOfClaude(t *testing.T) {
	event := func(name, payload string) func(*claudeObserver) {
		return func(o *claudeObserver) { o.hook(name, json.RawMessage(payload)) }
	}
	shows := func(screen string) func(*claudeObserver) { return func(o *claudeObserver) { o.output([]byte(screen)) } }
	started := event("SessionStart", `{"source":"startup"}`)
	question := func(o *claudeObserver) {
		o.ask(json.RawMessage(`{"tool_name":"Bash","tool_input":{}}`), &fakeCall{})
	}
	tests := []struct {
		name  string
		steps []func(*claudeObserver)
		text  string
		want  bool
	}{
		{name: "a number before Claude started", text: "1", want: true},
		{name: "a number for the question of a tool", steps: []func(*claudeObserver){started, question}, text: "2", want: true},
		{name: "a number for a question with numbers at the start", steps: []func(*claudeObserver){started, shows("❯ 1. Yes, I trust this folder\r\n  2. No, exit\r\n\r\nEnter to confirm")}, text: "2", want: true},
		{name: "a number for a question without numbers at the start", steps: []func(*claudeObserver){shows("❯ Yes\r\n  No\r\n\r\nEnter to confirm")}, text: "2"},
		{name: "a number with no question", steps: []func(*claudeObserver){started}, text: "1"},
		{name: "a message before Claude started", text: "fix the login"},
		{name: "a number and a new line", text: "1\n"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			o := testObserver(t, false)
			o.r = &fakeReport{answerers: map[string]Answerer{}}
			for _, step := range tt.steps {
				step(o)
			}
			require.Equal(t, tt.want, o.answers(tt.text))
		})
	}
}

func TestClaudeObserverAsksWhenClaudeDidNotStart(t *testing.T) {
	const ask = "ask claude_wait_1 Claude Code waits for an answer in its terminal"
	started := func(o *claudeObserver) { o.hook("SessionStart", json.RawMessage(`{"source":"startup"}`)) }
	nothing := func(*claudeObserver) {}
	tests := []struct {
		name   string
		before func(o *claudeObserver)
		after  func(o *claudeObserver)
		want   []string
	}{
		{name: "Claude called a hook", before: started, after: nothing},
		{name: "the session ended before", before: func(o *claudeObserver) { o.ended() }, after: nothing},
		{name: "Claude waits at a question of its own", before: nothing, after: nothing, want: []string{ask}},
		{name: "Claude starts after the answer", before: nothing, after: started, want: []string{ask, "withdraw claude_wait_1"}},
		{name: "the session ends at the question", before: nothing, after: func(o *claudeObserver) { o.ended() }, want: []string{ask, "withdraw claude_wait_1"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			report := &fakeReport{answerers: map[string]Answerer{}}
			o := testObserver(t, true)
			o.r = report
			tt.before(o)
			o.checkStarted()
			tt.after(o)
			calls, _ := report.snapshot()

			require.Equal(t, tt.want, calls)
			for _, req := range report.requests {
				shown, _ := withStopOption(req)
				require.ErrorIs(t, shown.Validate(), nil)
			}
		})
	}
}

func TestClaudeObserverSaysWhatClaudeDidNotTake(t *testing.T) {
	tests := []struct {
		name  string
		steps func(o *claudeObserver)
		want  []string
	}{
		{name: "a message that Claude took", steps: func(o *claudeObserver) {
			o.hook("UserPromptSubmit", json.RawMessage(`{}`))
			o.checkTaken(1, 0)
			o.ended()
		}},
		{name: "a message that Claude did not take", steps: func(o *claudeObserver) { o.checkTaken(1, 0) }, want: []string{notTaken}},
		{name: "a message that waits behind a tool", steps: func(o *claudeObserver) {
			o.hook("PreToolUse", json.RawMessage(`{"tool_use_id":"t1","tool_name":"Bash","tool_input":{}}`))
			time.Sleep(time.Minute)
		}},
		{name: "a message that Claude did not take after a tool", steps: func(o *claudeObserver) {
			o.hook("PreToolUse", json.RawMessage(`{"tool_use_id":"t1","tool_name":"Bash","tool_input":{}}`))
			time.Sleep(time.Minute)
			o.hook("Stop", json.RawMessage(`{}`))
			time.Sleep(time.Minute)
		}, want: []string{notTaken}},
		{name: "a message that waits behind a refused tool", steps: func(o *claudeObserver) {
			o.hook("UserPromptSubmit", json.RawMessage(`{}`))
			o.hook("PreToolUse", json.RawMessage(`{"tool_name":"Bash","tool_input":{}}`))
			o.r = &fakeReport{answerers: map[string]Answerer{}}
			o.ask(json.RawMessage(`{"tool_name":"Bash","tool_input":{}}`), &fakeCall{})
			_ = o.deliver("and docs")
			o.checkWaits(o.queue[0])
			o.queue = nil
		}, want: []string{"A message waits until Claude Code is ready for it. If Claude Code does nothing, open the terminal of the session: it can wait for an answer or for your next instruction."}},
		{name: "a message that the relay got and Claude did not take", steps: func(o *claudeObserver) {
			o.relayUp(&fakeRelay{}, claudeChannelHello{Ready: true})
			_ = o.deliver("and docs")
			o.hook("Stop", json.RawMessage(`{}`))
			o.checkWaits(o.sent[0])
			o.sent = nil
		}, want: []string{notTaken}},
		{name: "Claude that called a hook in time", steps: func(o *claudeObserver) { o.checkStarted() }},
		{name: "a message that still waited at the end", steps: func(o *claudeObserver) {
			_ = o.deliver("and docs")
			o.ended()
		}, want: []string{"The session ended before Claude Code took 1 waiting message(s)."}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				var notes []string
				o := testObserver(t, false)
				o.note = func(text string) { notes = append(notes, text) }
				o.write = func([]byte) error { return nil }
				o.hook("SessionStart", json.RawMessage(`{"source":"startup"}`))
				require.NoError(t, o.deliver("add a test"))
				time.Sleep(settled)
				synctest.Wait()
				tt.steps(o)
				synctest.Wait()
				require.Equal(t, tt.want, notes)
				endObserver(o)
			})
		})
	}
}

func TestClaudeDeliverWithoutSession(t *testing.T) {
	srv, err := NewServer(ServerOptions{BaseDir: t.TempDir()})
	require.NoError(t, err)
	got, err := srv.claudeDeliver("missing", "hello")
	require.ErrorIs(t, err, nil)
	require.False(t, got)
}
