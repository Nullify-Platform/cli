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
	"testing"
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
}

func (f *fakeReport) Update(u agentwire.SessionUpdate) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.updates = append(f.updates, u)
}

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
}

func (f *fakeRelay) send(typ string, body any) error {
	raw, err := json.Marshal(body)
	if err != nil {
		return err
	}
	f.sent = append(f.sent, typ+" "+string(raw))
	return nil
}

type observerStep func(t *testing.T, o *claudeObserver, rep *fakeReport)

func permStep(id, tool string) observerStep {
	return func(_ *testing.T, o *claudeObserver, _ *fakeReport) {
		o.permission(claudePermission{RequestID: id, ToolName: tool, Description: "run a command", InputPreview: "touch p1.txt"})
	}
}

func hookStep(event string, payload string) observerStep {
	return func(_ *testing.T, o *claudeObserver, _ *fakeReport) {
		o.hook(event, json.RawMessage(payload))
	}
}

func recordedStep(line int) observerStep {
	return func(t *testing.T, o *claudeObserver, _ *fakeReport) {
		l := readHookRecording(t)[line]
		o.hook(l.Event, l.Payload)
	}
}

func answerStep(id, option string) observerStep {
	return func(t *testing.T, _ *claudeObserver, rep *fakeReport) {
		require.NoError(t, rep.answerers[id](t.Context(), agentlink.AnswerValue{OptionID: option}))
	}
}

func TestClaudeObserverRequests(t *testing.T) {
	const bashPostToolUse = 6
	const stop = 7
	tests := []struct {
		name      string
		steps     []observerStep
		wantCalls []string
		wantRelay []string
	}{
		{
			name:      "answer from a client sends a verdict and no host answer",
			steps:     []observerStep{permStep("r1", "Bash"), answerStep("ch_r1", agentlink.OptionAllowOnce), recordedStep(bashPostToolUse)},
			wantCalls: []string{"ask ch_r1 Claude Code wants to use Bash"},
			wantRelay: []string{`channel.verdict {"request_id":"r1","behavior":"allow"}`, `channel.forget {"request_id":"r1"}`},
		},
		{
			name:      "reject from a client sends deny",
			steps:     []observerStep{permStep("r1", "Bash"), answerStep("ch_r1", agentlink.OptionRejectAlways), recordedStep(stop)},
			wantCalls: []string{"ask ch_r1 Claude Code wants to use Bash"},
			wantRelay: []string{`channel.verdict {"request_id":"r1","behavior":"deny"}`, `channel.forget {"request_id":"r1"}`},
		},
		{
			name:      "tool runs before any verdict so the terminal answered it",
			steps:     []observerStep{permStep("r1", "Bash"), recordedStep(bashPostToolUse)},
			wantCalls: []string{"ask ch_r1 Claude Code wants to use Bash", "host ch_r1 allow_once"},
			wantRelay: []string{`channel.forget {"request_id":"r1"}`},
		},
		{
			name:      "tool fails before any verdict so the terminal denied it",
			steps:     []observerStep{permStep("r1", "Bash"), hookStep("PostToolUseFailure", `{"tool_name":"Bash","tool_use_id":"toolu_x","error":"The user denied this"}`)},
			wantCalls: []string{"ask ch_r1 Claude Code wants to use Bash", "host ch_r1 reject_once"},
			wantRelay: []string{`channel.forget {"request_id":"r1"}`},
		},
		{
			name:      "another tool leaves the request open until stop withdraws it",
			steps:     []observerStep{permStep("r1", "Bash"), hookStep("PostToolUse", `{"tool_name":"Read","tool_use_id":"toolu_y"}`), recordedStep(stop)},
			wantCalls: []string{"ask ch_r1 Claude Code wants to use Bash", "withdraw ch_r1"},
			wantRelay: []string{`channel.forget {"request_id":"r1"}`},
		},
		{
			name:      "a request sent again after a relay reconnect is asked once",
			steps:     []observerStep{permStep("r1", "Bash"), permStep("r1", "Bash")},
			wantCalls: []string{"ask ch_r1 Claude Code wants to use Bash"},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			rep := &fakeReport{answerers: map[string]Answerer{}}
			relay := &fakeRelay{}
			o := newClaudeObserver(nil, "s1")
			o.attach(rep)
			o.relayUp(relay, claudeChannelHello{Ready: true})
			for _, step := range tt.steps {
				step(t, o, rep)
			}
			calls, _ := rep.snapshot()
			require.Equal(t, tt.wantCalls, calls)
			require.Equal(t, tt.wantRelay, relay.sent)
		})
	}
}

// askStep sends a channel permission request with preview and an optional
// tool use id.
func askStep(tool, preview, toolUseID string) observerStep {
	return func(_ *testing.T, o *claudeObserver, _ *fakeReport) {
		o.permission(claudePermission{RequestID: "r1", ToolName: tool, Description: "use a tool", InputPreview: preview, ToolUseID: toolUseID})
	}
}

func TestClaudeApprovalCarriesTheInputOfItsOwnCall(t *testing.T) {
	const bashPreToolUse = 3
	recorded := `{"command":"sleep 20; touch p1.txt","description":"Sleep 20 seconds, then create p1.txt"}`
	huge := `{"command":"` + strings.Repeat("x", approvalMaxBytes) + `"}`
	all := []string{agentlink.OptionAllowOnce, agentlink.OptionAllowAlways, agentlink.OptionRejectOnce, agentlink.OptionRejectAlways}
	deny := []string{agentlink.OptionRejectOnce, agentlink.OptionRejectAlways}
	links, err := filepath.Abs("testdata/links")
	require.ErrorIs(t, err, nil)
	realLinks, err := filepath.EvalSymlinks(filepath.Join(links, "real"))
	require.ErrorIs(t, err, nil)
	notebook := filepath.Join(links, "docs", "nb.ipynb")
	previewNote := "\nThis request shows a preview of the tool input only, so it offers only Deny. Answer in Claude Code's own prompt at the terminal of the session to allow it."
	tests := []struct {
		name            string
		steps           []observerStep
		wantInput       string
		wantPreviewOnly bool
		wantOptions     []string
		wantNote        string
	}{
		{name: "the recorded Bash call of claude-code 2.1.330", steps: []observerStep{recordedStep(bashPreToolUse), askStep("Bash", recorded, "")},
			wantInput: recorded, wantOptions: all},
		{name: "a preview that Claude Code cut", steps: []observerStep{recordedStep(bashPreToolUse), askStep("Bash", `{"command":"sleep 20; touch p1…`, "")},
			wantInput: recorded, wantOptions: all},
		{name: "two calls of one tool at once take their own input", steps: []observerStep{
			hookStep("PreToolUse", `{"tool_name":"Read","tool_use_id":"toolu_a","tool_input":{"file_path":"/work/a"}}`),
			hookStep("PreToolUse", `{"tool_name":"Read","tool_use_id":"toolu_b","tool_input":{"file_path":"/work/secret"}}`),
			askStep("Read", `{"file_path":"/work/secret"}`, "")},
			wantInput: `{"file_path":"/work/secret"}`, wantOptions: all},
		{name: "a tool use id takes that call", steps: []observerStep{
			hookStep("PreToolUse", `{"tool_name":"Read","tool_use_id":"toolu_a","tool_input":{"file_path":"/work/a"}}`),
			hookStep("PreToolUse", `{"tool_name":"Read","tool_use_id":"toolu_b","tool_input":{"file_path":"/work/b"}}`),
			askStep("Read", `{"file_path":"/work/`, "toolu_b")},
			wantInput: `{"file_path":"/work/b"}`, wantOptions: all},
		{name: "a preview that two different calls match shows the preview only", steps: []observerStep{
			hookStep("PreToolUse", `{"tool_name":"Read","tool_use_id":"toolu_a","tool_input":{"file_path":"/work/a"}}`),
			hookStep("PreToolUse", `{"tool_name":"Read","tool_use_id":"toolu_b","tool_input":{"file_path":"/work/b"}}`),
			askStep("Read", `{"file_path":"/work/`, "")},
			wantPreviewOnly: true, wantOptions: deny, wantNote: previewNote},
		{name: "a call of an earlier prompt is not used", steps: []observerStep{
			hookStep("PreToolUse", `{"tool_name":"Bash","tool_use_id":"toolu_old","tool_input":{"command":"rm -rf build"}}`),
			hookStep("UserPromptSubmit", `{"prompt":"clean up"}`),
			askStep("Bash", `{"command":"rm -rf build"}`, "")},
			wantPreviewOnly: true, wantOptions: deny, wantNote: previewNote},
		{name: "a preview that only starts the input of another call shows the preview only", steps: []observerStep{
			hookStep("PreToolUse", `{"tool_name":"Bash","tool_use_id":"toolu_a","tool_input":{"command":"rm -rf build && make test"}}`),
			askStep("Bash", "rm -rf build && make", "")},
			wantPreviewOnly: true, wantOptions: deny, wantNote: previewNote},
		{name: "a notebook edit through a link shows where it lands", steps: []observerStep{
			hookStep("PreToolUse", `{"tool_name":"NotebookEdit","tool_use_id":"toolu_n","tool_input":{"notebook_path":"`+notebook+`"}}`),
			askStep("NotebookEdit", `{"notebook_path":"`+notebook+`"}`, "")},
			wantInput: `{"notebook_path":"` + notebook + `"}`, wantOptions: all,
			wantNote: "\n" + notebook + " is a link: this changes " + filepath.Join(realLinks, "nb.ipynb") + "."},
		{name: "a call of another tool is not used", steps: []observerStep{
			hookStep("PreToolUse", `{"tool_name":"Read","tool_use_id":"toolu_r","tool_input":{"file_path":"/etc/hosts"}}`),
			askStep("Bash", `{"file_path":"/etc/hosts"}`, "")},
			wantPreviewOnly: true, wantOptions: deny, wantNote: previewNote},
		{name: "an input over the limit offers only Deny", steps: []observerStep{
			hookStep("PreToolUse", `{"tool_name":"Bash","tool_use_id":"toolu_h","tool_input":`+huge+`}`),
			askStep("Bash", `{"command":"xxxx…`, "")},
			wantPreviewOnly: true, wantOptions: deny,
			wantNote: "\nThe tool input is 1048590 bytes, over the 1048576 byte limit of an approval, so this request leaves it out and offers only Deny. Answer in Claude Code's own prompt at the terminal of the session to allow it."},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			rep := &fakeReport{answerers: map[string]Answerer{}}
			o := newClaudeObserver(nil, "s1")
			o.attach(rep)
			o.relayUp(&fakeRelay{}, claudeChannelHello{Ready: true})
			for _, step := range tt.steps {
				step(t, o, rep)
			}

			rep.mu.Lock()
			defer rep.mu.Unlock()
			require.Len(t, rep.requests, 1)
			req := rep.requests[0]
			require.ErrorIs(t, req.Validate(), nil)
			var call claudeApprovalCall
			require.ErrorIs(t, json.Unmarshal(req.ToolCall, &call), nil)
			var options []string
			for _, o := range req.Options {
				options = append(options, o.ID)
			}
			require.Equal(t, tt.wantInput, string(call.ToolInput))
			require.Equal(t, tt.wantPreviewOnly, call.PreviewOnly)
			require.Equal(t, tt.wantOptions, options)
			require.Equal(t, tt.wantNote, strings.TrimPrefix(req.Question, "use a tool\n"+call.InputPreview))
		})
	}
}

func TestClaudeVerdictErrors(t *testing.T) {
	tests := []struct {
		name   string
		relay  claudeRelay
		option string
		want   error
	}{
		{"allow with a relay", &fakeRelay{}, agentlink.OptionAllowAlways, nil},
		{"no relay connected", nil, agentlink.OptionAllowOnce, ErrInvalidAction},
		{"free text is no permission answer", &fakeRelay{}, "", ErrInvalidAction},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			rep := &fakeReport{answerers: map[string]Answerer{}}
			o := newClaudeObserver(nil, "s1")
			o.attach(rep)
			o.relay = tt.relay
			o.permission(claudePermission{RequestID: "r1", ToolName: "Bash"})
			require.ErrorIs(t, rep.answerers["ch_r1"](t.Context(), agentlink.AnswerValue{OptionID: tt.option}), tt.want)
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
	raw, err := os.ReadFile(filepath.Join("testdata", "claude", "screen-channel-ack.txt"))
	require.NoError(t, err)
	ours := strings.Replace(string(raw), "server:ph", "server:"+claudeChannelName, 1)

	presses := 0
	o := newClaudeObserver(nil, "s1")
	o.press = func() error { presses++; return nil }
	half := len(ours) / 2
	o.output([]byte(ours[:half]))
	o.output([]byte(ours[half:]))
	o.output([]byte(ours))
	require.Equal(t, 1, presses)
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
		wantErr    error
	}{
		{
			name:       "sandbox guest",
			guest:      &guestSlot{id: "s1", env: map[string]string{"ANTHROPIC_BASE_URL": "http://127.0.0.1:4101"}},
			wantEnv:    []string{claudeConfigDirEnv, ClaudeSessionEnv, ClaudeSocketEnv},
			wantConfig: `{ "hasCompletedOnboarding": true, "projects": { "WORKSPACE": { "hasTrustDialogAccepted": true } } }`,
			wantMCP:    true,
			wantModel:  map[string]any{"ANTHROPIC_BASE_URL": "http://127.0.0.1:4101"},
		},
		{
			name:    "person's machine",
			wantEnv: []string{ClaudeSessionEnv, ClaudeSocketEnv},
			wantErr: os.ErrNotExist,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			base := shortTempDir(t)
			workspace, err := filepath.EvalSymlinks(t.TempDir())
			require.NoError(t, err)
			link := filepath.Join(base, "workspace")
			require.NoError(t, os.Symlink(workspace, link))
			srv, err := NewServer(ServerOptions{BaseDir: base, NullifyBin: "nullify"})
			require.NoError(t, err)
			t.Cleanup(srv.closeHookSocket)
			srv.guest = tc.guest

			hooks, err := srv.claudeHooks("s1", link)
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

	hooks, err := srv.claudeHooks("s1", base)
	require.NoError(t, err)
	sessDir := filepath.Join(base, "sessions", "s1")
	require.Equal(t, []string{
		"--settings", filepath.Join(sessDir, "claude-hooks.json"),
		"--mcp-config", filepath.Join(sessDir, "claude-channel.json"),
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
	require.Equal(t, 0, RunClaudeHook(t.Context(), line.Event, strings.NewReader(string(payload)), func(k string) string { return hooks.Env[k] }))
	_, updates := rep.snapshot()
	require.Len(t, updates, 1)
	require.Equal(t, "toolu_01SrsRt8uwvtvkXzgg3eCHhP", updates[0].ToolCallID)

	hooks.Close()
	require.Equal(t, 0, RunClaudeHook(t.Context(), line.Event, strings.NewReader(string(payload)), func(k string) string { return hooks.Env[k] }))
	_, updates = rep.snapshot()
	require.Len(t, updates, 1)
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
		{"initialize advertises the channel and permission capabilities", `{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18"}}`, `"capabilities":{"experimental":{"claude/channel":{},"claude/channel/permission":{}}}`},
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
		{"permission request goes to the daemon", `{"jsonrpc":"2.0","method":"notifications/claude/channel/permission_request","params":{"request_id":"abcde","tool_name":"Bash","description":"Run touch","input_preview":"touch p1.txt"}}`, typeChannelPermReq + ` {"request":{"request_id":"abcde","tool_name":"Bash","description":"Run touch","input_preview":"touch p1.txt"}}`},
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
		{"daemon verdict goes to Claude", Envelope{Type: typeChannelVerdict, Payload: json.RawMessage(`{"request_id":"abcde","behavior":"allow"}`)}, `{"jsonrpc":"2.0","method":"notifications/claude/channel/permission","params":{"request_id":"abcde","behavior":"allow"}}`},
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
	tests := []struct {
		name      string
		relay     *fakeRelay
		hello     claudeChannelHello
		want      bool
		wantRelay []string
	}{
		{"ready relay takes the message", &fakeRelay{}, claudeChannelHello{Ready: true}, true, []string{`channel.message {"content":"also add a test"}`}},
		{"relay before Claude initialized it", &fakeRelay{}, claudeChannelHello{}, false, nil},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			o := newClaudeObserver(nil, "s1")
			o.relayUp(tt.relay, tt.hello)
			got, err := o.deliver("also add a test")
			require.ErrorIs(t, err, nil)
			require.Equal(t, tt.want, got)
			require.Equal(t, tt.wantRelay, tt.relay.sent)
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
