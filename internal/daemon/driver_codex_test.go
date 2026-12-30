package daemon

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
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

const codexReplayEnv = "NULLIFY_TEST_CODEX_REPLAY"

// TestCodexReplayProcess is the fake codex app-server of the driver tests. It
// runs only as a child of TestCodexDriverReplaysRecordedTurn: it writes each
// recorded "out" line, and reads each recorded "in" line from stdin and
// checks its method, id and approval result.
func TestCodexReplayProcess(t *testing.T) {
	path := os.Getenv(codexReplayEnv)
	if path == "" {
		t.Skip("runs only as the fake codex app-server")
	}
	os.Exit(replayCodex(path))
}

func replayCodex(path string) int {
	data, err := os.ReadFile(path)
	if err != nil {
		return 2
	}
	in := bufio.NewScanner(os.Stdin)
	in.Buffer(make([]byte, 1<<20), 8<<20)
	for _, line := range strings.Split(strings.TrimSpace(string(data)), "\n") {
		var rec struct {
			Dir string          `json:"dir"`
			Msg json.RawMessage `json:"msg"`
		}
		if json.Unmarshal([]byte(line), &rec) != nil {
			return 3
		}
		if rec.Dir == "out" {
			fmt.Println(string(rec.Msg))
			continue
		}
		if !in.Scan() {
			return 4
		}
		var want, got peerMessage
		_ = json.Unmarshal(rec.Msg, &want)
		_ = json.Unmarshal(in.Bytes(), &got)
		if got.Method == codexThreadStart {
			var params struct {
				ApprovalPolicy string
				Sandbox        string
			}
			if json.Unmarshal(got.Params, &params) != nil {
				return 6
			}
			policy, sandbox := "untrusted", "workspace-write"
			if os.Getenv("TEST_CODEX_EXPECT_SKIP") == "true" {
				policy, sandbox = "never", "danger-full-access"
			}
			if params.ApprovalPolicy != policy || params.Sandbox != sandbox {
				fmt.Fprintf(os.Stderr, "unexpected thread policy %s", got.Params)
				return 7
			}
		}
		if want.Method != got.Method || string(want.ID) != string(got.ID) || string(want.Result) != string(got.Result) {
			fmt.Fprintf(os.Stderr, "want %s, got %s\n", rec.Msg, in.Bytes())
			return 5
		}
	}
	for in.Scan() {
	}
	return 0
}

// recordedReport keeps what a driver reports, in a short text form.
type recordedReport struct {
	mu        sync.Mutex
	events    []string
	output    strings.Builder
	answer    string
	answerErr []error
	toolCalls []json.RawMessage
	// turns holds each change of whether the agent waits for a message.
	turns []bool
}

func (r *recordedReport) Turn(waits func() bool) {
	now := waits()
	r.mu.Lock()
	defer r.mu.Unlock()
	r.turns = slices.Compact(append(r.turns, now))
}

func (r *recordedReport) add(e string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.events = append(r.events, e)
}

func (r *recordedReport) Update(u agentwire.SessionUpdate) {
	switch u.SessionUpdate {
	case agentwire.UpdateToolCall, agentwire.UpdateToolCallUpdate:
		r.add(strings.Join([]string{u.SessionUpdate, u.ToolCallID, u.Kind, u.Status, u.Title}, " "))
	default:
		r.add(u.SessionUpdate + " " + u.Content.Text + reasonTag(u.Meta))
	}
}

func reasonTag(m *agentwire.UpdateMeta) string {
	if m == nil || m.Nullify.Reason == "" {
		return ""
	}
	return " [" + m.Nullify.Reason + "]"
}

func (r *recordedReport) Output(text string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.output.WriteString(text)
}

func (r *recordedReport) Ask(req agentwire.Request, answer Answerer) {
	ids := make([]string, 0, len(req.Options))
	for _, o := range req.Options {
		ids = append(ids, o.ID)
	}
	r.add("ask " + req.RequestID + " " + req.Title + ": " + req.Question + " [" + strings.Join(ids, ",") + "]")
	r.mu.Lock()
	r.toolCalls = append(r.toolCalls, req.ToolCall)
	r.mu.Unlock()
	err := answer(context.Background(), agentlink.AnswerValue{OptionID: r.answer})
	r.mu.Lock()
	r.answerErr = append(r.answerErr, err)
	r.mu.Unlock()
}

func (r *recordedReport) AnsweredAtHost(requestID string, _ agentlink.AnswerValue) {
	r.add("host " + requestID)
}

func (r *recordedReport) Withdraw(requestID string) { r.add("withdraw " + requestID) }

func TestCodexDriverReplaysRecordedTurn(t *testing.T) {
	tests := []struct {
		name       string
		fixture    string
		prompt     string
		answer     string
		wantEvents []string
		wantOutput string
		// wantChanges are the changes that the file approval carries.
		wantChanges string
	}{
		{
			name:    "codex 0.179.0 runs a command and adds a file after two approvals",
			fixture: "testdata/codex/turn-0.179.0.jsonl",
			prompt:  "Run the shell command `touch made.txt`, then use apply_patch to add a file hello.txt containing the line hi. Then reply done. Do nothing else.",
			answer:  agentlink.OptionAllowOnce,
			wantEvents: []string{
				"user_message_chunk Run the shell command `touch made.txt`, then use apply_patch to add a file hello.txt containing the line hi. Then reply done. Do nothing else.",
				"agent_message_chunk I",
				"agent_message_chunk ’ll",
				"agent_message_chunk  create",
				"agent_message_chunk  the",
				"agent_message_chunk  two",
				"agent_message_chunk  files",
				"agent_message_chunk  in",
				"agent_message_chunk  the",
				"agent_message_chunk  requested",
				"agent_message_chunk  order",
				"agent_message_chunk .",
				"tool_call exec-4c89ac9a-baee-4d2f-a8b9-456bcbb91a7f execute in_progress touch made.txt",
				"ask cx_0 Codex wants to run a command: touch made.txt [allow_once,allow_always,reject_once]",
				"tool_call_update exec-4c89ac9a-baee-4d2f-a8b9-456bcbb91a7f  completed ",
				"tool_call exec-8511ec50-fc53-4a14-a4f9-31a384652656 edit in_progress Edit /work/demo/hello.txt",
				"ask cx_1 Codex wants to change files: Edit /work/demo/hello.txt [allow_once,allow_always,reject_once,reject_always]",
				"tool_call_update exec-8511ec50-fc53-4a14-a4f9-31a384652656  completed ",
				"agent_message_chunk done",
			},
			wantOutput: "\n> Run the shell command `touch made.txt`, then use apply_patch to add a file hello.txt containing the line hi. Then reply done. Do nothing else.\n" +
				"I’ll create the two files in the requested order.\n$ touch made.txt\n\n$ Edit /work/demo/hello.txt\ndone\n",
			wantChanges: `[{"path":"/work/demo/hello.txt","kind":{"type":"add"},"diff":"hi\n"}]`,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			fixture, err := filepath.Abs(tt.fixture)
			require.ErrorIs(t, err, nil)
			t.Setenv(codexReplayEnv, fixture)
			drv := newCodexAppServer([]string{os.Args[0], "daemon"}, []string{os.Args[0], "-test.run=^TestCodexReplayProcess$"}, t.TempDir(), "", os.Environ())
			r := &recordedReport{answer: tt.answer}

			require.ErrorIs(t, drv.Start(context.Background(), r), nil)
			require.ErrorIs(t, drv.Send(context.Background(), tt.prompt, ""), nil)
			require.Eventually(t, func() bool {
				r.mu.Lock()
				defer r.mu.Unlock()
				return len(r.events) >= len(tt.wantEvents)
			}, 5*time.Second, 10*time.Millisecond)
			require.Eventually(t, func() bool {
				drv.mu.Lock()
				defer drv.mu.Unlock()
				return drv.turnID == "" && len(drv.open) == 0
			}, 5*time.Second, 10*time.Millisecond)
			require.NotZero(t, drv.PID())
			exited := make(chan error, 1)
			go func() {
				exited <- drv.Wait()
			}()

			require.NoError(t, drv.Stop(false))
			require.NoError(t, <-exited)
			require.Equal(t, []bool{false, true}, r.turns)
			require.Zero(t, drv.PID())

			r.mu.Lock()
			defer r.mu.Unlock()
			require.Equal(t, tt.wantEvents, r.events)
			require.Equal(t, tt.wantOutput, r.output.String())
			require.Equal(t, []error{nil, nil}, r.answerErr)
			var fileCall map[string]json.RawMessage
			require.ErrorIs(t, json.Unmarshal(r.toolCalls[1], &fileCall), nil)
			require.JSONEq(t, tt.wantChanges, string(fileCall["changes"]))
		})
	}
}

func TestCodexUsesTheModelRelayOnlyInASandbox(t *testing.T) {
	request := CreateSessionRequest{WorkDir: "/work", Env: map[string]string{"OPENAI_BASE_URL": "http://127.0.0.1:4102/v1"}}
	tests := []struct {
		name  string
		guest *guestSlot
		want  any
	}{
		{name: "a sandbox", guest: &guestSlot{id: "s1"}, want: map[string]any{
			"model_provider": "nullify_relay",
			"model_providers": map[string]any{"nullify_relay": map[string]any{
				"name": "Nullify", "base_url": "http://127.0.0.1:4102/v1", "env_key": "OPENAI_API_KEY", "wire_api": "responses",
			}},
		}},
		{name: "the machine of a person"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Setenv("HOME", t.TempDir())

			driver, err := (&Server{guest: tt.guest}).newCodexDriver(request, "s1")

			require.ErrorIs(t, err, nil)
			require.Equal(t, tt.want, driver.(*codexDriver).threadParams()["config"])
		})
	}
}

func TestCodexOptions(t *testing.T) {
	tests := []struct {
		name          string
		available     string
		wantOptions   []string
		wantKinds     []string
		wantDecisions map[string]string
	}{
		{
			name:          "recorded command decisions with an exec policy amendment and no decline",
			available:     `["accept",{"acceptWithExecpolicyAmendment":{"execpolicy_amendment":["touch","made.txt"]}},"cancel"]`,
			wantOptions:   []string{agentlink.OptionAllowOnce, agentlink.OptionAllowAlways, agentlink.OptionRejectOnce},
			wantKinds:     []string{agentwire.OptionAllowOnce, agentwire.OptionAllowAlways, agentwire.OptionRejectOnce},
			wantDecisions: map[string]string{agentlink.OptionAllowOnce: `"accept"`, agentlink.OptionAllowAlways: `{"acceptWithExecpolicyAmendment":{"execpolicy_amendment":["touch","made.txt"]}}`, agentlink.OptionRejectOnce: `"cancel"`},
		},
		{
			name:          "file change with no listed decisions offers the protocol defaults",
			available:     `[]`,
			wantOptions:   []string{agentlink.OptionAllowOnce, agentlink.OptionAllowAlways, agentlink.OptionRejectOnce, agentlink.OptionRejectAlways},
			wantKinds:     []string{agentwire.OptionAllowOnce, agentwire.OptionAllowAlways, agentwire.OptionRejectOnce, agentwire.OptionRejectOnce},
			wantDecisions: map[string]string{agentlink.OptionAllowOnce: `"accept"`, agentlink.OptionAllowAlways: `"acceptForSession"`, agentlink.OptionRejectOnce: `"decline"`, agentlink.OptionRejectAlways: `"cancel"`},
		},
		{
			name:          "accept and decline only",
			available:     `["accept","decline"]`,
			wantOptions:   []string{agentlink.OptionAllowOnce, agentlink.OptionRejectOnce},
			wantKinds:     []string{agentwire.OptionAllowOnce, agentwire.OptionRejectOnce},
			wantDecisions: map[string]string{agentlink.OptionAllowOnce: `"accept"`, agentlink.OptionRejectOnce: `"decline"`},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var available []json.RawMessage
			require.ErrorIs(t, json.Unmarshal([]byte(tt.available), &available), nil)

			options, decisions := codexOptions(available)

			ids, kinds := make([]string, 0, len(options)), make([]string, 0, len(options))
			for _, o := range options {
				ids = append(ids, o.ID)
				kinds = append(kinds, o.Kind)
			}
			got := map[string]string{}
			for id, raw := range decisions {
				got[id] = string(raw)
			}
			require.Equal(t, tt.wantOptions, ids)
			require.Equal(t, tt.wantKinds, kinds)
			require.Equal(t, tt.wantDecisions, got)
		})
	}
}

func TestCodexDiffs(t *testing.T) {
	empty := ""
	oldLine := "a\n"
	tests := []struct {
		name    string
		changes []codexFileChange
		want    []agentwire.ToolCallContent
	}{
		{
			name:    "recorded add carries the new file text",
			changes: []codexFileChange{{Path: "/work/demo/hello.txt", Kind: json.RawMessage(`{"type":"add"}`), Diff: "hi\n"}},
			want:    []agentwire.ToolCallContent{{Type: "diff", Path: "/work/demo/hello.txt", NewText: "hi\n"}},
		},
		{
			name:    "update hunk splits into old and new text",
			changes: []codexFileChange{{Path: "f", Kind: json.RawMessage(`{"type":"update"}`), Diff: "@@ -1 +1 @@\n-a\n+b\n"}},
			want:    []agentwire.ToolCallContent{{Type: "diff", Path: "f", OldText: &oldLine, NewText: "b\n"}},
		},
		{
			name:    "delete keeps the old text",
			changes: []codexFileChange{{Path: "g", Kind: json.RawMessage(`{"type":"delete"}`), Diff: ""}},
			want:    []agentwire.ToolCallContent{{Type: "diff", Path: "g", OldText: &empty}},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			require.Equal(t, tt.want, codexDiffs(tt.changes))
		})
	}
}
