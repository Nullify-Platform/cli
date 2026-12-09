package localtools

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/nullify-platform/cli/internal/permissions"
	"github.com/stretchr/testify/require"
)

const mainGo = "package main\n\nfunc main() {}\n"

const mainGoRead = "     1\tpackage main\n     2\t\n     3\tfunc main() {}\n"

func failed(msg string) Result { return errorResult(errors.New(msg)) }

// failedRun is the result of a call that started and then failed.
func failedRun(msg string) Result {
	r := failed(msg)
	r.Ran = true
	return r
}

func TestHandleValidation(t *testing.T) {
	tests := []struct {
		name  string
		tool  string
		input string
		want  Result
	}{
		{name: "unknown tool", tool: "ls", input: `{}`,
			want: failed(`unknown tool "ls". Local tools: local_read, local_write, local_edit, local_glob, local_grep, local_shell`)},
		{name: "invalid json", tool: "read", input: `{"file_path":`,
			want: failed("local_read: invalid input: the input must be a JSON object")},
		{name: "not an object", tool: "read", input: `["x"]`,
			want: failed("local_read: invalid input: the input must be a JSON object")},
		{name: "unknown field", tool: "read", input: `{"file_path":"a","encoding":"x"}`,
			want: failed(`local_read: invalid input: unknown field "encoding"`)},
		{name: "missing required field", tool: "edit", input: `{"old_string":"a","new_string":"b"}`,
			want: failed("local_edit: invalid input: file_path is required")},
		{name: "null field", tool: "read", input: `{"file_path":"a","offset":null}`,
			want: failed("local_read: invalid input: offset must not be null")},
		{name: "wrong type", tool: "read", input: `{"file_path":"a","offset":"1"}`,
			want: failed("local_read: invalid input: offset must be of type integer")},
		{name: "limit out of range", tool: "read", input: `{"file_path":"a","limit":5000}`,
			want: failed("local_read: invalid input: limit must be from 1 to 2000, got 5000")},
		{name: "timeout over the maximum", tool: "shell", input: `{"command":"ls","timeout":700000}`,
			want: failed("local_shell: invalid input: timeout must be from 1000 to 600000, got 700000")},
		{name: "empty old string", tool: "edit", input: `{"file_path":"a","old_string":"","new_string":"b"}`,
			want: failed("local_edit: invalid input: old_string must not be empty; use local_write to create a file")},
		{name: "same strings", tool: "edit", input: `{"file_path":"a","old_string":"b","new_string":"b"}`,
			want: failed("local_edit: invalid input: new_string must be different from old_string")},
		{name: "nul in path", tool: "read", input: `{"file_path":"a\u0000b"}`,
			want: failed("local_read: invalid input: file_path must not contain a NUL byte")},
		{name: "bad regular expression", tool: "grep", input: `{"pattern":"a(b"}`,
			want: failed("local_grep: invalid input: pattern: error parsing regexp: missing closing ): `a(b`")},
		{name: "bad output mode", tool: "grep", input: `{"pattern":"a","output_mode":"lines"}`,
			want: failed("local_grep: invalid input: output_mode must be files_with_matches, content or count")},
		{name: "context out of range", tool: "grep", input: `{"pattern":"a","-C":21}`,
			want: failed("local_grep: invalid input: -C must be from 0 to 20, got 21")},
		{name: "unknown type", tool: "grep", input: `{"pattern":"a","type":"cobol"}`,
			want: failed(`local_grep: invalid input: unknown type "cobol"`)},
		{name: "bad glob", tool: "glob", input: `{"pattern":"[a"}`,
			want: failed("local_glob: invalid input: pattern is not a valid glob")},
		{name: "empty command", tool: "shell", input: `{"command":"  "}`,
			want: failed("local_shell: invalid input: command must not be empty")},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			x, _ := newTestExecutor(t, fixture{goos: "linux"})

			got := x.Handle(context.Background(), Call{ID: "c1", Name: tt.tool, Input: json.RawMessage(tt.input)}, nil, nil)

			require.Equal(t, tt.want, got)
		})
	}
}

func TestHandleSizeLimits(t *testing.T) {
	big := make([]byte, maxWriteContent+1)
	for i := range big {
		big[i] = 'a'
	}
	tests := []struct {
		name string
		call Call
		want Result
	}{
		{name: "write content over 12 KB",
			call: Call{ID: "c", Name: "write", Input: mustJSON(t, map[string]any{"file_path": "a.txt", "content": string(big)})},
			want: failed("local_write: invalid input: content is 12289 bytes; the limit is 12288 bytes; write the first part, then add the rest with append set to true")},
		{name: "edit strings over 12 KB",
			call: Call{ID: "c", Name: "edit", Input: mustJSON(t, map[string]any{"file_path": "a.txt", "old_string": "x", "new_string": string(big)})},
			want: failed("local_edit: invalid input: old_string and new_string together is 12290 bytes; the limit is 12288 bytes; make several smaller edits")},
		{name: "empty call id", call: Call{Name: "read", Input: json.RawMessage(`{}`)},
			want: failed("invalid input: the call ID must have 1 to 128 characters")},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			x, _ := newTestExecutor(t, fixture{})

			got := x.Handle(context.Background(), tt.call, nil, nil)

			require.Equal(t, tt.want, got)
		})
	}
}

func mustJSON(t *testing.T, v any) json.RawMessage {
	t.Helper()
	data, err := json.Marshal(v)
	require.NoError(t, err)
	return data
}

func TestHandlePermissions(t *testing.T) {
	tests := []struct {
		name        string
		fixture     fixture
		answer      Answer
		steps       []step
		wantPrompts []string // preview labels of the prompts shown
		wantFiles   map[string]string
	}{
		{name: "read inside the project runs without asking", fixture: fixture{files: map[string]string{"main.go": mainGo}},
			steps: []step{{tool: "read", input: `{"file_path":"main.go"}`, want: okResult(mainGoRead, "Read 3 lines")}}},
		{name: "untrusted folder", fixture: fixture{untrusted: true, files: map[string]string{"main.go": mainGo}},
			steps: []step{{tool: "read", input: `{"file_path":"main.go"}`,
				want: deniedResult("This folder is not trusted, so local tools cannot run here.", "Not trusted")}}},
		{name: "sensitive read declined with feedback", fixture: fixture{files: map[string]string{".env": "TOKEN=1\n"}},
			answer: Answer{Allow: false, Feedback: "use .env.example instead"},
			steps: []step{{tool: "read", input: `{"file_path":".env"}`,
				want: deniedResult("The user declined this action.\nUser's instructions: use .env.example instead", "Declined")}},
			wantPrompts: []string{"Read(.env)"}},
		{name: "sensitive read approved once", fixture: fixture{files: map[string]string{".env": "TOKEN=1\n"}},
			answer:      Answer{Allow: true},
			steps:       []step{{tool: "read", input: `{"file_path":".env"}`, want: okResult("     1\tTOKEN=1\n", "Read 1 line")}},
			wantPrompts: []string{"Read(.env)"}},
		{name: "hard denied read never asks", fixture: fixture{files: map[string]string{"{home}/.ssh/id_rsa": "KEY"},
			user: map[string][]string{"allow": {"Read"}}}, answer: Answer{Allow: true},
			steps: []step{{tool: "read", input: `{"file_path":"{home}/.ssh/id_rsa"}`,
				want: deniedResult("Permission denied: Nullify never lets local tools touch its own settings and credentials or your credential stores. Do not retry; ask the user if this is needed.",
					"Denied: Nullify never lets local tools touch its own settings and credentials or …")}}},
		{name: "denied write leaves the file unchanged", fixture: fixture{mode: permissions.ModeAcceptEdits,
			files: map[string]string{"main.go": mainGo}, user: map[string][]string{"deny": {"Edit(main.go)"}}},
			steps: []step{
				{tool: "read", input: `{"file_path":"main.go"}`, want: okResult(mainGoRead, "Read 3 lines")},
				{tool: "write", input: `{"file_path":"main.go","content":"x"}`,
					want: deniedResult("Permission denied: A deny rule blocks this: Edit(main.go) Do not retry; ask the user if this is needed.",
						"Denied: A deny rule blocks this: Edit(main.go)")},
			},
			wantFiles: map[string]string{"main.go": mainGo}},
		{name: "declined edit leaves the file unchanged", fixture: fixture{files: map[string]string{"main.go": mainGo}},
			answer: Answer{Allow: false},
			steps: []step{
				{tool: "read", input: `{"file_path":"main.go"}`, want: okResult(mainGoRead, "Read 3 lines")},
				{tool: "edit", input: `{"file_path":"main.go","old_string":"main() {}","new_string":"main() { run() }"}`,
					want: deniedResult("The user declined this action.", "Declined")},
			},
			wantPrompts: []string{"Update(main.go)"},
			wantFiles:   map[string]string{"main.go": mainGo}},
		{name: "plan mode denies a write", fixture: fixture{mode: permissions.ModePlan},
			steps: []step{{tool: "write", input: `{"file_path":"new.go","content":"x"}`,
				want: deniedResult("Permission denied: The user is in plan mode. You can read and search files, but you cannot change files or run commands. Describe your plan instead; the user will switch modes to let you carry it out. Do not retry; ask the user if this is needed.",
					"Denied: The user is in plan mode. You can read and search files, but you cannot c…")}}},
		{name: "accept edits writes a new file without asking", fixture: fixture{mode: permissions.ModeAcceptEdits},
			steps: []step{{tool: "write", input: `{"file_path":"pkg/new.go","content":"package pkg\n"}`,
				want: okResult("Created pkg/new.go (1 line).", "Created pkg/new.go (1 line)")}},
			wantFiles: map[string]string{"pkg/new.go": "package pkg\n"}},
		{name: "approved search outside the project reads its files but not secrets", fixture: fixture{files: map[string]string{
			"{home}/other/a.txt": "needle\n", "{home}/other/.env": "needle\n"}},
			answer: Answer{Allow: true},
			steps: []step{{tool: "grep", input: `{"pattern":"needle","path":"{home}/other"}`,
				want: okResult("a.txt\n[Skipped 1 file that needs the user's approval to read: .env. Use local_read for one of them if needed.]\n",
					"Found 1 file")}},
			wantPrompts: []string{`Search(pattern: "needle")`}},
		{name: "search inside the project skips a link to a file outside", fixture: fixture{
			files: map[string]string{"{home}/outside.txt": "needle\n"}, symlinks: map[string]string{"link.txt": "{home}/outside.txt"}},
			steps: []step{{tool: "grep", input: `{"pattern":"needle"}`,
				want: okResult("No matches found.\n[Skipped 1 file that needs the user's approval to read: link.txt. Use local_read for one of them if needed.]\n",
					"Found 0 files")}}},
		{name: "declined write to a link outside the project shows no link target to the model", fixture: fixture{
			files: map[string]string{"{home}/target.txt": "x"}, symlinks: map[string]string{"{home}/other/link.txt": "{home}/target.txt"}},
			steps: []step{{tool: "write", input: `{"file_path":"{home}/other/link.txt","content":"y"}`,
				want: deniedResult("The user declined this action.", "Declined")}},
			wantPrompts: []string{"Write(~/other/link.txt → ~/target.txt)"}},
		{name: "declined search of a missing folder outside the project shows no existence", answer: Answer{Allow: false},
			steps: []step{{tool: "glob", input: `{"pattern":"*","path":"{home}/missing"}`,
				want: deniedResult("The user declined this action.", "Declined")}},
			wantPrompts: []string{"Search(~/missing)"}},
		{name: "approved search of a missing folder outside the project gets the error after approval", answer: Answer{Allow: true},
			steps: []step{{tool: "glob", input: `{"pattern":"*","path":"{home}/missing"}`,
				want: failed("local_glob: the path does not exist")}},
			wantPrompts: []string{"Search(~/missing)"}},
		{name: "protected path asks in accept edits mode", fixture: fixture{mode: permissions.ModeAcceptEdits},
			answer: Answer{Allow: false},
			steps: []step{{tool: "write", input: `{"file_path":".github/workflows/ci.yml","content":"on: push\n"}`,
				want: deniedResult("The user declined this action.", "Declined")}},
			wantPrompts: []string{"Create(.github/workflows/ci.yml)"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			x, env := newTestExecutor(t, tt.fixture)
			asker := &scriptedAsker{answer: tt.answer}

			runSteps(t, x, env, asker, tt.steps)

			var labels []string
			for _, p := range asker.prompts {
				labels = append(labels, p.Preview.Label)
			}
			require.Equal(t, tt.wantPrompts, labels)
			var paths []string
			for p := range tt.wantFiles {
				paths = append(paths, p)
			}
			require.Equal(t, tt.wantFiles, nilIfEmpty(readFiles(t, env, paths)))
		})
	}
}

func nilIfEmpty(m map[string]string) map[string]string {
	if len(m) == 0 {
		return nil
	}
	return m
}

func TestAllowAlwaysStoresTheRule(t *testing.T) {
	x, env := newTestExecutor(t, fixture{goos: "linux"})
	input := json.RawMessage(`{"command":"echo hi"}`)
	decline := &scriptedAsker{}
	declined := x.Handle(context.Background(), Call{ID: "c1", Name: "shell", Input: input}, decline, nil)
	suggestion := decline.prompts[0].Decision.Suggestions[0]

	approved := x.Handle(context.Background(), Call{ID: "c2", Name: "shell", Input: input},
		&scriptedAsker{answer: Answer{Allow: true, Suggestion: &suggestion}}, nil)
	again := &scriptedAsker{}
	third := x.Handle(context.Background(), Call{ID: "c3", Name: "shell", Input: input}, again, nil)

	require.Equal(t, deniedResult("The user declined this action.", "Declined"), declined)
	require.Equal(t, okResult("hi\n", "Exit 0 · 1 line"), approved)
	require.Equal(t, okResult("hi\n", "Exit 0 · 1 line"), third)
	require.Empty(t, again.prompts)
	local, err := filepath.Glob(filepath.Join(env.home, ".nullify", "projects", "*", "settings.json"))
	require.NoError(t, err)
	require.Len(t, local, 1)
	data, err := os.ReadFile(local[0])
	require.NoError(t, err)
	require.Contains(t, string(data), `"Bash(echo hi)"`)
}

func TestDeadlines(t *testing.T) {
	tests := []struct {
		name     string
		timeLeft time.Duration
		asker    Asker
		want     Result
	}{
		{name: "no time left to start", timeLeft: 3 * time.Second, asker: waitingAsker{},
			want: deniedResult("There is no time left to run this tool before the reply times out.", "No time left")},
		{name: "approval times out before the server deadline", timeLeft: 6 * time.Second, asker: waitingAsker{},
			want: deniedResult("The approval timed out.", "Approval timed out")},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			x, _ := newTestExecutor(t, fixture{files: map[string]string{".env": "A=1"}})
			ctx, cancel := context.WithTimeout(context.Background(), tt.timeLeft)
			defer cancel()

			got := x.Handle(ctx, Call{ID: "c", Name: "read", Input: json.RawMessage(`{"file_path":".env"}`)}, tt.asker, nil)

			require.Equal(t, tt.want, got)
			require.NoError(t, ctx.Err())
		})
	}
}

func TestInterruptedApproval(t *testing.T) {
	x, _ := newTestExecutor(t, fixture{files: map[string]string{".env": "A=1"}})
	ctx, cancel := context.WithCancel(context.Background())
	asker := &scriptedAsker{onAsk: cancel}

	got := x.Handle(ctx, Call{ID: "c", Name: "read", Input: json.RawMessage(`{"file_path":".env"}`)}, asker, nil)

	require.Equal(t, deniedResult("Interrupted by the user.", "Interrupted"), got)
}

func TestDefinitionsOnWindowsHaveNoShell(t *testing.T) {
	x, _ := newTestExecutor(t, fixture{goos: "windows"})

	got := x.Handle(context.Background(), Call{ID: "c", Name: "shell", Input: json.RawMessage(`{"command":"dir"}`)}, nil, nil)

	require.Equal(t, failed(`unknown tool "shell". Local tools: local_read, local_write, local_edit, local_glob, local_grep`), got)
}
