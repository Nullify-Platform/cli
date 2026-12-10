package localtools

import (
	"context"
	"encoding/json"
	"testing"

	"github.com/nullify-platform/cli/internal/permissions"
	"github.com/stretchr/testify/require"
)

func TestReadOnlyExecutor(t *testing.T) {
	files := map[string]string{"main.go": mainGo, ".env": "TOKEN=1\n", "{home}/notes.txt": "x\n"}
	unknown := func(name string) Result {
		return failed(`unknown tool "` + name + `". Local tools: local_read, local_glob, local_grep`)
	}
	tests := []struct {
		name      string
		untrusted bool
		tool      string
		input     string
		want      Result
	}{
		{name: "untrusted read runs", untrusted: true, tool: "read", input: `{"file_path":"main.go"}`,
			want: okResult(mainGoRead, "Read 3 lines")},
		{name: "untrusted grep runs", untrusted: true, tool: "grep", input: `{"pattern":"func main"}`,
			want: okResult("main.go\n[Skipped 1 file that needs the user's approval to read: .env. Use local_read for one of them if needed.]\n", "Found 1 file")},
		{name: "trusted read runs", tool: "read", input: `{"file_path":"main.go"}`,
			want: okResult(mainGoRead, "Read 3 lines")},
		{name: "write is refused", untrusted: true, tool: "write", input: `{"file_path":"x.go","content":"x"}`,
			want: unknown("write")},
		{name: "edit is refused", tool: "edit", input: `{"file_path":"main.go","old_string":"main","new_string":"x"}`,
			want: unknown("edit")},
		{name: "shell is refused", tool: "shell", input: `{"command":"ls"}`, want: unknown("shell")},
		{name: "a sensitive file is denied with no one to ask", untrusted: true, tool: "read", input: `{"file_path":".env"}`,
			want: deniedResult("This action needs the user's approval, and approval is not possible here.", "Needs approval")},
		{name: "a file outside the project is denied with no one to ask", untrusted: true, tool: "read",
			input: `{"file_path":"{home}/notes.txt"}`,
			want:  deniedResult("This action needs the user's approval, and approval is not possible here.", "Needs approval")},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			x, env := newTestExecutor(t, fixture{readOnly: true, untrusted: tt.untrusted, mode: permissions.ModePlan, files: files})

			got := x.Handle(context.Background(), Call{ID: "c1", Name: tt.tool, Input: json.RawMessage(env.expand(tt.input))}, nil, nil)

			require.Equal(t, tt.want, got)
		})
	}
}

func TestReadOnlyDefinitions(t *testing.T) {
	var names []string
	for _, d := range Definitions(Env{Root: "/r", Cwd: "/r", OS: "linux", ReadOnly: true}) {
		names = append(names, d.Name)
	}

	require.Equal(t, []string{"read", "glob", "grep"}, names)
}

func TestReadOnlyRunUserCommand(t *testing.T) {
	x, _ := newTestExecutor(t, fixture{readOnly: true})

	got := x.RunUserCommand(context.Background(), "echo hi")

	require.Equal(t, deniedResult("Commands do not run in a read-only session.", "Read-only"), got)
}
