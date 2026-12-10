package cmd

import (
	"encoding/json"
	"testing"

	"github.com/nullify-platform/cli/internal/pkgpolicy"
	"github.com/stretchr/testify/require"
)

func TestShellJoinKeepsSpecifiersAsWords(t *testing.T) {
	command, err := shellJoin([]string{"pip", "install", "django>=4,<5", "requests[socks]==2.31.0"})
	require.NoError(t, err)

	pkgs, ok := pkgpolicy.ParseCommand(command)

	require.True(t, ok)
	require.Equal(t, []pkgpolicy.Package{
		{Ecosystem: pkgpolicy.EcosystemPyPI, Name: "django", Spec: ">=4,<5"},
		{Ecosystem: pkgpolicy.EcosystemPyPI, Name: "requests", Spec: "==2.31.0", Version: "2.31.0"},
	}, pkgs)
}

func TestHookAfter(t *testing.T) {
	before := []byte(`{"dependencies":{"a":"1.0.0"}}`)
	tests := []struct {
		name string
		in   string
		want string
	}{
		{name: "write", in: `{"tool_name":"Write","tool_input":{"file_path":"package.json","content":"{}"}}`, want: `{}`},
		{name: "edit", in: `{"tool_name":"Edit","tool_input":{"file_path":"package.json","old_string":"1.0.0","new_string":"2.0.0"}}`,
			want: `{"dependencies":{"a":"2.0.0"}}`},
		{name: "multi edit", in: `{"tool_name":"MultiEdit","tool_input":{"file_path":"package.json","edits":[` +
			`{"old_string":"\"a\"","new_string":"\"b\""},{"old_string":"1.0.0","new_string":"3.0.0"}]}}`,
			want: `{"dependencies":{"b":"3.0.0"}}`},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var in claudeHookInput
			require.NoError(t, json.Unmarshal([]byte(tt.in), &in))

			got := hookAfter(in, before)

			require.Equal(t, tt.want, string(got))
		})
	}
}

func TestPackagesExit(t *testing.T) {
	tests := []struct {
		name   string
		status pkgpolicy.Status
		want   int
	}{
		{name: "allowed", status: pkgpolicy.StatusAllowed, want: ExitSuccess},
		{name: "not covered", status: pkgpolicy.StatusNotCovered, want: ExitSuccess},
		{name: "no policy", status: pkgpolicy.StatusNoPolicy, want: ExitSuccess},
		{name: "blocked", status: pkgpolicy.StatusBlocked, want: ExitFindings},
		{name: "could not check", status: pkgpolicy.StatusUnchecked, want: ExitNetworkError},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := packagesExit(pkgpolicy.Report{Verdicts: []pkgpolicy.Verdict{{Status: tt.status}}})

			require.Equal(t, tt.want, ExitCodeForError(err))
		})
	}
}
