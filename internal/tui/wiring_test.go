package tui

import (
	"context"
	"encoding/json"
	"strings"
	"testing"
	"time"

	tea "charm.land/bubbletea/v2"
	"github.com/stretchr/testify/require"

	"github.com/nullify-platform/cli/internal/chat"
	"github.com/nullify-platform/cli/internal/localtools"
	"github.com/nullify-platform/cli/internal/permissions"
)

func TestStartNotices(t *testing.T) {
	tests := []struct {
		name        string
		stateDir    bool
		notices     []string
		info        []string
		wantPrinted []string
		wantAbsent  []string
	}{
		{name: "an unknown home folder says the history stays in memory",
			wantPrinted: []string{"Your home folder is unknown, so the prompt history is kept for this session only"}},
		{name: "a known home folder says nothing about the history", stateDir: true,
			wantAbsent: []string{"Your home folder is unknown"}},
		{name: "setup problems and information print at start", stateDir: true,
			notices:     []string{"Hooks are off, because they could not be read: invalid hooks settings"},
			info:        []string{"Your organisation requires the Nullify pre-commit git hook, so Nullify added it to .git/hooks/pre-commit (create)."},
			wantPrinted: []string{"Hooks are off, because they could not be read: invalid hooks settings", "so Nullify added it to .git/hooks/pre-commit"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			opts := chatOnly(t)
			opts.Session, opts.Notices, opts.Info = quietSession("c1"), tt.notices, tt.info
			opts.StateDir = map[bool]string{true: t.TempDir()}[tt.stateDir]
			var m tea.Model = newModel(context.Background(), opts, &backgroundWork{})

			_, printed := update(m, tea.WindowSizeMsg{Width: 200, Height: 30})

			for _, want := range tt.wantPrinted {
				require.Contains(t, printed, want)
			}
			for _, absent := range tt.wantAbsent {
				require.NotContains(t, printed, absent)
			}
		})
	}
}

func TestHookNoticesPrint(t *testing.T) {
	tests := []struct {
		name  string
		hooks stubHooks
		want  string
	}{
		{name: "a notice of a UserPromptSubmit hook prints",
			hooks: stubHooks{submit: HookResult{Notices: []string{"A UserPromptSubmit hook in .nullify/settings.json did not run, because you have not approved it"}}},
			want:  "A UserPromptSubmit hook in .nullify/settings.json did not run"},
		{name: "a notice of a blocking hook prints with the block",
			hooks: stubHooks{submit: HookResult{Block: true, Reason: "no", Notices: []string{"The UserPromptSubmit hook lint failed with exit code 1"}}},
			want:  "The UserPromptSubmit hook lint failed with exit code 1"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			opts := chatOnly(t)
			opts.Session, opts.Hooks = quietSession("c1"), tt.hooks
			m, _ := newTestModel(t, opts)

			_, printed := update(m, typeLine("fix it")...)

			require.Contains(t, printed, tt.want)
		})
	}
}

func TestLocalToolNoticesPrint(t *testing.T) {
	tests := []struct {
		name    string
		notices []string
		want    []string
	}{
		{name: "a notice of a tool call prints", notices: []string{"No package policy for this organisation, so packages are not checked."},
			want: []string{"No package policy for this organisation, so packages are not checked."}},
		{name: "no notice prints nothing extra", notices: nil, want: nil},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			session := newStubSession("c1")
			opts := trusted(permissions.ModeDefault)(t)
			opts.Session, opts.API = session, &stubAPI{}
			opts.Local.Declarations = []chat.LocalToolDeclaration{{Name: "read"}}
			m, _ := newTestModel(t, opts)
			m, _ = m.Update(tea.PasteMsg{Content: "read main.go"})
			m, _ = m.Update(tea.KeyPressMsg{Code: tea.KeyEnter})
			call := chat.LocalToolCallFrame{RequestID: m.(model).state.Turn.RequestID, CallID: "c1", ToolName: "read",
				Deadline: viewNow.Add(10 * time.Minute).Format(time.RFC3339)}
			m, _ = m.Update(sessionEventMsg{session: session, event: chat.FrameEvent{Frame: call}})

			_, printed := update(m, localDoneMsg{call: call, result: localtools.Result{Outcome: localtools.OutcomeOK, Ran: true, Notices: tt.notices}})

			for _, want := range tt.want {
				require.Contains(t, printed, want)
			}
			require.Equal(t, len(tt.want), strings.Count(printed, "No package policy"))
		})
	}
}

// recordingRunner records the calls that reach it.
type recordingRunner struct {
	handled []string
}

func (r *recordingRunner) BeginTurn(string) {}

func (r *recordingRunner) Handle(_ context.Context, call localtools.Call, _ localtools.Asker, _ func(string)) localtools.Result {
	r.handled = append(r.handled, call.Name)
	return localtools.Result{Outcome: localtools.OutcomeOK, Ran: true}
}

func (r *recordingRunner) RunUserCommand(context.Context, string) localtools.Result {
	return localtools.Result{}
}

func TestTurnsAlwaysDeclareLocalTools(t *testing.T) {
	readOnly := []chat.LocalToolDeclaration{{Name: "read"}, {Name: "glob"}, {Name: "grep"}}
	all := append([]chat.LocalToolDeclaration{{Name: "shell"}, {Name: "write"}}, readOnly...)
	tests := []struct {
		name         string
		offReason    string
		declarations []chat.LocalToolDeclaration
		wantDeclared []string
		wantHandled  []string
		wantOutput   string
	}{
		{name: "local tools on declares every tool and runs the call", declarations: all,
			wantDeclared: []string{"shell", "write", "read", "glob", "grep"}, wantHandled: []string{"read"}},
		{name: "local tools off declares the read-only tools and refuses the call",
			offReason: "an API token is in use, so only chat is available", declarations: readOnly,
			wantDeclared: []string{"read", "glob", "grep"},
			wantOutput:   "Local tools are off on the user's computer, so nothing ran: an API token is in use, so only chat is available. Do not call local tools in this chat; answer without them."},
		{name: "an untrusted folder declares the read-only tools and refuses the call",
			offReason: "you did not trust this folder", declarations: all,
			wantDeclared: []string{"read", "glob", "grep"},
			wantOutput:   "Local tools are off on the user's computer, so nothing ran: you did not trust this folder. Do not call local tools in this chat; answer without them."},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			session, api, runner := quietSession("c1"), &stubAPI{}, &recordingRunner{}
			opts := chatOnly(t)
			opts.Session, opts.API = session, api
			opts.Local = LocalTools{Runner: runner, OffReason: tt.offReason, Declarations: tt.declarations}
			m, _ := newTestModel(t, opts)
			m, _ = update(m, typeLine("read main.go")...)
			call := chat.LocalToolCallFrame{RequestID: m.(model).state.Turn.RequestID, CallID: "c1", ToolName: "read",
				Input: json.RawMessage(`{"file_path":"main.go"}`), Deadline: viewNow.Add(10 * time.Minute).Format(time.RFC3339)}

			_, _ = update(m, sessionEventMsg{session: session, event: chat.FrameEvent{Frame: call}})

			var declared []string
			for _, d := range session.sent[0].LocalTools {
				declared = append(declared, d.Name)
			}
			require.Equal(t, tt.wantDeclared, declared)
			require.Equal(t, tt.wantHandled, runner.handled)
			require.Equal(t, tt.wantOutput, strings.Join(api.outputs, ""))
		})
	}
}
