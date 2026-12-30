package daemon

import (
	"context"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/nullify-platform/cli/internal/agentlink"
	"github.com/nullify-platform/cli/internal/agentwire"
)

func claudeScreenOf(t *testing.T, name string) []byte {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join("testdata", "claude", name))
	require.NoError(t, err)
	return raw
}

func TestClaudeStartDialogs(t *testing.T) {
	tests := []struct {
		name         string
		screens      []string
		wantOK       bool
		wantOptions  []string
		wantSelected int
		wantQuestion string
		wantConsent  bool
	}{
		{name: "no approvals", screens: []string{"screen-consent-2.1.358.txt"}, wantOK: true, wantOptions: []string{"No, exit", "Yes, I accept"},
			wantQuestion: "WARNING: Claude Code running in Bypass Permissions mode", wantConsent: true},
		{name: "no approvals after the down key", screens: []string{"screen-consent-2.1.358.txt", "screen-consent-yes-2.1.358.txt"}, wantOK: true,
			wantOptions: []string{"No, exit", "Yes, I accept"}, wantSelected: 1, wantQuestion: "WARNING: Claude Code running in Bypass Permissions mode", wantConsent: true},
		{name: "a folder that the person did not trust", screens: []string{"screen-trust-2.1.358.txt"}, wantOK: true, wantOptions: []string{"No, exit", "Yes, I trust this folder"},
			wantQuestion: "Trust this folder?\n/work/demo"},
		{name: "the default permission mode", screens: []string{"screen-start-question-2.1.358.txt"}, wantOK: true,
			wantOptions: []string{"Yes, set auto mode as my default permission mode", "No, keep manual mode"}},
		{name: "the input box", screens: []string{"screen-start-answered-2.1.358.txt"}, wantSelected: 0},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			o := testObserver(t, false)
			for _, screen := range tt.screens {
				o.output(claudeScreenOf(t, screen))
			}

			d, ok := o.shown.dialog()

			require.Equal(t, tt.wantOK, ok)
			require.Equal(t, tt.wantOptions, d.options)
			require.Equal(t, tt.wantSelected, d.selected)
			require.True(t, strings.HasPrefix(d.question, tt.wantQuestion), d.question)
			require.Equal(t, tt.wantConsent, d.asksConsent())
		})
	}
}

func TestAClientAnswersAStartDialogOfClaude(t *testing.T) {
	tests := []struct {
		name        string
		shown       string
		answer      string
		reply       map[string]string
		wantID      string
		wantErr     error
		wantKeys    []string
		wantConsent string
	}{
		{name: "the owner accepts no approvals", shown: "screen-consent-2.1.358.txt", answer: "option_2", wantID: "claude_consent_1",
			reply:    map[string]string{claudeKeyDown: "screen-consent-yes-2.1.358.txt", "\r": "screen-consent-closed-2.1.358.txt"},
			wantKeys: []string{claudeKeyDown, "\r"}, wantConsent: agentlink.ConsentAccepted},
		{name: "the owner refuses", shown: "screen-consent-2.1.358.txt", answer: "option_1", wantID: "claude_consent_1",
			wantKeys: []string{"\r"}, wantConsent: agentlink.ConsentRefused},
		{name: "Claude does not take the key", shown: "screen-consent-2.1.358.txt", answer: "option_2", wantID: "claude_consent_1",
			wantErr: ErrInvalidAction, wantKeys: []string{claudeKeyDown}},
		{name: "an answer that Claude does not offer", shown: "screen-consent-2.1.358.txt", answer: "option_3", wantID: "claude_consent_1", wantErr: ErrInvalidAction},
		{name: "a folder that the person does not trust", shown: "screen-trust-2.1.358.txt", answer: "option_1", wantID: "claude_wait_1", wantKeys: []string{"\r"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			store := agentlink.Store{Dir: t.TempDir()}
			srv, err := NewServer(ServerOptions{BaseDir: shortTempDir(t), Agents: &store})
			require.NoError(t, err)
			screen := claudeScreenOf(t, tt.shown)
			replies := map[string][]byte{}
			for key, name := range tt.reply {
				replies[key] = claudeScreenOf(t, name)
			}
			synctest.Test(t, func(t *testing.T) {
				var keys []string
				report := &fakeReport{answerers: map[string]Answerer{}}
				o := testObserver(t, true)
				o.s, o.r = srv, report
				o.write = func(p []byte) error {
					keys = append(keys, string(p))
					o.output(replies[string(p)])
					return nil
				}
				o.output(screen)
				time.Sleep(claudeShows)
				synctest.Wait()

				require.Len(t, report.requests, 1)
				require.Equal(t, tt.wantID, report.requests[0].RequestID)
				require.ErrorIs(t, report.requests[0].Validate(), nil)
				err := report.answerers[tt.wantID](context.Background(), agentlink.AnswerValue{OptionID: tt.answer})

				require.ErrorIs(t, err, tt.wantErr)
				require.Equal(t, tt.wantKeys, keys)
				cfg, err := store.LoadConfig()
				require.ErrorIs(t, err, nil)
				require.Equal(t, tt.wantConsent, cfg.ClaudeConsent)
				endObserver(o)
			})
		})
	}
}

func TestApprovalsOfTheMachineOwner(t *testing.T) {
	tests := []struct {
		name     string
		config   agentlink.Config
		req      CreateSessionRequest
		wantSkip bool
		wantNote string
		wantErr  error
	}{
		{name: "the person chose no approvals", req: CreateSessionRequest{Agent: "antigravity", SkipPermissions: true}, wantSkip: true},
		{name: "the owner requires approvals", config: agentlink.Config{RequireApprovals: true}, req: CreateSessionRequest{Agent: "codex", SkipPermissions: true},
			wantNote: "The owner of this machine requires approvals"},
		{name: "an argument that turns approvals off", config: agentlink.Config{RequireApprovals: true},
			req: CreateSessionRequest{Agent: "claude-code", Args: []string{"--permission-mode=bypassPermissions"}}, wantErr: ErrInvalidAction},
		{name: "that argument with its value apart", config: agentlink.Config{RequireApprovals: true},
			req: CreateSessionRequest{Agent: "claude-code", Args: []string{"--permission-mode", "acceptEdits"}}, wantErr: ErrInvalidAction},
		{name: "settings of Claude Code", config: agentlink.Config{RequireApprovals: true},
			req: CreateSessionRequest{Agent: "claude-code", Args: []string{"--settings", `{"permissions":{"defaultMode":"bypassPermissions"}}`}}, wantErr: ErrInvalidAction},
		{name: "tools that Claude Code need not ask about", config: agentlink.Config{RequireApprovals: true},
			req: CreateSessionRequest{Agent: "claude-code", Args: []string{"--allowedTools=Bash"}}, wantErr: ErrInvalidAction},
		{name: "a mode that asks", config: agentlink.Config{RequireApprovals: true}, req: CreateSessionRequest{Agent: "claude-code", Args: []string{"--permission-mode", "plan", "-c"}}},
		{name: "a quoted setting of Codex", config: agentlink.Config{RequireApprovals: true},
			req: CreateSessionRequest{Agent: "codex", Args: []string{"-c", `approval_policy="never"`}}, wantErr: ErrInvalidAction},
		{name: "a joined setting of Codex", config: agentlink.Config{RequireApprovals: true},
			req: CreateSessionRequest{Agent: "codex", Args: []string{"--config=approval_policy=never"}}, wantErr: ErrInvalidAction},
		{name: "a short flag of Codex", config: agentlink.Config{RequireApprovals: true},
			req: CreateSessionRequest{Agent: "codex", Args: []string{"-anever"}}, wantErr: ErrInvalidAction},
		{name: "a setting of Codex that changes no approval", config: agentlink.Config{RequireApprovals: true},
			req: CreateSessionRequest{Agent: "codex", Args: []string{"-c", "model_reasoning_effort=high"}}},
		{name: "short flags of Cursor in one", config: agentlink.Config{RequireApprovals: true},
			req: CreateSessionRequest{Agent: "cursor-agent", Args: []string{"-pf"}}, wantErr: ErrInvalidAction},
		{name: "the same letters mean something else to a shell", config: agentlink.Config{RequireApprovals: true}, req: CreateSessionRequest{Agent: "shell", Args: []string{"-f"}}},
		{name: "the owner refused Claude Code without approvals", config: agentlink.Config{ClaudeConsent: agentlink.ConsentRefused},
			req: CreateSessionRequest{Agent: "claude-code", SkipPermissions: true}, wantNote: "The owner of this machine refused"},
		{name: "that refusal is about Claude Code alone", config: agentlink.Config{ClaudeConsent: agentlink.ConsentRefused},
			req: CreateSessionRequest{Agent: "codex", SkipPermissions: true}, wantSkip: true},
		{name: "a shell has no approvals to skip", req: CreateSessionRequest{Agent: "shell", SkipPermissions: true}, wantSkip: true, wantErr: ErrInvalidAction},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			store := agentlink.Store{Dir: t.TempDir()}
			require.ErrorIs(t, store.SaveConfig(tt.config), nil)
			srv, err := NewServer(ServerOptions{BaseDir: shortTempDir(t), Agents: &store})
			require.ErrorIs(t, err, nil)

			note, err := srv.approvals(&tt.req)

			require.ErrorIs(t, err, tt.wantErr)
			require.Equal(t, tt.wantSkip, tt.req.SkipPermissions)
			require.True(t, strings.HasPrefix(note, tt.wantNote), note)
		})
	}
}

// The settings of the person can turn the approvals off too, so the daemon
// starts the agent with a mode of its own.
func TestAMachineThatRequiresApprovalsStartsTheAgentInAModeThatAsks(t *testing.T) {
	tests := []struct {
		name, agent string
		config      agentlink.Config
		want        []string
	}{
		{name: "Claude Code", agent: "claude-code", config: agentlink.Config{RequireApprovals: true}, want: []string{"--permission-mode", "default", "--model", "m"}},
		{name: "Codex", agent: "codex", config: agentlink.Config{RequireApprovals: true}, want: []string{"--ask-for-approval", "on-request", "--sandbox", "workspace-write", "--model", "m"}},
		{name: "the person chooses", agent: "claude-code", want: []string{"--model", "m"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			store := agentlink.Store{Dir: t.TempDir()}
			require.NoError(t, store.SaveConfig(tt.config))
			base := shortTempDir(t)
			srv, err := NewServer(ServerOptions{BaseDir: base, NullifyBin: "/opt/nullify", Agents: &store})
			require.NoError(t, err)
			t.Cleanup(srv.closeHookSocket)
			req := CreateSessionRequest{Agent: tt.agent, Model: "m"}
			_, err = srv.approvals(&req)
			require.NoError(t, err)

			_, args, _, err := srv.resolveAgentCommand(req)

			require.NoError(t, err)
			require.Equal(t, tt.want, args)
			hooks, err := srv.claudeHooks("s1", base, "")
			require.NoError(t, err)
			require.Equal(t, tt.config.RequireApprovals, slices.Contains(hooks.Args, claudeAskSettings))
		})
	}
}

// Claude Code reads what follows "--" as text, so the settings of the daemon
// go before it.
func TestTheArgumentsOfAPersonKeepTheSettingsOfTheDaemon(t *testing.T) {
	tests := []struct {
		name string
		args []string
		want []string
	}{
		{name: "no arguments", want: []string{"--permission-mode", "default", "HOOKS"}},
		{name: "options", args: []string{"--verbose"}, want: []string{"--permission-mode", "default", "--verbose", "HOOKS"}},
		{name: "the end of the options", args: []string{"--"}, want: []string{"--permission-mode", "default", "HOOKS", "--"}},
		{name: "text after the options", args: []string{"--verbose", "--", "fix it"}, want: []string{"--permission-mode", "default", "--verbose", "HOOKS", "--", "fix it"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			bin, out := t.TempDir(), filepath.Join(t.TempDir(), "args")
			require.NoError(t, os.WriteFile(filepath.Join(bin, "claude"), []byte("#!/bin/sh\ntest \"$1\" = --version && exit\nprintf '%s\\n' \"$@\" > \"$ARGS_OUT.tmp\" && mv \"$ARGS_OUT.tmp\" \"$ARGS_OUT\"\n"), 0o700))
			t.Setenv("PATH", bin+":"+os.Getenv("PATH"))
			t.Setenv("ARGS_OUT", out)
			store := agentlink.Store{Dir: t.TempDir()}
			require.NoError(t, store.SaveConfig(agentlink.Config{RequireApprovals: true}))
			base := shortTempDir(t)
			srv, err := NewServer(ServerOptions{BaseDir: base, NullifyBin: "nullify", Agents: &store})
			require.NoError(t, err)
			require.NoError(t, srv.Start())
			t.Cleanup(func() { _ = srv.Stop() })

			_, err = srv.CreateSession(CreateSessionRequest{ID: "s1", Agent: "claude-code", WorkDir: t.TempDir(), Args: tt.args})

			require.NoError(t, err)
			require.Eventually(t, func() bool { _, err := os.Stat(out); return err == nil }, 10*time.Second, 20*time.Millisecond)
			got, err := os.ReadFile(out)
			require.NoError(t, err)
			dir := filepath.Join(base, "sessions", "s1")
			hooks := strings.Join([]string{"--mcp-config", filepath.Join(dir, "claude-channel.json"), "--settings", filepath.Join(dir, "claude-hooks.json"),
				"--dangerously-load-development-channels", "server:" + claudeChannelName, "--managed-settings", claudeAskSettings}, "\n")
			require.Equal(t, tt.want, strings.Split(strings.TrimSpace(strings.Replace(string(got), hooks, "HOOKS", 1)), "\n"))
		})
	}
}

func TestARequestWithOneAnswerCanStopTheSession(t *testing.T) {
	req, stops := withStopOption(agentwire.Request{Options: []agentwire.RequestOption{{ID: "answered"}}})
	require.True(t, stops)
	require.Equal(t, optionStop, req.Options[1].ID)

	_, stops = withStopOption(req)
	require.False(t, stops)
}
