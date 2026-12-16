package tui

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	tea "charm.land/bubbletea/v2"
	"github.com/stretchr/testify/require"

	"github.com/nullify-platform/cli/internal/chat"
)

type childSession struct {
	*stubSession
	run func(context.Context, string) (string, error)
}

func (s childSession) SubagentRunner() func(context.Context, string) (string, error) { return s.run }

func agentTestModel(t *testing.T, run func(context.Context, string) (string, error)) model {
	session := childSession{newStubSession("parent"), run}
	m := newModel(t.Context(), Options{Backend: "codex", Session: session}, &backgroundWork{})
	for _, name := range []string{"agent", "agents", "workflow"} {
		_, ok := m.findCommand(name)
		require.True(t, ok, name)
	}
	return m
}

func agentReply(t *testing.T, cmd tea.Cmd) agentStepMsg {
	t.Helper()
	for _, msg := range drain(cmd) {
		if step, ok := msg.(agentStepMsg); ok {
			return step
		}
	}
	t.Fatal("no step result")
	return agentStepMsg{}
}

func TestAgentWorkflowHandoff(t *testing.T) {
	var prompts []string
	m := agentTestModel(t, func(_ context.Context, prompt string) (string, error) {
		prompts = append(prompts, prompt)
		return []string{"one", "two", "!not-a-command\x1b[31m"}[len(prompts)-1], nil
	})
	m.width, m.height = 52, 16
	m, cmd := m.runSlash("/workflow review check retries")
	require.Contains(t, m.footerView(), "/agents")
	m, _ = m.runSlash("/agents")
	for i, role := range []string{"explorer", "reviewer", "tester"} {
		require.Contains(t, m.infoView(), fmt.Sprintf("%d/3 %s", i+1, role))
		m, cmd = m.agentStepDone(agentReply(t, cmd))
		require.Contains(t, prompts[i], role+" subagent")
		require.Contains(t, prompts[i], "check retries")
	}
	require.Contains(t, prompts[1], "Report from explorer:\none")
	require.Contains(t, prompts[2], "Report from reviewer:\ntwo")
	require.Contains(t, prompts[2], "Report from explorer:\none")
	require.Contains(t, m.infoView(), "#1  done")
	require.Empty(t, m.input.Value())
	m, _ = agentKey(m, "i", 0)
	require.True(t, strings.HasPrefix(m.input.Value(), "Notes from review"))
	require.Contains(t, m.input.Value(), "!not-a-command")
	require.NotContains(t, m.input.Value(), "\x1b")
	require.Empty(t, m.session.(childSession).sent)
	require.Nil(t, m.state.Turn)
}

func TestAgentPickerAndPersonalWorkflow(t *testing.T) {
	m := agentTestModel(t, func(context.Context, string) (string, error) { return "result", nil })
	m.opts.StateDir = t.TempDir()
	path := filepath.Join(m.opts.StateDir, "workflows.json")
	require.NoError(t, os.WriteFile(path, []byte(`{"agents":{"audit":"Check it"},"workflows":{"all":["audit","tester"]}}`), 0600))
	for _, name := range []string{"agent", "workflow"} {
		opened, cmd := m.runSlash("/" + name)
		require.Nil(t, cmd)
		require.Contains(t, opened.infoView(), "audit")
		filled, cmd := opened.info.onPick(opened, 0)
		require.Nil(t, cmd)
		require.Empty(t, filled.agentJobs)
		require.True(t, strings.HasPrefix(filled.input.Value(), "/"+name+" "))
	}
	m, cmd := m.runSlash("/workflow all verify")
	first := agentReply(t, cmd)
	require.Equal(t, []string{"audit", "tester"}, first.job.roles)
	require.Equal(t, "Check it", first.job.instructions["audit"])
	m.shutdown()
}

func TestAgentLimitsAndStopBetweenSteps(t *testing.T) {
	calls := 0
	m := agentTestModel(t, func(context.Context, string) (string, error) { calls++; return "answer", nil })
	m, cmd := m.runSlash("/workflow plan task")
	m, next := m.agentStepDone(agentReply(t, cmd))
	for range maxRunningAgents - 1 {
		m, _ = m.runSlash("/agent tester additional")
	}
	m, blocked := m.runSlash("/agent tester overflow")
	require.Nil(t, blocked)
	require.Equal(t, "/agent tester overflow", m.input.Value())
	m, _ = m.runSlash("/agents")
	m, _ = agentKey(m, "x", 0)
	m, _ = m.agentStepDone(agentReply(t, next))
	require.Equal(t, "stopped", m.agentJobs[0].state)
	require.Equal(t, 1, calls)
	m.shutdown()
	for _, j := range m.agentJobs {
		require.ErrorIs(t, j.ctx.Err(), context.Canceled)
	}
}

func TestWorkflowStopsOnFailure(t *testing.T) {
	for _, tc := range []struct {
		name, answer string
		err          error
		hooks        PromptHooks
		wantCalls    int
		want         string
	}{
		{"hook denied", "", nil, stubHooks{submit: HookResult{Block: true, Reason: "policy"}}, 0, "policy"},
		{"hook failed", "", nil, stubHooks{submitErr: errors.New("hook offline")}, 0, "offline"},
		{"provider failed", "partial", errors.New("quota"), nil, 1, "quota"},
		{"empty report", " ", nil, nil, 1, "no report"},
		{"long report", strings.Repeat("a", chat.MaxMessageBytes), nil, nil, 1, "64 KiB"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			calls := 0
			m := agentTestModel(t, func(context.Context, string) (string, error) { calls++; return tc.answer, tc.err })
			m.opts.Hooks = tc.hooks
			m, cmd := m.runSlash("/workflow plan task")
			for m.agentJobs[0].active() {
				m, cmd = m.agentStepDone(agentReply(t, cmd))
			}
			require.Equal(t, tc.wantCalls, calls)
			require.Equal(t, "failed", m.agentJobs[0].state)
			require.Contains(t, m.agentJobs[0].failure, tc.want)
		})
	}
}

func TestHostedAgentUsesNewChatAndSelectedModel(t *testing.T) {
	side := btwSession{newStubSession("child")}
	main := newStubSession("parent")
	opts := Options{Session: main, API: &stubAPI{newChat: "child"}, NewChats: true, ModelID: "model-a",
		Reopen: func(ctx context.Context, id string) (ChatSession, error) {
			require.Equal(t, "child", id)
			return side, nil
		}}
	m := newModel(t.Context(), opts, &backgroundWork{})
	m, cmd := m.runSlash("/agent reviewer verify")
	m.opts.ModelID = "model-b"
	m, _ = m.agentStepDone(agentReply(t, cmd))
	require.Empty(t, main.sent)
	require.Len(t, side.sent, 1)
	require.Equal(t, "model-a", side.sent[0].ModelID)
	require.Equal(t, "done", m.agentJobs[0].state)
	require.Equal(t, "parent", m.chatID)
}

func TestAgentCannotFallBackToHosted(t *testing.T) {
	opts := Options{Session: agentStub{newStubSession("parent")}, API: &stubAPI{}, NewChats: true,
		Reopen: func(context.Context, string) (ChatSession, error) { t.Fatal("unexpected fallback"); return nil, nil }}
	m := newModel(t.Context(), opts, &backgroundWork{})
	m, cmd := m.runSlash("/agent tester check")
	require.Nil(t, cmd)
	require.Empty(t, m.agentJobs)
	require.Contains(t, m.hint, "cannot start")
}
