package agenthook_test

import (
	"testing"

	"github.com/nullify-platform/cli/internal/agenthook"
	"github.com/nullify-platform/cli/internal/pkgpolicy"
	"github.com/stretchr/testify/require"
)

// TestReplies holds the documented answer of each agent for a refusal, a question, a problem in a written file, a turn
// that must continue and the context of a new session.
func TestReplies(t *testing.T) {
	out := func(s string) agenthook.Reply { return agenthook.Reply{Stdout: s + "\n"} }
	stop := func(s string) agenthook.Reply { return agenthook.Reply{Stderr: s, Exit: 2} }
	claudeAsk := out(`{"hookSpecificOutput":{"hookEventName":"PreToolUse","permissionDecision":"ask","permissionDecisionReason":"why"}}`)
	context := out(`{"hookSpecificOutput":{"additionalContext":"why","hookEventName":"SessionStart"}}`)
	block := out(`{"decision":"block","reason":"why"}`)
	deny := out(`{"decision":"deny","reason":"why"}`)

	tests := []struct {
		agent                                      agenthook.Agent
		deny, ask, afterWrite, continues, sessions agenthook.Reply
	}{
		{agent: agenthook.ClaudeCode, deny: stop("why\n"), ask: claudeAsk, afterWrite: stop("why"), continues: block, sessions: context},
		{agent: agenthook.Codex,
			deny:       out(`{"hookSpecificOutput":{"hookEventName":"PreToolUse","permissionDecision":"deny","permissionDecisionReason":"why"}}`),
			ask:        out(`{"hookSpecificOutput":{"hookEventName":"PreToolUse","permissionDecision":"deny","permissionDecisionReason":"why Codex cannot ask for approval here, so Nullify refused the call."}}`),
			afterWrite: stop("why"), continues: block, sessions: context},
		{agent: agenthook.Cursor,
			deny:       out(`{"agent_message":"why","permission":"deny","user_message":"why"}`),
			ask:        out(`{"agent_message":"why","permission":"ask","user_message":"why"}`),
			afterWrite: stop("why"), continues: out(`{"followup_message":"why"}`), sessions: out(`{"additional_context":"why"}`)},
		{agent: agenthook.Copilot,
			deny:       out(`{"hookSpecificOutput":{"hookEventName":"PreToolUse","permissionDecision":"deny","permissionDecisionReason":"why"},"permissionDecision":"deny","permissionDecisionReason":"why"}`),
			ask:        out(`{"hookSpecificOutput":{"hookEventName":"PreToolUse","permissionDecision":"ask","permissionDecisionReason":"why"},"permissionDecision":"ask","permissionDecisionReason":"why"}`),
			afterWrite: out(`{"additionalContext":"why","hookSpecificOutput":{"additionalContext":"why","hookEventName":"PostToolUse"}}`),
			continues:  block, sessions: out(`{"additionalContext":"why","hookSpecificOutput":{"additionalContext":"why","hookEventName":"SessionStart"}}`)},
		{agent: agenthook.Gemini, deny: deny,
			ask:        out(`{"decision":"deny","reason":"why Gemini CLI cannot ask for approval here, so Nullify refused the call."}`),
			afterWrite: deny, continues: deny, sessions: context},
		{agent: agenthook.Antigravity, deny: deny, ask: out(`{"decision":"ask","reason":"why"}`),
			afterWrite: out(`{"overwriteResult":"The file was written.\nwhy"}`), continues: out(`{"decision":"continue","reason":"why"}`),
			sessions: out(`{"injectSteps":[{"systemMessage":{"systemMessage":"why"}}]}`)},
		{agent: agenthook.OpenCode, deny: deny, ask: out(`{"decision":"ask","reason":"why"}`), afterWrite: deny, continues: block, sessions: out("why")},
		{agent: agenthook.Kiro, deny: stop("why\n"),
			ask:        stop("why Kiro cannot ask for approval here, so Nullify refused the call.\n"),
			afterWrite: block, continues: block, sessions: out("why")},
		{agent: agenthook.Devin, deny: block,
			ask:        out(`{"decision":"block","reason":"why Devin cannot ask for approval here, so Nullify refused the call."}`),
			afterWrite: out(`{"hookSpecificOutput":{"additionalContext":"why","hookEventName":"PostToolUse"}}`), continues: block, sessions: context},
		{agent: agenthook.Junie, deny: deny, ask: out(`{"decision":"ask","reason":"why"}`), afterWrite: stop("why"), continues: block, sessions: context},
	}
	var covered []agenthook.Agent
	for _, tt := range tests {
		covered = append(covered, tt.agent)
		t.Run(string(tt.agent), func(t *testing.T) {
			require.Equal(t, tt.deny, tt.agent.BeforeTool(pkgpolicy.GateDeny, "why"))
			require.Equal(t, tt.ask, tt.agent.BeforeTool(pkgpolicy.GateAsk, "why"))
			require.Equal(t, tt.afterWrite, tt.agent.AfterWrite("why"))
			require.Equal(t, tt.continues, tt.agent.Continue("why"))
			require.Equal(t, tt.sessions, tt.agent.Context("why"))
			require.Zero(t, tt.agent.BeforeTool(pkgpolicy.GateWarn, "why").Exit)
			require.Contains(t, tt.agent.BeforeTool(pkgpolicy.GateWarn, "why").Stdout+tt.agent.Notice("why").Stderr, "why")
			require.Equal(t, agenthook.Reply{}, tt.agent.Notice(""))
		})
	}
	require.Equal(t, agenthook.Agents, covered)
}
