package agenthook

import (
	"bytes"
	"encoding/json"
	"io"

	"github.com/nullify-platform/cli/internal/pkgpolicy"
)

// BlockExit is the exit code that Claude Code, Codex, Cursor and Junie read as a block, with the reason on stderr.
const BlockExit = 2

// Reply is the answer of a hook in the contract of its agent.
type Reply struct {
	Stdout string
	Stderr string
	Exit   int
}

// Write writes the reply. When stdout fails it returns the error, so that the caller can stop the call.
func (r Reply) Write(out, errOut io.Writer) error {
	if _, err := io.WriteString(errOut, r.Stderr); err != nil && r.Stdout == "" {
		return err
	}
	_, err := io.WriteString(out, r.Stdout)
	return err
}

func jsonReply(answer map[string]any) Reply {
	var b bytes.Buffer
	enc := json.NewEncoder(&b)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(answer); err != nil {
		panic(err)
	}
	return Reply{Stdout: b.String()}
}

func specific(event string, answer map[string]any) map[string]any {
	answer["hookEventName"] = event
	return map[string]any{"hookSpecificOutput": answer}
}

// cannotAsk are the agents whose hooks have no answer that asks the user. Kiro reads one only in some versions and
// runs the call in the others.
var cannotAsk = map[Agent]bool{Codex: true, Gemini: true, Devin: true, Kiro: true}

// BeforeTool answers a call before the tool runs. An agent that cannot ask the user refuses the call instead.
func (a Agent) BeforeTool(gate pkgpolicy.Gate, text string) Reply {
	if gate == pkgpolicy.GateAsk && cannotAsk[a] {
		gate = pkgpolicy.GateDeny
		text += " " + a.title() + " cannot ask for approval here, so Nullify refused the call."
	}

	switch a {
	case Cursor:
		return cursorPermission(gate, text)
	case Antigravity, OpenCode:
		answer := map[string]any{"decision": string(gate)}
		if gate == pkgpolicy.GateWarn {
			answer["decision"] = string(pkgpolicy.GateAllow)
		}
		if text != "" {
			answer["reason"] = text
		}
		return jsonReply(answer)
	}
	if gate == pkgpolicy.GateAllow {
		return Reply{}
	}
	if gate == pkgpolicy.GateWarn {
		return a.Notice(text)
	}
	return a.refuse(gate, text)
}

func cursorPermission(gate pkgpolicy.Gate, text string) Reply {
	permission := gate
	if gate == pkgpolicy.GateWarn {
		permission = pkgpolicy.GateAllow
	}
	answer := map[string]any{"permission": string(permission)}
	if text != "" {
		answer["user_message"], answer["agent_message"] = text, text
	}
	return jsonReply(answer)
}

// refuse answers with a deny or an ask.
func (a Agent) refuse(gate pkgpolicy.Gate, text string) Reply {
	decision := map[string]any{"permissionDecision": string(gate), "permissionDecisionReason": text}
	switch a {
	case Copilot:
		answer := specific("PreToolUse", map[string]any{"permissionDecision": string(gate), "permissionDecisionReason": text})
		answer["permissionDecision"], answer["permissionDecisionReason"] = string(gate), text
		return jsonReply(answer)
	case Gemini, Junie:
		return jsonReply(map[string]any{"decision": string(gate), "reason": text})
	case Devin:
		return jsonReply(map[string]any{"decision": "block", "reason": text})
	case ClaudeCode, Kiro:
		if gate == pkgpolicy.GateDeny {
			return Reply{Stderr: text + "\n", Exit: BlockExit}
		}
	}
	return jsonReply(specific("PreToolUse", decision))
}

// AfterWrite tells the agent about a problem in a file that it wrote. The tool already ran, so the agent must repair
// the file.
func (a Agent) AfterWrite(text string) Reply {
	switch a {
	case Copilot:
		answer := specific("PostToolUse", map[string]any{"additionalContext": text})
		answer["additionalContext"] = text
		return jsonReply(answer)
	case Devin:
		return jsonReply(specific("PostToolUse", map[string]any{"additionalContext": text}))
	case Gemini, OpenCode:
		return jsonReply(map[string]any{"decision": "deny", "reason": text})
	case Kiro:
		return jsonReply(map[string]any{"decision": "block", "reason": text})
	case Antigravity:
		return jsonReply(map[string]any{"overwriteResult": "The file was written.\n" + text})
	}
	return Reply{Stderr: text, Exit: BlockExit}
}

// Notice shows text to the user and lets the agent continue. An empty text says nothing.
func (a Agent) Notice(text string) Reply {
	if text == "" {
		return Reply{}
	}
	switch a {
	case Cursor:
		return Reply{Stderr: text + "\n"}
	case Antigravity:
		return Reply{Stdout: "{}\n", Stderr: text + "\n"}
	}
	r := jsonReply(map[string]any{"systemMessage": text})
	switch a {
	case Copilot, Devin, Kiro:
		r.Stderr = text + "\n"
	}
	return r
}

// Continue keeps the agent working at the end of its turn, with text as its next instruction.
func (a Agent) Continue(text string) Reply {
	switch a {
	case Cursor:
		return jsonReply(map[string]any{"followup_message": text})
	case Antigravity:
		return jsonReply(map[string]any{"decision": "continue", "reason": text})
	case Gemini:
		return jsonReply(map[string]any{"decision": "deny", "reason": text})
	}
	return jsonReply(map[string]any{"decision": "block", "reason": text})
}

// Context gives the agent text at the start of its session. An agent with no contract, and Kiro and OpenCode, read
// the plain text.
func (a Agent) Context(text string) Reply {
	switch a {
	case Copilot:
		answer := specific("SessionStart", map[string]any{"additionalContext": text})
		answer["additionalContext"] = text
		return jsonReply(answer)
	case ClaudeCode, Codex, Gemini, Devin, Junie:
		return jsonReply(specific("SessionStart", map[string]any{"additionalContext": text}))
	case Cursor:
		return jsonReply(map[string]any{"additional_context": text})
	case Antigravity:
		step := map[string]any{"systemMessage": map[string]any{"systemMessage": text}}
		return jsonReply(map[string]any{"injectSteps": []any{step}})
	}
	return Reply{Stdout: text + "\n"}
}
