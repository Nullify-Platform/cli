// Package agenthook reads the hook calls of coding agents in one shape and writes each answer in the contract of the
// agent that called.
package agenthook

import (
	"slices"
	"strings"
)

// Agent is a coding agent that runs Nullify as a hook. Its text is the value of the --hook flag.
type Agent string

// Agents that have a hook contract.
const (
	ClaudeCode  Agent = "claude-code"
	Codex       Agent = "codex"
	Cursor      Agent = "cursor"
	Copilot     Agent = "copilot"
	Gemini      Agent = "gemini"
	Antigravity Agent = "antigravity"
	OpenCode    Agent = "opencode"
	Kiro        Agent = "kiro"
	Devin       Agent = "devin"
	Junie       Agent = "junie"
)

// Agents are the agents of the --hook flags, in the order that help shows them.
var Agents = []Agent{ClaudeCode, Codex, Cursor, Copilot, Gemini, Antigravity, OpenCode, Kiro, Devin, Junie}

// Known reports whether a has a hook contract.
func (a Agent) Known() bool {
	return slices.Contains(Agents, a)
}

// Names returns the agents as a list for help and error texts, such as "claude-code, codex or cursor".
func Names() string {
	names := make([]string, len(Agents))
	for i, a := range Agents {
		names[i] = string(a)
	}
	last := len(names) - 1
	return strings.Join(names[:last], ", ") + " or " + names[last]
}

// title is the name of the agent in a sentence.
func (a Agent) title() string {
	return map[Agent]string{
		ClaudeCode: "Claude Code", Codex: "Codex", Cursor: "Cursor", Copilot: "GitHub Copilot", Gemini: "Gemini CLI",
		Antigravity: "Antigravity", OpenCode: "OpenCode", Kiro: "Kiro", Devin: "Devin", Junie: "Junie",
	}[a]
}
