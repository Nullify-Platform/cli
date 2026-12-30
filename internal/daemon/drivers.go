package daemon

import (
	"context"
	"errors"
	"slices"
	"strings"

	"github.com/nullify-platform/cli/internal/agentbrowser"
)

// processHooks let a backend observe a terminal process session: extra
// arguments and environment for the process, its terminal output, and a
// report to the daemon once the session exists.
type processHooks struct {
	Args []string
	Env  map[string]string
	// Prompt is set when Args hold the first prompt.
	Prompt bool
	Attach func(r Report)
	Output func(p []byte)
	Close  func()
}

// addTo adds the arguments of the hooks to args, which end with the arguments
// of the person. After a "--" of the person the agent reads only text, so they
// go before it.
func (h *processHooks) addTo(args, person []string) []string {
	at := len(args)
	if i := slices.Index(person, "--"); i >= 0 {
		at += i - len(person)
	}
	return slices.Insert(args, at, h.Args...)
}

// NullifyStart is what a "nullify" session opens its agent with.
type NullifyStart struct {
	SkipPermissions bool
	WorkDir         string
	Model           string
	// Scope is the allowed root that holds WorkDir when Nullify started the
	// session, or "" for a session that the owner started on this machine.
	// The local tools ask before they use a path out of it.
	Scope string
	// Host starts each shell command of the agent, so that the commands all
	// run under the process host of the session.
	Host ProcessHost
	// Browser is the browser that the agent shares with the people in the
	// session, or nil when it has none.
	Browser *agentbrowser.Browser
	// GatewaySocket is the per-session 0600 Unix socket proxy path for Nullify
	// CLI / API / MCP tool calls, or "" when not configured.
	GatewaySocket string
}

// NullifySetup is an open Nullify agent and what the session tells its
// users about it.
type NullifySetup struct {
	Agent NullifyAgent
	// LocalToolsOff is empty when the agent has its local tools, else it
	// says in plain words why it has none.
	LocalToolsOff string
	// Notices are problems found while the agent was set up, in plain words.
	Notices []string
	// Hooks run the prompt hooks of the session, or are nil.
	Hooks NullifyHooks
}

// NullifyHooks runs the prompt hooks of a Nullify session, as `nullify chat`
// runs them.
type NullifyHooks interface {
	// Submit runs before a prompt goes to the agent. It returns the text to
	// send and the notices to show. It returns an error when a hook blocks
	// the prompt.
	Submit(ctx context.Context, prompt string) (string, []string, error)
	// Stop runs when a reply ends and returns the notices to show.
	Stop(ctx context.Context) []string
}

// NullifyAgentFactory opens the Nullify agent for a "nullify" session. The
// daemon command sets it from the CLI login.
type NullifyAgentFactory func(ctx context.Context, start NullifyStart) (NullifySetup, error)

// ErrLoginExpired reports that a session cannot start because the Nullify
// login on this machine has expired.
var ErrLoginExpired = errors.New("the Nullify login on this machine has expired; run `nullify auth login` on it")

// ReasonLocalToolsOff marks the session update that says a Nullify session
// runs without local tools.
const ReasonLocalToolsOff = "local_tools_off"

// ReasonNotice marks a session update that tells the users of a Nullify
// session about a problem, such as a hook that failed.
const ReasonNotice = "notice"

// ProcessHost returns the command that runs path with args under the
// process host of one session.
type ProcessHost func(path string, args []string) (string, []string, error)

// driverFor returns the driver of a headless backend, or nil for a terminal
// process. Codex, Cursor, Antigravity and Devin run headless unless the caller asks
// for a terminal; the Nullify agent always runs in process.
func (s *Server) driverFor(req CreateSessionRequest, id string) (Driver, error) {
	if strings.TrimSpace(req.Command) != "" {
		return nil, nil
	}
	switch strings.TrimSpace(req.Agent) {
	case AgentNullify:
		return s.newNullifyDriver(req, id)
	case "codex":
		if req.PTY {
			return nil, nil
		}
		return s.newCodexDriver(req, id)
	case "cursor-agent", "antigravity", "devin":
		if req.PTY {
			return nil, nil
		}
		return s.newACPDriver(req, id)
	default:
		return nil, nil
	}
}

// hooksFor returns the hooks of a terminal backend that reports through
// hooks, or nil.
func (s *Server) hooksFor(agent, id, workDir, prompt string) (*processHooks, error) {
	switch agent {
	case "claude-code":
		return s.claudeHooks(id, workDir, prompt)
	default:
		return nil, nil
	}
}
