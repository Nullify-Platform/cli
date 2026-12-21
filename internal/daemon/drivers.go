package daemon

import (
	"context"
	"strings"
)

// processHooks let a backend observe a terminal process session: extra
// arguments and environment for the process, its terminal output, and a
// report to the daemon once the session exists.
type processHooks struct {
	Args   []string
	Env    map[string]string
	Attach func(r Report)
	Output func(p []byte)
	Close  func()
}

// NullifyAgentFactory opens the Nullify agent for a "nullify" session. The
// daemon command sets it from the CLI login. An agent that runs shell
// commands starts each one with host, so that they all run under the
// process host of the session. localToolsOff is empty when the agent has
// its local tools, else it says in plain words why it has none.
type NullifyAgentFactory func(ctx context.Context, workDir, model string, host ProcessHost) (agent NullifyAgent, localToolsOff string, err error)

// ReasonLocalToolsOff marks the session update that says a Nullify session
// runs without local tools.
const ReasonLocalToolsOff = "local_tools_off"

// ProcessHost returns the command that runs path with args under the
// process host of one session.
type ProcessHost func(path string, args []string) (string, []string, error)

// driverFor returns the driver of a headless backend, or nil for a terminal
// process. Codex, Cursor and Antigravity run headless unless the caller asks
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
	case "cursor-agent", "antigravity":
		if req.PTY {
			return nil, nil
		}
		return s.newPrintDriver(req, id)
	default:
		return nil, nil
	}
}

// hooksFor returns the hooks of a terminal backend that reports through
// hooks, or nil.
func (s *Server) hooksFor(agent, id, workDir string) (*processHooks, error) {
	switch agent {
	case "claude-code":
		return s.claudeHooks(id, workDir)
	default:
		return nil, nil
	}
}
