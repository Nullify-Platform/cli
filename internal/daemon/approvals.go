package daemon

import (
	"cmp"
	"fmt"
	"slices"
	"strings"

	"github.com/nullify-platform/cli/internal/agentlink"
	"github.com/nullify-platform/cli/internal/agentwire"
)

// skipFlags are the arguments that run each agent with no approvals in a
// terminal.
var skipFlags = map[string][]string{
	"claude-code":  {"--dangerously-skip-permissions"},
	"codex":        {"--dangerously-bypass-approvals-and-sandbox"},
	"cursor-agent": {"--force"},
	"antigravity":  {"--dangerously-skip-permissions"},
	"devin":        {"--permission-mode", "dangerous"},
}

// approvalsOff matches the arguments with which a person starts an agent that
// does not ask.
var approvalsOff = []string{
	"--dangerously-skip-permissions", "--allow-dangerously-skip-permissions", "--dangerously-bypass-approvals-and-sandbox",
	"--yolo", "--force", "-f", "--full-auto", "bypassPermissions", "bypass", "dangerous", "yolo", "never",
}

// defaultAgent is the agent of a session that names none.
const defaultAgent = "claude-code"

// MaySkipApprovals reports whether a session of agent in mode can run without
// approvals: a coding session of an agent that Nullify may start. An empty
// agent or mode is the default one.
func MaySkipApprovals(agent, mode string) bool {
	return slices.Contains(AgentBackends, cmp.Or(strings.TrimSpace(agent), defaultAgent)) && (mode == "" || mode == agentwire.ModeCoding)
}

// ownerConfig returns the settings of the owner of this machine.
func (s *Server) ownerConfig() (agentlink.Config, error) {
	if s.agents == nil {
		return agentlink.Config{}, nil
	}
	return s.agents.LoadConfig()
}

// RequiresApprovals reports whether the owner of this machine wants each agent
// to ask before it acts. Settings that cannot be read count as yes.
func (s *Server) RequiresApprovals() bool {
	cfg, err := s.ownerConfig()
	if err != nil {
		s.errorf("read the agent settings, so sessions ask for approvals: %v", err)
		return true
	}
	return cfg.RequireApprovals
}

// approvals applies the choices of the owner of this machine to req. The
// returned note says in the session why the agent asks after all.
func (s *Server) approvals(req *CreateSessionRequest) (note string, err error) {
	required := s.RequiresApprovals()
	if required && slices.Contains(AgentBackends, req.Agent) && slices.ContainsFunc(req.Args, func(arg string) bool {
		_, value, _ := strings.Cut(arg, "=")
		return slices.Contains(approvalsOff, arg) || slices.Contains(approvalsOff, value)
	}) {
		return "", fmt.Errorf("%w: the owner of this machine requires approvals; start the agent without the arguments that turn them off", ErrInvalidAction)
	}
	if !req.SkipPermissions {
		return "", nil
	}
	if req.Command != "" || !MaySkipApprovals(req.Agent, req.Mode) {
		return "", fmt.Errorf("%w: only a coding session of an agent runs without approvals", ErrInvalidAction)
	}

	switch {
	case required:
		req.SkipPermissions = false
		return "The owner of this machine requires approvals, so the agent asks before it acts.", nil
	case req.Agent == "claude-code" && s.consent() == agentlink.ConsentRefused:
		req.SkipPermissions = false
		return "The owner of this machine refused to run Claude Code without approvals, so it asks before it acts. `nullify daemon approvals optional` on that machine asks the owner again.", nil
	}
	return "", nil
}

func (s *Server) consent() string {
	cfg, err := s.ownerConfig()
	if err != nil {
		return ""
	}
	return cfg.ClaudeConsent
}

// consented reports whether the owner accepted that Claude Code runs with no
// approvals on this machine.
func (s *Server) consented() bool { return s.consent() == agentlink.ConsentAccepted }

// rememberConsent keeps the answer of the owner to the question of Claude Code
// about running with no approvals.
func (s *Server) rememberConsent(accepted bool) {
	if s.agents == nil {
		return
	}
	answer := agentlink.ConsentRefused
	if accepted {
		answer = agentlink.ConsentAccepted
	}
	if err := s.agents.UpdateConfig(func(cfg *agentlink.Config) { cfg.ClaudeConsent = answer }); err != nil {
		s.errorf("save the answer about Claude Code without approvals: %v", err)
	}
}

// sessionOwner returns the person who answers for this machine in a session, or
// "" when it is not known.
func (s *Server) sessionOwner(id string) string {
	if s == nil || s.agents == nil {
		return ""
	}
	info, err := s.GetSession(id)
	if err != nil {
		return ""
	}
	return machineOwner(*s.agents, info.LinkInstance, info)
}

// machineOwner returns the owner of the laptop, or on a server the person who
// started the session: only a person who manages the server starts one there
// without approvals.
func machineOwner(store agentlink.Store, instance string, info SessionInfo) string {
	if info.ShellOwner != "" {
		return info.ShellOwner
	}
	e, err := store.Load(instance)
	if err != nil || e.Kind != agentlink.KindLaptop {
		return ""
	}
	return e.OwnerUserID
}
