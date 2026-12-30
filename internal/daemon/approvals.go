package daemon

import (
	"cmp"
	"fmt"
	"regexp"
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

// askFlags are the arguments that make an agent in a terminal ask, whatever
// its own settings say. The other agents ask unless their settings change it.
var askFlags = map[string][]string{
	"claude-code": {"--permission-mode", "default"},
	"codex":       {"--ask-for-approval", "on-request", "--sandbox", codexSandbox},
}

// claudeAskSettings are managed settings of Claude Code. They keep a person
// from turning its approvals off while it runs.
const claudeAskSettings = `{"permissions":{"disableBypassPermissionsMode":"disable"},"disableAutoMode":"disable"}`

var (
	// approvalFlags match the arguments that change what each agent asks
	// about, also through settings, plugins or a profile of its own.
	approvalFlags = map[string]*regexp.Regexp{
		"claude-code":  regexp.MustCompile(`^--((allow-)?dangerously-|(managed-)?settings$|allowed-?tools$|agents$|plugin-|permission-prompt)`),
		"codex":        regexp.MustCompile(`^(-[asp]|--(dangerously-|yolo$|full-auto$|ask-for-approval$|approval|sandbox$|profile$))`),
		"cursor-agent": regexp.MustCompile(`^(-[a-z]*f|--(force|yolo|auto-review|sandbox)$)`),
		"antigravity":  regexp.MustCompile(`^--(dangerously-|yolo$|settings$)`),
		"devin":        regexp.MustCompile(`^--(dangerously-|yolo$|config$)`),
	}
	// askingModes are the values of --permission-mode with which an agent
	// asks.
	askingModes = []string{"default", "manual", "normal", "plan"}
	// codexApprovalConfig matches a setting of Codex that changes what it asks
	// about.
	codexApprovalConfig = regexp.MustCompile(`(?i)approv|sandbox|permission|profile|trust|hook`)
)

// turnsApprovalsOff reports whether args can make agent act without asking.
func turnsApprovalsOff(agent string, args []string) bool {
	flags := approvalFlags[agent]
	if flags == nil {
		return false
	}
	for i, arg := range args {
		name, value, joined := strings.Cut(arg, "=")
		if !joined && i+1 < len(args) {
			value = args[i+1]
		}
		config := agent == "codex" && (name == "--config" || strings.HasPrefix(name, "-c"))
		switch {
		case flags.MatchString(strings.ToLower(name)),
			name == "--permission-mode" && !slices.Contains(askingModes, value),
			config && codexApprovalConfig.MatchString(name+"="+value):
			return true
		}
	}
	return false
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
	if required && turnsApprovalsOff(req.Agent, req.Args) {
		return "", fmt.Errorf("%w: the owner of this machine requires approvals; start the agent without the arguments that change them", ErrInvalidAction)
	}
	req.mustAsk = required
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

// consentOwner returns the person who may answer for this machine in a session
// that Claude Code runs without approvals, or "" when it is not known.
func (s *Server) consentOwner(id string) string {
	if s == nil || s.agents == nil {
		return ""
	}
	info, err := s.GetSession(id)
	if err != nil {
		return ""
	}
	return machineOwner(*s.agents, info.LinkInstance)
}

// machineOwner returns the person who linked this machine to an instance, or ""
// when the enrolment cannot be read.
func machineOwner(store agentlink.Store, instance string) string {
	e, err := store.Load(instance)
	if err != nil {
		return ""
	}
	return e.OwnerUserID
}
