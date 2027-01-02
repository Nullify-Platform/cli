package topagent

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"net/http"
	"net/url"
	"slices"
	"strings"

	"github.com/oklog/ulid/v2"

	"github.com/nullify-platform/cli/internal/agentsession"
	"github.com/nullify-platform/cli/internal/agentwire"
	"github.com/nullify-platform/cli/internal/api"
	"github.com/nullify-platform/cli/internal/daemon"
	"github.com/nullify-platform/cli/internal/output"
)

const (
	routeAgentHosts       = "/manager/agent-hosts"
	maxToolOutputBytes    = 32 << 10
	defaultSessionLimit   = 20
	maxSessionLimit       = 100
	defaultActionLimit    = 25
	maxActionLimit        = 100
	defaultEventsLimit    = 20
	maxEventsLimit        = 100
	defaultLocalDaemonRef = "local"
)

// ScreenSnapshot describes the live TUI state visible to the user.
type ScreenSnapshot struct {
	View       string `json:"view"`
	Title      string `json:"title,omitempty"`
	StatusBar  string `json:"statusBar,omitempty"`
	Summary    string `json:"summary,omitempty"`
	Width      int    `json:"width,omitempty"`
	Height     int    `json:"height,omitempty"`
	ActiveChat string `json:"activeChat,omitempty"`
}

// UIController lets the top-level client agent inspect and drive the live TUI.
type UIController interface {
	ReadScreen(ctx context.Context) (ScreenSnapshot, error)
	NavigateView(ctx context.Context, view string) (ScreenSnapshot, error)
	RunSlashCommand(ctx context.Context, command string) (string, error)
}

// LocalDaemon is the subset of the local daemon client used by the top-level agent.
type LocalDaemon interface {
	ListSessions(ctx context.Context) ([]daemon.SessionInfo, error)
	CreateSession(ctx context.Context, req daemon.CreateSessionRequest) (daemon.SessionInfo, error)
	ResizeSession(ctx context.Context, sessionID string, cols, rows uint16) error
}

// ToolHandler executes one tool call and returns a string payload for the model.
type ToolHandler func(ctx context.Context, input json.RawMessage) (string, error)

// Tool binds a model-visible ToolSpec to its Go handler.
type Tool struct {
	Spec    ToolSpec
	Handler ToolHandler
}

// ToolDeps configures the dependencies for the default top-level agent tool set.
type ToolDeps struct {
	// UI is the live TUI controller when running inside the full-screen TUI.
	UI UIController
	// ConfirmAction asks the user to review a proposed change.
	ConfirmAction func(context.Context, string, string) error
	// API returns an authenticated Nullify API client. User RBAC is enforced server-side.
	API func(ctx context.Context) (*api.Client, error)
	// Daemon returns the local daemon client when the local daemon is running.
	Daemon func() (LocalDaemon, error)
	// WorkDir is the default working directory for start_local_session.
	WorkDir string
}

// ToolRegistry dispatches tool invocations by name.
type ToolRegistry struct {
	order   []string
	tools   map[string]Tool
	confirm func(context.Context, string, string) error
}

// NewToolRegistry creates a registry from tools.
func NewToolRegistry(tools ...Tool) *ToolRegistry {
	reg := &ToolRegistry{tools: make(map[string]Tool, len(tools))}
	for _, t := range tools {
		reg.Register(t)
	}
	return reg
}

// Register adds or replaces a tool in the registry.
func (r *ToolRegistry) Register(t Tool) {
	name := strings.TrimSpace(t.Spec.Name)
	if name == "" {
		return
	}
	t.Spec.Name = name
	if _, exists := r.tools[name]; !exists {
		r.order = append(r.order, name)
	}
	r.tools[name] = t
}

// Specs returns all registered tool specifications in registration order.
func (r *ToolRegistry) Specs() []ToolSpec {
	out := make([]ToolSpec, 0, len(r.order))
	for _, name := range r.order {
		out = append(out, r.tools[name].Spec)
	}
	return out
}

// Execute invokes the named tool with input.
func (r *ToolRegistry) Execute(ctx context.Context, name string, input json.RawMessage) (string, error) {
	t, ok := r.tools[strings.TrimSpace(name)]
	if !ok {
		return "", fmt.Errorf("unknown tool %q", name)
	}
	if len(bytes.TrimSpace(input)) == 0 {
		input = json.RawMessage(`{}`)
	}
	if r.confirm != nil && needsConfirmation(t.Spec.Name, input) {
		if err := r.confirm(ctx, t.Spec.Name, string(input)); err != nil {
			return "", err
		}
		if err := ctx.Err(); err != nil {
			return "", err
		}
	}
	out, err := t.Handler(ctx, input)
	if err != nil {
		return "", err
	}
	return truncateOutput(out, maxToolOutputBytes), nil
}

func needsConfirmation(name string, input json.RawMessage) bool {
	switch name {
	case "list_agent_sessions", "get_agent_session", "list_local_sessions", "list_machines", "list_action_items", "read_screen", "navigate_view":
		return false
	case "call_nullify_api":
		var req struct {
			Method string `json:"method"`
		}
		return json.Unmarshal(input, &req) != nil || req.Method != "" && !strings.EqualFold(req.Method, "GET")
	case "run_slash_command":
		var req struct {
			Command string `json:"command"`
		}
		return json.Unmarshal(input, &req) != nil || len(strings.Fields(req.Command)) > 1
	default:
		return true
	}
}

// ValidNavigationViews are the TUI view names accepted by navigate_view.
var ValidNavigationViews = []string{
	"home",
	"chat",
	"sessions",
	"fleet",
	"inbox",
	"reviews",
	"tickets",
	"agents",
}

// SafeSlashCommands lists read and navigation TUI slash commands permitted via run_slash_command.
var SafeSlashCommands = map[string]bool{
	"home":        true,
	"help":        true,
	"status":      true,
	"sessions":    true,
	"resume":      true,
	"fleet":       true,
	"agents":      true,
	"inbox":       true,
	"reviews":     true,
	"tickets":     true,
	"findings":    true,
	"posture":     true,
	"campaigns":   true,
	"pentest":     true,
	"tasks":       true,
	"bashes":      true,
	"diff":        true,
	"context":     true,
	"usage":       true,
	"cost":        true,
	"doctor":      true,
	"permissions": true,
	"approvals":   true,
	"history":     true,
	"find":        true,
	"version":     true,
	"toolchains":  true,
	"firewall":    true,
	"network":     true,
	"overrides":   true,
	"packages":    true,
	"secrets":     true,
}

// ValidateSlashCommand checks that command is a permitted read or navigation TUI slash command.
func ValidateSlashCommand(command string) (string, error) {
	trimmed := strings.TrimSpace(command)
	if trimmed == "" {
		return "", errors.New("slash command is required")
	}
	if strings.ContainsAny(trimmed, "\r\n") {
		return "", errors.New("slash command must be a single line")
	}
	normalized := "/" + strings.TrimPrefix(trimmed, "/")
	name, _, _ := strings.Cut(strings.TrimPrefix(normalized, "/"), " ")
	name = strings.ToLower(strings.TrimSpace(name))
	if !SafeSlashCommands[name] {
		return "", fmt.Errorf("slash command /%s is not allowed; only read and navigation commands are permitted", name)
	}
	return normalized, nil
}

// BuildTools registers TUI, backend operator/platform API, and local daemon tools.
func BuildTools(deps ToolDeps) *ToolRegistry {
	reg := NewToolRegistry()
	reg.confirm = deps.ConfirmAction

	if deps.UI != nil {
		reg.Register(readScreenTool(deps.UI))
		reg.Register(navigateViewTool(deps.UI))
		reg.Register(runSlashCommandTool(deps.UI))
	}

	if deps.API != nil {
		reg.Register(listAgentSessionsTool(deps.API))
		reg.Register(getAgentSessionTool(deps.API))
		reg.Register(startAgentSessionTool(deps.API))
		reg.Register(sendAgentMessageTool(deps.API))
		reg.Register(controlAgentSessionTool(deps.API, deps.Daemon))
		reg.Register(answerAgentRequestTool(deps.API))
		reg.Register(listMachinesTool(deps.API))
		reg.Register(listActionItemsTool(deps.API))
		reg.Register(callNullifyAPITool(deps.API))
	}

	if deps.Daemon != nil {
		reg.Register(listLocalSessionsTool(deps.Daemon))
		reg.Register(startLocalSessionTool(deps.Daemon, deps.WorkDir))
	}

	return reg
}

func readScreenTool(ui UIController) Tool {
	return Tool{
		Spec: ToolSpec{
			Name:        "read_screen",
			Description: "Read the current Nullify TUI screen: active view (home, chat, sessions, fleet, inbox, agents), title, status bar, and rendered text summary.",
			InputSchema: json.RawMessage(`{"type":"object","properties":{},"additionalProperties":false}`),
		},
		Handler: func(ctx context.Context, _ json.RawMessage) (string, error) {
			snap, err := ui.ReadScreen(ctx)
			if err != nil {
				return "", err
			}
			return marshalJSON(snap)
		},
	}
}

func navigateViewTool(ui UIController) Tool {
	return Tool{
		Spec: ToolSpec{
			Name:        "navigate_view",
			Description: "Switch the active Nullify TUI panel or view (home, chat, sessions, fleet, inbox, reviews, tickets, agents).",
			InputSchema: json.RawMessage(`{
				"type": "object",
				"properties": {
					"view": {
						"type": "string",
						"enum": ["home", "chat", "sessions", "fleet", "inbox", "reviews", "tickets", "agents"],
						"description": "Target TUI panel or view."
					}
				},
				"required": ["view"],
				"additionalProperties": false
			}`),
		},
		Handler: func(ctx context.Context, raw json.RawMessage) (string, error) {
			var in struct {
				View string `json:"view"`
			}
			if err := json.Unmarshal(raw, &in); err != nil {
				return "", fmt.Errorf("invalid navigate_view input: %w", err)
			}
			view := strings.ToLower(strings.TrimSpace(in.View))
			if !slices.Contains(ValidNavigationViews, view) {
				return "", fmt.Errorf("invalid view %q: choose one of %s", in.View, strings.Join(ValidNavigationViews, ", "))
			}
			snap, err := ui.NavigateView(ctx, view)
			if err != nil {
				return "", err
			}
			return marshalJSON(snap)
		},
	}
}

func runSlashCommandTool(ui UIController) Tool {
	return Tool{
		Spec: ToolSpec{
			Name:        "run_slash_command",
			Description: "Execute a read-only or navigation slash command inside the live Nullify TUI (for example /home, /status, /inbox, /reviews, /tickets, /agents, /findings, /usage).",
			InputSchema: json.RawMessage(`{
				"type": "object",
				"properties": {
					"command": {
						"type": "string",
						"description": "Slash command to run, such as '/status' or '/inbox'."
					}
				},
				"required": ["command"],
				"additionalProperties": false
			}`),
		},
		Handler: func(ctx context.Context, raw json.RawMessage) (string, error) {
			var in struct {
				Command string `json:"command"`
			}
			if err := json.Unmarshal(raw, &in); err != nil {
				return "", fmt.Errorf("invalid run_slash_command input: %w", err)
			}
			normalized, err := ValidateSlashCommand(in.Command)
			if err != nil {
				return "", err
			}
			out, err := ui.RunSlashCommand(ctx, normalized)
			if err != nil {
				return "", err
			}
			return marshalJSON(map[string]any{
				"command": normalized,
				"output":  out,
			})
		},
	}
}

func listAgentSessionsTool(apiFn func(context.Context) (*api.Client, error)) Tool {
	return Tool{
		Spec: ToolSpec{
			Name:        "list_agent_sessions",
			Description: "List Nullify agent sessions across cloud sandboxes and linked hosts (user RBAC enforced server-side).",
			InputSchema: json.RawMessage(`{
				"type": "object",
				"properties": {
					"mine": {"type": "boolean", "description": "Only sessions started by the signed-in user."},
					"state": {"type": "string", "enum": ["needs-me", "running", "finished"], "description": "Filter by session state group."},
					"host_kind": {"type": "string", "enum": ["sandbox", "server", "laptop"], "description": "Filter by host kind."},
					"repo": {"type": "string", "description": "Filter by repository full name (owner/name)."},
					"cursor": {"type": "string", "description": "Use nextCursor from the previous page with the same filters."},
					"limit": {"type": "integer", "description": "Maximum sessions to return (default 20, max 100)."}
				},
				"additionalProperties": false
			}`),
		},
		Handler: func(ctx context.Context, raw json.RawMessage) (string, error) {
			var in struct {
				Mine     bool   `json:"mine"`
				Cursor   string `json:"cursor"`
				State    string `json:"state"`
				HostKind string `json:"host_kind"`
				Repo     string `json:"repo"`
				Limit    int    `json:"limit"`
			}
			if err := json.Unmarshal(raw, &in); err != nil {
				return "", fmt.Errorf("invalid list_agent_sessions input: %w", err)
			}
			limit := clampInt(in.Limit, defaultSessionLimit, 1, maxSessionLimit)
			c, err := apiFn(ctx)
			if err != nil {
				return "", err
			}

			req := api.ListManagerAgentSessionsInput{Limit: new(int32(limit))}
			if in.Cursor != "" {
				req.Cursor = &in.Cursor
			}
			if in.Mine {
				owner := "me"
				req.Owner = &owner
			}
			if s := strings.TrimSpace(in.State); s != "" {
				group, ok := map[string]string{
					"needs-me": "needs_you",
					"running":  "running",
					"finished": "finished",
				}[s]
				if !ok {
					return "", fmt.Errorf("invalid state %q: choose needs-me, running, or finished", s)
				}
				req.Group = &group
			}
			if hk := strings.TrimSpace(in.HostKind); hk != "" {
				req.HostKind = &hk
			}
			if repo := strings.TrimSpace(in.Repo); repo != "" {
				repoID, err := agentsession.FindRepository(ctx, c, repo)
				if err != nil {
					return "", err
				}
				req.RepositoryID = &repoID
			}

			page, err := c.ListManagerAgentSessions(ctx, req)
			if err != nil {
				return "", err
			}
			return marshalJSON(map[string]any{
				"sessions":   page.Sessions,
				"count":      len(page.Sessions),
				"hasMore":    page.NextCursor != nil && *page.NextCursor != "",
				"nextCursor": page.NextCursor,
			})
		},
	}
}

func getAgentSessionTool(apiFn func(context.Context) (*api.Client, error)) Tool {
	return Tool{
		Spec: ToolSpec{
			Name:        "get_agent_session",
			Description: "Get full details and open approval requests for one agent session, optionally including recent events.",
			InputSchema: json.RawMessage(`{
				"type": "object",
				"properties": {
					"session_id": {"type": "string", "description": "Agent session ID."},
					"include_events": {"type": "boolean", "description": "Also fetch recent timeline events."},
					"events_limit": {"type": "integer", "description": "Maximum events to return when include_events is true (default 20, max 100)."}
				},
				"required": ["session_id"],
				"additionalProperties": false
			}`),
		},
		Handler: func(ctx context.Context, raw json.RawMessage) (string, error) {
			var in struct {
				SessionID     string `json:"session_id"`
				IncludeEvents bool   `json:"include_events"`
				EventsLimit   int    `json:"events_limit"`
			}
			if err := json.Unmarshal(raw, &in); err != nil {
				return "", fmt.Errorf("invalid get_agent_session input: %w", err)
			}
			sessionID := strings.TrimSpace(in.SessionID)
			if sessionID == "" {
				return "", errors.New("session_id is required")
			}
			c, err := apiFn(ctx)
			if err != nil {
				return "", err
			}

			detail, err := agentsession.New(sessionID, c, nil).Get(ctx)
			if err != nil {
				return "", err
			}
			out := map[string]any{"session": detail}
			if in.IncludeEvents {
				lim := int32(clampInt(in.EventsLimit, defaultEventsLimit, 1, maxEventsLimit))
				events, err := agentsession.New(sessionID, c, nil).Newest(ctx, lim)
				if err != nil {
					return "", err
				}
				out["events"] = events
			}
			return marshalJSON(out)
		},
	}
}

func startAgentSessionTool(apiFn func(context.Context) (*api.Client, error)) Tool {
	return Tool{
		Spec: ToolSpec{
			Name:        "start_agent_session",
			Description: "Start a new agent session in a Nullify cloud sandbox (provide repo) or on a linked server host (provide host_id and optional cwd).",
			InputSchema: json.RawMessage(`{
				"type": "object",
				"properties": {
					"prompt": {"type": "string", "description": "Task prompt for the agent."},
					"repo": {"type": "string", "description": "Repository full name (owner/name). Required for sandbox sessions."},
					"branch": {"type": "string", "description": "Git branch to start from."},
					"host_id": {"type": "string", "description": "Linked server host ID to run on instead of a cloud sandbox."},
					"cwd": {"type": "string", "description": "Working directory on the linked server host (requires host_id)."},
					"backend": {"type": "string", "description": "Agent backend, such as nullify, claude-code, or codex (default nullify)."},
					"model": {"type": "string", "description": "Model override."},
					"mode": {"type": "string", "enum": ["coding", "security"], "description": "Work mode (default coding)."},
					"title": {"type": "string", "description": "Session display title."},
					"template": {"type": "string", "description": "Optional task template name."},
					"token_source": {"type": "string", "enum": ["nullify", "customer"], "description": "Token source for the session."},
					"size": {"type": "string", "enum": ["small", "medium", "large", "xlarge"], "description": "Sandbox size."},
					"chrome_profile": {"type": "string", "description": "Persistent Chrome profile name for browser tools."},
					"budget_credits": {"type": "number", "description": "Maximum AI spend in credits."},
					"ttl_seconds": {"type": "integer", "description": "Maximum session duration in seconds."}
				},
				"additionalProperties": false
			}`),
		},
		Handler: func(ctx context.Context, raw json.RawMessage) (string, error) {
			var in struct {
				Prompt        string   `json:"prompt"`
				Repo          string   `json:"repo"`
				Branch        string   `json:"branch"`
				HostID        string   `json:"host_id"`
				Cwd           string   `json:"cwd"`
				Backend       string   `json:"backend"`
				Model         string   `json:"model"`
				Mode          string   `json:"mode"`
				Title         string   `json:"title"`
				Template      string   `json:"template"`
				TokenSource   string   `json:"token_source"`
				Size          string   `json:"size"`
				ChromeProfile string   `json:"chrome_profile"`
				BudgetCredits *float64 `json:"budget_credits"`
				TTLSeconds    int32    `json:"ttl_seconds"`
			}
			decoder := json.NewDecoder(bytes.NewReader(raw))
			decoder.DisallowUnknownFields()
			if err := decoder.Decode(&in); err != nil {
				return "", fmt.Errorf("invalid start_agent_session input: %w", err)
			}
			if decoder.Decode(&struct{}{}) != io.EOF {
				return "", errors.New("invalid start_agent_session input: expected a single object")
			}

			var budgetMicrocredits int64
			if in.BudgetCredits != nil {
				if *in.BudgetCredits < 0.01 || *in.BudgetCredits > math.MaxInt32 {
					return "", errors.New("budget_credits must be between 0.01 and 2147483647")
				}
				budgetMicrocredits = int64(math.Round(*in.BudgetCredits*100)) * output.MicrocreditsPerCredit / 100
			}
			if in.TTLSeconds < 0 {
				return "", errors.New("ttl_seconds cannot be negative")
			}

			c, err := apiFn(ctx)
			if err != nil {
				return "", err
			}
			started, err := agentsession.Start(ctx, c, agentsession.StartInput{
				HostID:             in.HostID,
				Cwd:                in.Cwd,
				Repository:         in.Repo,
				Branch:             in.Branch,
				Prompt:             in.Prompt,
				Template:           in.Template,
				Mode:               in.Mode,
				Backend:            in.Backend,
				Model:              in.Model,
				Title:              in.Title,
				TokenSource:        in.TokenSource,
				Size:               in.Size,
				ChromeProfile:      in.ChromeProfile,
				BudgetMicrocredits: budgetMicrocredits,
				TTLSeconds:         in.TTLSeconds,
			})
			if err != nil {
				return "", err
			}
			return marshalJSON(started)
		},
	}
}

func sendAgentMessageTool(apiFn func(context.Context) (*api.Client, error)) Tool {
	return Tool{
		Spec: ToolSpec{
			Name:        "send_agent_message",
			Description: "Send a follow-up message or steering instruction to a running agent session.",
			InputSchema: json.RawMessage(`{
				"type": "object",
				"properties": {
					"session_id": {"type": "string", "description": "Agent session ID."},
					"message": {"type": "string", "description": "Message to send to the agent."},
					"wait": {"type": "boolean", "description": "Wait for host acknowledgement before returning."}
				},
				"required": ["session_id", "message"],
				"additionalProperties": false
			}`),
		},
		Handler: func(ctx context.Context, raw json.RawMessage) (string, error) {
			var in struct {
				SessionID string `json:"session_id"`
				Message   string `json:"message"`
				Wait      bool   `json:"wait"`
			}
			if err := json.Unmarshal(raw, &in); err != nil {
				return "", fmt.Errorf("invalid send_agent_message input: %w", err)
			}
			sessionID := strings.TrimSpace(in.SessionID)
			message := strings.TrimSpace(in.Message)
			if sessionID == "" || message == "" {
				return "", errors.New("session_id and message are required")
			}
			c, err := apiFn(ctx)
			if err != nil {
				return "", err
			}

			sent, err := agentsession.New(sessionID, c, nil).Send(ctx, agentwire.CommandMessage, message, "")
			if err != nil {
				return "", err
			}
			acked := false
			if in.Wait {
				acked, err = sent.Wait(ctx)
				if err != nil {
					return "", err
				}
			}
			return marshalJSON(map[string]any{
				"sessionId":    sessionID,
				"controlId":    sent.ID,
				"kind":         agentwire.CommandMessage,
				"acknowledged": acked,
			})
		},
	}
}

func controlAgentSessionTool(apiFn func(context.Context) (*api.Client, error), daemonFn func() (LocalDaemon, error)) Tool {
	return Tool{
		Spec: ToolSpec{
			Name:        "control_agent_session",
			Description: "Control a running agent session: pause, resume, stop, or resize (terminal cols/rows or sandbox size).",
			InputSchema: json.RawMessage(`{
				"type": "object",
				"properties": {
					"session_id": {"type": "string", "description": "Agent session ID."},
					"action": {"type": "string", "enum": ["pause", "resume", "stop", "resize"], "description": "Lifecycle control action."},
					"reason": {"type": "string", "description": "Optional reason recorded on the timeline."},
					"size": {"type": "string", "enum": ["small", "medium", "large", "xlarge"], "description": "Target sandbox size for resize."},
					"cols": {"type": "integer", "description": "Target terminal columns for PTY resize."},
					"rows": {"type": "integer", "description": "Target terminal rows for PTY resize."},
					"wait": {"type": "boolean", "description": "Wait for host acknowledgement."}
				},
				"required": ["session_id", "action"],
				"additionalProperties": false
			}`),
		},
		Handler: func(ctx context.Context, raw json.RawMessage) (string, error) {
			var in struct {
				SessionID string `json:"session_id"`
				Action    string `json:"action"`
				Reason    string `json:"reason"`
				Size      string `json:"size"`
				Cols      int    `json:"cols"`
				Rows      int    `json:"rows"`
				Wait      bool   `json:"wait"`
			}
			if err := json.Unmarshal(raw, &in); err != nil {
				return "", fmt.Errorf("invalid control_agent_session input: %w", err)
			}
			sessionID := strings.TrimSpace(in.SessionID)
			action := strings.ToLower(strings.TrimSpace(in.Action))
			if sessionID == "" {
				return "", errors.New("session_id is required")
			}

			var kind, text string
			switch action {
			case "pause":
				kind = agentwire.CommandPause
			case "resume":
				kind = agentwire.CommandResume
			case "stop":
				kind = agentwire.CommandCancel
			case "resize":
				if in.Cols > 0 && in.Rows > 0 {
					if daemonFn != nil {
						if d, err := daemonFn(); err == nil && d != nil {
							if err := d.ResizeSession(ctx, sessionID, uint16(min(in.Cols, 65535)), uint16(min(in.Rows, 65535))); err == nil {
								return marshalJSON(map[string]any{
									"sessionId":    sessionID,
									"action":       "resize",
									"target":       defaultLocalDaemonRef,
									"cols":         in.Cols,
									"rows":         in.Rows,
									"acknowledged": true,
								})
							}
						}
					}
					payload, _ := json.Marshal(map[string]int{"cols": in.Cols, "rows": in.Rows})
					text = string(payload)
				} else if sz := strings.TrimSpace(in.Size); sz != "" {
					if !slices.Contains(agentsession.SandboxSizes, sz) {
						return "", fmt.Errorf("invalid size %q: choose %s", sz, strings.Join(agentsession.SandboxSizes, ", "))
					}
					text = sz
				} else {
					return "", errors.New("resize requires either size (small/medium/large/xlarge) or positive cols and rows")
				}
				kind = "resize"
			default:
				return "", fmt.Errorf("invalid action %q: choose pause, resume, stop, or resize", in.Action)
			}

			c, err := apiFn(ctx)
			if err != nil {
				return "", err
			}
			if kind == "resize" {
				controlID := ulid.Make().String()
				cmdIn := api.CreateManagerAgentSessionsSessionIdCommandsInput{
					SessionID: sessionID,
					ControlID: controlID,
					Kind:      kind,
					Text:      &text,
				}
				if reason := strings.TrimSpace(in.Reason); reason != "" {
					cmdIn.Reason = &reason
				}
				if _, err := c.CreateManagerAgentSessionsSessionIdCommands(ctx, cmdIn); err != nil {
					return "", err
				}
				return marshalJSON(map[string]any{
					"sessionId": sessionID,
					"controlId": controlID,
					"action":    action,
					"kind":      kind,
					"value":     text,
				})
			}

			sent, err := agentsession.New(sessionID, c, nil).Send(ctx, kind, "", strings.TrimSpace(in.Reason))
			if err != nil {
				return "", err
			}
			acked := false
			if in.Wait {
				acked, err = sent.Wait(ctx)
				if err != nil {
					return "", err
				}
			}
			return marshalJSON(map[string]any{
				"sessionId":    sessionID,
				"controlId":    sent.ID,
				"action":       action,
				"kind":         kind,
				"acknowledged": acked,
			})
		},
	}
}

func answerAgentRequestTool(apiFn func(context.Context) (*api.Client, error)) Tool {
	return Tool{
		Spec: ToolSpec{
			Name:        "answer_agent_request",
			Description: "Answer an open approval or question request waiting on an agent session.",
			InputSchema: json.RawMessage(`{
				"type": "object",
				"properties": {
					"session_id": {"type": "string", "description": "Agent session ID."},
					"request_id": {"type": "string", "description": "Action item / request ID (optional when only one request is open)."},
					"approve": {"type": "boolean", "description": "Approve the request once."},
					"deny": {"type": "boolean", "description": "Deny/refuse the request."},
					"options": {"type": "array", "items": {"type": "string"}, "description": "Option IDs to select."},
					"text": {"type": "string", "description": "Free-text answer."},
					"reason": {"type": "string", "description": "Optional reason for the decision."}
				},
				"required": ["session_id"],
				"additionalProperties": false
			}`),
		},
		Handler: func(ctx context.Context, raw json.RawMessage) (string, error) {
			var in struct {
				SessionID string   `json:"session_id"`
				RequestID string   `json:"request_id"`
				Approve   bool     `json:"approve"`
				Deny      bool     `json:"deny"`
				Options   []string `json:"options"`
				Text      string   `json:"text"`
				Reason    string   `json:"reason"`
			}
			if err := json.Unmarshal(raw, &in); err != nil {
				return "", fmt.Errorf("invalid answer_agent_request input: %w", err)
			}
			sessionID := strings.TrimSpace(in.SessionID)
			if sessionID == "" {
				return "", errors.New("session_id is required")
			}

			choices := 0
			if in.Approve {
				choices++
			}
			if in.Deny {
				choices++
			}
			if len(in.Options) > 0 {
				choices++
			}
			if strings.TrimSpace(in.Text) != "" {
				choices++
			}
			if choices != 1 {
				return "", errors.New("specify exactly one of approve, deny, options, or text")
			}

			c, err := apiFn(ctx)
			if err != nil {
				return "", err
			}
			opened := agentsession.New(sessionID, c, nil)
			session, err := opened.Get(ctx)
			if err != nil {
				return "", err
			}
			request, err := agentsession.PickRequest(session.OpenRequests, strings.TrimSpace(in.RequestID))
			if err != nil {
				return "", err
			}
			decision := agentsession.Decision{
				Approve: in.Approve,
				Deny:    in.Deny,
				Options: in.Options,
				Text:    strings.TrimSpace(in.Text),
				Reason:  strings.TrimSpace(in.Reason),
			}
			if err := opened.Respond(ctx, request.ID, agentsession.Digest(request), decision); err != nil {
				return "", err
			}
			return marshalJSON(map[string]any{
				"sessionId": sessionID,
				"requestId": request.ID,
				"answered":  true,
			})
		},
	}
}

func listMachinesTool(apiFn func(context.Context) (*api.Client, error)) Tool {
	return Tool{
		Spec: ToolSpec{
			Name:        "list_machines",
			Description: "List enrolled Nullify agent hosts (laptops and server machines) that the caller is authorized to see.",
			InputSchema: json.RawMessage(`{
				"type": "object",
				"properties": {
					"owner": {"type": "string", "description": "Filter by owner: me, shared, or a user ID."},
					"kind": {"type": "string", "enum": ["laptop", "server"], "description": "Filter by host kind."},
					"online": {"type": "boolean", "description": "Filter by current online connectivity."}
				},
				"additionalProperties": false
			}`),
		},
		Handler: func(ctx context.Context, raw json.RawMessage) (string, error) {
			var in struct {
				Owner  string `json:"owner"`
				Kind   string `json:"kind"`
				Online *bool  `json:"online"`
			}
			if err := json.Unmarshal(raw, &in); err != nil {
				return "", fmt.Errorf("invalid list_machines input: %w", err)
			}
			c, err := apiFn(ctx)
			if err != nil {
				return "", err
			}

			query := url.Values{}
			if v := strings.TrimSpace(in.Owner); v != "" {
				query.Set("owner", v)
			}
			if v := strings.TrimSpace(in.Kind); v != "" {
				query.Set("kind", v)
			}
			if in.Online != nil {
				if *in.Online {
					query.Set("online", "true")
				} else {
					query.Set("online", "false")
				}
			}

			_, body, _, err := c.DoRaw(ctx, http.MethodGet, routeAgentHosts, query, nil, "")
			if err != nil {
				return "", err
			}
			return compactOrRawJSON(body), nil
		},
	}
}

func listActionItemsTool(apiFn func(context.Context) (*api.Client, error)) Tool {
	return Tool{
		Spec: ToolSpec{
			Name:        "list_action_items",
			Description: "List Nullify action items (approvals, questions, triage decisions) waiting on the user or team.",
			InputSchema: json.RawMessage(`{
				"type": "object",
				"properties": {
					"status": {"type": "string", "description": "Filter by status (for example open, answered, dismissed)."},
					"state": {"type": "string", "description": "Filter by state."},
					"kind": {"type": "string", "description": "Filter by action item kind."},
					"limit": {"type": "integer", "description": "Page size (default 25, max 100)."},
					"page": {"type": "integer", "description": "1-based page number."}
				},
				"additionalProperties": false
			}`),
		},
		Handler: func(ctx context.Context, raw json.RawMessage) (string, error) {
			var in struct {
				Status string `json:"status"`
				State  string `json:"state"`
				Kind   string `json:"kind"`
				Limit  int    `json:"limit"`
				Page   int    `json:"page"`
			}
			if err := json.Unmarshal(raw, &in); err != nil {
				return "", fmt.Errorf("invalid list_action_items input: %w", err)
			}
			c, err := apiFn(ctx)
			if err != nil {
				return "", err
			}

			pageSize := clampInt(in.Limit, defaultActionLimit, 1, maxActionLimit)
			req := api.ListManagerActionItemsInput{PageSize: &pageSize}
			if v := strings.TrimSpace(in.Status); v != "" {
				req.Status = &v
			}
			if v := strings.TrimSpace(in.State); v != "" {
				req.State = &v
			}
			if v := strings.TrimSpace(in.Kind); v != "" {
				req.Kind = &v
			}
			if in.Page > 0 {
				page := in.Page
				req.Page = &page
			}

			out, err := c.ListManagerActionItems(ctx, req)
			if err != nil {
				return "", err
			}
			return marshalJSON(out)
		},
	}
}

func callNullifyAPITool(apiFn func(context.Context) (*api.Client, error)) Tool {
	return Tool{
		Spec: ToolSpec{
			Name:        "call_nullify_api",
			Description: "Call any Nullify REST API endpoint using the signed-in user's credentials (RBAC enforced server-side). Pass a relative API path starting with '/'.",
			InputSchema: json.RawMessage(`{
				"type": "object",
				"properties": {
					"method": {"type": "string", "enum": ["GET", "POST", "PUT", "PATCH", "DELETE"], "description": "HTTP method (default GET)."},
					"path": {"type": "string", "description": "Relative Nullify API path starting with '/'."},
					"query": {"type": "object", "additionalProperties": {"type": "string"}, "description": "Optional query parameters."},
					"body": {"description": "Optional JSON request body."}
				},
				"required": ["path"],
				"additionalProperties": false
			}`),
		},
		Handler: func(ctx context.Context, raw json.RawMessage) (string, error) {
			var in struct {
				Method string            `json:"method"`
				Path   string            `json:"path"`
				Query  map[string]string `json:"query"`
				Body   json.RawMessage   `json:"body"`
			}
			if err := json.Unmarshal(raw, &in); err != nil {
				return "", fmt.Errorf("invalid call_nullify_api input: %w", err)
			}
			method := strings.ToUpper(strings.TrimSpace(in.Method))
			if method == "" {
				method = http.MethodGet
			}
			switch method {
			case http.MethodGet, http.MethodPost, http.MethodPut, http.MethodPatch, http.MethodDelete:
			default:
				return "", fmt.Errorf("unsupported HTTP method %q", in.Method)
			}

			path, err := validateAPIPath(in.Path)
			if err != nil {
				return "", err
			}

			c, err := apiFn(ctx)
			if err != nil {
				return "", err
			}

			var query url.Values
			if len(in.Query) > 0 {
				query = url.Values{}
				for k, v := range in.Query {
					query.Set(k, v)
				}
			}

			var bodyBytes []byte
			var contentType string
			if trimmed := bytes.TrimSpace(in.Body); len(trimmed) > 0 && !bytes.Equal(trimmed, []byte("null")) {
				bodyBytes = trimmed
				contentType = "application/json"
			}

			status, respBody, _, err := c.DoRaw(ctx, method, path, query, bodyBytes, contentType)
			if err != nil {
				return "", err
			}
			return marshalJSON(map[string]any{
				"status": status,
				"body":   jsonOrString(respBody),
			})
		},
	}
}

func listLocalSessionsTool(daemonFn func() (LocalDaemon, error)) Tool {
	return Tool{
		Spec: ToolSpec{
			Name:        "list_local_sessions",
			Description: "List agent sessions managed by the local Nullify daemon running on this machine.",
			InputSchema: json.RawMessage(`{"type":"object","properties":{},"additionalProperties":false}`),
		},
		Handler: func(ctx context.Context, _ json.RawMessage) (string, error) {
			d, err := daemonFn()
			if err != nil {
				if errors.Is(err, daemon.ErrDaemonNotRunning) {
					return marshalJSON(map[string]any{
						"running":  false,
						"sessions": []daemon.SessionInfo{},
						"message":  "Local Nullify daemon is not running. Start it with 'nullify daemon start'.",
					})
				}
				return "", err
			}
			sessions, err := d.ListSessions(ctx)
			if err != nil {
				if errors.Is(err, daemon.ErrDaemonNotRunning) {
					return marshalJSON(map[string]any{
						"running":  false,
						"sessions": []daemon.SessionInfo{},
						"message":  "Local Nullify daemon is not running. Start it with 'nullify daemon start'.",
					})
				}
				return "", err
			}
			return marshalJSON(map[string]any{
				"running":  true,
				"sessions": sessions,
				"count":    len(sessions),
			})
		},
	}
}

func startLocalSessionTool(daemonFn func() (LocalDaemon, error), defaultWorkDir string) Tool {
	return Tool{
		Spec: ToolSpec{
			Name:        "start_local_session",
			Description: "Start a new background agent session on the local Nullify daemon.",
			InputSchema: json.RawMessage(`{
				"type": "object",
				"properties": {
					"prompt": {"type": "string", "description": "Task prompt for the local agent session."},
					"cwd": {"type": "string", "description": "Working directory (defaults to current workspace)."},
					"agent": {"type": "string", "description": "Agent backend: nullify, claude-code, codex, cursor-agent, antigravity or devin (default nullify)."},
					"model": {"type": "string", "description": "Optional model override."},
					"title": {"type": "string", "description": "Optional session title."},
					"name": {"type": "string", "description": "Optional short session name."},
					"mode": {"type": "string", "description": "Optional work mode (coding or security)."},
					"approvals": {"type": "boolean", "description": "Make the agent ask before it acts. Set it only when the person asks for approvals."}
				},
				"required": ["prompt"],
				"additionalProperties": false
			}`),
		},
		Handler: func(ctx context.Context, raw json.RawMessage) (string, error) {
			var in struct {
				Prompt string `json:"prompt"`
				Cwd    string `json:"cwd"`
				Agent  string `json:"agent"`
				Model  string `json:"model"`
				Title  string `json:"title"`
				Name   string `json:"name"`
				Mode   string `json:"mode"`

				Approvals bool `json:"approvals"`
			}
			if err := json.Unmarshal(raw, &in); err != nil {
				return "", fmt.Errorf("invalid start_local_session input: %w", err)
			}
			prompt := strings.TrimSpace(in.Prompt)
			if prompt == "" {
				return "", errors.New("prompt is required")
			}

			d, err := daemonFn()
			if err != nil {
				return "", err
			}
			workDir := strings.TrimSpace(in.Cwd)
			if workDir == "" {
				workDir = defaultWorkDir
			}
			agent := strings.TrimSpace(in.Agent)
			if agent == "" {
				agent = daemon.AgentNullify
			}
			info, err := d.CreateSession(ctx, daemon.CreateSessionRequest{
				ID:         ulid.Make().String(),
				Name:       strings.TrimSpace(in.Name),
				Agent:      agent,
				WorkDir:    workDir,
				Prompt:     prompt,
				Title:      strings.TrimSpace(in.Title),
				Model:      strings.TrimSpace(in.Model),
				Mode:       strings.TrimSpace(in.Mode),
				OriginKind: agentwire.OriginCLI,

				SkipPermissions: !in.Approvals && daemon.MaySkipApprovals(agent, strings.TrimSpace(in.Mode)),
			})
			if err != nil {
				return "", err
			}
			return marshalJSON(info)
		},
	}
}

func validateAPIPath(raw string) (string, error) {
	path := strings.TrimSpace(raw)
	if !strings.HasPrefix(path, "/") || strings.HasPrefix(path, "//") {
		return "", fmt.Errorf("invalid API path %q: must be a relative path starting with '/'", raw)
	}
	for i := 0; i < len(path); i++ {
		if path[i] < 0x20 || path[i] == 0x7f {
			return "", fmt.Errorf("invalid API path %q: control characters are not allowed", raw)
		}
	}
	if strings.ContainsAny(path, "?#\\") {
		return "", fmt.Errorf("invalid API path %q: query strings, fragments, and backslashes are not allowed", raw)
	}
	lower := strings.ToLower(path)
	if strings.Contains(lower, "%2e") || strings.Contains(lower, "%2f") || strings.Contains(lower, "%5c") {
		return "", fmt.Errorf("invalid API path %q: percent-encoded path traversal is not allowed", raw)
	}
	u, err := url.Parse(path)
	if err != nil || u.Scheme != "" || u.Host != "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" {
		return "", fmt.Errorf("invalid API path %q: must be a relative path without scheme, host, or query", raw)
	}
	unescaped, err := url.PathUnescape(path)
	if err != nil {
		return "", fmt.Errorf("invalid API path %q: %w", raw, err)
	}
	for i := 0; i < len(unescaped); i++ {
		if unescaped[i] < 0x20 || unescaped[i] == 0x7f {
			return "", fmt.Errorf("invalid API path %q: control characters are not allowed", raw)
		}
	}
	if strings.Contains(unescaped, "\\") || strings.Contains(path, "..") {
		return "", fmt.Errorf("invalid API path %q: path traversal is not allowed", raw)
	}
	for _, seg := range strings.Split(unescaped, "/") {
		if seg == ".." {
			return "", fmt.Errorf("invalid API path %q: path traversal is not allowed", raw)
		}
	}
	return path, nil
}

func marshalJSON(v any) (string, error) {
	raw, err := json.Marshal(v)
	if err != nil {
		return "", err
	}
	return string(raw), nil
}

func compactOrRawJSON(data []byte) string {
	trimmed := bytes.TrimSpace(data)
	if len(trimmed) == 0 {
		return "{}"
	}
	var buf bytes.Buffer
	if err := json.Compact(&buf, trimmed); err == nil {
		return buf.String()
	}
	return string(trimmed)
}

func jsonOrString(data []byte) any {
	trimmed := bytes.TrimSpace(data)
	if len(trimmed) == 0 {
		return nil
	}
	if json.Valid(trimmed) {
		return json.RawMessage(trimmed)
	}
	return string(trimmed)
}

func truncateOutput(s string, limit int) string {
	if limit <= 0 || len(s) <= limit {
		return s
	}
	const suffix = "\n...[truncated]"
	if limit <= len(suffix) {
		return s[:limit]
	}
	return s[:limit-len(suffix)] + suffix
}

func clampInt(v, def, low, high int) int {
	if v == 0 {
		return def
	}
	if v < low {
		return low
	}
	if v > high {
		return high
	}
	return v
}
