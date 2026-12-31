package cmd

import (
	"context"
	"fmt"
	"runtime"
	"strings"

	"github.com/mark3labs/mcp-go/server"
	"github.com/oklog/ulid/v2"

	"github.com/nullify-platform/cli/chatui"
	"github.com/nullify-platform/cli/internal/agentbackend"
	"github.com/nullify-platform/cli/internal/api"
	"github.com/nullify-platform/cli/internal/auth"
	"github.com/nullify-platform/cli/internal/chat"
	"github.com/nullify-platform/cli/internal/gateway"
	"github.com/nullify-platform/cli/internal/localtools"
	"github.com/nullify-platform/cli/internal/logger"
	nullifymcp "github.com/nullify-platform/cli/internal/mcp"
	"github.com/nullify-platform/cli/internal/permissions"
	"github.com/nullify-platform/cli/internal/seccmd"
	"github.com/nullify-platform/cli/internal/tui"
)

var _ tui.TurnEnder = (*agentbackend.Session)(nil)

// BackendSwitchRequest describes a live /backend switch request from the chat TUI.
type BackendSwitchRequest struct {
	Backend    string
	ViaGateway bool
	CodingMode bool
}

func interactiveBackend() (*auth.Config, error) {
	if !managedSettings.Present() {
		return auth.BackendConfig()
	}
	if managedSettings.RequiredGuardrails.PackagePolicy {
		cfg, err := auth.ResolveBackend(managedSettings.Backend, managedSettings.Defaults.Backend)
		if err == nil && cfg != nil && cfg.Backend == auth.BackendGateway {
			return cfg, nil
		}
		return auth.ResolveBackend(auth.BackendWebSocket, "")
	}
	return auth.ResolveBackend(managedSettings.Backend, managedSettings.Defaults.Backend)
}

func backendCommand(active string) tui.ExternalCommand {
	return backendCommandWithSwitch(active, nil)
}

func backendCommandWithSwitch(active string, onSwitch func(context.Context, BackendSwitchRequest) (*tui.Options, error)) tui.ExternalCommand {
	return tui.ExternalCommand{
		Name:        "backend",
		Usage:       "/backend [websocket|gateway|claude-code|codex|cursor-agent|antigravity|adapter] [--via-gateway] [--coding-mode]",
		Description: "List, save, or switch the agent backend for interactive chat",
		Run: func(ctx context.Context, args string) (tui.CommandResult, error) {
			name, viaGateway, codingMode, err := parseBackendArgs(args)
			if err != nil {
				return tui.CommandResult{}, err
			}

			if name != "" || viaGateway != nil || codingMode != nil {
				if managedSettings.Present() {
					if managedSettings.Backend != "" {
						return tui.CommandResult{}, managedSettings.Locked("backend")
					}
					if managedSettings.RequiredGuardrails.PackagePolicy && name != "" && name != auth.BackendWebSocket && name != auth.BackendGateway {
						return tui.CommandResult{}, managedSettings.Locked("requiredGuardrails.packagePolicy")
					}
				}
				cfg, opts, err := auth.ResolveBackendWithOptions(name, "")
				if err != nil {
					return tui.CommandResult{}, err
				}
				if viaGateway != nil {
					opts.ViaGateway = *viaGateway
				}
				if codingMode != nil {
					opts.CodingMode = *codingMode
				}
				target := cfg.Backend

				if onSwitch == nil {
					if err := auth.SelectBackendWithOptions(name, viaGateway, codingMode); err != nil {
						return tui.CommandResult{}, err
					}
					return tui.CommandResult{
						Text: fmt.Sprintf("Saved backend: %s (%s). Takes effect when you exit and start a new interactive chat. Active: %s. Print mode (-p) uses websocket or gateway.",
							target, formatBackendFlags(opts), active),
					}, nil
				}

				nextOpts, err := onSwitch(ctx, BackendSwitchRequest{Backend: target, ViaGateway: opts.ViaGateway, CodingMode: opts.CodingMode})
				if err != nil {
					return tui.CommandResult{}, err
				}
				if err := auth.SelectBackendWithOptions(name, viaGateway, codingMode); err != nil {
					if nextOpts.Session != nil {
						nextOpts.Session.Close()
					}
					return tui.CommandResult{}, fmt.Errorf("save the backend: %w", err)
				}
				return tui.CommandResult{
					Text:          fmt.Sprintf("Switched active backend to %s (%s).", target, formatBackendFlags(opts)),
					SwitchOptions: nextOpts,
				}, nil
			}

			cfg, err := interactiveBackend()
			if err != nil {
				return tui.CommandResult{}, err
			}
			opts, err := auth.LoadBackendOptions()
			if err != nil {
				return tui.CommandResult{}, err
			}
			if managedSettings.Present() && (managedSettings.Backend != "" || managedSettings.RequiredGuardrails.PackagePolicy) {
				return tui.CommandResult{Text: fmt.Sprintf("Active: %s. Your organization requires %s for interactive chat. Print mode (-p) uses websocket or gateway.", active, cfg.Backend)}, nil
			}
			return tui.CommandResult{Text: fmt.Sprintf(
				"Active: %s. Saved for next interactive chat: %s (%s).\n"+
					"websocket    — Nullify hosted WebSocket (default)\n"+
					"gateway      — Direct Nullify AI Gateway SSE + in-process local & platform tools\n"+
					"claude-code  — Installed Claude Code CLI (live stream-json, optional --via-gateway)\n"+
					"codex        — Installed Codex CLI (live JSONL stream, optional --via-gateway)\n"+
					"cursor-agent — Installed Cursor Agent CLI (live stream-json, optional --via-gateway)\n"+
					"antigravity  — Installed Antigravity CLI (live stream, optional --via-gateway)\n"+
					"adapter      — Configured compatible executable\n"+
					"Use /backend <name> [--via-gateway|--no-via-gateway] [--coding-mode|--no-coding-mode]. Print mode (-p) uses websocket or gateway.",
				active, cfg.Backend, formatBackendFlags(opts))}, nil
		},
	}
}

func parseBackendArgs(raw string) (name string, viaGateway, codingMode *bool, err error) {
	fields := strings.Fields(raw)
	for _, f := range fields {
		switch f {
		case "--via-gateway":
			viaGateway = new(true)
		case "--no-via-gateway":
			viaGateway = new(false)
		case "--coding-mode":
			codingMode = new(true)
		case "--no-coding-mode":
			codingMode = new(false)
		default:
			if strings.HasPrefix(f, "-") {
				return "", nil, nil, fmt.Errorf("unknown flag %q; supported flags: --via-gateway, --no-via-gateway, --coding-mode, --no-coding-mode", f)
			}
			if name != "" {
				return "", nil, nil, fmt.Errorf("unexpected extra argument %q", f)
			}
			name = f
		}
	}
	return name, viaGateway, codingMode, nil
}

func formatBackendFlags(opts auth.BackendOptions) string {
	var parts []string
	if opts.ViaGateway {
		parts = append(parts, "via-gateway=on")
	} else {
		parts = append(parts, "via-gateway=off")
	}
	if opts.CodingMode {
		parts = append(parts, "coding-mode=on")
	} else {
		parts = append(parts, "coding-mode=off")
	}
	return strings.Join(parts, ", ")
}

func repoFullName(repo chat.Repo) string {
	if repo.Remote == "" {
		return ""
	}
	if _, rest, ok := strings.Cut(repo.Remote, "/"); ok && rest != "" {
		return rest
	}
	return repo.Remote
}

func gatewayToolSetForPersona(persona auth.PersonaMode) nullifymcp.ToolSet {
	switch persona {
	case auth.ModeDev:
		return nullifymcp.ToolSetDev
	case auth.ModeSec:
		return nullifymcp.ToolSetSec
	case auth.ModeWorkforce:
		return nullifymcp.ToolSetMinimal
	default:
		return nullifymcp.ToolSetAll
	}
}

// liveBackendSwitcher returns the function that connects a chat to another backend. The chat that it opens is a new
// one, so it does not use the start flags that pick an earlier chat or an editor.
func liveBackendSwitcher(opts chatOptions, mode permissions.Mode, personaMode *personaTracker, cwd string, repo chat.Repo, logPath string) func(context.Context, BackendSwitchRequest) (*tui.Options, error) {
	opts.resume, opts.continueChat, opts.ide = "", false, false
	return func(ctx context.Context, req BackendSwitchRequest) (*tui.Options, error) {
		currentPersona := auth.ModeDev
		if personaMode != nil {
			currentPersona = personaMode.Get()
		}
		var (
			next tui.Options
			err  error
		)
		switch req.Backend {
		case auth.BackendWebSocket, "":
			next, err = connectChat(ctx, auth.BackendWebSocket, "", opts, mode, currentPersona, cwd, repo, logPath)
		case auth.BackendGateway:
			next, err = connectGatewayChat(ctx, "", opts, mode, currentPersona, cwd, repo, logPath)
		default:
			cfg, cfgErr := auth.ResolveBackend(req.Backend, "")
			if cfgErr != nil {
				return nil, cfgErr
			}
			next, err = connectExternalChat(ctx, cfg, auth.BackendOptions{ViaGateway: req.ViaGateway, CodingMode: req.CodingMode}, "", opts, cwd, repo, logPath)
		}
		if err != nil {
			return nil, err
		}
		if next, err = embeddedChat(ctx, next); err != nil {
			return nil, err
		}
		return &next, nil
	}
}

func connectExternalChat(ctx context.Context, cfg *auth.Config, backendOpts auth.BackendOptions, prompt string, opts chatOptions, cwd string, repo chat.Repo, logPath string) (tui.Options, error) {
	if managedSettings.Present() && managedSettings.RequiredGuardrails.PackagePolicy && cfg.Backend != auth.BackendGateway {
		return tui.Options{}, usageError("your organization requires local package checks. Select the websocket or gateway backend")
	}
	if cfg.Backend == auth.BackendGateway {
		mode, err := chatMode(opts.permissionMode)
		if err != nil {
			return tui.Options{}, err
		}
		personaMode, err := resolvePersonaMode()
		if err != nil {
			return tui.Options{}, err
		}
		return connectGatewayChat(ctx, prompt, opts, mode, personaMode, cwd, repo, logPath)
	}
	if opts.resume != "" || opts.continueChat || opts.modelID != "auto" && opts.modelID != "" || opts.permissionMode != "" || opts.ide {
		return tui.Options{}, usageError("external backends do not support --resume, --continue, --model, --permission-mode or --ide; select websocket to use these options")
	}
	personaMode, err := resolvePersonaMode()
	if err != nil {
		return tui.Options{}, err
	}
	tracker := newPersonaTracker(personaMode)
	setup, err := prepareChatForBackend(ctx, false)
	if err != nil {
		return tui.Options{}, err
	}
	client, err := orgAPIClient(ctx, setup.auth, setup.rest.Query)
	if err != nil {
		return tui.Options{}, err
	}
	profile := fetchAndCacheCallerProfile(ctx, setup.auth, client)
	if resolved, rErr := resolvePersonaModeFor(profileUserType(profile)); rErr == nil {
		personaMode = resolved
		tracker = newPersonaTracker(personaMode)
	}

	var gwProxy *gateway.Proxy
	if backendOpts.ViaGateway {
		mgr, err := tokenManagerForAuth(ctx, setup.auth, setup.rest.Query)
		if err != nil {
			return tui.Options{}, err
		}
		gwProxy, err = gateway.StartProxy(ctx, gateway.ProxyConfig{Tokens: mgr})
		if err != nil {
			return tui.Options{}, fmt.Errorf("start loopback ai gateway proxy: %w", err)
		}
	}

	mcpDefaults := nullifymcp.Defaults{Repository: repoFullName(repo), WorkspaceDir: cwd}
	handler := server.NewStreamableHTTPServer(nullifymcp.NewDefensiveServer(client, mcpDefaults), server.WithStateLess(true))
	tools := nullifymcp.DefensiveTools()
	provider := agentbackend.NewStaticToolProvider(handler, tools)

	session := agentbackend.NewSession(agentbackend.Config{
		Name:              cfg.Backend,
		Adapter:           cfg.Adapter,
		Handler:           handler,
		ToolProvider:      provider,
		Tools:             tools,
		ViaGateway:        backendOpts.ViaGateway,
		GatewayProxy:      gwProxy,
		CloseProxyOnClose: gwProxy != nil,
		CodingMode:        backendOpts.CodingMode,
		WorkDir:           cwd,
	})

	info := "Backend: " + cfg.Backend + ". Replies stream live. Use /context to check conversation size and /clear to start over."
	if backendOpts.ViaGateway {
		info += " LLM requests route through the Nullify AI Gateway loopback proxy."
	}
	if backendOpts.CodingMode {
		info += " Coding mode is enabled in this workspace."
	}

	clientFn := func(context.Context) (*api.Client, error) { return client, nil }
	fleet := chatFleetProvider(defaultLocalDaemonClient, client)
	switcher := liveBackendSwitcher(opts, permissions.ModeDefault, tracker, cwd, repo, logPath)
	extCommands := append([]tui.ExternalCommand{
		backendCommandWithSwitch(cfg.Backend, switcher),
		chatSandboxCommand(clientFn, cwd, tracker.Get),
		chatDaemonCommand(defaultDaemonSlashDeps(cwd)),
	}, readCommands(clientFn)...)

	return tui.Options{
		Session:      session,
		Backend:      cfg.Backend,
		Org:          setup.orgName,
		TenantID:     setup.tenant.ID,
		Host:         setup.auth.DataHost,
		Version:      logger.Version,
		Cwd:          cwd,
		Repo:         repo,
		Folder:       chatFolder(repo, cwd),
		OS:           runtime.GOOS,
		Arch:         runtime.GOARCH,
		LogPath:      logPath,
		Prompt:       prompt,
		Color:        !noColor,
		StateDir:     chatStateDir(),
		Local:        tui.LocalTools{OffReason: "External backend: only defensive Nullify reads are available."},
		Commands:     extCommands,
		PersonaMode:  personaMode,
		UserType:     profileUserType(profile),
		LeadTeamIDs:  profileLeadTeamIDs(profile),
		OnModeChange: tracker.Select,
		Budget:       chatBudgetFetcher(clientFn),
		Fleet:        fleet,
		Assistant:    newChatAssistantRunner(setup.auth, clientFn, setup.rest.Query, cwd),
		HomeWidgets:  chatHomeWidgetsWithProfile(clientFn, fleet, profileLeadTeamIDs(profile)),
		Info:         []string{info},
	}, nil
}

// gatewayConnection is a login that the AI gateway accepted.
type gatewayConnection struct {
	api    *api.Client
	client *gateway.Client
	// models are the models that this person can use, the default first.
	models []string
}

func connectGateway(ctx context.Context, setup chatSetup) (gatewayConnection, error) {
	apiClient, err := orgAPIClient(ctx, setup.auth, setup.rest.Query)
	if err != nil {
		return gatewayConnection{}, err
	}
	tokens, err := tokenManagerForAuth(ctx, setup.auth, setup.rest.Query)
	if err != nil {
		return gatewayConnection{}, err
	}
	tok, err := tokens.Token(ctx)
	if err != nil {
		return gatewayConnection{}, chatExitError(fmt.Errorf("connect to ai gateway: %w", err))
	}
	gwClient, err := gateway.NewClient(gateway.ClientConfig{Tokens: tokens, UserAgent: "Nullify-CLI/" + logger.Version})
	if err != nil {
		return gatewayConnection{}, err
	}
	return gatewayConnection{api: apiClient, client: gwClient, models: tok.ServedModels}, nil
}

// newSession opens a chat on the gateway. The chat has local tools only when local has an executor. A nil asker asks
// the user in the chat.
func (g gatewayConnection) newSession(ctx context.Context, local localSetup, model string, persona auth.PersonaMode, defaults nullifymcp.Defaults, asker localtools.Asker) (*gateway.Session, error) {
	return g.newSessionWithProfile(ctx, local, model, persona, nil, defaults, asker)
}

func (g gatewayConnection) newSessionWithProfile(ctx context.Context, local localSetup, model string, persona auth.PersonaMode, profile *auth.CachedProfile, defaults nullifymcp.Defaults, asker localtools.Asker) (*gateway.Session, error) {
	platform, err := gateway.NewMCPPlatformExecutor(ctx, nullifymcp.NewGatewayServer(g.api, gatewayToolSetForPersona(persona), defaults))
	if err != nil {
		return nil, fmt.Errorf("initialize in-process platform tools: %w", err)
	}

	if (model == "" || model == "auto") && len(g.models) > 0 {
		model = g.models[0]
	}
	var defs []localtools.Definition
	if local.executor != nil {
		for _, d := range local.declarations {
			defs = append(defs, localtools.Definition{Name: d.Name, Description: d.Description, InputSchema: d.InputSchema})
		}
	}

	return gateway.NewSession(gateway.SessionConfig{
		Client:        g.client,
		Model:         model,
		SystemPrompt:  chat.PersonaSystemPromptFor(string(persona), profileUserType(profile), profileLeadTeamIDs(profile)),
		LocalRunner:   localRunner(local.executor),
		LocalTools:    defs,
		PlatformTools: platform,
		LocalAsker:    asker,
	})
}

func connectGatewayChat(ctx context.Context, prompt string, opts chatOptions, mode permissions.Mode, personaMode auth.PersonaMode, cwd string, repo chat.Repo, logPath string) (tui.Options, error) {
	if opts.resume != "" || opts.continueChat || opts.ide {
		return tui.Options{}, usageError("gateway backend does not support --resume, --continue or --ide; select websocket to use these options")
	}

	setup, err := prepareChatForBackend(ctx, false)
	if err != nil {
		return tui.Options{}, err
	}
	conn, err := connectGateway(ctx, setup)
	if err != nil {
		return tui.Options{}, err
	}

	profile := fetchAndCacheCallerProfile(ctx, setup.auth, conn.api)
	if resolved, rErr := resolvePersonaModeFor(profileUserType(profile)); rErr == nil {
		personaMode = resolved
	}
	tracker := newPersonaTracker(personaMode)
	local := prepareLocalTools(ctx, chat.General{LocalTools: true}, setup.auth.DataHost, cwd, mode, true)
	wiring := wireChatWithPersona(ctx, setup, local, cwd, ulid.Make().String(), tracker.Get)
	session, err := conn.newSessionWithProfile(ctx, local, opts.modelID, personaMode, profile, nullifymcp.Defaults{Repository: repoFullName(repo), WorkspaceDir: cwd}, nil)
	if err != nil {
		return tui.Options{}, err
	}
	models := make([]chat.ModelOption, 0, len(conn.models))
	for _, m := range conn.models {
		models = append(models, chat.ModelOption{ID: m, Name: m})
	}

	fleet := chatFleetProvider(defaultLocalDaemonClient, wiring.client)
	switcher := liveBackendSwitcher(opts, mode, tracker, cwd, repo, logPath)
	info := append([]string{"Backend: gateway (direct Nullify AI Gateway SSE + in-process tools). Replies stream live. Use /clear to reset context."}, wiring.info...)

	tuiOpts := tui.Options{
		Session:  session,
		Backend:  auth.BackendGateway,
		Org:      setup.orgName,
		TenantID: setup.tenant.ID,
		Host:     setup.auth.DataHost,
		Version:  logger.Version,
		Cwd:      cwd,
		Repo:     repo,
		Folder:   chatFolder(repo, cwd),
		OS:       runtime.GOOS,
		Arch:     runtime.GOARCH,
		LogPath:  logPath,
		Prompt:   prompt,
		Color:    !noColor,
		StateDir: chatStateDir(),
		Models:   models,
		ModelID:  session.Model(),
		Local: tui.LocalTools{
			Declarations: local.declarations,
			OffReason:    local.offReason,
			TrustRoot:    local.trustRoot,
			Trust:        wiring.trust,
		},
		Commands:     append(wiring.commands, backendCommandWithSwitch(auth.BackendGateway, switcher)),
		Hooks:        wiring.hooks,
		Checkpoints:  wiring.checkpoints,
		StatusLine:   wiring.statusLine,
		Doctor:       wiring.doctor,
		Usage:        wiring.usage,
		PersonaMode:  personaMode,
		UserType:     profileUserType(profile),
		LeadTeamIDs:  profileLeadTeamIDs(profile),
		OnModeChange: tracker.Select,
		Budget:       chatBudgetFetcher(wiring.clientFn),
		Fleet:        fleet,
		Assistant:    newChatAssistantRunner(setup.auth, wiring.clientFn, setup.rest.Query, cwd),
		HomeWidgets:  chatHomeWidgetsWithProfile(wiring.clientFn, fleet, profileLeadTeamIDs(profile)),
		Notices:      wiring.notices,
		Info:         info,
		IDE:          newIDEBridge(cwd, local.home, local.engine),
	}
	if local.executor != nil {
		tuiOpts.Local.Runner = local.executor
		tuiOpts.Local.Engine = local.engine
		tuiOpts.AddDir = local.engine.AddDir
	}
	return tuiOpts, nil
}

// ReadCommands returns the read-only chat commands for an embedded terminal.
// It resolves the organisation without a terminal prompt on the first API read.
func ReadCommands() []chatui.ExternalCommand {
	return readCommands(func(ctx context.Context) (*api.Client, error) {
		auth, err := resolveScopedAuth(ctx, false)
		if err != nil {
			return nil, err
		}
		return auth.APIClient(), nil
	})
}

func readCommands(client func(context.Context) (*api.Client, error)) []chatui.ExternalCommand {
	var commands []chatui.ExternalCommand
	for _, c := range seccmd.New(seccmd.Deps{Client: client}).Commands() {
		switch c.Name {
		case "inbox", "reviews", "tickets", "activity", "campaigns", "findings", "triage", "repo", "network", "exposure", "vuln", "sbom", "posture", "threats", "search", "integrations", "memories",
			"owners", "logs", "traces", "docs", "blast-radius", "rules", "recipe", "budget", "firewall",
			"overrides", "pentest", "remember":
			commands = append(commands, externalCommand(c))
		}
	}
	return commands
}
