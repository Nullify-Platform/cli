package cmd

import (
	"context"
	"fmt"
	"runtime"
	"strings"

	"github.com/mark3labs/mcp-go/server"
	"github.com/nullify-platform/cli/chatui"
	"github.com/nullify-platform/cli/internal/agentbackend"
	"github.com/nullify-platform/cli/internal/api"
	"github.com/nullify-platform/cli/internal/auth"
	"github.com/nullify-platform/cli/internal/chat"
	"github.com/nullify-platform/cli/internal/logger"
	nullifymcp "github.com/nullify-platform/cli/internal/mcp"
	"github.com/nullify-platform/cli/internal/seccmd"
	"github.com/nullify-platform/cli/internal/tui"
)

func interactiveBackend() (*auth.Config, error) {
	if !managedSettings.Present() {
		return auth.BackendConfig()
	}
	if managedSettings.RequiredGuardrails.PackagePolicy {
		return auth.ResolveBackend("websocket", "")
	}
	return auth.ResolveBackend(managedSettings.Backend, managedSettings.Defaults.Backend)
}

func backendCommand(active string) tui.ExternalCommand {
	return tui.ExternalCommand{Name: "backend", Usage: "/backend [websocket|claude-code|codex|adapter]",
		Description: "List or save the agent backend for the next interactive chat",
		Run: func(_ context.Context, args string) (tui.CommandResult, error) {
			name := strings.TrimSpace(args)
			if name != "" {
				if managedSettings.Present() {
					if managedSettings.Backend != "" {
						return tui.CommandResult{}, managedSettings.Locked("backend")
					}
					if managedSettings.RequiredGuardrails.PackagePolicy && name != "websocket" {
						return tui.CommandResult{}, managedSettings.Locked("requiredGuardrails.packagePolicy")
					}
				}
				if err := auth.SelectBackend(name); err != nil {
					return tui.CommandResult{}, err
				}
				return tui.CommandResult{Text: fmt.Sprintf("Saved backend: %s. Takes effect when you exit and start a new interactive chat. Active: %s. Print mode (-p) always uses websocket.", name, active)}, nil
			}
			cfg, err := interactiveBackend()
			if err != nil {
				return tui.CommandResult{}, err
			}
			if managedSettings.Present() && (managedSettings.Backend != "" || managedSettings.RequiredGuardrails.PackagePolicy) {
				return tui.CommandResult{Text: fmt.Sprintf("Active: %s. Your organization requires %s for interactive chat. Print mode (-p) uses websocket.", active, cfg.Backend)}, nil
			}
			return tui.CommandResult{Text: fmt.Sprintf("Active: %s. Saved for next interactive chat: %s.\nwebsocket — Nullify hosted (default)\nclaude-code — installed Claude Code, separate provider login\ncodex — installed Codex, separate provider login\nadapter — configured compatible executable\nUse /backend <name>, then exit and restart. External backends send prompts and retrieved defensive data to that provider. Print mode (-p) always uses websocket.", active, cfg.Backend)}, nil
		}}
}

func connectExternalChat(ctx context.Context, cfg *auth.Config, prompt string, opts chatOptions, cwd string, repo chat.Repo, logPath string) (tui.Options, error) {
	if managedSettings.Present() && managedSettings.RequiredGuardrails.PackagePolicy {
		return tui.Options{}, usageError("your organization requires local package checks. Select the websocket backend")
	}
	if opts.resume != "" || opts.continueChat || opts.modelID != "auto" && opts.modelID != "" || opts.permissionMode != "" || opts.ide {
		return tui.Options{}, usageError("external backends do not support --resume, --continue, --model, --permission-mode or --ide; select websocket to use these options")
	}
	setup, err := prepareChatForBackend(ctx, false)
	if err != nil {
		return tui.Options{}, err
	}
	client, err := orgAPIClient(ctx, setup.auth, setup.rest.Query)
	if err != nil {
		return tui.Options{}, err
	}
	handler := server.NewStreamableHTTPServer(nullifymcp.NewDefensiveServer(client,
		nullifymcp.Defaults{}), server.WithStateLess(true))
	session := agentbackend.NewSession(agentbackend.Config{Name: cfg.Backend,
		Adapter: cfg.Adapter, Handler: handler, Tools: nullifymcp.DefensiveTools()})
	return tui.Options{Session: session, Backend: cfg.Backend,
		Org: setup.orgName, TenantID: setup.tenant.ID, Host: setup.auth.DataHost,
		Version: logger.Version, Cwd: cwd, Repo: repo, Folder: chatFolder(repo, cwd),
		OS: runtime.GOOS, Arch: runtime.GOARCH, LogPath: logPath,
		Prompt: prompt, Color: !noColor, StateDir: chatStateDir(),
		Local:    tui.LocalTools{OffReason: "External backend: only defensive Nullify reads are available."},
		Commands: append([]tui.ExternalCommand{backendCommand(cfg.Backend)}, readCommands(func(context.Context) (*api.Client, error) { return client, nil })...),
		Info:     []string{"Backend: " + cfg.Backend + ". Prompts and retrieved defensive data go to this provider. Replies appear when each turn finishes. Use /context to check conversation size and /clear to start over."},
	}, nil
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
		case "inbox", "reviews", "tickets", "activity", "campaigns", "findings", "triage", "repo", "network", "exposure", "vuln", "sbom", "posture", "threats", "search", "integrations", "memories":
			commands = append(commands, externalCommand(c))
		}
	}
	return commands
}
