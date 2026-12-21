package cmd

import (
	"context"
	"fmt"
	"os"
	"runtime"

	"github.com/oklog/ulid/v2"

	"github.com/nullify-platform/cli/internal/agentwire"
	"github.com/nullify-platform/cli/internal/auth"
	"github.com/nullify-platform/cli/internal/chat"
	"github.com/nullify-platform/cli/internal/daemon"
	"github.com/nullify-platform/cli/internal/gateway"
	"github.com/nullify-platform/cli/internal/localtools"
	nullifymcp "github.com/nullify-platform/cli/internal/mcp"
	"github.com/nullify-platform/cli/internal/permissions"
)

// daemonNullifyAgent opens the Nullify agent of a "nullify" session of the
// daemon with the CLI login. It is the agent of `nullify chat` with the
// gateway backend: its file and shell tools work in the session folder when
// that folder is trusted, its commands run under the session's process host,
// and each edit and command asks the session's user.
func daemonNullifyAgent() daemon.NullifyAgentFactory {
	return func(ctx context.Context, workDir, model string, host daemon.ProcessHost) (daemon.NullifyAgent, string, error) {
		setup, err := prepareChatForBackend(ctx, false)
		if err != nil {
			return nil, "", err
		}
		apiClient, err := orgAPIClient(ctx, setup.auth, setup.rest.Query)
		if err != nil {
			return nil, "", err
		}
		mgr, err := tokenManagerForAuth(ctx, setup.auth, setup.rest.Query)
		if err != nil {
			return nil, "", err
		}
		tok, err := mgr.Token(ctx)
		if err != nil {
			agent, hostedErr := hostedNullifyAgent(ctx)
			return agent, "the AI gateway is not available to your organization (" + chat.SafeLine(err.Error()) + ")", hostedErr
		}
		client, err := gateway.NewClient(gateway.ClientConfig{Tokens: mgr, UserAgent: agentUserAgent()})
		if err != nil {
			return nil, "", err
		}
		if model == "" && len(tok.AllowedModels) > 0 {
			model = tok.AllowedModels[0]
		}

		local := prepareLocalTools(ctx, chat.General{LocalTools: true}, setup.auth.DataHost, workDir, permissions.ModeDefault, false)
		wireChatWithPersona(ctx, setup, local, workDir, ulid.Make().String(), func() auth.PersonaMode { return auth.ModeDev })
		var defs []localtools.Definition
		if local.executor != nil {
			local.executor.SetProcessHost(host)
			for _, d := range local.declarations {
				defs = append(defs, localtools.Definition{Name: d.Name, Description: d.Description, InputSchema: d.InputSchema})
			}
		}
		platform, err := gateway.NewMCPPlatformExecutor(ctx, nullifymcp.NewGatewayServer(apiClient, gatewayToolSetForPersona(auth.ModeDev), nullifymcp.Defaults{WorkspaceDir: workDir}))
		if err != nil {
			return nil, "", fmt.Errorf("initialize in-process platform tools: %w", err)
		}

		session, err := gateway.NewSession(gateway.SessionConfig{
			Client:        client,
			Model:         model,
			SystemPrompt:  chat.PersonaSystemPrompt(string(auth.ModeDev)),
			LocalRunner:   localRunner(local.executor),
			LocalTools:    defs,
			PlatformTools: platform,
		})
		return session, local.offReason, err
	}
}

// hostedNullifyAgent opens a hosted Nullify chat. Its tools run at Nullify,
// not on this machine.
func hostedNullifyAgent(ctx context.Context) (daemon.NullifyAgent, error) {
	setup, err := prepareChat(ctx)
	if err != nil {
		return nil, err
	}
	opened, err := newChat(ctx, setup.rest, setup.general)
	if err != nil {
		return nil, err
	}
	session, _, err := openChosenChat(ctx, setup, opened)
	if err != nil {
		return nil, err
	}
	return session, nil
}

// localRunner returns executor as a runner, or nil when local tools are off,
// so that the session declares no local tool.
func localRunner(executor *localtools.Executor) gateway.LocalToolRunner {
	if executor == nil {
		return nil
	}
	return executor
}

// guestNullifyAgent opens the Nullify agent of a sandbox guest. It uses no
// CLI login: its model calls go to the session relay, which adds the
// credential, and its tools run in the guest workspace, which it trusts:
// the sandbox holds only the session's repository. Edits in the workspace
// run without approval; commands ask the session's user.
func guestNullifyAgent(g daemon.Guest) daemon.NullifyAgentFactory {
	return func(ctx context.Context, workDir, model string, host daemon.ProcessHost) (daemon.NullifyAgent, string, error) {
		relays := map[gateway.Provider]string{}
		for provider, base := range g.ModelURLs {
			relays[gateway.Provider(provider)] = base
		}
		client, err := gateway.NewClient(gateway.ClientConfig{ModelURLs: relays, UserAgent: agentUserAgent()})
		if err != nil {
			return nil, "", err
		}

		home, err := os.UserHomeDir()
		if err != nil {
			return nil, "", fmt.Errorf("find the guest home folder: %w", err)
		}
		if err := permissions.Trust(home, workDir); err != nil {
			return nil, "", fmt.Errorf("trust the guest workspace: %w", err)
		}
		engine, err := permissions.Load(ctx, permissions.Options{Root: workDir, Cwd: workDir, Home: home, GOOS: runtime.GOOS, Mode: permissions.ModeAcceptEdits})
		if err != nil {
			return nil, "", fmt.Errorf("load the guest permissions: %w", err)
		}
		env := localtools.Env{Root: workDir, Cwd: workDir, Home: home, OS: runtime.GOOS, Arch: runtime.GOARCH, ProcessHost: host}

		session, err := gateway.NewSession(gateway.SessionConfig{
			Client:       client,
			Model:        model,
			SystemPrompt: chat.PersonaSystemPrompt(guestPersona[g.Start.Mode]),
			LocalRunner:  localtools.NewExecutor(engine, env),
			LocalTools:   localtools.Definitions(env),
		})
		return session, "", err
	}
}

var guestPersona = map[string]string{agentwire.ModeCoding: "dev", agentwire.ModeSecurity: "sec"}
