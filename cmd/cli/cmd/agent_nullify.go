package cmd

import (
	"context"
	"fmt"
	"os"
	"runtime"

	"github.com/nullify-platform/cli/internal/agentwire"
	"github.com/nullify-platform/cli/internal/chat"
	"github.com/nullify-platform/cli/internal/daemon"
	"github.com/nullify-platform/cli/internal/gateway"
	"github.com/nullify-platform/cli/internal/localtools"
	"github.com/nullify-platform/cli/internal/permissions"
)

// daemonNullifyAgent opens a new Nullify chat with the CLI login for each
// "nullify" session of the daemon.
func daemonNullifyAgent() daemon.NullifyAgentFactory {
	return func(ctx context.Context, _, _ string, _ daemon.ProcessHost) (daemon.NullifyAgent, error) {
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
}

// guestNullifyAgent opens the Nullify agent of a sandbox guest. It uses no
// CLI login: its model calls go to the session relay, which adds the
// credential, and its tools run in the guest workspace. Edits in the
// workspace run without approval; commands ask the session's user.
func guestNullifyAgent(g daemon.Guest) daemon.NullifyAgentFactory {
	return func(ctx context.Context, workDir, model string, host daemon.ProcessHost) (daemon.NullifyAgent, error) {
		relays := map[gateway.Provider]string{}
		for provider, base := range g.ModelURLs {
			relays[gateway.Provider(provider)] = base
		}
		client, err := gateway.NewClient(gateway.ClientConfig{ModelURLs: relays, UserAgent: agentUserAgent()})
		if err != nil {
			return nil, err
		}

		home, err := os.UserHomeDir()
		if err != nil {
			return nil, fmt.Errorf("find the guest home folder: %w", err)
		}
		engine, err := permissions.Load(ctx, permissions.Options{Root: workDir, Cwd: workDir, Home: home, GOOS: runtime.GOOS, Mode: permissions.ModeAcceptEdits})
		if err != nil {
			return nil, fmt.Errorf("load the guest permissions: %w", err)
		}
		env := localtools.Env{Root: workDir, Cwd: workDir, Home: home, OS: runtime.GOOS, Arch: runtime.GOARCH, ProcessHost: host}

		return gateway.NewSession(gateway.SessionConfig{
			Client:       client,
			Model:        model,
			SystemPrompt: chat.PersonaSystemPrompt(guestPersona[g.Start.Mode]),
			LocalRunner:  localtools.NewExecutor(engine, env),
			LocalTools:   localtools.Definitions(env),
		})
	}
}

var guestPersona = map[string]string{agentwire.ModeCoding: "dev", agentwire.ModeSecurity: "sec"}
