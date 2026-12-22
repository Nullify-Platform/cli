package cmd

import (
	"context"
	"errors"
	"fmt"
	"os"
	"runtime"
	"time"

	"github.com/oklog/ulid/v2"

	"github.com/nullify-platform/cli/internal/agentwire"
	"github.com/nullify-platform/cli/internal/api"
	"github.com/nullify-platform/cli/internal/auth"
	"github.com/nullify-platform/cli/internal/chat"
	"github.com/nullify-platform/cli/internal/daemon"
	"github.com/nullify-platform/cli/internal/gateway"
	"github.com/nullify-platform/cli/internal/localtools"
	nullifymcp "github.com/nullify-platform/cli/internal/mcp"
	"github.com/nullify-platform/cli/internal/permissions"
	"github.com/nullify-platform/cli/internal/tui"
)

// daemonNullifyAgent opens the Nullify agent of a "nullify" session of the
// daemon with the CLI login. It is the agent of `nullify chat` with the
// gateway backend: its file and shell tools work in the session folder when
// that folder is trusted, its commands run under the session's process host,
// its prompt hooks run as in `nullify chat`, and each edit and command asks
// the session's user.
func daemonNullifyAgent() daemon.NullifyAgentFactory {
	return func(ctx context.Context, start daemon.NullifyStart) (daemon.NullifySetup, error) {
		setup, err := prepareChatForBackend(ctx, false)
		if errors.Is(err, auth.ErrLoginExpired) {
			return daemon.NullifySetup{}, fmt.Errorf("%w: %w", daemon.ErrLoginExpired, err)
		}
		if err != nil {
			return daemon.NullifySetup{}, err
		}
		apiClient, err := orgAPIClient(ctx, setup.auth, setup.rest.Query)
		if err != nil {
			return daemon.NullifySetup{}, err
		}
		tokens, err := tokenManagerForAuth(ctx, setup.auth, setup.rest.Query)
		if err != nil {
			return daemon.NullifySetup{}, err
		}
		return openGatewayNullifyAgent(ctx, gatewayNullify{setup: setup, api: apiClient, tokens: tokens, hosted: hostedNullifyAgent}, start)
	}
}

// gatewayNullify is what the Nullify agent of a daemon session gets from
// the CLI login.
type gatewayNullify struct {
	setup  chatSetup
	api    *api.Client
	tokens *gateway.TokenManager
	// hosted opens the hosted Nullify chat, for an organization that does
	// not use the AI gateway.
	hosted func(context.Context) (daemon.NullifyAgent, error)
}

// openGatewayNullifyAgent opens the Nullify agent of a daemon session on
// the AI gateway. A session that the gateway refuses, or of an installation
// without the gateway, gets the hosted chat,
// and a login that has expired or that the gateway refuses is an error. When the gateway
// cannot be reached, the agent opens with its local tools and each message
// tries the gateway again.
func openGatewayNullifyAgent(ctx context.Context, g gatewayNullify, start daemon.NullifyStart) (daemon.NullifySetup, error) {
	var notices []string
	tok, err := gatewayToken(ctx, g.tokens)
	switch {
	case errors.Is(err, gateway.ErrForbidden), errors.Is(err, gateway.ErrUnavailable):
		agent, hostedErr := g.hosted(ctx)
		return daemon.NullifySetup{Agent: agent, LocalToolsOff: "the AI gateway refused this session (" + chat.SafeLine(err.Error()) + "), so it is a hosted Nullify chat"}, hostedErr
	case errors.Is(err, gateway.ErrUnauthorized), errors.Is(err, auth.ErrLoginExpired):
		return daemon.NullifySetup{}, fmt.Errorf("%w: %w", daemon.ErrLoginExpired, err)
	case err != nil:
		notices = append(notices, "Nullify cannot use the AI gateway yet: "+chat.SafeLine(err.Error())+". Each message tries again.")
	}

	client, err := gateway.NewClient(gateway.ClientConfig{Tokens: g.tokens, UserAgent: agentUserAgent()})
	if err != nil {
		return daemon.NullifySetup{}, err
	}
	model := start.Model
	if model == "" && len(tok.AllowedModels) > 0 {
		model = tok.AllowedModels[0]
	}

	sessionID := ulid.Make().String()
	local := prepareScopedLocalTools(ctx, chat.General{LocalTools: true}, g.setup.auth.DataHost, start.WorkDir, start.Scope, permissions.ModeDefault, false)
	w := wireChatWithPersona(ctx, g.setup, local, start.WorkDir, sessionID, func() auth.PersonaMode { return auth.ModeDev })
	notices = append(notices, w.notices...)
	var defs []localtools.Definition
	if local.executor != nil {
		local.executor.SetProcessHost(start.Host)
		for _, d := range local.declarations {
			defs = append(defs, localtools.Definition{Name: d.Name, Description: d.Description, InputSchema: d.InputSchema})
		}
	}
	platform, err := gateway.NewMCPPlatformExecutor(ctx, nullifymcp.NewGatewayServer(g.api, gatewayToolSetForPersona(auth.ModeDev), nullifymcp.Defaults{WorkspaceDir: start.WorkDir}))
	if err != nil {
		return daemon.NullifySetup{}, fmt.Errorf("initialize in-process platform tools: %w", err)
	}

	session, err := gateway.NewSession(gateway.SessionConfig{
		Client:        client,
		Model:         model,
		SystemPrompt:  chat.PersonaSystemPrompt(string(auth.ModeDev)),
		LocalRunner:   localRunner(local.executor),
		LocalTools:    defs,
		PlatformTools: platform,
	})
	if err != nil {
		return daemon.NullifySetup{}, err
	}
	return daemon.NullifySetup{Agent: session, LocalToolsOff: local.offReason, Notices: notices, Hooks: sessionHooks(w.hooks, sessionID)}, nil
}

// gatewayTokenTries is how many times a daemon session tries to get a
// gateway token before it opens without one.
const gatewayTokenTries = 3

// gatewayToken gets a gateway token. It tries again after a short wait
// when the gateway cannot be reached or fails, but not when it refuses the
// login or the organization, or when the installation does not have it.
func gatewayToken(ctx context.Context, tokens *gateway.TokenManager) (gateway.GatewayToken, error) {
	tok, err := tokens.Token(ctx)
	for try := 1; try < gatewayTokenTries && err != nil && !gatewayRefused(err); try++ {
		select {
		case <-ctx.Done():
			return tok, err
		case <-time.After(time.Duration(try) * 250 * time.Millisecond):
		}
		tok, err = tokens.Token(ctx)
	}
	return tok, err
}

// gatewayRefused reports whether the gateway refused the session, the
// installation has no gateway or the login has expired, so that a new try gets the same answer. Any other
// error, such as a network failure while the login refreshes, can pass.
func gatewayRefused(err error) bool {
	return errors.Is(err, gateway.ErrForbidden) || errors.Is(err, gateway.ErrUnavailable) || errors.Is(err, gateway.ErrUnauthorized) || errors.Is(err, auth.ErrLoginExpired)
}

// promptHookRunner runs the prompt hooks of a daemon session as the chat
// window runs them.
type promptHookRunner struct {
	hooks  tui.PromptHooks
	chatID string
}

// sessionHooks returns the prompt hooks of a daemon session, or nil when the
// session has no hooks.
func sessionHooks(hooks tui.PromptHooks, chatID string) daemon.NullifyHooks {
	if hooks == nil {
		return nil
	}
	return promptHookRunner{hooks: hooks, chatID: chatID}
}

// Submit runs the UserPromptSubmit hooks. A hook that fails does not stop
// the prompt, but the failure shows.
func (p promptHookRunner) Submit(ctx context.Context, prompt string) (string, []string, error) {
	ctx, cancel := context.WithTimeout(ctx, promptHookTimeout)
	defer cancel()
	result, err := p.hooks.UserPromptSubmit(ctx, prompt)
	notices := hookNotices(result.Notices)
	switch {
	case err != nil:
		return prompt, append(notices, "The UserPromptSubmit hook failed, so Nullify got the prompt without it: "+chat.SafeLine(err.Error())), nil
	case result.Block:
		return "", notices, fmt.Errorf("%w: %s", errPromptBlocked, hookReason(result.Reason))
	case result.Context != "":
		return prompt + tui.HookContextBlock(result.Context), notices, nil
	}
	return prompt, notices, nil
}

// Stop runs the Stop hooks when a reply ends.
func (p promptHookRunner) Stop(ctx context.Context) []string {
	ctx, cancel := context.WithTimeout(ctx, promptHookTimeout)
	defer cancel()
	result, err := p.hooks.Stop(ctx, p.chatID)
	notices := hookNotices(result.Notices)
	switch {
	case err != nil:
		return append(notices, "The Stop hook failed: "+chat.SafeLine(err.Error()))
	case result.Block:
		return append(notices, "A Stop hook says: "+hookReason(result.Reason))
	}
	return notices
}

// promptHookTimeout is how long one prompt hook can run, as in the chat
// window.
const promptHookTimeout = 2 * time.Minute

var errPromptBlocked = errors.New("a UserPromptSubmit hook blocked this prompt")

func hookNotices(notices []string) []string {
	var out []string
	for _, n := range notices {
		out = append(out, chat.Sentence(chat.SafeLine(n)))
	}
	return out
}

func hookReason(reason string) string {
	if reason = chat.SafeLine(reason); reason != "" {
		return reason
	}
	return "it gave no reason."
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
// credential, and its tools run in the git root of the session folder. The
// guest trusts its workspace, because the sandbox holds only the session's
// repository. Edits there run without approval; commands ask the session's
// user. A session folder that the guest cannot trust runs without local
// tools, and the session says why.
func guestNullifyAgent(g daemon.Guest) daemon.NullifyAgentFactory {
	return func(ctx context.Context, start daemon.NullifyStart) (daemon.NullifySetup, error) {
		relays := map[gateway.Provider]string{}
		for provider, base := range g.ModelURLs {
			relays[gateway.Provider(provider)] = base
		}
		client, err := gateway.NewClient(gateway.ClientConfig{ModelURLs: relays, UserAgent: agentUserAgent()})
		if err != nil {
			return daemon.NullifySetup{}, err
		}
		config := gateway.SessionConfig{Client: client, Model: start.Model, SystemPrompt: chat.PersonaSystemPrompt(guestPersona[g.Start.Mode])}

		runner, defs, off, err := guestLocalTools(ctx, g.Workspace, start)
		if err != nil {
			return daemon.NullifySetup{}, err
		}
		if off == "" {
			config.LocalRunner, config.LocalTools = runner, defs
		}
		session, err := gateway.NewSession(config)
		if err != nil {
			return daemon.NullifySetup{}, err
		}
		return daemon.NullifySetup{Agent: session, LocalToolsOff: off}, nil
	}
}

// guestLocalTools trusts the guest workspace and returns the local tools of
// a session in start.WorkDir. When the session folder is not trusted after
// that, off says why and the session gets no local tools.
func guestLocalTools(ctx context.Context, workspace string, start daemon.NullifyStart) (*localtools.Executor, []localtools.Definition, string, error) {
	home, err := os.UserHomeDir()
	if err != nil {
		return nil, nil, "", fmt.Errorf("find the guest home folder: %w", err)
	}
	if err := permissions.Trust(home, workspace); err != nil {
		return nil, nil, "", fmt.Errorf("trust the guest workspace: %w", err)
	}
	status, err := permissions.CheckTrust(home, start.WorkDir)
	switch {
	case err != nil:
		return nil, nil, "could not read folder trust: " + chat.SafeLine(err.Error()), nil
	case status.Refused != "":
		return nil, nil, chat.SafeLine(status.Refused), nil
	case !status.Trusted:
		return nil, nil, "the session folder is not in the trusted workspace", nil
	}

	engine, err := permissions.Load(ctx, permissions.Options{Root: status.Root, Scope: start.Scope, Cwd: start.WorkDir, Home: home, GOOS: runtime.GOOS, Mode: permissions.ModeAcceptEdits})
	if err != nil {
		return nil, nil, "", fmt.Errorf("load the guest permissions: %w", err)
	}
	env := localtools.Env{Root: status.Root, Cwd: start.WorkDir, Home: home, OS: runtime.GOOS, Arch: runtime.GOARCH, ProcessHost: start.Host}
	return localtools.NewExecutor(engine, env), localtools.Definitions(env), "", nil
}

var guestPersona = map[string]string{agentwire.ModeCoding: "dev", agentwire.ModeSecurity: "sec"}
