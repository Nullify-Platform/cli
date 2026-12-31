package cmd

import (
	"context"
	"errors"
	"net/http"
	"testing"
	"time"

	"github.com/nullify-platform/cli/internal/auth"
	"github.com/nullify-platform/cli/internal/chat"
	"github.com/nullify-platform/cli/internal/gateway"
	"github.com/nullify-platform/cli/internal/managed"
	nullifymcp "github.com/nullify-platform/cli/internal/mcp"
	"github.com/nullify-platform/cli/internal/permissions"
	"github.com/nullify-platform/cli/internal/tui"
	"github.com/stretchr/testify/require"
)

func TestBackendCommandSelectionAcrossRestarts(t *testing.T) {
	t.Setenv("HOME", t.TempDir())
	ctx := context.Background()
	c := backendCommand("websocket")
	out, err := c.Run(ctx, "")
	require.NoError(t, err)
	for _, name := range []string{"websocket", "gateway", "claude-code", "codex", "cursor-agent", "antigravity", "adapter"} {
		require.Contains(t, out.Text, name)
	}
	out, err = c.Run(ctx, "codex --via-gateway --coding-mode")
	require.NoError(t, err)
	require.Contains(t, out.Text, "exit and start a new interactive chat")
	require.Contains(t, out.Text, "Active: websocket")
	require.Contains(t, out.Text, "via-gateway=on")
	require.Contains(t, out.Text, "coding-mode=on")
	opts, err := auth.LoadBackendOptions()
	require.NoError(t, err)
	require.True(t, opts.ViaGateway)
	require.True(t, opts.CodingMode)
	cfg, err := auth.BackendConfig()
	require.NoError(t, err)
	restarted := backendCommand(cfg.Backend)
	out, err = restarted.Run(ctx, "")
	require.NoError(t, err)
	require.Contains(t, out.Text, "Active: codex")
	_, err = restarted.Run(ctx, "invalid")
	require.Error(t, err)
	cfg, err = auth.BackendConfig()
	require.NoError(t, err)
	require.Equal(t, "codex", cfg.Backend)
}

func TestExternalChatRejectsHostedOptionsBeforeAuth(t *testing.T) {
	for _, tt := range []chatOptions{{resume: "id"}, {continueChat: true},
		{modelID: "custom"}, {permissionMode: "plan"}, {ide: true}} {
		_, err := connectExternalChat(context.Background(), &auth.Config{Backend: "codex"}, auth.BackendOptions{}, "", tt, "", chat.Repo{}, "")
		require.ErrorContains(t, err, "external backends do not support")
	}
}

func TestReadCommands(t *testing.T) {
	var names []string
	for _, cmd := range ReadCommands() {
		names = append(names, cmd.Name)
	}
	require.Subset(t, names, []string{
		"reviews", "tickets", "inbox", "repo", "findings", "integrations", "activity", "campaigns", "search",
		"owners", "logs", "traces", "docs", "blast-radius", "rules", "recipe", "budget", "firewall",
		"overrides", "pentest", "exposure", "remember",
	})
	require.NotContains(t, names, "fix")
	require.NotContains(t, names, "allowlist")
	require.NotContains(t, names, "ticket")
}

func TestBackendGatewayAllowedWithPackagePolicyAndLiveSwitch(t *testing.T) {
	t.Setenv("HOME", t.TempDir())
	origManaged := managedSettings
	t.Cleanup(func() { managedSettings = origManaged })

	managedSettings = &managed.Settings{
		Files:              []string{"/etc/nullify/managed.json"},
		RequiredGuardrails: managed.Guardrails{PackagePolicy: true},
	}

	var switched BackendSwitchRequest
	fakeOpts := &tui.Options{Backend: auth.BackendGateway}
	cmd := backendCommandWithSwitch(auth.BackendWebSocket, func(_ context.Context, req BackendSwitchRequest) (*tui.Options, error) {
		switched = req
		return fakeOpts, nil
	})

	res, err := cmd.Run(context.Background(), auth.BackendGateway)
	require.NoError(t, err)
	require.Equal(t, auth.BackendGateway, switched.Backend)
	require.Same(t, fakeOpts, res.SwitchOptions)

	cfg, err := interactiveBackend()
	require.NoError(t, err)
	require.Equal(t, auth.BackendGateway, cfg.Backend)

	_, err = connectExternalChat(context.Background(), &auth.Config{Backend: "codex"}, auth.BackendOptions{}, "", chatOptions{}, "", chat.Repo{}, "")
	require.ErrorContains(t, err, "websocket or gateway")

	require.Equal(t, nullifymcp.ToolSetDev, gatewayToolSetForPersona(auth.ModeDev))
	require.Equal(t, nullifymcp.ToolSetSec, gatewayToolSetForPersona(auth.ModeSec))
	require.Equal(t, nullifymcp.ToolSetMinimal, gatewayToolSetForPersona(auth.ModeWorkforce))
	require.Equal(t, "acme/api", repoFullName(chat.Repo{Remote: "github.com/acme/api"}))
}

func TestBackendCommandSavesOnlyABackendThatConnects(t *testing.T) {
	refused := errors.New("the gateway refused the session")
	tests := []struct {
		name        string
		args        string
		connectErr  error
		wantRequest BackendSwitchRequest
		wantBackend string
		wantOptions auth.BackendOptions
	}{
		{name: "a refused backend leaves the saved one", args: "gateway --coding-mode", connectErr: refused,
			wantRequest: BackendSwitchRequest{Backend: auth.BackendGateway, ViaGateway: true, CodingMode: true},
			wantBackend: auth.BackendCodex, wantOptions: auth.BackendOptions{ViaGateway: true}},
		{name: "a backend that connects is saved", args: "gateway --coding-mode",
			wantRequest: BackendSwitchRequest{Backend: auth.BackendGateway, ViaGateway: true, CodingMode: true},
			wantBackend: auth.BackendGateway, wantOptions: auth.BackendOptions{ViaGateway: true, CodingMode: true}},
		{name: "a flag alone connects the saved backend again", args: "--no-via-gateway",
			wantRequest: BackendSwitchRequest{Backend: auth.BackendCodex}, wantBackend: auth.BackendCodex},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Setenv("HOME", t.TempDir())
			require.NoError(t, auth.SelectBackendWithOptions(auth.BackendCodex, new(true), new(false)))
			var request BackendSwitchRequest
			c := backendCommandWithSwitch(auth.BackendWebSocket, func(_ context.Context, req BackendSwitchRequest) (*tui.Options, error) {
				request = req
				return &tui.Options{}, tt.connectErr
			})

			_, err := c.Run(t.Context(), tt.args)

			require.ErrorIs(t, err, tt.connectErr)
			require.Equal(t, tt.wantRequest, request)
			cfg, options, err := auth.ResolveBackendWithOptions("", "")
			require.NoError(t, err)
			require.Equal(t, tt.wantBackend, cfg.Backend)
			require.Equal(t, tt.wantOptions, options)
		})
	}
}

func TestGatewayChatAnswersWithoutLocalTools(t *testing.T) {
	t.Setenv("HOME", t.TempDir())
	t.Setenv("NULLIFY_TOKEN", "")
	server := gatewayStub(t, http.StatusOK, &modelRelay{replies: []string{textTurn}})
	login := gatewayNullifyFor(t, server, nil)
	client, err := gateway.NewClient(gateway.ClientConfig{Tokens: login.tokens})
	require.NoError(t, err)
	local := prepareLocalTools(t.Context(), chat.General{LocalTools: true}, login.setup.auth.DataHost, t.TempDir(), permissions.ModeDefault, false)
	conn := gatewayConnection{api: login.api, client: client, models: []string{"claude-example"}}

	session, err := conn.newSession(t.Context(), local, "auto", auth.ModeDev, nullifymcp.Defaults{}, printAsker{})
	require.NoError(t, err)
	t.Cleanup(session.Close)
	require.NoError(t, session.SendMessage(t.Context(), chat.Message{RequestID: "req-1", Text: "Hello."}))

	require.Equal(t, "this folder is not trusted; run 'nullify' here once to trust it", local.offReason)
	require.Equal(t, "claude-example", session.Model())
	require.Eventually(t, func() bool {
		ev, _ := (<-session.Events()).(chat.FrameEvent)
		reply, _ := ev.Frame.(chat.ResponseFrame)
		return reply.Status == chat.StatusFinished && reply.Message == "Read it."
	}, 10*time.Second, time.Millisecond)
}
