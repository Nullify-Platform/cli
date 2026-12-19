package cmd

import (
	"context"
	"testing"

	"github.com/nullify-platform/cli/internal/auth"
	"github.com/nullify-platform/cli/internal/chat"
	"github.com/nullify-platform/cli/internal/managed"
	nullifymcp "github.com/nullify-platform/cli/internal/mcp"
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
		_, err := connectExternalChat(context.Background(), &auth.Config{Backend: "codex"}, "", tt, "", chat.Repo{}, "")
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

	_, err = connectExternalChat(context.Background(), &auth.Config{Backend: "codex"}, "", chatOptions{}, "", chat.Repo{}, "")
	require.ErrorContains(t, err, "websocket or gateway")

	require.Equal(t, nullifymcp.ToolSetDev, gatewayToolSetForPersona(auth.ModeDev))
	require.Equal(t, nullifymcp.ToolSetSec, gatewayToolSetForPersona(auth.ModeSec))
	require.Equal(t, "acme/api", repoFullName(chat.Repo{Remote: "github.com/acme/api"}))
}
