package cmd

import (
	"context"
	"testing"

	"github.com/nullify-platform/cli/internal/auth"
	"github.com/nullify-platform/cli/internal/chat"
	"github.com/stretchr/testify/require"
)

func TestBackendCommandSelectionAcrossRestarts(t *testing.T) {
	t.Setenv("HOME", t.TempDir())
	ctx := context.Background()
	c := backendCommand("websocket")
	out, err := c.Run(ctx, "")
	require.NoError(t, err)
	for _, name := range []string{"websocket", "claude-code", "codex", "adapter"} {
		require.Contains(t, out.Text, name)
	}
	out, err = c.Run(ctx, "codex")
	require.NoError(t, err)
	require.Contains(t, out.Text, "exit and start a new interactive chat")
	require.Contains(t, out.Text, "Active: websocket")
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
	require.Subset(t, names, []string{"reviews", "tickets", "inbox", "repo", "findings", "integrations", "activity", "campaigns", "search"})
	require.NotContains(t, names, "fix")
	require.NotContains(t, names, "allowlist")
	require.NotContains(t, names, "ticket")
}
