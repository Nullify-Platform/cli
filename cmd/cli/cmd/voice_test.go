package cmd

import (
	"context"
	"encoding/json"
	"io"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/nullify-platform/cli/internal/tui"
)

func TestLiveTalkRequiresInteractiveConsent(t *testing.T) {
	for _, args := range [][]string{{"--live", "--voice"}, {"--live", "--json"}, {"--live", "hello"}, {"--live"}} {
		cmd := newTalkCmd()
		cmd.SetArgs(args)
		cmd.SetIn(strings.NewReader("start\n"))
		cmd.SetOut(io.Discard)
		cmd.SetErr(io.Discard)
		require.ErrorContains(t, cmd.ExecuteContext(t.Context()), "--live")
	}
}

func TestVoiceLocalControl(t *testing.T) {
	var sent []string
	tool := localControlTool(tui.FleetCallbacks{SteerFn: func(_ context.Context, id, message string) error {
		sent = append(sent, id, message)
		return nil
	}})
	_, err := tool.Handler(t.Context(), json.RawMessage(`{"session_id":"one","action":"steer"}`))
	require.Error(t, err)
	_, err = tool.Handler(t.Context(), json.RawMessage(`{"session_id":"one","action":"steer","message":"Summarize"}`))
	require.NoError(t, err)
	require.Equal(t, []string{"daemon:one", "Summarize"}, sent)
}
