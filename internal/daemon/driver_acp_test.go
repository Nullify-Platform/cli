package daemon

import (
	"context"
	"os"
	"path/filepath"
	"slices"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/nullify-platform/cli/internal/agentlink"
	"github.com/nullify-platform/cli/internal/agentwire"
)

// The recording holds one turn of Antigravity 1.6.0, without its last line: the
// reply that ends the turn has the text of the protocol.
func TestACPDriverReplaysRecordedTurn(t *testing.T) {
	const (
		prompt = "Create the file hello.txt with the text hi, then run the shell command: touch made.txt"
		file   = " call_7193536554444543450 edit "
		run    = " call_7193536554444545157 execute "
	)
	turn := func(fileAsk, runAsk string) []string {
		return slices.DeleteFunc([]string{
			agentwire.UpdateUserMessage + " " + prompt,
			agentwire.UpdateToolCall + file + "in_progress File hello.txt",
			agentwire.UpdateToolCallUpdate + file + "pending File hello.txt",
			fileAsk,
			agentwire.UpdateToolCallUpdate + file + "in_progress File hello.txt",
			agentwire.UpdateToolCallUpdate + file + "completed File hello.txt",
			agentwire.UpdateToolCall + run + "in_progress touch made.txt",
			agentwire.UpdateToolCallUpdate + run + "pending touch made.txt",
			runAsk,
			agentwire.UpdateToolCallUpdate + run + "in_progress touch made.txt",
			agentwire.UpdateToolCallUpdate + run + "completed touch made.txt",
			agentwire.UpdateAgentMessage + " Created [hello.txt](",
		}, func(event string) bool { return event == "" })
	}
	tests := []struct {
		name       string
		skip       bool
		wantEvents []string
	}{
		{name: "with approvals each tool asks the person", wantEvents: turn(
			"ask acp_session-1_1 Antigravity wants to use a tool: File hello.txt [allow_once,reject_once]",
			"ask acp_session-1_2 Antigravity wants to use a tool: touch made.txt [allow_once,reject_once]")},
		{name: "without approvals nobody is asked", skip: true, wantEvents: turn("", "")},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			fixture, err := filepath.Abs("testdata/acp/antigravity-1.6.0.jsonl")
			require.ErrorIs(t, err, nil)
			d := newACPDriver([]string{os.Args[0], "daemon"}, "antigravity", processSpec{
				argv: []string{os.Args[0], "-test.run=^TestCodexReplayProcess$"}, dir: t.TempDir(), env: append(os.Environ(), codexReplayEnv+"="+fixture),
			})
			d.model, d.skipPermissions = "gemini-4-neon-low", tt.skip
			r := &recordedReport{answer: agentlink.OptionAllowOnce}

			require.ErrorIs(t, d.Start(context.Background(), r), nil)
			var refused ModelRefused
			require.ErrorAs(t, d.Send(context.Background(), prompt, "gemini-9"), &refused)
			require.ErrorIs(t, d.Send(context.Background(), prompt, "gemini-4-carbon"), nil)
			require.Eventually(t, func() bool {
				d.mu.Lock()
				defer d.mu.Unlock()
				return !d.turning
			}, 10*time.Second, 10*time.Millisecond)
			require.ErrorIs(t, d.Stop(false), nil)
			require.ErrorIs(t, d.Wait(), nil)

			r.mu.Lock()
			defer r.mu.Unlock()
			require.Equal(t, tt.wantEvents, r.events)
			require.Equal(t, []bool{false, true}, r.turns)
			for _, err := range r.answerErr {
				require.ErrorIs(t, err, nil)
			}
		})
	}
}

func TestACPPermissionOptions(t *testing.T) {
	options, ids := acpOptions([]acpOption{
		{ID: "a", Name: "Allow", Kind: agentwire.OptionAllowOnce}, {ID: "b", Name: "Allow all edits", Kind: agentwire.OptionAllowOnce},
		{ID: "c", Name: "Something else", Kind: "new_kind"}, {ID: "d", Kind: agentwire.OptionRejectOnce},
	})

	require.Equal(t, []agentwire.RequestOption{
		{ID: agentwire.OptionAllowOnce, Label: "Allow", Kind: agentwire.OptionAllowOnce}, {ID: "b", Label: "Allow all edits", Kind: agentwire.OptionAllowOnce},
		{ID: "c", Label: "Something else", Kind: agentwire.OptionChoice}, {ID: agentwire.OptionRejectOnce, Label: "d", Kind: agentwire.OptionRejectOnce},
	}, options)
	require.Equal(t, map[string]string{agentwire.OptionAllowOnce: "a", "b": "b", "c": "c", agentwire.OptionRejectOnce: "d"}, ids)
}
