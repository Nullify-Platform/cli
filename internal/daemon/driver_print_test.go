package daemon

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

// writeReplayCLI puts a fake provider CLI first on PATH. It logs its
// arguments and prints the recorded stream-json turn.
func writeReplayCLI(t *testing.T, bin, fixture string) string {
	dir := t.TempDir()
	abs, err := filepath.Abs(fixture)
	require.ErrorIs(t, err, nil)
	log := filepath.Join(dir, "args.log")
	script := "#!/bin/sh\nprintf '%s\\n' \"$@\" >> '" + log + "'\ncat >/dev/null\ncat '" + abs + "'\n"
	require.ErrorIs(t, os.WriteFile(filepath.Join(dir, bin), []byte(script), 0o700), nil)
	t.Setenv("PATH", dir+string(os.PathListSeparator)+os.Getenv("PATH"))
	return log
}

func TestPrintDriverReplaysRecordedTurns(t *testing.T) {
	tests := []struct {
		name       string
		agent      string
		bin        string
		fixture    string
		prompts    []string
		wantEvents []string
		wantResume string
	}{
		{
			name:    "cursor-agent stream-json, recorded from a Cursor-compatible CLI, resumes its session on the second turn",
			agent:   "cursor-agent",
			bin:     "cursor-agent",
			fixture: "testdata/print/cursor-compat-grok-2.0.25.jsonl",
			prompts: []string{"Read README.md with your file read tool and reply with its first line only.", "again"},
			wantEvents: []string{
				"user_message_chunk Read README.md with your file read tool and reply with its first line only.",
				"agent_message_chunk I'll read README.md and return only its first line.",
				"tool_call call-ac262fcd-d9c1-43c9-af75-17d62e36d12f-0\nfc_e43f0c15-dc38-9039-871f-ee87e6bed561_0 read in_progress read",
				"tool_call_update call-ac262fcd-d9c1-43c9-af75-17d62e36d12f-0\nfc_e43f0c15-dc38-9039-871f-ee87e6bed561_0  completed ",
				"agent_message_chunk # demo",
				"user_message_chunk again",
				"agent_message_chunk I'll read README.md and return only its first line.",
				"tool_call call-ac262fcd-d9c1-43c9-af75-17d62e36d12f-0\nfc_e43f0c15-dc38-9039-871f-ee87e6bed561_0 read in_progress read",
				"tool_call_update call-ac262fcd-d9c1-43c9-af75-17d62e36d12f-0\nfc_e43f0c15-dc38-9039-871f-ee87e6bed561_0  completed ",
				"agent_message_chunk # demo",
			},
			wantResume: "--resume\n67542bdb-6609-47e9-9a82-c3822820c03a\n",
		},
		{
			name:    "antigravity 1.6.0 stream-json resumes its conversation on the second turn",
			agent:   "antigravity",
			bin:     "antigravity",
			fixture: "testdata/print/antigravity-1.6.0.jsonl",
			prompts: []string{"Reply with the word ok only.", "again"},
			wantEvents: []string{
				"user_message_chunk Reply with the word ok only.",
				"agent_message_chunk ok",
				"agent_message_chunk \n",
				"user_message_chunk again",
				"agent_message_chunk ok",
				"agent_message_chunk \n",
			},
			wantResume: "--conversation\nafd7dbc0-7b42-45ce-ba38-c3989d7b8476\n",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			log := writeReplayCLI(t, tt.bin, tt.fixture)
			drv := newPrintTurns(tt.agent, t.TempDir(), os.Environ())
			r := &recordedReport{}

			require.ErrorIs(t, drv.Start(context.Background(), r), nil)
			for _, p := range tt.prompts {
				require.ErrorIs(t, drv.Send(context.Background(), p), nil)
			}
			require.Eventually(t, func() bool {
				r.mu.Lock()
				defer r.mu.Unlock()
				return len(r.events) >= len(tt.wantEvents) && strings.Count(r.output.String(), "\n> ") == len(tt.prompts)
			}, 10*time.Second, 10*time.Millisecond)
			require.Eventually(t, func() bool {
				drv.mu.Lock()
				defer drv.mu.Unlock()
				data, _ := os.ReadFile(log)
				return strings.Contains(string(data), tt.wantResume)
			}, 10*time.Second, 10*time.Millisecond)
			require.ErrorIs(t, drv.Stop(false), nil)
			require.ErrorIs(t, drv.Wait(), nil)

			r.mu.Lock()
			defer r.mu.Unlock()
			require.Equal(t, tt.wantEvents, r.events)
		})
	}
}

func TestPrintDriverStopRacesCleanlyWithTurnStart(t *testing.T) {
	dir := t.TempDir()
	script := "#!/bin/sh\nsleep 30\n"
	require.NoError(t, os.WriteFile(filepath.Join(dir, "devin"), []byte(script), 0o700))
	t.Setenv("PATH", dir+string(os.PathListSeparator)+os.Getenv("PATH"))

	for range 5 {
		drv := newPrintTurns("devin", t.TempDir(), os.Environ())
		r := &recordedReport{}
		require.NoError(t, drv.Start(context.Background(), r))
		require.NoError(t, drv.Send(context.Background(), "hello"))

		// Immediately stop while turn() may be before, inside, or just after cmd.Start().
		time.Sleep(5 * time.Millisecond)
		require.NoError(t, drv.Stop(true))

		done := make(chan error, 1)
		go func() { done <- drv.Wait() }()
		select {
		case err := <-done:
			require.NoError(t, err)
		case <-time.After(5 * time.Second):
			t.Fatal("printDriver.Wait() hung after Stop() raced with turn() start")
		}
	}
}
