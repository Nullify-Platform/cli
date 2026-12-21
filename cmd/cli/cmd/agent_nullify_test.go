package cmd

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/nullify-platform/cli/internal/agentwire"
	"github.com/nullify-platform/cli/internal/chat"
	"github.com/nullify-platform/cli/internal/daemon"
)

func TestGuestNullifyAgentCallsTheModelRelayWithoutACredential(t *testing.T) {
	tests := []struct {
		name      string
		model     string
		wantPath  string
		wantReply string
	}{
		{name: "claude through the anthropic relay", model: "claude-example", wantPath: "/anthropic/v1/messages", wantReply: "The route is added."},
		{name: "a fireworks model through the fireworks relay", model: "accounts/fireworks/models/example-model", wantPath: "/fireworks/v1/messages", wantReply: "The route is added."},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Setenv("HOME", t.TempDir())
			var mu sync.Mutex
			var gotPath, gotAuth, gotKey string
			var gotTools []string
			relay := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				var body struct {
					Tools []struct {
						Name string `json:"name"`
					} `json:"tools"`
				}
				_ = json.NewDecoder(r.Body).Decode(&body)
				mu.Lock()
				gotPath, gotAuth, gotKey = r.URL.Path, r.Header.Get("Authorization"), r.Header.Get("X-Api-Key")
				for _, tool := range body.Tools {
					gotTools = append(gotTools, tool.Name)
				}
				mu.Unlock()
				w.Header().Set("Content-Type", "text/event-stream")
				_, _ = w.Write([]byte("event: message_start\ndata: {\"type\":\"message_start\",\"message\":{\"id\":\"msg_1\",\"usage\":{\"input_tokens\":12}}}\n\n" +
					"event: content_block_start\ndata: {\"type\":\"content_block_start\",\"index\":0,\"content_block\":{\"type\":\"text\",\"text\":\"\"}}\n\n" +
					"event: content_block_delta\ndata: {\"type\":\"content_block_delta\",\"index\":0,\"delta\":{\"type\":\"text_delta\",\"text\":\"The route is added.\"}}\n\n" +
					"event: content_block_stop\ndata: {\"type\":\"content_block_stop\",\"index\":0}\n\n" +
					"event: message_delta\ndata: {\"type\":\"message_delta\",\"delta\":{\"stop_reason\":\"end_turn\"},\"usage\":{\"output_tokens\":5}}\n\n" +
					"event: message_stop\ndata: {\"type\":\"message_stop\"}\n\n"))
			}))
			t.Cleanup(relay.Close)

			workspace := t.TempDir()
			g := daemon.Guest{
				Start:     daemon.GuestStart{SessionID: "01JGXK6T7Z0000000000000S01", Mode: agentwire.ModeCoding, Backend: daemon.AgentNullify},
				Workspace: workspace,
				ModelURLs: map[string]string{daemon.ProviderAnthropic: relay.URL + "/anthropic", daemon.ProviderFireworks: relay.URL + "/fireworks"},
			}
			agent, off, err := guestNullifyAgent(g)(t.Context(), workspace, tc.model, nil)
			require.NoError(t, err)
			require.Empty(t, off)
			t.Cleanup(agent.Close)

			require.NoError(t, agent.SendMessage(t.Context(), chat.Message{RequestID: "req-1", Text: "Add a health check route."}))
			var final chat.ResponseFrame
			deadline := time.After(10 * time.Second)
			for final.Status == "" || final.Status == chat.StatusInProgress {
				select {
				case ev := <-agent.Events():
					frame, _ := ev.(chat.FrameEvent)
					final, _ = frame.Frame.(chat.ResponseFrame)
				case <-deadline:
					t.Fatal("the Nullify agent did not reply")
				}
			}

			require.Equal(t, tc.wantReply, final.Message)
			mu.Lock()
			defer mu.Unlock()
			require.Equal(t, tc.wantPath, gotPath)
			require.Empty(t, gotAuth)
			require.Empty(t, gotKey)
			require.Contains(t, gotTools, "read")
		})
	}
}

func TestGuestNullifyAgentRunsItsToolsInTheWorkspace(t *testing.T) {
	readHello := "event: message_start\ndata: {\"type\":\"message_start\",\"message\":{\"id\":\"msg_1\",\"usage\":{\"input_tokens\":10}}}\n\n" +
		"event: content_block_start\ndata: {\"type\":\"content_block_start\",\"index\":0,\"content_block\":{\"type\":\"tool_use\",\"id\":\"toolu_1\",\"name\":\"read\"}}\n\n" +
		"event: content_block_delta\ndata: {\"type\":\"content_block_delta\",\"index\":0,\"delta\":{\"type\":\"input_json_delta\",\"partial_json\":\"{\\\"file_path\\\":\\\"hello.txt\\\"}\"}}\n\n" +
		"event: content_block_stop\ndata: {\"type\":\"content_block_stop\",\"index\":0}\n\n" +
		"event: message_delta\ndata: {\"type\":\"message_delta\",\"delta\":{\"stop_reason\":\"tool_use\"},\"usage\":{\"output_tokens\":5}}\n\n" +
		"event: message_stop\ndata: {\"type\":\"message_stop\"}\n\n"
	done := "event: message_start\ndata: {\"type\":\"message_start\",\"message\":{\"id\":\"msg_2\",\"usage\":{\"input_tokens\":10}}}\n\n" +
		"event: content_block_start\ndata: {\"type\":\"content_block_start\",\"index\":0,\"content_block\":{\"type\":\"text\",\"text\":\"\"}}\n\n" +
		"event: content_block_delta\ndata: {\"type\":\"content_block_delta\",\"index\":0,\"delta\":{\"type\":\"text_delta\",\"text\":\"Read it.\"}}\n\n" +
		"event: content_block_stop\ndata: {\"type\":\"content_block_stop\",\"index\":0}\n\n" +
		"event: message_delta\ndata: {\"type\":\"message_delta\",\"delta\":{\"stop_reason\":\"end_turn\"},\"usage\":{\"output_tokens\":5}}\n\n" +
		"event: message_stop\ndata: {\"type\":\"message_stop\"}\n\n"
	tests := []struct {
		name       string
		file       string
		wantResult string
	}{
		{name: "a file in the workspace", file: "health check route\n", wantResult: "health check route"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Setenv("HOME", t.TempDir())
			workspace := t.TempDir()
			require.NoError(t, os.WriteFile(filepath.Join(workspace, "hello.txt"), []byte(tc.file), 0o644))
			var mu sync.Mutex
			bodies := []string{}
			replies := []string{readHello, done}
			relay := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				body, _ := io.ReadAll(r.Body)
				mu.Lock()
				bodies = append(bodies, string(body))
				reply := replies[min(len(bodies), len(replies))-1]
				mu.Unlock()
				w.Header().Set("Content-Type", "text/event-stream")
				_, _ = io.WriteString(w, reply)
			}))
			t.Cleanup(relay.Close)
			g := daemon.Guest{
				Start:     daemon.GuestStart{SessionID: "01JGXK6T7Z0000000000000S02", Mode: agentwire.ModeCoding, Backend: daemon.AgentNullify},
				Workspace: workspace,
				ModelURLs: map[string]string{daemon.ProviderAnthropic: relay.URL + "/anthropic"},
			}
			agent, _, err := guestNullifyAgent(g)(t.Context(), workspace, "claude-example", nil)
			require.NoError(t, err)
			t.Cleanup(agent.Close)

			require.NoError(t, agent.SendMessage(t.Context(), chat.Message{RequestID: "req-1", Text: "Read hello.txt."}))
			require.Eventually(t, func() bool {
				mu.Lock()
				defer mu.Unlock()
				return len(bodies) >= 2
			}, 10*time.Second, 10*time.Millisecond)

			mu.Lock()
			defer mu.Unlock()
			require.Contains(t, bodies[1], tc.wantResult)
		})
	}
}
