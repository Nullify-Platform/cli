package cmd

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/nullify-platform/cli/internal/agentwire"
	"github.com/nullify-platform/cli/internal/api"
	"github.com/nullify-platform/cli/internal/auth"
	"github.com/nullify-platform/cli/internal/chat"
	"github.com/nullify-platform/cli/internal/daemon"
	"github.com/nullify-platform/cli/internal/gateway"
	"github.com/nullify-platform/cli/internal/permissions"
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
			setup, err := guestNullifyAgent(g)(t.Context(), daemon.NullifyStart{WorkDir: workspace, Model: tc.model})
			require.NoError(t, err)
			require.Empty(t, setup.LocalToolsOff)
			agent := setup.Agent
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

// toolTurn is a model reply that reads path with the read tool.
func toolTurn(path string) string {
	return localToolTurn("read", map[string]string{"file_path": path})
}

func localToolTurn(tool string, params map[string]string) string {
	input, _ := json.Marshal(params)
	partial, _ := json.Marshal(string(input))
	return "event: message_start\ndata: {\"type\":\"message_start\",\"message\":{\"id\":\"msg_1\",\"usage\":{\"input_tokens\":10}}}\n\n" +
		"event: content_block_start\ndata: {\"type\":\"content_block_start\",\"index\":0,\"content_block\":{\"type\":\"tool_use\",\"id\":\"toolu_1\",\"name\":\"" + tool + "\"}}\n\n" +
		"event: content_block_delta\ndata: {\"type\":\"content_block_delta\",\"index\":0,\"delta\":{\"type\":\"input_json_delta\",\"partial_json\":" + string(partial) + "}}\n\n" +
		"event: content_block_stop\ndata: {\"type\":\"content_block_stop\",\"index\":0}\n\n" +
		"event: message_delta\ndata: {\"type\":\"message_delta\",\"delta\":{\"stop_reason\":\"tool_use\"},\"usage\":{\"output_tokens\":5}}\n\n" +
		"event: message_stop\ndata: {\"type\":\"message_stop\"}\n\n"
}

const textTurn = "event: message_start\ndata: {\"type\":\"message_start\",\"message\":{\"id\":\"msg_2\",\"usage\":{\"input_tokens\":10}}}\n\n" +
	"event: content_block_start\ndata: {\"type\":\"content_block_start\",\"index\":0,\"content_block\":{\"type\":\"text\",\"text\":\"\"}}\n\n" +
	"event: content_block_delta\ndata: {\"type\":\"content_block_delta\",\"index\":0,\"delta\":{\"type\":\"text_delta\",\"text\":\"Read it.\"}}\n\n" +
	"event: content_block_stop\ndata: {\"type\":\"content_block_stop\",\"index\":0}\n\n" +
	"event: message_delta\ndata: {\"type\":\"message_delta\",\"delta\":{\"stop_reason\":\"end_turn\"},\"usage\":{\"output_tokens\":5}}\n\n" +
	"event: message_stop\ndata: {\"type\":\"message_stop\"}\n\n"

// modelRelay is a model endpoint that answers with replies in turn, and
// keeps the request bodies.
type modelRelay struct {
	mu      sync.Mutex
	bodies  []string
	replies []string
}

func (m *modelRelay) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	body, _ := io.ReadAll(r.Body)
	m.mu.Lock()
	m.bodies = append(m.bodies, string(body))
	reply := m.replies[min(len(m.bodies), len(m.replies))-1]
	m.mu.Unlock()
	w.Header().Set("Content-Type", "text/event-stream")
	_, _ = io.WriteString(w, reply)
}

// turn sends text to agent, denies each approval that it asks for, and
// returns the subjects of the approvals and the second model request.
func (m *modelRelay) turn(t *testing.T, agent daemon.NullifyAgent, text string) ([]string, string) {
	t.Helper()
	require.NoError(t, agent.SendMessage(t.Context(), chat.Message{RequestID: "req-1", Text: text}))
	var asks []string
	deadline := time.After(10 * time.Second)
	for {
		m.mu.Lock()
		got := len(m.bodies)
		m.mu.Unlock()
		if got >= 2 {
			m.mu.Lock()
			defer m.mu.Unlock()
			return asks, m.bodies[1]
		}
		select {
		case ev := <-agent.Events():
			frame, _ := ev.(chat.FrameEvent)
			if pending, ok := frame.Frame.(chat.PendingActionFrame); ok {
				asks = append(asks, pending.Description)
				require.NoError(t, agent.Deny(t.Context(), pending.ActionID))
			}
		case <-time.After(10 * time.Millisecond):
		case <-deadline:
			t.Fatal("the Nullify agent did not call the model again")
		}
	}
}

func TestGuestNullifyAgentRunsItsToolsInTheWorkspace(t *testing.T) {
	tests := []struct {
		name       string
		gitDirs    []string
		workDir    string
		wantOff    string
		wantResult string
	}{
		{name: "a session in the workspace", gitDirs: []string{".git"}, workDir: ".", wantResult: "health check route"},
		{name: "a session in a subfolder of the workspace", gitDirs: []string{".git"}, workDir: "web", wantResult: "health check route"},
		{name: "a session in a nested repository that the guest does not trust", gitDirs: []string{".git", "web/.git"}, workDir: "web",
			wantOff: "the session folder is not in the trusted workspace", wantResult: `unknown tool \"read\"`},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Setenv("HOME", t.TempDir())
			workspace, err := filepath.EvalSymlinks(t.TempDir())
			require.NoError(t, err)
			for _, dir := range append(tc.gitDirs, "web") {
				require.NoError(t, os.MkdirAll(filepath.Join(workspace, dir), 0o755))
			}
			workDir := filepath.Join(workspace, tc.workDir)
			require.NoError(t, os.WriteFile(filepath.Join(workDir, "hello.txt"), []byte("health check route\n"), 0o644))
			relay := &modelRelay{replies: []string{toolTurn("hello.txt"), textTurn}}
			server := httptest.NewServer(relay)
			t.Cleanup(server.Close)
			g := daemon.Guest{
				Start:     daemon.GuestStart{SessionID: "01JGXK6T7Z0000000000000S02", Mode: agentwire.ModeCoding, Backend: daemon.AgentNullify},
				Workspace: workspace,
				ModelURLs: map[string]string{daemon.ProviderAnthropic: server.URL + "/anthropic"},
			}

			setup, err := guestNullifyAgent(g)(t.Context(), daemon.NullifyStart{WorkDir: workDir, Model: "claude-example", Scope: workspace})
			require.NoError(t, err)
			t.Cleanup(setup.Agent.Close)
			_, second := relay.turn(t, setup.Agent, "Read hello.txt.")

			require.Equal(t, tc.wantOff, setup.LocalToolsOff)
			require.Contains(t, second, tc.wantResult)
		})
	}
}

var (
	errHostedChat     = errors.New("the hosted chat opened")
	errRefreshNetwork = errors.New("dial tcp: connection refused")
)

// gatewayStub is the token mint of an AI gateway with a fixed answer, in
// front of a model relay.
func gatewayStub(t *testing.T, mintStatus int, relay *modelRelay) *httptest.Server {
	t.Helper()
	var server *httptest.Server
	server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/auth/ai-gateway/token" {
			relay.ServeHTTP(w, r)
			return
		}
		w.WriteHeader(mintStatus)
		_ = json.NewEncoder(w).Encode(map[string]any{"token": "gateway-token", "gatewayUrl": server.URL, "allowedModels": []string{"claude-example"},
			"expiresAt": time.Now().Add(time.Hour)})
	}))
	t.Cleanup(server.Close)
	return server
}

func gatewayNullifyFor(t *testing.T, server *httptest.Server, loginErr error) gatewayNullify {
	t.Helper()
	tokens, err := gateway.NewTokenManager(gateway.TokenManagerConfig{BaseURL: server.URL,
		AuthToken: func(context.Context) (string, error) { return "login-token", loginErr }})
	require.NoError(t, err)
	host := strings.TrimPrefix(server.URL, "http://")
	return gatewayNullify{
		setup:  chatSetup{auth: &commandAuthContext{AuthHost: host, DataHost: host}, rest: &chat.REST{BaseURL: server.URL}},
		api:    api.NewClient(host, "login-token", nil),
		tokens: tokens,
		hosted: func(context.Context) (daemon.NullifyAgent, error) { return nil, errHostedChat },
	}
}

func TestGatewayNullifyAgentChoosesItsSetupFromTheGatewayAnswer(t *testing.T) {
	tests := []struct {
		name        string
		mintStatus  int
		loginErr    error
		wantErr     error
		wantOff     string
		wantNotices []string
	}{
		{name: "the gateway gives a token", mintStatus: http.StatusOK},
		{name: "the gateway refuses the session", mintStatus: http.StatusForbidden, wantErr: errHostedChat,
			wantOff: "the AI gateway refused this session (ai gateway access forbidden (HTTP 403)), so it is a hosted Nullify chat"},
		{name: "the installation has no gateway", mintStatus: http.StatusNotImplemented, wantErr: errHostedChat,
			wantOff: "the AI gateway refused this session (ai gateway is not available (HTTP 501)), so it is a hosted Nullify chat"},
		{name: "the login is expired", mintStatus: http.StatusUnauthorized, wantErr: daemon.ErrLoginExpired},
		{name: "the login has expired", mintStatus: http.StatusOK, loginErr: fmt.Errorf("stored credentials: %w - run 'nullify auth login'", auth.ErrLoginExpired),
			wantErr: daemon.ErrLoginExpired},
		{name: "the network fails while the login refreshes", mintStatus: http.StatusOK, loginErr: errRefreshNetwork,
			wantNotices: []string{"Nullify cannot use the AI gateway yet: resolve nullify auth token: dial tcp: connection refused. Each message tries again."}},
		{name: "the gateway fails", mintStatus: http.StatusBadGateway,
			wantNotices: []string{"Nullify cannot use the AI gateway yet: ai gateway returned HTTP 502. Each message tries again."}},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			home := t.TempDir()
			t.Setenv("HOME", home)
			t.Setenv("NULLIFY_TOKEN", "")
			workDir := t.TempDir()
			require.NoError(t, permissions.Trust(home, workDir))
			server := gatewayStub(t, tc.mintStatus, &modelRelay{replies: []string{textTurn}})

			setup, err := openGatewayNullifyAgent(t.Context(), gatewayNullifyFor(t, server, tc.loginErr), daemon.NullifyStart{WorkDir: workDir})

			require.ErrorIs(t, err, tc.wantErr)
			require.Equal(t, tc.wantOff, setup.LocalToolsOff)
			require.Subset(t, setup.Notices, tc.wantNotices)
		})
	}
}

func TestGatewayNullifyAgentToolsOnALaptopAndAServer(t *testing.T) {
	tests := []struct {
		name       string
		trust      string
		scope      string
		wantOff    string
		wantAsks   []string
		wantResult string
	}{
		{name: "a laptop session reads in its repository", trust: "repo", wantResult: "service b notes"},
		{name: "a server session asks before it reads out of its allowed root", trust: "repo", scope: "repo/svc-a",
			wantAsks: []string{"repo/svc-b/notes.txt"}, wantResult: "the user declined this action."},
		{name: "a session in a folder that is not trusted has no local tools", trust: "other",
			wantOff: "this folder is not trusted; run 'nullify' here once to trust it", wantResult: `unknown tool \"read\"`},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			home := t.TempDir()
			t.Setenv("HOME", home)
			t.Setenv("NULLIFY_TOKEN", "")
			base, err := filepath.EvalSymlinks(t.TempDir())
			require.NoError(t, err)
			for _, dir := range []string{"repo/.git", "repo/svc-a", "repo/svc-b", "other"} {
				require.NoError(t, os.MkdirAll(filepath.Join(base, dir), 0o755))
			}
			require.NoError(t, os.WriteFile(filepath.Join(base, "repo/svc-b/notes.txt"), []byte("service b notes\n"), 0o644))
			require.NoError(t, permissions.Trust(home, filepath.Join(base, tc.trust)))
			relay := &modelRelay{replies: []string{toolTurn("../svc-b/notes.txt"), textTurn}}
			server := gatewayStub(t, http.StatusOK, relay)
			start := daemon.NullifyStart{WorkDir: filepath.Join(base, "repo/svc-a"), Scope: filepath.Join(base, tc.scope)}

			setup, err := openGatewayNullifyAgent(t.Context(), gatewayNullifyFor(t, server, nil), start)
			require.NoError(t, err)
			t.Cleanup(setup.Agent.Close)
			asks, second := relay.turn(t, setup.Agent, "Read the notes of service b.")

			require.Equal(t, tc.wantOff, setup.LocalToolsOff)
			var wantAsks []string
			for _, p := range tc.wantAsks {
				wantAsks = append(wantAsks, filepath.Join(base, p))
			}
			require.Equal(t, wantAsks, asks)
			require.Contains(t, strings.ToLower(second), tc.wantResult)
		})
	}
}

func TestNullifyAgentSessionCommandPolicy(t *testing.T) {
	for _, tc := range []struct {
		name        string
		guest, skip bool
	}{
		{"machine default", false, false},
		{"machine skip", false, true},
		{"sandbox default", true, false},
		{"sandbox skip", true, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			home := t.TempDir()
			t.Setenv("HOME", home)
			t.Setenv("NULLIFY_TOKEN", "")
			root, err := filepath.EvalSymlinks(t.TempDir())
			require.NoError(t, err)
			require.NoError(t, os.Mkdir(filepath.Join(root, ".git"), 0o700))
			require.NoError(t, permissions.Trust(home, root))
			relay := &modelRelay{replies: []string{localToolTurn("shell", map[string]string{"command": "printf verified > result.txt"}), textTurn}}
			start := daemon.NullifyStart{WorkDir: root, Scope: root, SkipPermissions: tc.skip}
			var setup daemon.NullifySetup
			if tc.guest {
				server := httptest.NewServer(relay)
				t.Cleanup(server.Close)
				g := daemon.Guest{Workspace: root, Start: daemon.GuestStart{Mode: agentwire.ModeCoding, Backend: daemon.AgentNullify}, ModelURLs: map[string]string{daemon.ProviderAnthropic: server.URL + "/anthropic"}}
				start.Model = "claude-example"
				setup, err = guestNullifyAgent(g)(t.Context(), start)
			} else {
				server := gatewayStub(t, http.StatusOK, relay)
				setup, err = openGatewayNullifyAgent(t.Context(), gatewayNullifyFor(t, server, nil), start)
			}
			require.NoError(t, err)
			t.Cleanup(setup.Agent.Close)
			require.Empty(t, setup.LocalToolsOff)
			asks, second := relay.turn(t, setup.Agent, "Write result.txt.")
			path := filepath.Join(root, "result.txt")
			if tc.skip {
				require.Empty(t, asks)
				got, err := os.ReadFile(path)
				require.NoError(t, err, second)
				require.Equal(t, "verified", string(got))
			} else {
				require.Len(t, asks, 1, second)
				require.NoFileExists(t, path)
			}
		})
	}
}
