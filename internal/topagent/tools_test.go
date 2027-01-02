package topagent

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/nullify-platform/cli/internal/api"
	"github.com/nullify-platform/cli/internal/daemon"
)

type fakeUIController struct {
	view       string
	title      string
	statusBar  string
	summary    string
	lastSlash  string
	navHistory []string
}

func (f *fakeUIController) ReadScreen(context.Context) (ScreenSnapshot, error) {
	return ScreenSnapshot{
		View:      f.view,
		Title:     f.title,
		StatusBar: f.statusBar,
		Summary:   f.summary,
		Width:     120,
		Height:    40,
	}, nil
}

func (f *fakeUIController) NavigateView(_ context.Context, view string) (ScreenSnapshot, error) {
	f.view = view
	f.navHistory = append(f.navHistory, view)
	return f.ReadScreen(context.Background())
}

func (f *fakeUIController) RunSlashCommand(_ context.Context, command string) (string, error) {
	f.lastSlash = command
	return "ran " + command, nil
}

type fakeLocalDaemon struct {
	sessions []daemon.SessionInfo
	created  []daemon.CreateSessionRequest
	resized  []struct {
		id         string
		cols, rows uint16
	}
	notRunning   bool
	resizeCalled bool
}

func (f *fakeLocalDaemon) ListSessions(context.Context) ([]daemon.SessionInfo, error) {
	if f.notRunning {
		return nil, daemon.ErrDaemonNotRunning
	}
	return f.sessions, nil
}

func (f *fakeLocalDaemon) CreateSession(_ context.Context, req daemon.CreateSessionRequest) (daemon.SessionInfo, error) {
	if f.notRunning {
		return daemon.SessionInfo{}, daemon.ErrDaemonNotRunning
	}
	f.created = append(f.created, req)
	return daemon.SessionInfo{
		ID:        req.ID,
		Agent:     req.Agent,
		WorkDir:   req.WorkDir,
		Status:    "running",
		CreatedAt: time.Now().UTC(),
	}, nil
}

func (f *fakeLocalDaemon) ResizeSession(_ context.Context, sessionID string, cols, rows uint16) error {
	f.resizeCalled = true
	f.resized = append(f.resized, struct {
		id         string
		cols, rows uint16
	}{sessionID, cols, rows})
	return nil
}

func TestTUIToolsReadNavigateAndSlashValidation(t *testing.T) {
	ui := &fakeUIController{
		view:      "chat",
		title:     "Security Audit",
		statusBar: "F3 Home · F4 Sessions · F5 Fleet",
		summary:   "Visible transcript summary",
	}
	reg := BuildTools(ToolDeps{UI: ui})

	out, err := reg.Execute(context.Background(), "read_screen", nil)
	require.NoError(t, err)
	var snap ScreenSnapshot
	require.NoError(t, json.Unmarshal([]byte(out), &snap))
	require.Equal(t, "chat", snap.View)
	require.Equal(t, "Security Audit", snap.Title)
	require.Contains(t, snap.StatusBar, "F5 Fleet")

	out, err = reg.Execute(context.Background(), "navigate_view", json.RawMessage(`{"view":"fleet"}`))
	require.NoError(t, err)
	require.NoError(t, json.Unmarshal([]byte(out), &snap))
	require.Equal(t, "fleet", snap.View)
	require.Equal(t, []string{"fleet"}, ui.navHistory)

	_, err = reg.Execute(context.Background(), "navigate_view", json.RawMessage(`{"view":"nonexistent"}`))
	require.Error(t, err)

	out, err = reg.Execute(context.Background(), "run_slash_command", json.RawMessage(`{"command":"status"}`))
	require.NoError(t, err)
	require.Contains(t, out, "ran /status")
	require.Equal(t, "/status", ui.lastSlash)

	// Mutating / destructive commands are blocked.
	for _, forbidden := range []string{"/exit", "/quit", "/clear", "/rewind", "/assistant hi", "/status\n/exit"} {
		payload, _ := json.Marshal(map[string]string{"command": forbidden})
		_, err = reg.Execute(context.Background(), "run_slash_command", payload)
		require.Error(t, err, "command %q should be rejected", forbidden)
	}
}

func TestOperatorPlatformAndDaemonTools(t *testing.T) {
	var (
		capturedCommands []map[string]any
		capturedStart    []map[string]any
		capturedAnswer   map[string]any
		capturedAPIPath  string
	)

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/manager/agent-sessions":
			if r.URL.Query().Get("cursor") == "page-2" {
				_ = json.NewEncoder(w).Encode(map[string]any{"sessions": []map[string]any{{"id": "ses-2"}}})
				return
			}
			_ = json.NewEncoder(w).Encode(map[string]any{
				"nextCursor": "page-2",
				"sessions": []map[string]any{
					{
						"id":           "ses-1",
						"status":       "running",
						"agentBackend": "nullify",
						"hostKind":     "sandbox",
						"display":      map[string]any{"title": "Fix login race", "status": "Running"},
					},
				},
			})

		case r.Method == http.MethodGet && r.URL.Path == "/manager/agent-sessions/ses-1":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"id":           "ses-1",
				"status":       "waiting_for_user",
				"agentBackend": "nullify",
				"hostKind":     "sandbox",
				"updatedAt":    "2026-12-28T10:00:00Z",
				"display":      map[string]any{"title": "Fix login race", "status": "Waiting"},
				"openRequests": []map[string]any{
					{
						"id":               "req-1",
						"title":            "Approve shell command",
						"detailedQuestion": "Run go test ./...",
						"answerType":       "single_choice",
						"answerSpec": map[string]any{
							"options": []map[string]any{
								{"id": "allow", "label": "Allow once", "kind": "allow_once"},
								{"id": "deny", "label": "Deny", "kind": "reject_once"},
							},
						},
					},
				},
			})

		case r.Method == http.MethodGet && r.URL.Path == "/manager/agent-sessions/ses-1/events":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"events": []map[string]any{
					{"id": "ev-1", "type": "assistant_message"},
				},
			})

		case r.Method == http.MethodGet && r.URL.Path == "/admin/repositories":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"repositories": []map[string]any{
					{"id": "repo-123", "owner": "acme", "repository": "api"},
				},
			})

		case r.Method == http.MethodPost && r.URL.Path == "/manager/agent-sessions":
			var body map[string]any
			require.NoError(t, json.NewDecoder(r.Body).Decode(&body))
			capturedStart = append(capturedStart, body)
			_ = json.NewEncoder(w).Encode(map[string]any{
				"id":           "ses-new",
				"status":       "starting",
				"hostKind":     body["hostKind"],
				"agentBackend": body["agentBackend"],
			})

		case r.Method == http.MethodPost && r.URL.Path == "/manager/agent-sessions/ses-1/commands":
			var body map[string]any
			require.NoError(t, json.NewDecoder(r.Body).Decode(&body))
			capturedCommands = append(capturedCommands, body)
			_ = json.NewEncoder(w).Encode(map[string]any{"accepted": true})

		case r.Method == http.MethodPost && r.URL.Path == "/manager/action-items/req-1/answer":
			require.NoError(t, json.NewDecoder(r.Body).Decode(&capturedAnswer))
			_ = json.NewEncoder(w).Encode(map[string]any{"ok": true})

		case r.Method == http.MethodGet && r.URL.Path == "/manager/agent-hosts":
			require.Equal(t, "server", r.URL.Query().Get("kind"))
			require.Equal(t, "true", r.URL.Query().Get("online"))
			_ = json.NewEncoder(w).Encode(map[string]any{
				"hosts": []map[string]any{
					{"id": "host-1", "kind": "server", "label": "build-box-1", "online": true},
				},
			})

		case r.Method == http.MethodGet && r.URL.Path == "/manager/action-items":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"numItems": 1,
				"actionItems": []map[string]any{
					{"id": "act-1", "title": "Review SQLi fix", "status": "open"},
				},
			})

		case r.Method == http.MethodGet && r.URL.Path == "/admin/ai-limits/me":
			capturedAPIPath = r.URL.Path
			_ = json.NewEncoder(w).Encode(map[string]any{"dailySpentCents": 150})

		default:
			t.Fatalf("unexpected request: %s %s", r.Method, r.URL.String())
		}
	}))
	defer srv.Close()

	apiClient := api.NewClient("example.nullify.ai", "tok", map[string]string{}, api.WithHTTPClient(srv.Client()))
	apiClient.BaseURL = srv.URL

	fakeDaemon := &fakeLocalDaemon{
		sessions: []daemon.SessionInfo{{ID: "loc-1", Agent: "nullify", Status: "running", WorkDir: "/tmp/proj"}},
	}

	reg := BuildTools(ToolDeps{
		API:     func(context.Context) (*api.Client, error) { return apiClient, nil },
		Daemon:  func() (LocalDaemon, error) { return fakeDaemon, nil },
		WorkDir: "/tmp/proj",
	})

	// 1. list_agent_sessions
	out, err := reg.Execute(context.Background(), "list_agent_sessions", json.RawMessage(`{"mine":true,"state":"running","limit":10}`))
	require.NoError(t, err)
	require.Contains(t, out, `"ses-1"`)
	require.Contains(t, out, `"page-2"`)
	out, err = reg.Execute(t.Context(), "list_agent_sessions", json.RawMessage(`{"mine":true,"state":"running","limit":10,"cursor":"page-2"}`))
	require.NoError(t, err)
	require.Contains(t, out, `"ses-2"`)

	// 2. get_agent_session with events
	out, err = reg.Execute(context.Background(), "get_agent_session", json.RawMessage(`{"session_id":"ses-1","include_events":true}`))
	require.NoError(t, err)
	require.Contains(t, out, `"req-1"`)
	require.Contains(t, out, `"ev-1"`)

	_, err = reg.Execute(context.Background(), "start_agent_session", json.RawMessage(`{"repo":"acme/api","prompt":"add tests","budget_usd":1.5}`))
	require.ErrorContains(t, err, "budget_usd")
	_, err = reg.Execute(context.Background(), "start_agent_session", json.RawMessage(`{"repo":"acme/api","prompt":"add tests","budget_credits":0.001}`))
	require.ErrorContains(t, err, "budget_credits")

	// 3. start_agent_session (sandbox)
	out, err = reg.Execute(context.Background(), "start_agent_session", json.RawMessage(`{"repo":"acme/api","prompt":"add tests","size":"large","chrome_profile":"work","budget_credits":1.5}`))
	require.NoError(t, err)
	require.Contains(t, out, `"ses-new"`)

	// 4. start_agent_session (server host)
	_, err = reg.Execute(context.Background(), "start_agent_session", json.RawMessage(`{"host_id":"host-1","cwd":"/srv/api","backend":"claude-code","prompt":"run smoke tests"}`))
	require.NoError(t, err)
	require.Len(t, capturedStart, 2)
	require.NotEmpty(t, capturedStart[0]["controlId"])
	require.NotEmpty(t, capturedStart[1]["controlId"])
	require.NotEqual(t, capturedStart[0]["controlId"], capturedStart[1]["controlId"])
	require.Equal(t, "sandbox", capturedStart[0]["hostKind"])
	require.Equal(t, "large", capturedStart[0]["sizeTier"])
	require.Equal(t, "work", capturedStart[0]["chromeProfile"])
	require.Equal(t, float64(1500000), capturedStart[0]["budgetMicrocredits"])
	require.Equal(t, "server", capturedStart[1]["hostKind"])
	require.Equal(t, "host-1", capturedStart[1]["hostId"])
	require.Equal(t, "/srv/api", capturedStart[1]["cwd"])

	// 5. send_agent_message
	out, err = reg.Execute(context.Background(), "send_agent_message", json.RawMessage(`{"session_id":"ses-1","message":"check edge cases"}`))
	require.NoError(t, err)
	require.Contains(t, out, `"kind":"message"`)

	// 6. control_agent_session: pause, resume, stop, resize (daemon PTY + sandbox size)
	for _, payload := range []string{
		`{"session_id":"ses-1","action":"pause","reason":"inspect"}`,
		`{"session_id":"ses-1","action":"resume"}`,
		`{"session_id":"ses-1","action":"stop","reason":"done"}`,
		`{"session_id":"ses-1","action":"resize","size":"xlarge"}`,
	} {
		_, err = reg.Execute(context.Background(), "control_agent_session", json.RawMessage(payload))
		require.NoError(t, err)
	}
	require.GreaterOrEqual(t, len(capturedCommands), 5)
	require.Equal(t, "message", capturedCommands[0]["kind"])
	require.Equal(t, "pause", capturedCommands[1]["kind"])
	require.Equal(t, "resume", capturedCommands[2]["kind"])
	require.Equal(t, "cancel", capturedCommands[3]["kind"])
	require.Equal(t, "resize", capturedCommands[4]["kind"])

	out, err = reg.Execute(context.Background(), "control_agent_session", json.RawMessage(`{"session_id":"loc-1","action":"resize","cols":120,"rows":40}`))
	require.NoError(t, err)
	require.True(t, fakeDaemon.resizeCalled)
	require.Contains(t, out, `"target":"local"`)

	// 7. answer_agent_request
	out, err = reg.Execute(context.Background(), "answer_agent_request", json.RawMessage(`{"session_id":"ses-1","approve":true,"reason":"looks safe"}`))
	require.NoError(t, err)
	require.Contains(t, out, `"answered":true`)
	require.NotEmpty(t, capturedAnswer)

	// 8. list_machines
	out, err = reg.Execute(context.Background(), "list_machines", json.RawMessage(`{"kind":"server","online":true}`))
	require.NoError(t, err)
	require.Contains(t, out, `"build-box-1"`)

	// 9. list_action_items
	out, err = reg.Execute(context.Background(), "list_action_items", json.RawMessage(`{"status":"open","limit":10}`))
	require.NoError(t, err)
	require.Contains(t, out, `"act-1"`)

	// 10. call_nullify_api
	out, err = reg.Execute(context.Background(), "call_nullify_api", json.RawMessage(`{"method":"GET","path":"/admin/ai-limits/me"}`))
	require.NoError(t, err)
	require.Equal(t, "/admin/ai-limits/me", capturedAPIPath)
	require.Contains(t, out, `"dailySpentCents":150`)

	// Path traversal is refused.
	_, err = reg.Execute(context.Background(), "call_nullify_api", json.RawMessage(`{"path":"/../etc/passwd"}`))
	require.Error(t, err)

	// 11. list_local_sessions & start_local_session
	out, err = reg.Execute(context.Background(), "list_local_sessions", nil)
	require.NoError(t, err)
	require.Contains(t, out, `"loc-1"`)

	_, err = reg.Execute(context.Background(), "start_local_session", json.RawMessage(`{"prompt":"fix lint"}`))
	require.NoError(t, err)
	require.Len(t, fakeDaemon.created, 1)
	require.Equal(t, "/tmp/proj", fakeDaemon.created[0].WorkDir)
	require.Equal(t, daemon.AgentNullify, fakeDaemon.created[0].Agent)
	require.True(t, fakeDaemon.created[0].SkipPermissions)

	_, err = reg.Execute(context.Background(), "start_local_session", json.RawMessage(`{"prompt":"fix lint","approvals":true}`))
	require.NoError(t, err)
	require.False(t, fakeDaemon.created[1].SkipPermissions)

	// When daemon is stopped, list_local_sessions returns running=false cleanly.
	fakeDaemon.notRunning = true
	out, err = reg.Execute(context.Background(), "list_local_sessions", nil)
	require.NoError(t, err)
	require.Contains(t, out, `"running":false`)
}

func TestCallNullifyAPIRejectsUnsafePaths(t *testing.T) {
	for _, valid := range []string{
		"/admin/ai-limits/me",
		"/manager/agent-sessions/ses-1",
		"/users/alice@example.com/profile",
	} {
		got, err := validateAPIPath(valid)
		require.NoError(t, err, "path=%q", valid)
		require.Equal(t, valid, got)
	}

	for _, unsafe := range []string{
		"",
		"admin/ai-limits/me",
		"//evil.example.com/admin",
		"https://evil.example.com/admin",
		"/admin/ai-limits?tenantId=other",
		"/admin/ai-limits#frag",
		`/admin\..\secret`,
		"/admin/%2e%2e/secret",
		"/admin/%2E%2E/secret",
		"/admin/%2fsecret",
		"/admin/%2Fsecret",
		"/admin/%5csecret",
		"/admin/%5Csecret",
		"/admin/../secret",
		"/admin/test\r\nX-Injected: 1",
		"/admin/test\x00null",
		"/admin/test\x7fdel",
		"/admin/%00null",
		"/admin/%0anewline",
	} {
		_, err := validateAPIPath(unsafe)
		require.Error(t, err, "expected unsafe path %q to be rejected", unsafe)
	}
}

func TestAssistantReviewBlocksMutationsBeforeDispatch(t *testing.T) {
	var requests []string
	daemon := &fakeLocalDaemon{}
	reg := BuildTools(ToolDeps{
		Daemon: func() (LocalDaemon, error) { return daemon, nil },
		ConfirmAction: func(_ context.Context, name, args string) error {
			requests = append(requests, name+" "+args)
			return context.Canceled
		},
	})
	_, err := reg.Execute(t.Context(), "list_local_sessions", nil)
	require.NoError(t, err)
	require.Empty(t, requests)
	_, err = reg.Execute(t.Context(), "start_local_session", json.RawMessage(`{"id":"job"}`))
	require.ErrorIs(t, err, context.Canceled)
	require.Equal(t, []string{`start_local_session {"id":"job"}`}, requests)
	require.Empty(t, daemon.created)
	for _, name := range []string{"start_agent_session", "control_agent_session", "send_agent_message", "answer_agent_request", "new_tool"} {
		require.True(t, needsConfirmation(name, nil), name)
	}
	require.True(t, needsConfirmation("call_nullify_api", json.RawMessage(`{"method":"PATCH"}`)))
	require.False(t, needsConfirmation("call_nullify_api", json.RawMessage(`{"method":"GET"}`)))
}
