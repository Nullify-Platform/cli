package daemon

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/nullify-platform/cli/internal/agentlink"
	"github.com/nullify-platform/cli/internal/agentwire"
)

func TestDesktopIPCRequiresBearerToken(t *testing.T) {
	srv, err := NewDesktopIPCServer(DesktopIPCPathsInDir(t.TempDir()), DesktopIPCOptions{})
	if err != nil {
		t.Fatalf("NewDesktopIPCServer: %v", err)
	}
	srv.loadAuth = func() (AuthStatusResponse, MCPStatusResponse) {
		return AuthStatusResponse{Host: "api.nullify.ai", Authenticated: true}, MCPStatusResponse{Host: "api.nullify.ai"}
	}

	h := srv.routes()

	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/v1/health", nil))
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("unauthenticated request: got %d, want 401", rec.Code)
	}

	rec = httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, "/v1/health", nil)
	req.Header.Set("Authorization", "Bearer wrong-token")
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("wrong token request: got %d, want 401", rec.Code)
	}

	rec = httptest.NewRecorder()
	req = httptest.NewRequest(http.MethodGet, "/v1/health", nil)
	req.Header.Set("Authorization", "Bearer "+srv.Token())
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("valid token request: got %d, want 200", rec.Code)
	}
	var health HealthResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &health); err != nil {
		t.Fatalf("decode health: %v", err)
	}
	if health.Status != "ok" || !health.Authenticated || health.Host != "api.nullify.ai" {
		t.Fatalf("unexpected health payload: %+v", health)
	}
}

func TestDesktopIPCRoundTripSessionsAndShutdown(t *testing.T) {
	paths := DesktopIPCPathsInDir(t.TempDir())
	srv, err := NewDesktopIPCServer(paths, DesktopIPCOptions{
		ListSessions: func() []string {
			return []string{"sess-alpha", "sess-beta"}
		},
	})
	if err != nil {
		t.Fatalf("NewDesktopIPCServer: %v", err)
	}
	srv.loadAuth = func() (AuthStatusResponse, MCPStatusResponse) {
		return AuthStatusResponse{Host: "api.nullify.ai", Authenticated: true}, MCPStatusResponse{Host: "api.nullify.ai", Backend: "hosted"}
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	done := make(chan error, 1)
	go func() {
		done <- srv.Run(ctx)
	}()

	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		if _, err := os.Stat(paths.TokenPath); err == nil {
			if body, err := DoDesktopRequest(ctx, paths, http.MethodGet, "/v1/health"); err == nil {
				var health HealthResponse
				if err := json.Unmarshal(body, &health); err != nil {
					t.Fatalf("unmarshal health: %v", err)
				}
				if health.Status != "ok" {
					t.Fatalf("unexpected health status: %+v", health)
				}
				break
			}
		}
		time.Sleep(25 * time.Millisecond)
	}

	sessBody, err := DoDesktopRequest(ctx, paths, http.MethodGet, "/v1/sessions")
	if err != nil {
		t.Fatalf("GET /v1/sessions: %v", err)
	}
	var sessions SessionsResponse
	if err := json.Unmarshal(sessBody, &sessions); err != nil {
		t.Fatalf("unmarshal sessions: %v", err)
	}
	if len(sessions.Sessions) != 2 || sessions.Sessions[0] != "sess-alpha" {
		t.Fatalf("unexpected sessions response: %+v", sessions)
	}

	if _, err := DoDesktopRequest(ctx, paths, http.MethodPost, "/v1/shutdown"); err != nil {
		t.Fatalf("POST /v1/shutdown: %v", err)
	}

	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("server returned error on shutdown: %v", err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("timed out waiting for Desktop IPC server shutdown")
	}
}

func TestDesktopIPCServesAgentRoutes(t *testing.T) {
	created := time.Date(2026, 12, 20, 1, 2, 3, 0, time.UTC)
	infos := []SessionInfo{{
		ID: "work-1", Name: "work-1", Agent: "claude-code", Status: StatusWaitingApproval, WorkDir: "/work/app", RemoteID: "remote-1", OriginKind: "cli",
		Requests:  []PendingRequest{{Request: agentwire.Request{RequestID: "r1", Kind: agentwire.RequestPermission, Title: "Bash", AnswerType: agentwire.AnswerSingleChoice}, CreatedAt: created}},
		CreatedAt: created, UpdatedAt: created,
	}, {
		ID: "work-2", Name: "work-2", Agent: "codex", Status: StatusRunning, WorkDir: "/work/app", AwaitsMessage: new(true), CreatedAt: created, UpdatedAt: created,
	}}
	status := AgentStatusResponse{Enrolled: true, Enrolments: []EnrolmentView{{Instance: "acme.nullify.ai", HostID: "host-1", Kind: "laptop", ExpiresAt: created}}, Links: []agentlink.State{{Phase: agentlink.PhaseConnected, Instance: "acme.nullify.ai", HostID: "host-1", Kind: "laptop"}},
		Host: HostStatus{Version: "3.2.0", Backends: []string{"nullify"}, RequiresApprovals: true, AllowedRoots: []string{"/work"}, Running: []string{"work-1"}, Restart: restartBinary}}
	tests := []struct {
		path string
		want string
	}{
		{path: "/v1/agent/sessions", want: `{"sessions":[{"id":"work-1","name":"work-1","agent":"claude-code","status":"waiting_approval","waiting":true,"awaitsMessage":false,"workDir":"/work/app","remoteId":"remote-1","originKind":"cli","requests":[{"id":"r1","kind":"permission","title":"Bash","answerType":"single_choice","createdAt":"2026-12-20T01:02:03Z"}],"createdAt":"2026-12-20T01:02:03Z","updatedAt":"2026-12-20T01:02:03Z"},{"id":"work-2","name":"work-2","agent":"codex","status":"running","waiting":false,"awaitsMessage":true,"workDir":"/work/app","requests":[],"createdAt":"2026-12-20T01:02:03Z","updatedAt":"2026-12-20T01:02:03Z"}]}`},
		{path: "/v1/agent/status", want: `{"enrolled":true,"enrolments":[{"instance":"acme.nullify.ai","hostId":"host-1","kind":"laptop","expiresAt":"2026-12-20T01:02:03Z"}],"links":[{"phase":"connected","instance":"acme.nullify.ai","hostId":"host-1","kind":"laptop"}],"host":{"version":"3.2.0","backends":["nullify"],"requiresApprovals":true,"allowedRoots":["/work"],"running":["work-1"],"restart":"a new version is installed"}}`},
	}
	srv, err := NewDesktopIPCServer(DesktopIPCPathsInDir(t.TempDir()), DesktopIPCOptions{
		AgentSessions: func() []SessionInfo { return infos },
		AgentStatus:   func() AgentStatusResponse { return status },
	})
	require.NoError(t, err)
	for _, tc := range tests {
		t.Run(tc.path, func(t *testing.T) {
			req := httptest.NewRequest(http.MethodGet, tc.path, nil)
			req.Header.Set("Authorization", "Bearer "+srv.Token())
			rec := httptest.NewRecorder()
			srv.routes().ServeHTTP(rec, req)
			require.Equal(t, http.StatusOK, rec.Code)
			require.JSONEq(t, tc.want, rec.Body.String())
		})
	}
}
