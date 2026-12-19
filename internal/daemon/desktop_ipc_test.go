package daemon

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"testing"
	"time"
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
