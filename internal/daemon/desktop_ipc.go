package daemon

import (
	"context"
	"crypto/rand"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/nullify-platform/cli/internal/auth"
	"github.com/nullify-platform/cli/internal/localfirewall"
	"github.com/nullify-platform/cli/internal/logger"
)

const (
	desktopSocketFileName = "daemon.sock"
	desktopAddrFileName   = "daemon.addr"
	desktopTokenFileName  = "daemon.token"
)

// DesktopIPCPaths holds the per-user Desktop IPC state files under ~/.nullify.
type DesktopIPCPaths struct {
	Dir        string
	SocketPath string
	AddrPath   string
	TokenPath  string
}

// DefaultDesktopIPCPaths resolves the Desktop IPC file paths inside ~/.nullify.
func DefaultDesktopIPCPaths() (DesktopIPCPaths, error) {
	home, err := os.UserHomeDir()
	if err != nil {
		return DesktopIPCPaths{}, fmt.Errorf("resolve home directory: %w", err)
	}
	return DesktopIPCPathsInDir(filepath.Join(home, ".nullify")), nil
}

// DesktopIPCPathsInDir builds Desktop IPC paths rooted at dir.
func DesktopIPCPathsInDir(dir string) DesktopIPCPaths {
	return DesktopIPCPaths{
		Dir:        dir,
		SocketPath: filepath.Join(dir, desktopSocketFileName),
		AddrPath:   filepath.Join(dir, desktopAddrFileName),
		TokenPath:  filepath.Join(dir, desktopTokenFileName),
	}
}

// HealthResponse is returned by GET /v1/health.
type HealthResponse struct {
	Status        string `json:"status"`
	Version       string `json:"version"`
	PID           int    `json:"pid"`
	Host          string `json:"host,omitempty"`
	Authenticated bool   `json:"authenticated"`
}

// AuthStatusResponse is returned by GET /v1/auth/credentials. It reports
// non-secret session metadata so Desktop and CLI stay aligned on host and
// installation without exposing raw refresh tokens over IPC.
type AuthStatusResponse struct {
	Host            string            `json:"host,omitempty"`
	Authenticated   bool              `json:"authenticated"`
	ExpiresAt       int64             `json:"expires_at,omitempty"`
	Installation    string            `json:"installation,omitempty"`
	DataHost        string            `json:"data_host,omitempty"`
	QueryParameters map[string]string `json:"query_parameters,omitempty"`
}

// FirewallStatusResponse is returned by GET /v1/firewall/status.
type FirewallStatusResponse struct {
	BinDir    string   `json:"bin_dir"`
	Installed bool     `json:"installed"`
	Shims     []string `json:"shims"`
}

// MCPStatusResponse is returned by GET /v1/mcp/status.
type MCPStatusResponse struct {
	Host    string `json:"host,omitempty"`
	Backend string `json:"backend,omitempty"`
}

// SessionsResponse is returned by GET /v1/sessions.
type SessionsResponse struct {
	Sessions []string `json:"sessions"`
}

// DesktopIPCOptions configures optional hooks on DesktopIPCServer.
type DesktopIPCOptions struct {
	ListSessions func() []string
	OnShutdown   func()
}

// DesktopIPCServer serves authenticated local HTTP IPC requests for Nullify
// Desktop (Tauri v2) over a 0600 per-user Unix socket (or loopback TCP on
// Windows) until Shutdown or context cancellation.
type DesktopIPCServer struct {
	paths        DesktopIPCPaths
	token        string
	homeDir      string
	loadAuth     func() (AuthStatusResponse, MCPStatusResponse)
	listSessions func() []string
	onShutdown   func()
	httpSrv      *http.Server
	cancelCtx    context.CancelFunc
}

// NewDesktopIPCServer constructs a Desktop IPC server rooted at paths.
func NewDesktopIPCServer(paths DesktopIPCPaths, opts DesktopIPCOptions) (*DesktopIPCServer, error) {
	token, err := generateDesktopToken()
	if err != nil {
		return nil, fmt.Errorf("generate daemon token: %w", err)
	}
	home, _ := os.UserHomeDir()
	return &DesktopIPCServer{
		paths:        paths,
		token:        token,
		homeDir:      home,
		loadAuth:     defaultDesktopAuthReader,
		listSessions: opts.ListSessions,
		onShutdown:   opts.OnShutdown,
	}, nil
}

// Token returns the generated bearer secret required by Desktop IPC clients.
func (s *DesktopIPCServer) Token() string {
	return s.token
}

// Run writes the 0600 token file, binds the local IPC listener, and serves
// until ctx is cancelled or POST /v1/shutdown is called.
func (s *DesktopIPCServer) Run(ctx context.Context) error {
	if err := os.MkdirAll(s.paths.Dir, 0o700); err != nil {
		return fmt.Errorf("create daemon dir: %w", err)
	}
	if err := os.WriteFile(s.paths.TokenPath, []byte(s.token+"\n"), 0o600); err != nil {
		return fmt.Errorf("write daemon token: %w", err)
	}
	defer func() { _ = os.Remove(s.paths.TokenPath) }()

	ln, _, cleanup, err := listenDesktopIPC(s.paths.SocketPath, s.paths.AddrPath)
	if err != nil {
		return err
	}
	defer cleanup()

	runCtx, cancel := context.WithCancel(ctx)
	s.cancelCtx = cancel
	defer cancel()

	s.httpSrv = &http.Server{
		Handler:           s.routes(),
		ReadHeaderTimeout: 5 * time.Second,
	}

	errCh := make(chan error, 1)
	go func() {
		errCh <- s.httpSrv.Serve(ln)
	}()

	select {
	case <-runCtx.Done():
		shutCtx, shutCancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer shutCancel()
		_ = s.httpSrv.Shutdown(shutCtx)
		return nil
	case err := <-errCh:
		if errors.Is(err, http.ErrServerClosed) {
			return nil
		}
		return err
	}
}

func (s *DesktopIPCServer) routes() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /v1/health", s.handleHealth)
	mux.HandleFunc("GET /v1/auth/credentials", s.handleAuth)
	mux.HandleFunc("GET /v1/firewall/status", s.handleFirewall)
	mux.HandleFunc("GET /v1/mcp/status", s.handleMCP)
	mux.HandleFunc("GET /v1/sessions", s.handleSessions)
	mux.HandleFunc("POST /v1/shutdown", s.handleShutdown)
	return s.requireBearerToken(mux)
}

func (s *DesktopIPCServer) requireBearerToken(next http.Handler) http.Handler {
	expected := "Bearer " + s.token
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		got := r.Header.Get("Authorization")
		if len(got) != len(expected) || subtle.ConstantTimeCompare([]byte(got), []byte(expected)) != 1 {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		next.ServeHTTP(w, r)
	})
}

func (s *DesktopIPCServer) handleHealth(w http.ResponseWriter, _ *http.Request) {
	authInfo, _ := s.loadAuth()
	writeDesktopJSON(w, HealthResponse{
		Status:        "ok",
		Version:       logger.Version,
		PID:           os.Getpid(),
		Host:          authInfo.Host,
		Authenticated: authInfo.Authenticated,
	})
}

func (s *DesktopIPCServer) handleAuth(w http.ResponseWriter, _ *http.Request) {
	authInfo, _ := s.loadAuth()
	writeDesktopJSON(w, authInfo)
}

func (s *DesktopIPCServer) handleFirewall(w http.ResponseWriter, _ *http.Request) {
	binDir := localfirewall.BinDir(s.homeDir)
	entries, err := os.ReadDir(binDir)
	shims := []string{}
	if err == nil {
		for _, entry := range entries {
			if !entry.IsDir() {
				shims = append(shims, entry.Name())
			}
		}
		slices.Sort(shims)
	}
	writeDesktopJSON(w, FirewallStatusResponse{
		BinDir:    binDir,
		Installed: err == nil && len(shims) > 0,
		Shims:     shims,
	})
}

func (s *DesktopIPCServer) handleMCP(w http.ResponseWriter, _ *http.Request) {
	_, mcpInfo := s.loadAuth()
	writeDesktopJSON(w, mcpInfo)
}

func (s *DesktopIPCServer) handleSessions(w http.ResponseWriter, _ *http.Request) {
	sessions := []string{}
	if s.listSessions != nil {
		if listed := s.listSessions(); len(listed) > 0 {
			sessions = listed
		}
	}
	writeDesktopJSON(w, SessionsResponse{Sessions: sessions})
}

func (s *DesktopIPCServer) handleShutdown(w http.ResponseWriter, _ *http.Request) {
	writeDesktopJSON(w, map[string]string{"status": "stopping"})
	if s.onShutdown != nil {
		go s.onShutdown()
	}
	if s.cancelCtx != nil {
		go s.cancelCtx()
	}
}

func writeDesktopJSON(w http.ResponseWriter, payload any) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	_ = json.NewEncoder(w).Encode(payload)
}

func defaultDesktopAuthReader() (AuthStatusResponse, MCPStatusResponse) {
	var authResp AuthStatusResponse
	var mcpResp MCPStatusResponse
	cfg, err := auth.LoadConfig()
	if err == nil && cfg != nil {
		authResp.Host = cfg.Host
		mcpResp.Host = cfg.Host
		mcpResp.Backend = cfg.Backend
	}
	creds, err := auth.LoadCredentials()
	if err != nil || authResp.Host == "" {
		return authResp, mcpResp
	}
	hostCreds, ok := creds[auth.CredentialKey(authResp.Host)]
	if ok && hostCreds.AccessToken != "" && (hostCreds.ExpiresAt == 0 || hostCreds.ExpiresAt > time.Now().Unix() || hostCreds.RefreshToken != "") {
		authResp.Authenticated = true
		authResp.ExpiresAt = hostCreds.ExpiresAt
		authResp.Installation = hostCreds.Installation
		authResp.DataHost = hostCreds.DataHost
		authResp.QueryParameters = hostCreds.QueryParameters
	}
	return authResp, mcpResp
}

func generateDesktopToken() (string, error) {
	buf := make([]byte, 32)
	if _, err := rand.Read(buf); err != nil {
		return "", err
	}
	return hex.EncodeToString(buf), nil
}

// DoDesktopRequest calls method+path on a running Desktop IPC listener using its 0600 token.
func DoDesktopRequest(ctx context.Context, paths DesktopIPCPaths, method, path string) ([]byte, error) {
	rawToken, err := os.ReadFile(paths.TokenPath)
	if err != nil {
		return nil, fmt.Errorf("read daemon token: %w", err)
	}
	transport := &http.Transport{
		DialContext: func(_ context.Context, _, _ string) (net.Conn, error) {
			return dialDesktopIPC(paths.SocketPath, paths.AddrPath)
		},
	}
	defer transport.CloseIdleConnections()

	client := &http.Client{Transport: transport, Timeout: 5 * time.Second}
	req, err := http.NewRequestWithContext(ctx, method, "http://localhost"+path, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Authorization", "Bearer "+strings.TrimSpace(string(rawToken)))

	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()

	body, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return nil, err
	}
	if resp.StatusCode < http.StatusOK || resp.StatusCode >= http.StatusMultipleChoices {
		return nil, fmt.Errorf("daemon returned status %d: %s", resp.StatusCode, strings.TrimSpace(string(body)))
	}
	return body, nil
}
