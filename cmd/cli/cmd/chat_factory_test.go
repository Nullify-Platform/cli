package cmd

import (
	"context"
	"encoding/json"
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

	"github.com/nullify-platform/cli/internal/api"
	"github.com/nullify-platform/cli/internal/auth"
	"github.com/nullify-platform/cli/internal/daemon"
	"github.com/nullify-platform/cli/internal/sandboxcli"
	"github.com/nullify-platform/cli/internal/tui"
)

func TestRootRegistersFactoryCommandsAndModeFlag(t *testing.T) {
	for _, path := range [][]string{
		{"gateway"},
		{"gateway", "proxy"},
		{"gateway", "exec"},
		{"gateway", "status"},
		{"daemon"},
		{"daemon", "start"},
		{"daemon", "stop"},
		{"daemon", "status"},
		{"daemon", "serve"},
		{"daemon", "install-service"},
		{"daemon", "sessions"},
		{"hosts"},
		{"hosts", "add"},
		{"hosts", "list"},
		{"hosts", "doctor"},
		{"hosts", "install-daemon"},
		{"hosts", "remove"},
		{"sandbox"},
		{"sandbox", "create"},
		{"sandbox", "list"},
		{"sandbox", "get"},
		{"sandbox", "logs"},
		{"sandbox", "attach"},
		{"sandbox", "steer"},
		{"sandbox", "diff"},
		{"sandbox", "pr"},
		{"sandbox", "approve"},
		{"sandbox", "deny"},
		{"sandbox", "pause"},
		{"sandbox", "resume"},
		{"sandbox", "stop"},
		{"usage"},
		{"usage", "status"},
		{"hooks", "session-start"},
	} {
		cmd, remaining, err := rootCmd.Find(path)
		require.NoError(t, err, "missing command %v", path)
		require.Empty(t, remaining, "unmatched args for %v", path)
		require.NotNil(t, cmd)
	}
	require.NotNil(t, rootCmd.PersistentFlags().Lookup("mode"))
}

func TestResolvePersonaModePrecedence(t *testing.T) {
	t.Setenv("HOME", t.TempDir())
	t.Setenv("NULLIFY_MODE", "")
	savedFlag := modeFlag
	t.Cleanup(func() { modeFlag = savedFlag })
	modeFlag = ""

	got, err := resolvePersonaMode()
	require.NoError(t, err)
	require.Equal(t, auth.ModeDev, got)

	require.NoError(t, auth.SelectMode(auth.ModeSec))
	got, err = resolvePersonaMode()
	require.NoError(t, err)
	require.Equal(t, auth.ModeSec, got)

	t.Setenv("NULLIFY_MODE", "dev")
	got, err = resolvePersonaMode()
	require.NoError(t, err)
	require.Equal(t, auth.ModeDev, got)

	modeFlag = "sec"
	got, err = resolvePersonaMode()
	require.NoError(t, err)
	require.Equal(t, auth.ModeSec, got)

	modeFlag = "invalid"
	_, err = resolvePersonaMode()
	require.Error(t, err)
	require.Equal(t, ExitUsageError, ExitCodeForError(err))
}

func TestChatBudgetFetcher(t *testing.T) {
	t.Run("parses limits response", func(t *testing.T) {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			require.Equal(t, "/admin/ai-limits/me", r.URL.Path)
			w.Header().Set("Content-Type", "application/json")
			_, _ = io.WriteString(w, `{"dailySpentCents":420,"dailyLimitCents":2500,"monthlySpentCents":1200,"monthlyLimitCents":5000,"softWarningActive":true,"hardBlocked":false}`)
		}))
		defer srv.Close()

		c := &api.Client{BaseURL: srv.URL, HTTPClient: srv.Client()}
		fetch := chatBudgetFetcher(func(context.Context) (*api.Client, error) { return c, nil })
		got, err := fetch(context.Background())
		require.NoError(t, err)
		require.Equal(t, tui.BudgetStatus{
			DailySpentCents:   420,
			DailyLimitCents:   2500,
			MonthlySpentCents: 1200,
			MonthlyLimitCents: 5000,
			SoftWarning:       true,
			HardBlocked:       false,
		}, got)
	})

	t.Run("ignores 404 gracefully for older servers", func(t *testing.T) {
		srv := httptest.NewServer(http.NotFoundHandler())
		defer srv.Close()

		c := &api.Client{BaseURL: srv.URL, HTTPClient: srv.Client()}
		fetch := chatBudgetFetcher(func(context.Context) (*api.Client, error) { return c, nil })
		got, err := fetch(context.Background())
		require.NoError(t, err)
		require.Equal(t, tui.BudgetStatus{}, got)
	})
}

func TestChatFleetProviderUnifiesSandboxAndHandlesMissingDaemon(t *testing.T) {
	var mu sync.Mutex
	var calls []string

	now := time.Now().UTC().Truncate(time.Second)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		calls = append(calls, r.Method+" "+r.URL.Path)
		mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/manager/sandboxes":
			_ = json.NewEncoder(w).Encode(sandboxcli.ListResponse{
				Sandboxes: []sandboxcli.Sandbox{{
					SessionID:    "sbx-1",
					Mode:         sandboxcli.ModeCoding,
					AgentBackend: "claude-code",
					Model:        "sonnet",
					Status:       "running",
					RepoName:     "acme/api",
					RuntimeKind:  "microvm",
					SpentCents:   125,
					PendingApproval: &sandboxcli.PendingApproval{
						ID:      "apr-1",
						Summary: "git push origin feat/fix",
					},
					CreatedAt: &now,
					UpdatedAt: &now,
				}},
			})
		case r.Method == http.MethodGet && r.URL.Path == "/manager/sandboxes/sbx-1":
			_ = json.NewEncoder(w).Encode(sandboxcli.Sandbox{
				SessionID: "sbx-1",
				RepoName:  "acme/api",
				Status:    "running",
				Summary:   "Fixing SQLi",
			})
		case r.Method == http.MethodGet && r.URL.Path == "/manager/sandboxes/sbx-1/diff":
			_, _ = io.WriteString(w, `{"diff":"--- a/app.go\n+++ b/app.go\n"}`)
		default:
			_, _ = io.WriteString(w, `{}`)
		}
	}))
	defer srv.Close()

	sc := &sandboxcli.Client{BaseURL: srv.URL, HTTPClient: srv.Client()}
	fleet := chatFleetProvider(func() (*daemon.Client, error) { return nil, daemon.ErrDaemonNotRunning }, sc)

	agents, err := fleet.List(context.Background())
	require.NoError(t, err)
	require.Len(t, agents, 1)
	require.Equal(t, "sandbox:sbx-1", agents[0].ID)
	require.Equal(t, tui.FleetTargetSandbox, agents[0].Target)
	require.Equal(t, tui.FleetStatusRunning, agents[0].Status)
	require.Equal(t, int64(125), agents[0].SpentCents)
	require.NotNil(t, agents[0].PendingApproval)
	require.Equal(t, "apr-1", agents[0].PendingApproval.ID)
	require.Equal(t, "git push origin feat/fix", agents[0].PendingApproval.Summary)

	attached, err := fleet.Attach(context.Background(), "sandbox:sbx-1")
	require.NoError(t, err)
	require.Equal(t, "Fixing SQLi", attached.Output)

	require.NoError(t, fleet.Approve(context.Background(), "sandbox:sbx-1", "apr-1"))
	require.NoError(t, fleet.Deny(context.Background(), "sandbox:sbx-1", "apr-2"))
	require.NoError(t, fleet.Steer(context.Background(), "sandbox:sbx-1", "add unit tests"))
	require.NoError(t, fleet.Pause(context.Background(), "sandbox:sbx-1"))
	require.NoError(t, fleet.Resume(context.Background(), "sandbox:sbx-1"))
	require.NoError(t, fleet.Stop(context.Background(), "sandbox:sbx-1"))

	diff, err := fleet.Diff(context.Background(), "sandbox:sbx-1")
	require.NoError(t, err)
	require.Contains(t, diff, "+++ b/app.go")

	mu.Lock()
	defer mu.Unlock()
	require.Contains(t, calls, "POST /manager/sandboxes/sbx-1/approvals/apr-1")
	require.Contains(t, calls, "POST /manager/sandboxes/sbx-1/approvals/apr-2")
	require.Contains(t, calls, "POST /manager/sandboxes/sbx-1/messages")
	require.Contains(t, calls, "POST /manager/sandboxes/sbx-1/control")
	require.Contains(t, calls, "GET /manager/sandboxes/sbx-1/diff")
}

func TestChatHomeWidgetsForDevAndSec(t *testing.T) {
	fleet := tui.FleetCallbacks{
		ListFn: func(context.Context) ([]tui.FleetAgent, error) {
			return []tui.FleetAgent{
				{ID: "daemon:d1", Target: tui.FleetTargetDaemon, Status: tui.FleetStatusRunning},
				{ID: "sandbox:s1", Target: tui.FleetTargetSandbox, Status: tui.FleetStatusNeedsApproval},
			}, nil
		},
	}

	widgets := chatHomeWidgets(nil, fleet)

	devSections, err := widgets(context.Background(), auth.ModeDev)
	require.NoError(t, err)
	require.Len(t, devSections, 2)
	require.Equal(t, "firewall", devSections[0].Command)
	require.Equal(t, "agents", devSections[1].Command)
	require.Contains(t, devSections[1].Summary, "1 needs approval")
	require.Contains(t, devSections[1].Summary, "1 sandbox")
	require.Contains(t, devSections[1].Summary, "1 daemon")

	secSections, err := widgets(context.Background(), auth.ModeSec)
	require.NoError(t, err)
	require.Len(t, secSections, 3)
	require.Equal(t, "firewall", secSections[0].Command)
	require.Equal(t, "overrides", secSections[1].Command)
	require.Equal(t, "agents", secSections[2].Command)
	require.Contains(t, secSections[2].Summary, "1 needs approval")
}

func TestChatFleetProviderRichAttachAndSandboxApprovals(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/manager/sandboxes":
			_ = json.NewEncoder(w).Encode(sandboxcli.ListResponse{
				Sessions: []sandboxcli.Sandbox{{
					SessionID:   "sbx-9",
					RepoName:    "acme/payments",
					Status:      "waiting_approval",
					DiffSummary: "2 files +14/-3",
					Approvals: []sandboxcli.PendingApproval{
						{ID: "apr-old", Status: "approved", Title: "Already approved"},
						{ID: "apr-pending", Status: "pending", Title: "Push branch fix/sqli"},
					},
				}},
			})
		case r.Method == http.MethodGet && r.URL.Path == "/manager/sandboxes/sbx-9":
			_ = json.NewEncoder(w).Encode(sandboxcli.Sandbox{
				SessionID:   "sbx-9",
				RepoName:    "acme/payments",
				Status:      "running",
				Summary:     "Running test suite",
				DiffSummary: "2 files +14/-3",
			})
		case r.Method == http.MethodGet && r.URL.Path == "/manager/sandboxes/sbx-9/events":
			_ = json.NewEncoder(w).Encode(sandboxcli.EventsResponse{
				Events: []sandboxcli.Event{
					{Seq: 1, EventType: "tool", ToolName: "bash", ToolArgsSummary: "go test ./..."},
					{Seq: 2, EventType: "assistant", Content: "All 42 unit tests passed."},
				},
			})
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	// Spin up an in-process local daemon in a short /tmp dir to stay under the macOS 104-byte Unix socket path limit.
	daemonDir, err := os.MkdirTemp("/tmp", "dmn-")
	require.NoError(t, err)
	t.Cleanup(func() { _ = os.RemoveAll(daemonDir) })
	workDir := t.TempDir()
	dSrv, err := daemon.NewServer(daemon.ServerOptions{BaseDir: daemonDir})
	require.NoError(t, err)
	ctx, cancel := context.WithCancel(context.Background())
	srvDone := make(chan error, 1)
	go func() {
		srvDone <- dSrv.Serve(ctx)
	}()
	t.Cleanup(func() {
		cancel()
		<-srvDone
	})

	sock := daemon.SocketPath(daemonDir)
	require.Eventually(t, func() bool {
		select {
		case sErr := <-srvDone:
			t.Fatalf("daemon server exited early: %v", sErr)
		default:
		}
		_, statErr := os.Stat(sock)
		return statErr == nil
	}, 2*time.Second, 10*time.Millisecond)

	dc := daemon.NewLocalClient(sock, daemonDir)
	sess, err := dc.CreateSession(ctx, daemon.CreateSessionRequest{
		Name:    "local-check",
		Agent:   "shell",
		Args:    []string{"-c", "sleep 2"},
		WorkDir: workDir,
	})
	require.NoError(t, err)

	sc := &sandboxcli.Client{BaseURL: srv.URL, HTTPClient: srv.Client()}
	fleet := chatFleetProvider(func() (*daemon.Client, error) { return dc, nil }, sc)

	agents, err := fleet.List(ctx)
	require.NoError(t, err)
	var foundSandbox bool
	for _, a := range agents {
		if a.ID == "sandbox:sbx-9" {
			foundSandbox = true
			require.Equal(t, "2 files +14/-3", a.DiffSummary)
			require.NotNil(t, a.PendingApproval)
			require.Equal(t, "apr-pending", a.PendingApproval.ID)
			require.Equal(t, "Push branch fix/sqli", a.PendingApproval.Summary)
		}
	}
	require.True(t, foundSandbox)

	// Sandbox Attach enriches Output with recent events.
	attachedSB, err := fleet.Attach(ctx, "sandbox:sbx-9")
	require.NoError(t, err)
	require.Contains(t, attachedSB.Output, "Running test suite")
	require.Contains(t, attachedSB.Output, "Recent events:")
	require.Contains(t, attachedSB.Output, "[#1] [tool] bash go test ./...")
	require.Contains(t, attachedSB.Output, "[#2] [assistant] All 42 unit tests passed.")

	// Daemon Attach includes status, agent, and workdir.
	attachedDmn, err := fleet.Attach(ctx, "daemon:"+sess.ID)
	require.NoError(t, err)
	require.Contains(t, attachedDmn.Output, "Status:")
	require.Contains(t, attachedDmn.Output, "Agent: shell")
	require.Contains(t, attachedDmn.Output, "WorkDir: ")
}

func TestChatSandboxSlashCommand(t *testing.T) {
	var createdReq sandboxcli.CreateRequest
	var publishedPR sandboxcli.PublishPRRequest

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/manager/sandboxes":
			_ = json.NewEncoder(w).Encode(sandboxcli.ListResponse{
				Sessions: []sandboxcli.Sandbox{{
					SessionID:    "sbx-1",
					Mode:         sandboxcli.ModeCoding,
					AgentBackend: "claude-code",
					Status:       "running",
					RepoName:     "acme/api",
					Branch:       "main",
				}},
			})
		case r.Method == http.MethodPost && r.URL.Path == "/manager/sandboxes":
			require.NoError(t, json.NewDecoder(r.Body).Decode(&createdReq))
			_ = json.NewEncoder(w).Encode(sandboxcli.Sandbox{
				SessionID: "sbx-new",
				Mode:      createdReq.Mode,
				Status:    "starting",
				RepoName:  createdReq.RepoName,
				Branch:    createdReq.Branch,
			})
		case r.Method == http.MethodGet && r.URL.Path == "/manager/sandboxes/sbx-1/diff":
			_ = json.NewEncoder(w).Encode(sandboxcli.DiffResponse{
				Diff: "diff --git a/auth.go b/auth.go\n--- a/auth.go\n+++ b/auth.go\n@@ -1 +1 @@\n-bad\n+good\n",
			})
		case r.Method == http.MethodPost && r.URL.Path == "/manager/sandboxes/sbx-1/publish-pr":
			require.NoError(t, json.NewDecoder(r.Body).Decode(&publishedPR))
			_ = json.NewEncoder(w).Encode(sandboxcli.PublishPRResponse{
				PRURL:    "https://github.com/acme/api/pull/77",
				PRNumber: 77,
			})
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	// Create a fake git repository dir to verify auto-detection of repo and branch.
	repoDir := t.TempDir()
	require.NoError(t, os.MkdirAll(filepath.Join(repoDir, ".git"), 0o700))
	require.NoError(t, os.WriteFile(filepath.Join(repoDir, ".git", "HEAD"), []byte("ref: refs/heads/feat/factory\n"), 0o600))
	require.NoError(t, os.WriteFile(filepath.Join(repoDir, ".git", "config"), []byte("[remote \"origin\"]\n\turl = https://github.com/acme/payments.git\n"), 0o600))

	sc := &sandboxcli.Client{BaseURL: srv.URL, HTTPClient: srv.Client()}
	cmd := chatSandboxCommand(sc, repoDir)
	require.Equal(t, "sandbox", cmd.Name)

	// List
	res, err := cmd.Run(context.Background(), "")
	require.NoError(t, err)
	require.Contains(t, res.Text, "Cloud Sandboxes (1):")
	require.Contains(t, res.Text, "sbx-1")

	// New with self-contained security template & auto-detected repo/branch
	res, err = cmd.Run(context.Background(), "new --template security-audit")
	require.NoError(t, err)
	require.Equal(t, sandboxcli.ModeSecurity, createdReq.Mode)
	require.Equal(t, "acme/payments", createdReq.RepoName)
	require.Equal(t, "feat/factory", createdReq.Branch)
	require.Contains(t, createdReq.Prompt, "security audit")
	require.Equal(t, int64(500), createdReq.BudgetLimitCents)
	require.Contains(t, res.Text, "Created sandbox sbx-new")
	require.Contains(t, res.Text, "template=security-audit")

	// New with explicit flags and prompt
	res, err = cmd.Run(context.Background(), "new --template bugfix --repo acme/api --branch release/v2 fix null deref")
	require.NoError(t, err)
	require.Equal(t, sandboxcli.ModeCoding, createdReq.Mode)
	require.Equal(t, "acme/api", createdReq.RepoName)
	require.Equal(t, "release/v2", createdReq.Branch)
	require.Contains(t, createdReq.Prompt, "fix null deref")

	// Diff
	res, err = cmd.Run(context.Background(), "diff sbx-1")
	require.NoError(t, err)
	require.Contains(t, res.Text, "1 file (+1/-1): auth.go")
	require.Contains(t, res.Text, "+good")

	// Publish PR
	res, err = cmd.Run(context.Background(), "pr sbx-1 Fix SQL injection in auth")
	require.NoError(t, err)
	require.Equal(t, "Fix SQL injection in auth", publishedPR.Title)
	require.Contains(t, res.Text, "https://github.com/acme/api/pull/77")

	// Usage validation
	_, err = cmd.Run(context.Background(), "new --template nonexistent fix bug")
	require.ErrorContains(t, err, "unknown template")
	_, err = cmd.Run(context.Background(), "pr sbx-1")
	require.ErrorContains(t, err, "usage:")
}

func TestChatDaemonSlashCommand(t *testing.T) {
	daemonDir, err := os.MkdirTemp("/tmp", "dmn-")
	require.NoError(t, err)
	t.Cleanup(func() { _ = os.RemoveAll(daemonDir) })
	workDir := t.TempDir()
	dSrv, err := daemon.NewServer(daemon.ServerOptions{BaseDir: daemonDir})
	require.NoError(t, err)
	ctx, cancel := context.WithCancel(context.Background())
	srvDone := make(chan error, 1)
	go func() {
		srvDone <- dSrv.Serve(ctx)
	}()
	t.Cleanup(func() {
		cancel()
		<-srvDone
	})

	sock := daemon.SocketPath(daemonDir)
	require.Eventually(t, func() bool {
		_, statErr := os.Stat(sock)
		return statErr == nil
	}, 2*time.Second, 10*time.Millisecond)

	var started bool
	cmd := chatDaemonCommand(daemonSlashDeps{
		cwd:     workDir,
		baseDir: daemonDir,
		client: func() (*daemon.Client, error) {
			return daemon.NewLocalClient(sock, daemonDir), nil
		},
		checkStatus: daemon.CheckStatus,
		startDaemon: func(_ context.Context, _, baseDir string) (daemon.DaemonStatus, error) {
			started = true
			return daemon.CheckStatus(ctx, baseDir)
		},
	})
	require.Equal(t, "daemon", cmd.Name)

	// Status
	res, err := cmd.Run(ctx, "status")
	require.NoError(t, err)
	require.Contains(t, res.Text, "Daemon running")

	// Start
	res, err = cmd.Run(ctx, "start")
	require.NoError(t, err)
	require.True(t, started)
	require.Contains(t, res.Text, "Daemon running")

	// New session
	res, err = cmd.Run(ctx, "new build-watch --agent shell -- -c 'sleep 2'")
	require.NoError(t, err)
	require.Contains(t, res.Text, "Started daemon session")
	require.Contains(t, res.Text, "name=build-watch")
	require.Contains(t, res.Text, "agent=shell")

	// Sessions list
	res, err = cmd.Run(ctx, "sessions")
	require.NoError(t, err)
	require.Contains(t, res.Text, "Daemon Sessions (1):")
	require.Contains(t, res.Text, "build-watch")

	// Usage validation
	_, err = cmd.Run(ctx, "new")
	require.ErrorContains(t, err, "session name is required")
	_, err = cmd.Run(ctx, "bogus")
	require.ErrorContains(t, err, "unknown subcommand")
}

func TestChatFleetProviderRemoteHostsAndJournalTail(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()

	remoteDir, err := os.MkdirTemp("/tmp", "dmn-r-")
	require.NoError(t, err)
	t.Cleanup(func() { _ = os.RemoveAll(remoteDir) })
	workDir := t.TempDir()
	srv, err := daemon.NewServer(daemon.ServerOptions{BaseDir: remoteDir})
	require.NoError(t, err)
	srvDone := make(chan error, 1)
	go func() { srvDone <- srv.Serve(ctx) }()
	t.Cleanup(func() {
		cancel()
		<-srvDone
	})

	sock := daemon.SocketPath(remoteDir)
	require.Eventually(t, func() bool {
		_, statErr := os.Stat(sock)
		return statErr == nil
	}, 2*time.Second, 10*time.Millisecond)

	remoteClient := daemon.NewLocalClient(sock, remoteDir)
	info, err := remoteClient.CreateSession(ctx, daemon.CreateSessionRequest{
		Name:    "remote-tests",
		Agent:   "shell",
		WorkDir: workDir,
		Args:    []string{"-c", "echo remote-journal-hello; sleep 2"},
	})
	require.NoError(t, err)

	fleet := chatFleetProviderWithHosts(
		nil,
		func() []remoteDaemonHost {
			return []remoteDaemonHost{{
				Name:   "office2",
				Client: func() (*daemon.Client, error) { return remoteClient, nil },
			}}
		},
		nil,
	)

	agents, err := fleet.List(ctx)
	require.NoError(t, err)
	require.Len(t, agents, 1)
	require.Equal(t, "daemon@office2:"+info.ID, agents[0].ID)
	require.Equal(t, "office2", agents[0].Host)
	require.Equal(t, tui.FleetTargetDaemon, agents[0].Target)

	require.Eventually(t, func() bool {
		attached, aErr := fleet.Attach(ctx, agents[0].ID)
		return aErr == nil && strings.Contains(attached.Output, "remote-journal-hello")
	}, 3*time.Second, 50*time.Millisecond)
}

func TestSandboxSlashDefaultsModeByPersona(t *testing.T) {
	var createdModes []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var req sandboxcli.CreateRequest
		require.NoError(t, json.NewDecoder(r.Body).Decode(&req))
		createdModes = append(createdModes, req.Mode)
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(sandboxcli.Sandbox{SessionID: "sbx-1", Mode: req.Mode, Status: "starting"})
	}))
	defer srv.Close()

	sc := &sandboxcli.Client{BaseURL: srv.URL, HTTPClient: srv.Client()}
	persona := auth.ModeSec
	cmd := chatSandboxCommandForPersona(sc, t.TempDir(), func() auth.PersonaMode { return persona })

	res, err := cmd.Run(t.Context(), "new audit auth middleware")
	require.NoError(t, err)
	require.Contains(t, res.Text, "mode=security")

	persona = auth.ModeDev
	res, err = cmd.Run(t.Context(), "new refactor handler")
	require.NoError(t, err)
	require.Contains(t, res.Text, "mode=coding")

	require.Equal(t, []string{sandboxcli.ModeSecurity, sandboxcli.ModeCoding}, createdModes)
}
