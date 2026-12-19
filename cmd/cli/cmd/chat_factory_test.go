package cmd

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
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
	require.Len(t, secSections, 2)
	require.Equal(t, "firewall", secSections[0].Command)
	require.Equal(t, "agents", secSections[1].Command)
	require.Contains(t, secSections[1].Summary, "1 needs approval")
}
