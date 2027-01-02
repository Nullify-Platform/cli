package cmd

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/nullify-platform/cli/internal/ailimits"
	"github.com/nullify-platform/cli/internal/api"
	"github.com/nullify-platform/cli/internal/auth"
	"github.com/nullify-platform/cli/internal/daemon"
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
		{"agent", "list"},
		{"agent", "start"},
		{"agent", "templates"},
		{"agent", "show"},
		{"agent", "follow"},
		{"agent", "send"},
		{"agent", "answer"},
		{"agent", "attach"},
		{"agent", "pause"},
		{"agent", "resume"},
		{"agent", "stop"},
		{"agent", "diff"},
		{"agent", "publish"},
		{"agent", "open"},
		{"agent", "delete"},
		{"agent", "enroll"},
		{"agent", "status"},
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

	// Server userType applies when no local mode is configured.
	t.Setenv("NULLIFY_HOST", "acme.nullify.ai")
	require.NoError(t, auth.SaveCachedProfile("acme.nullify.ai", "", auth.CachedProfile{
		UserType: auth.UserTypeEmployee,
	}))
	got, err = resolvePersonaMode()
	require.NoError(t, err)
	require.Equal(t, auth.ModeWorkforce, got)

	// Local config.json mode overrides server userType.
	require.NoError(t, auth.SelectMode(auth.ModeSec))
	got, err = resolvePersonaMode()
	require.NoError(t, err)
	require.Equal(t, auth.ModeSec, got)

	t.Setenv("NULLIFY_MODE", "dev")
	got, err = resolvePersonaMode()
	require.NoError(t, err)
	require.Equal(t, auth.ModeDev, got)

	modeFlag = "workforce"
	got, err = resolvePersonaMode()
	require.NoError(t, err)
	require.Equal(t, auth.ModeWorkforce, got)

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
			_, _ = io.WriteString(w, `{"personalUsage":{"measured":true},"dailySpentMicrocredits":4200000,"dailyLimitMicrocredits":25000000,"monthlySpentMicrocredits":12000000,"monthlyLimitMicrocredits":50000000,"softWarningActive":true,"hardBlocked":false}`)
		}))
		defer srv.Close()

		c := &api.Client{BaseURL: srv.URL, HTTPClient: srv.Client()}
		fetch := chatBudgetFetcher(func(context.Context) (*api.Client, error) { return c, nil })
		got, err := fetch(context.Background())
		require.NoError(t, err)
		require.Equal(t, tui.BudgetStatus{
			Daily:       ailimits.Period{Spent: 4_200_000, Limit: new(int64(25_000_000))},
			Monthly:     ailimits.Period{Spent: 12_000_000, Limit: new(int64(50_000_000))},
			SoftWarning: true,
		}, got)
	})

	for _, tt := range []struct {
		name   string
		status int
		body   string
		want   tui.BudgetStatus
	}{
		{name: "a server with no such route", status: http.StatusNotFound, body: `{}`},
		{name: "an installation that does not measure personal use", status: http.StatusOK, body: `{"dailySpentMicrocredits":0,"personalUsage":{"measured":false,"reason":"not_metered"}}`},
		{name: "amounts in cents", status: http.StatusOK, body: `{"dailySpentCents":420,"dailyLimitCents":2500,"monthlySpentCents":900}`, want: tui.BudgetStatus{
			Daily:   ailimits.Period{Unit: ailimits.Dollars, Spent: 420, Limit: new(int64(2500))},
			Monthly: ailimits.Period{Unit: ailimits.Dollars, Spent: 900},
		}},
		{name: "no credit prices", status: http.StatusOK, body: `{"creditPricingAvailable":false,"dailySpentCents":420,"dailySpentMicrocredits":0}`, want: tui.BudgetStatus{Label: "AI budget unavailable"}},
		{name: "no credit prices for a blocked person", status: http.StatusOK, body: `{"creditPricingAvailable":false,"dailySpentCents":420,"hardBlocked":true}`, want: tui.BudgetStatus{HardBlocked: true}},
		{name: "a read that fails", status: http.StatusInternalServerError, body: `{}`, want: tui.BudgetStatus{Label: "AI budget unavailable"}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				w.WriteHeader(tt.status)
				_, _ = io.WriteString(w, tt.body)
			}))
			defer srv.Close()

			c := &api.Client{BaseURL: srv.URL, HTTPClient: srv.Client()}
			got, err := chatBudgetFetcher(func(context.Context) (*api.Client, error) { return c, nil })(t.Context())
			require.NoError(t, err)
			require.Equal(t, tt.want, got)
		})
	}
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

	workSections, err := widgets(context.Background(), auth.ModeWorkforce)
	require.NoError(t, err)
	require.Empty(t, workSections)
}

func TestChatHomeWidgetsTeamLeaderRulesReminder(t *testing.T) {
	t.Run("shows reminder when a led team has no ground rules", func(t *testing.T) {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			require.Equal(t, "/admin/teams", r.URL.Path)
			w.Header().Set("Content-Type", "application/json")
			_, _ = io.WriteString(w, `{"teams":[{"id":"t-pay","name":"Payments","groundRules":[]},{"id":"t-core","name":"Core","groundRules":[{"id":"r1","title":"Rule","description":"Desc"}]}]}`)
		}))
		defer srv.Close()

		c := &api.Client{BaseURL: srv.URL, HTTPClient: srv.Client()}
		widgets := chatHomeWidgetsWithProfile(func(context.Context) (*api.Client, error) { return c, nil }, nil, []string{"t-pay", "t-core"})

		devSections, err := widgets(context.Background(), auth.ModeDev)
		require.NoError(t, err)
		require.Len(t, devSections, 2)
		require.Equal(t, "rules", devSections[1].Command)
		require.Equal(t, "Team ways of working", devSections[1].Label)
		require.Contains(t, devSections[1].Summary, "Payments has no ways of working yet")
		require.Contains(t, devSections[1].Summary, "--team t-pay")

		workSections, err := widgets(context.Background(), auth.ModeWorkforce)
		require.NoError(t, err)
		require.Len(t, workSections, 1)
		require.Equal(t, "rules", workSections[0].Command)
	})

	t.Run("hides reminder when all led teams already have ground rules", func(t *testing.T) {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			_, _ = io.WriteString(w, `{"teams":[{"id":"t-core","name":"Core","groundRules":[{"id":"r1","title":"Rule","description":"Desc"}]}]}`)
		}))
		defer srv.Close()

		c := &api.Client{BaseURL: srv.URL, HTTPClient: srv.Client()}
		widgets := chatHomeWidgetsWithProfile(func(context.Context) (*api.Client, error) { return c, nil }, nil, []string{"t-core"})

		workSections, err := widgets(context.Background(), auth.ModeWorkforce)
		require.NoError(t, err)
		require.Empty(t, workSections)
	})
}

func TestChatFleetProviderRichAttach(t *testing.T) {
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

	fleet := chatFleetProvider(func() (*daemon.Client, error) { return dc, nil }, nil)

	// Daemon Attach includes status, agent, and workdir.
	attachedDmn, err := fleet.Attach(ctx, "daemon:"+sess.ID)
	require.NoError(t, err)
	require.Contains(t, attachedDmn.Output, "Status:")
	require.Contains(t, attachedDmn.Output, "Agent: shell")
	require.Contains(t, attachedDmn.Output, "WorkDir: ")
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

func TestAssistantFleetListsAndSteersLinkedHost(t *testing.T) {
	const linked = `{"id":"job","hostKind":"server","hostLabel":"build-1","status":"running","updatedAt":"2026-12-24T08:05:00Z","display":{"title":"Build"}}`
	writes := make(chan string, 1)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch r.Method + " " + r.URL.Path {
		case "GET /manager/agent-sessions":
			if r.URL.Query().Get("hostKind") != "" {
				_, _ = io.WriteString(w, `{"sessions":[]}`)
				return
			}
			_, _ = io.WriteString(w, `{"sessions":[`+linked+`]}`)
		case "GET /manager/agent-sessions/job":
			_, _ = io.WriteString(w, linked)
		case "POST /manager/agent-sessions/job/commands":
			body, _ := io.ReadAll(r.Body)
			writes <- string(body)
			_, _ = io.WriteString(w, `{}`)
		default:
			http.NotFound(w, r)
		}
	}))
	defer server.Close()
	client := &api.Client{BaseURL: server.URL, HTTPClient: server.Client()}
	fleet := chatFleetProviderWithHosts(nil, nil, client)
	jobs, err := fleet.List(t.Context())
	require.NoError(t, err)
	require.Len(t, jobs, 1)
	require.Equal(t, tui.FleetTargetLinked, jobs[0].Target)
	require.Equal(t, "linked:job", jobs[0].ID)
	require.Contains(t, summarizeRemoteFleet(jobs), "1 linked")
	require.NoError(t, fleet.Steer(t.Context(), jobs[0].ID, "Update me"))
	require.Len(t, writes, 1)
	require.Contains(t, <-writes, `"kind":"message","text":"Update me"`)
}
