package daemon

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/nullify-platform/cli/internal/agentlink"
	"github.com/nullify-platform/cli/internal/agentwire"
	"github.com/nullify-platform/cli/internal/gatewayclient"
)

func TestLocalHostInfoDetectsAntigravityAgyAndDevin(t *testing.T) {
	tests := []struct {
		name        string
		bins        []string
		wantBackend string
	}{
		{name: "antigravity binary", bins: []string{"antigravity"}, wantBackend: "antigravity"},
		{name: "agy binary", bins: []string{"agy"}, wantBackend: "antigravity"},
		{name: "devin binary", bins: []string{"devin"}, wantBackend: "devin"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			binDir := t.TempDir()
			for _, b := range tc.bins {
				require.NoError(t, os.WriteFile(filepath.Join(binDir, b), []byte("#!/bin/sh\nexit 0\n"), 0o700))
			}
			t.Setenv("PATH", binDir)
			info := LocalHostInfo()
			require.Contains(t, info.Backends, tc.wantBackend)
		})
	}
}

func TestLinkHostAckedAllowsRollbackAndItemsUsesEpoch(t *testing.T) {
	srv, host, _ := newLinkTestServer(t)
	fakeClaude(t)
	startAgentSession(t, srv, "work-rb")
	sess, err := srv.lookupSession("work-rb")
	require.NoError(t, err)

	// Record 3 ACP events under current epoch.
	for i := range 3 {
		srv.recordACP(sess, acpKindUpdate, mustJSON(agentwire.SessionUpdate{
			SessionUpdate: agentwire.UpdateAgentMessage,
			Content:       &agentwire.ContentBlock{Type: "text", Text: strings.Repeat("a", i+1)},
		}))
	}

	require.NoError(t, host.Acked("work-rb", agentwire.Cursor{Epoch: srv.Epoch(), Seq: 3}))
	info, err := srv.GetSession("work-rb")
	require.NoError(t, err)
	require.Equal(t, int64(3), info.LinkAcked.Seq)

	// Roll back cursor when hello.ok reports an earlier sequence.
	require.NoError(t, host.Acked("work-rb", agentwire.Cursor{Epoch: srv.Epoch(), Seq: 1}))
	info, err = srv.GetSession("work-rb")
	require.NoError(t, err)
	require.Equal(t, int64(1), info.LinkAcked.Seq)

	// Items with an unknown epoch must roll back to 0 and replay all events.
	items, err := host.Items("work-rb", agentwire.Cursor{Epoch: "unknown-epoch", Seq: 3}, 10)
	require.NoError(t, err)
	require.GreaterOrEqual(t, len(items), 3)

	// Items with the known epoch after seq 1 returns only seq > 1.
	items, err = host.Items("work-rb", agentwire.Cursor{Epoch: srv.Epoch(), Seq: 1}, 10)
	require.NoError(t, err)
	require.NotEmpty(t, items)
	require.Greater(t, items[0].Seq, int64(1))
}

func TestLinkHostKeepsTerminalSessionUntilReported(t *testing.T) {
	srv, host, _ := newLinkTestServer(t)
	fakeClaude(t)
	startAgentSession(t, srv, "work-term")
	require.NoError(t, host.Opened("work-term", "remote-term"))
	require.NoError(t, srv.StopSession("work-term", true))

	sess, err := srv.lookupSession("work-term")
	require.NoError(t, err)
	last := int64(sess.acp.Info().LastSeq)
	require.NoError(t, host.Acked("work-term", agentwire.Cursor{Epoch: srv.Epoch(), Seq: last}))

	// Still listed because terminal status has not been reported yet.
	listed := host.Sessions()
	require.Len(t, listed, 1)
	require.Equal(t, "work-term", listed[0].LocalID)

	// Once TerminalReported records the terminal status and all ACP events are acked, it drops from active reporting.
	require.NoError(t, host.TerminalReported("work-term", StatusStopped))
	require.Eventually(t, func() bool {
		_ = host.Acked("work-term", agentwire.Cursor{Epoch: srv.Epoch(), Seq: int64(sess.acp.Info().LastSeq)})
		return len(host.Sessions()) == 0
	}, 2*time.Second, 20*time.Millisecond)
}

func TestResourceAdmissionReturnsResourceSaturated(t *testing.T) {
	work, err := filepath.EvalSymlinks(t.TempDir())
	require.NoError(t, err)
	fakeClaude(t)

	srv, err := NewServer(ServerOptions{
		BaseDir: shortTempDir(t),
		ResourceCheck: func(string) error {
			return ErrResourceSaturated
		},
	})
	require.NoError(t, err)
	require.NoError(t, srv.Start())
	t.Cleanup(func() { _ = srv.Stop() })

	_, err = srv.CreateSession(CreateSessionRequest{ID: "sat-1", Agent: "claude-code", WorkDir: work})
	require.ErrorIs(t, err, ErrResourceSaturated)
	require.Equal(t, "resource_saturated", errorCodeFor(err))

	store := agentlink.Store{Dir: t.TempDir()}
	require.NoError(t, store.SaveConfig(agentlink.Config{AllowedRoots: []string{work}}))
	host := NewLinkHost(srv, store, testInstance, func() string { return testInstance })
	_, code := host.Start(context.Background(), agentwire.SessionStart{
		SessionID:   "01JFKSESSION0000000000000R",
		Backend:     "claude-code",
		Mode:        "coding",
		Cwd:         work,
		Origin:      agentwire.Origin{Kind: "api", ID: "u1"},
		TokenSource: agentwire.TokenSourceCustomer,
		Actor:       agentwire.Actor{UserID: "u1"},
	})
	require.Equal(t, agentlink.AckResourceSaturated, code)
}

func TestHeadlessViaGatewayModelAndAntigravityStdin(t *testing.T) {
	srv, err := NewServer(ServerOptions{BaseDir: shortTempDir(t), NullifyBin: "/usr/local/bin/nullify"})
	require.NoError(t, err)

	// Codex ViaGateway wraps through nullify gateway exec --provider openai -- codex app-server.
	codexDrv, err := srv.newCodexDriver(CreateSessionRequest{Agent: "codex", WorkDir: t.TempDir(), ViaGateway: true}, "s-cx")
	require.NoError(t, err)
	cx := codexDrv.(*codexDriver)
	require.Equal(t, []string{"/usr/local/bin/nullify", "gateway", "exec", "--provider", "openai", "--", "codex", "app-server"}, cx.argv)

	// Print driver passes model, ViaGateway, and does not send stdin for antigravity.
	for _, agent := range []string{"cursor-agent", "antigravity", "devin"} {
		argv, useStdin, err := printArgs(agent, "/work", "claude-sonnet-4", "conv-1", "hello world")
		require.NoError(t, err)
		require.Contains(t, argv, "--model")
		require.Contains(t, argv, "claude-sonnet-4")
		if agent == "antigravity" {
			require.False(t, useStdin, "antigravity must not double-pass prompt on stdin")
			require.Contains(t, argv, "--print=hello world")
		} else {
			require.True(t, useStdin)
		}
	}

	printDrv, err := srv.newPrintDriver(CreateSessionRequest{
		Agent:      "devin",
		WorkDir:    t.TempDir(),
		Model:      "devin-2",
		ViaGateway: true,
	}, "s-devin")
	require.NoError(t, err)
	pd := printDrv.(*printDriver)
	require.True(t, pd.viaGateway)
	require.Equal(t, "devin-2", pd.model)
	require.Equal(t, "/usr/local/bin/nullify", pd.nullifyBin)
}

func TestClaudeProviderHomeResolvedForDaemonSession(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("CLAUDE_CONFIG_DIR", "")
	t.Setenv("ANTHROPIC_API_KEY", "sk-personal-should-be-stripped")

	profileDir := filepath.Join(home, ".nullify", "subscriptions", "claude", "team-acct")
	require.NoError(t, os.MkdirAll(profileDir, 0o700))
	require.NoError(t, os.Chmod(filepath.Join(home, ".nullify", "subscriptions"), 0o700))
	require.NoError(t, os.Chmod(filepath.Join(home, ".nullify", "subscriptions", "claude"), 0o700))
	require.NoError(t, os.WriteFile(filepath.Join(home, ".nullify", "subscriptions", "claude", ".active"), []byte("team-acct\n"), 0o600))

	envDump := filepath.Join(t.TempDir(), "env.txt")
	binDir := t.TempDir()
	script := "#!/bin/sh\nenv > '" + envDump + ".tmp' && mv '" + envDump + ".tmp' '" + envDump + "'\nexec sleep 5\n"
	require.NoError(t, os.WriteFile(filepath.Join(binDir, "claude"), []byte(script), 0o700))
	t.Setenv("PATH", binDir+":/usr/bin:/bin")

	srv, err := NewServer(ServerOptions{BaseDir: shortTempDir(t)})
	require.NoError(t, err)
	require.NoError(t, srv.Start())
	t.Cleanup(func() { _ = srv.Stop() })

	_, err = srv.CreateSession(CreateSessionRequest{ID: "claude-prof", Agent: "claude-code", WorkDir: t.TempDir()})
	require.NoError(t, err)

	require.Eventually(t, func() bool {
		raw, rerr := os.ReadFile(envDump)
		return rerr == nil && len(raw) > 0
	}, 5*time.Second, 20*time.Millisecond)

	envText, err := os.ReadFile(envDump)
	require.NoError(t, err)
	require.Contains(t, string(envText), "CLAUDE_CONFIG_DIR="+profileDir)
	require.NotContains(t, string(envText), "sk-personal-should-be-stripped")
}

type captureUpdateReport struct {
	updates []agentwire.SessionUpdate
}

func (r *captureUpdateReport) Update(u agentwire.SessionUpdate)             { r.updates = append(r.updates, u) }
func (r *captureUpdateReport) Output(string)                                {}
func (r *captureUpdateReport) Ask(agentwire.Request, Answerer)              {}
func (r *captureUpdateReport) AnsweredAtHost(string, agentlink.AnswerValue) {}
func (r *captureUpdateReport) Withdraw(string)                              {}

func TestClaudeSubagentHooksRegisteredAndPopulateParentToolCallID(t *testing.T) {
	settings := claudeHookSettings("/usr/local/bin/nullify")
	hooks := settings["hooks"].(map[string][]claudeHookMatcher)
	require.Contains(t, hooks, "SubagentStart")
	require.Contains(t, hooks, "SubagentStop")

	rec := &captureUpdateReport{}
	obs := newClaudeObserver(nil, "sess-sub", false)
	obs.attach(rec)

	// Parent Task tool starts.
	obs.hook("PreToolUse", mustJSON(map[string]any{
		"tool_use_id": "tu-parent-1",
		"tool_name":   "Task",
		"tool_input":  map[string]any{"description": "audit auth"},
	}))
	// Subagent starts inside Task.
	obs.hook("SubagentStart", mustJSON(map[string]any{
		"agent_id":   "ag-1",
		"agent_type": "Explore",
	}))
	// Tool call inside subagent carries agent_id.
	obs.hook("PreToolUse", mustJSON(map[string]any{
		"tool_use_id": "tu-child-1",
		"tool_name":   "Read",
		"agent_id":    "ag-1",
		"tool_input":  map[string]any{"file_path": "auth.go"},
	}))
	// Subagent stops with summary.
	obs.hook("SubagentStop", mustJSON(map[string]any{
		"agent_id":               "ag-1",
		"agent_type":             "Explore",
		"last_assistant_message": "Found 2 issues",
	}))

	require.Len(t, rec.updates, 4)

	subStart := rec.updates[1]
	require.Equal(t, agentwire.UpdateToolCall, subStart.SessionUpdate)
	require.Equal(t, "subagent_ag-1", subStart.ToolCallID)
	require.Equal(t, "Subagent: Explore", subStart.Title)
	require.NotNil(t, subStart.Meta)
	require.Equal(t, "tu-parent-1", subStart.Meta.Nullify.ParentToolCallID)

	childTool := rec.updates[2]
	require.Equal(t, "tu-child-1", childTool.ToolCallID)
	require.NotNil(t, childTool.Meta)
	require.Equal(t, "subagent_ag-1", childTool.Meta.Nullify.ParentToolCallID)

	subStop := rec.updates[3]
	require.Equal(t, agentwire.UpdateToolCallUpdate, subStop.SessionUpdate)
	require.Equal(t, "subagent_ag-1", subStop.ToolCallID)
	require.Equal(t, agentwire.ToolCompleted, subStop.Status)
	require.NotNil(t, subStop.Meta)
	require.True(t, subStop.Meta.Nullify.Complete)
	require.Len(t, subStop.ToolContent, 1)
	require.Equal(t, "Found 2 issues", subStop.ToolContent[0].Content.Text)
}

func TestLocalSessionGatewayProxyRefreshesPersonalAuth(t *testing.T) {
	var calls atomic.Int32
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n := calls.Add(1)
		require.Empty(t, r.Header.Get(gatewayclient.SessionHeader))
		if n == 1 {
			require.Equal(t, "Bearer stale-token", r.Header.Get("Authorization"))
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		require.Equal(t, "Bearer fresh-token", r.Header.Get("Authorization"))
		require.Equal(t, "42", r.URL.Query().Get("githubOwnerId"))
		w.WriteHeader(http.StatusNoContent)
	}))
	t.Cleanup(upstream.Close)

	envDump := filepath.Join(t.TempDir(), "gw-env.txt")
	binDir := t.TempDir()
	script := "#!/bin/sh\nenv > '" + envDump + "'\nexec sleep 5\n"
	require.NoError(t, os.WriteFile(filepath.Join(binDir, "claude"), []byte(script), 0o700))
	t.Setenv("PATH", binDir+":/usr/bin:/bin")

	srv, err := NewServer(ServerOptions{
		BaseDir: shortTempDir(t),
		GatewayUpstream: &GatewayUpstream{
			BaseURL:     upstream.URL,
			Token:       func(context.Context) (string, error) { return "stale-token", nil },
			Refresh:     func(context.Context) (string, error) { return "fresh-token", nil },
			QueryParams: map[string]string{"githubOwnerId": "42"},
			Transport:   upstream.Client().Transport,
		},
	})
	require.NoError(t, err)
	require.NoError(t, srv.Start())
	t.Cleanup(func() { _ = srv.Stop() })

	_, err = srv.CreateSession(CreateSessionRequest{
		ID:      "gw-sess",
		Agent:   "claude-code",
		WorkDir: t.TempDir(),
	})
	require.NoError(t, err)

	var sockPath string
	require.Eventually(t, func() bool {
		raw, rerr := os.ReadFile(envDump)
		if rerr != nil {
			return false
		}
		for _, line := range strings.Split(string(raw), "\n") {
			if val, ok := strings.CutPrefix(line, gatewayclient.EnvSocket+"="); ok && val != "" {
				sockPath = val
				return true
			}
		}
		return false
	}, 5*time.Second, 20*time.Millisecond)

	st, err := os.Stat(sockPath)
	require.NoError(t, err)
	require.Equal(t, os.FileMode(0o600), st.Mode().Perm())

	gc, err := gatewayclient.NewFromSocket(sockPath)
	require.NoError(t, err)
	_, _, err = gc.ListTools(t.Context())
	require.ErrorContains(t, err, "403")
	req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, gc.BaseURL()+"/status", nil)
	require.NoError(t, err)
	resp, err := gc.HTTPClient().Do(req)
	require.NoError(t, err)
	require.NoError(t, resp.Body.Close())
	require.Equal(t, http.StatusNoContent, resp.StatusCode)
	require.Equal(t, int32(2), calls.Load())
}

func TestServerHostGatewayProxyMintsAndRenewsSessionToken(t *testing.T) {
	var nowMu sync.Mutex
	currentTime := time.Date(2026, 12, 28, 12, 0, 0, 0, time.UTC)
	nowFn := func() time.Time {
		nowMu.Lock()
		defer nowMu.Unlock()
		return currentTime
	}
	advance := func(d time.Duration) {
		nowMu.Lock()
		currentTime = currentTime.Add(d)
		nowMu.Unlock()
	}

	var mintCalls atomic.Int32
	var apiCalls atomic.Int32
	var forceNext401 atomic.Bool
	var srvURL string

	upstream := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/manager/agent-hosts/gateway-token" {
			require.Equal(t, "Bearer host-token-xyz", r.Header.Get("Authorization"))
			var body struct {
				SessionID string `json:"sessionId"`
			}
			require.NoError(t, json.NewDecoder(r.Body).Decode(&body))
			require.Equal(t, "remote-srv-42", body.SessionID)
			n := mintCalls.Add(1)
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{
				"token":     fmt.Sprintf("agent-gw-jwt-%d", n),
				"expiresAt": nowFn().Add(5 * time.Minute).Format(time.RFC3339),
			})
			return
		}

		apiCalls.Add(1)
		require.Equal(t, gatewayclient.MCPPath, r.URL.Path)
		require.Equal(t, http.MethodPost, r.Method)
		require.Equal(t, "tenantId=GitHub-42", r.URL.RawQuery)
		require.Equal(t, "remote-srv-42", r.Header.Get(gatewayclient.SessionHeader))
		if forceNext401.Swap(false) {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		wantBearer := fmt.Sprintf("Bearer agent-gw-jwt-%d", mintCalls.Load())
		require.Equal(t, wantBearer, r.Header.Get("Authorization"))
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"jsonrpc": "2.0", "id": 1, "result": map[string]any{"tools": []gatewayclient.Tool{{Name: "get_posture", Description: "Fetch posture"}}},
		})
	}))
	t.Cleanup(upstream.Close)
	srvURL = upstream.URL
	srvHost := strings.TrimPrefix(srvURL, "https://")

	store := agentlink.Store{Dir: t.TempDir()}
	require.NoError(t, store.Save(agentlink.Enrolment{
		Instance:  srvHost,
		HostID:    "host-srv-1",
		Kind:      agentlink.KindServer,
		Token:     "host-token-xyz",
		IssuedAt:  nowFn(),
		ExpiresAt: nowFn().Add(24 * time.Hour),
	}))

	envDump := filepath.Join(t.TempDir(), "srv-gw-env.txt")
	binDir := t.TempDir()
	script := "#!/bin/sh\nenv > '" + envDump + "'\nexec sleep 5\n"
	require.NoError(t, os.WriteFile(filepath.Join(binDir, "claude"), []byte(script), 0o700))
	t.Setenv("PATH", binDir+":/usr/bin:/bin")

	srv, err := NewServer(ServerOptions{
		BaseDir: shortTempDir(t),
		GatewayUpstream: &GatewayUpstream{
			BaseURL:     upstream.URL,
			Token:       func(context.Context) (string, error) { t.Error("used local token"); return "", nil },
			Refresh:     func(context.Context) (string, error) { t.Error("used local refresh"); return "", nil },
			QueryParams: map[string]string{"githubOwnerId": "77"},
			HasHostAuth: func() bool {
				list, lerr := store.List()
				return lerr == nil && len(list) > 0
			},
			MintSessionToken: func(ctx context.Context, linkInstance, remoteID string) (HostGatewayToken, error) {
				e, lerr := store.Load(linkInstance)
				if lerr != nil {
					return HostGatewayToken{}, lerr
				}
				hostAPI := &agentlink.API{Host: e.Instance, HTTP: upstream.Client(), UserAgent: "test-cli"}
				tok, gerr := hostAPI.GatewayToken(ctx, e.Token, remoteID)
				if gerr != nil {
					return HostGatewayToken{}, gerr
				}
				return HostGatewayToken{TenantID: "GitHub-42", Token: tok.Token, ExpiresAt: tok.ExpiresAt, BaseURL: srvURL}, nil
			},
			Transport: upstream.Client().Transport,
			Now:       nowFn,
		},
	})
	require.NoError(t, err)
	require.NoError(t, srv.Start())
	t.Cleanup(func() { _ = srv.Stop() })

	_, err = srv.CreateSession(CreateSessionRequest{
		ID:           "srv-gw-sess",
		Agent:        "claude-code",
		WorkDir:      t.TempDir(),
		RemoteID:     "remote-srv-42",
		LinkInstance: srvHost,
	})
	require.NoError(t, err)

	var sockPath string
	require.Eventually(t, func() bool {
		raw, rerr := os.ReadFile(envDump)
		if rerr != nil {
			return false
		}
		for _, line := range strings.Split(string(raw), "\n") {
			if val, ok := strings.CutPrefix(line, gatewayclient.EnvSocket+"="); ok && val != "" {
				sockPath = val
				return true
			}
		}
		return false
	}, 5*time.Second, 20*time.Millisecond)

	dirInfo, err := os.Stat(filepath.Dir(sockPath))
	require.NoError(t, err)
	require.Equal(t, os.FileMode(0o700), dirInfo.Mode().Perm())
	st, err := os.Stat(sockPath)
	require.NoError(t, err)
	require.Equal(t, os.FileMode(0o600), st.Mode().Perm())

	gc, err := gatewayclient.NewFromSocket(sockPath)
	require.NoError(t, err)

	// 1st call mints JWT #1.
	tools, _, err := gc.ListTools(context.Background())
	require.NoError(t, err)
	require.Len(t, tools, 1)
	require.Equal(t, int32(1), mintCalls.Load())

	// 2nd call at +2m reuses cached JWT #1 (still outside 1m renewal skew before 5m expiry).
	advance(2 * time.Minute)
	_, _, err = gc.ListTools(context.Background())
	require.NoError(t, err)
	require.Equal(t, int32(1), mintCalls.Load())

	// 3rd call at +4m15s (within 1m of 5m expiry) automatically renews to JWT #2.
	advance(2*time.Minute + 15*time.Second)
	_, _, err = gc.ListTools(context.Background())
	require.NoError(t, err)
	require.Equal(t, int32(2), mintCalls.Load())

	// 4th call gets upstream 401 -> forces immediate re-mint to JWT #3 and retries cleanly.
	forceNext401.Store(true)
	_, _, err = gc.ListTools(context.Background())
	require.NoError(t, err)
	require.Equal(t, int32(3), mintCalls.Load())
}

func TestProcessStartupFailureSurfacesSanitizedReasonToRemoteClients(t *testing.T) {
	srv, err := NewServer(ServerOptions{BaseDir: shortTempDir(t)})
	require.NoError(t, err)
	require.NoError(t, srv.Start())
	t.Cleanup(func() { _ = srv.Stop() })

	binDir := t.TempDir()
	failScript := filepath.Join(binDir, "fail-launcher")
	testMarker := "sk-test-" + strings.Repeat("example", 2)
	require.NoError(t, os.WriteFile(failScript, []byte(
		"#!/bin/sh\n"+
			"printf '\\033[31merror: no saved account has confirmed remaining capacity (token="+testMarker+")\\033[0m\\n' >&2\n"+
			"exit 1\n",
	), 0o700))

	_, err = srv.CreateSession(CreateSessionRequest{
		ID:      "fail-startup",
		Agent:   "claude-code",
		Command: failScript,
		WorkDir: t.TempDir(),
	})
	require.NoError(t, err)

	sess, err := srv.lookupSession("fail-startup")
	require.NoError(t, err)
	select {
	case <-sess.done:
	case <-time.After(5 * time.Second):
		t.Fatal("session did not finish")
	}
	require.Equal(t, StatusFailed, sess.journal.Info().Status)

	// Verify local journal exit event includes the actionable ANSI-stripped, masked message.
	events, err := sess.journal.ReplayAfterSeq(0)
	require.NoError(t, err)
	var exitData string
	for _, ev := range events {
		if ev.Kind == EventKindExit {
			exitData = ev.Data
		}
	}
	require.Contains(t, exitData, "exited with code 1:")
	require.Contains(t, exitData, "no saved account has confirmed remaining capacity")
	require.NotContains(t, exitData, "\x1b")
	require.NotContains(t, exitData, testMarker)
	require.LessOrEqual(t, len([]rune(exitData)), maxFailureReasonRunes)

	// Verify ACP terminal status event (sent over agentlink to Web/Desktop/Mobile/Push/Slack) carries it too.
	acpEvents, err := sess.acp.ReplayAfterSeq(0)
	require.NoError(t, err)
	var failedStatus *agentwire.SessionStatus
	for _, ev := range acpEvents {
		if ev.Kind == acpKindStatus {
			var st agentwire.SessionStatus
			require.NoError(t, json.Unmarshal(ev.Payload, &st))
			if st.Status == StatusFailed {
				failedStatus = &st
			}
		}
	}
	require.NotNil(t, failedStatus)
	require.Contains(t, failedStatus.Reason, "no saved account has confirmed remaining capacity")
	require.NotContains(t, failedStatus.Reason, "\x1b")
	require.NotContains(t, failedStatus.Reason, testMarker)
	require.LessOrEqual(t, len([]rune(failedStatus.Reason)), maxFailureReasonRunes)

	// Verify bounding, JWT masking, and empty output fallback directly.
	header := base64.RawURLEncoding.EncodeToString([]byte(`{"typ":"JWT","alg":"test"}`))
	payload := base64.RawURLEncoding.EncodeToString([]byte(`{"sub":"test-user"}`))
	fixture := strings.Join([]string{header, payload, "test-signature"}, ".")
	jwtReason := formatProcessFailureReason(1, "auth failed for Bearer "+fixture+" "+strings.Repeat("x", 300), "")
	require.NotContains(t, jwtReason, header)
	require.NotContains(t, jwtReason, payload)
	require.LessOrEqual(t, len([]rune(jwtReason)), maxFailureReasonRunes)
	require.Equal(t, "exited with code 2", formatProcessFailureReason(2, "", ""))
}

func TestFailureReasonSecretRedactionPatterns(t *testing.T) {
	const marker = "example-redaction-fixture"
	basic := base64.StdEncoding.EncodeToString([]byte("example:" + marker))
	cases := []struct {
		name   string
		input  string
		secret string
	}{
		{name: "NULLIFY_API_KEY env", input: "failed: NULLIFY_API_KEY=" + marker, secret: marker},
		{name: "OPENAI_API_KEY env", input: "err: OPENAI_API_KEY=" + marker, secret: marker},
		{name: "ANTHROPIC_API_KEY env", input: fmt.Sprintf("err: ANTHROPIC_API_KEY=%q", marker), secret: marker},
		{name: "GITHUB_TOKEN env", input: "err: GITHUB_TOKEN=" + marker, secret: marker},
		{name: "CLIENT_SECRET env", input: "err: CLIENT_SECRET=" + marker, secret: marker},
		{name: "DB_PASSWORD env", input: "err: DB_PASSWORD=" + marker, secret: marker},
		{name: "JSON access_token", input: fmt.Sprintf(`{"error":"denied","access_token": %q}`, marker), secret: marker},
		{name: "Basic auth header", input: "Authorization: Basic " + basic, secret: basic},
		{name: "Token auth header", input: "Authorization: Token " + marker, secret: marker},
		{name: "URL userinfo", input: fmt.Sprintf("connect failed: https://alice:%s@proxy.example.com:8443/api", marker), secret: marker},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			masked := maskFailureTokens(tc.input)
			require.NotContains(t, masked, tc.secret, "input=%q masked=%q", tc.input, masked)
			require.Contains(t, masked, "[REDACTED]", "input=%q masked=%q", tc.input, masked)
		})
	}
}

func TestCreateSessionDuplicateIDDoesNotClobberGatewaySock(t *testing.T) {
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	}))
	t.Cleanup(upstream.Close)

	envDump := filepath.Join(t.TempDir(), "dup-gw-env.txt")
	binDir := t.TempDir()
	script := "#!/bin/sh\nenv > '" + envDump + "'\nexec sleep 5\n"
	require.NoError(t, os.WriteFile(filepath.Join(binDir, "claude"), []byte(script), 0o700))
	t.Setenv("PATH", binDir+":/usr/bin:/bin")

	srv, err := NewServer(ServerOptions{
		BaseDir: shortTempDir(t),
		GatewayUpstream: &GatewayUpstream{
			BaseURL:   upstream.URL,
			Token:     func(context.Context) (string, error) { return "tok-1", nil },
			Transport: upstream.Client().Transport,
		},
	})
	require.NoError(t, err)
	require.NoError(t, srv.Start())
	t.Cleanup(func() { _ = srv.Stop() })

	_, err = srv.CreateSession(CreateSessionRequest{
		ID:      "dup-gw-sess",
		Agent:   "claude-code",
		WorkDir: t.TempDir(),
	})
	require.NoError(t, err)

	var sockPath string
	require.Eventually(t, func() bool {
		raw, rerr := os.ReadFile(envDump)
		if rerr != nil {
			return false
		}
		for _, line := range strings.Split(string(raw), "\n") {
			if val, ok := strings.CutPrefix(line, gatewayclient.EnvSocket+"="); ok && val != "" {
				sockPath = val
				return true
			}
		}
		return false
	}, 5*time.Second, 20*time.Millisecond)

	// Attempting to create a second session with the same ID must fail without clobbering gateway.sock.
	_, err = srv.CreateSession(CreateSessionRequest{
		ID:      "dup-gw-sess",
		Agent:   "claude-code",
		WorkDir: t.TempDir(),
	})
	require.ErrorIs(t, err, ErrSessionExists)

	// Original session's gateway proxy socket must still exist and serve requests.
	gc, err := gatewayclient.NewFromSocket(sockPath)
	require.NoError(t, err)
	_, _, err = gc.ListTools(t.Context())
	require.ErrorContains(t, err, "403")
	req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, gc.BaseURL()+"/status", nil)
	require.NoError(t, err)
	resp, err := gc.HTTPClient().Do(req)
	require.NoError(t, err)
	require.NoError(t, resp.Body.Close())
	require.Equal(t, http.StatusNoContent, resp.StatusCode)
}

func TestLinkSupervisorStopAllAndScanDoNotDeadlockOnWake(t *testing.T) {
	srv, err := NewServer(ServerOptions{BaseDir: shortTempDir(t)})
	require.NoError(t, err)
	sup := NewLinkSupervisor(srv, agentlink.Store{Dir: t.TempDir()}, "test-cli", nil, func(string) {})

	// Simulate a running link whose shutdown path calls sup.wakeAll() before closing rl.done.
	done := make(chan struct{})
	cancelCalled := make(chan struct{})
	sup.links["test.nullify.ai"] = &runningLink{
		link: agentlink.New(agentlink.Options{Creds: agentlink.Guest{SessionID: "s-1"}}),
		cancel: func() {
			close(cancelCalled)
			go func() {
				sup.wakeAll()
				close(done)
			}()
		},
		done: done,
	}

	finishedStop := make(chan struct{})
	go func() {
		sup.stopAll()
		close(finishedStop)
	}()

	select {
	case <-finishedStop:
	case <-time.After(3 * time.Second):
		t.Fatal("stopAll deadlocked with wakeAll")
	}
	<-cancelCalled

	// Also test scan() detaching a stale link whose shutdown calls sup.wakeAll().
	done2 := make(chan struct{})
	sup.links["stale.nullify.ai"] = &runningLink{
		link: agentlink.New(agentlink.Options{Creds: agentlink.Guest{SessionID: "s-2"}}),
		cancel: func() {
			go func() {
				sup.wakeAll()
				close(done2)
			}()
		},
		done: done2,
	}
	finishedScan := make(chan struct{})
	go func() {
		sup.scan(context.Background())
		close(finishedScan)
	}()

	select {
	case <-finishedScan:
	case <-time.After(3 * time.Second):
		t.Fatal("scan deadlocked with wakeAll")
	}
}

func TestLinkedGatewayRejectsScopeOverrides(t *testing.T) {
	var attempts, localCalls, mints atomic.Int32
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		attempts.Add(1)
		require.Equal(t, "Bearer scoped", r.Header.Get("Authorization"))
		require.Equal(t, "one", r.Header.Get(gatewayclient.SessionHeader))
		require.Empty(t, r.Header.Get("Cookie"))
		require.Empty(t, r.Header.Get("Validated-Token-Sha256"))
		require.Equal(t, "tenantId=GitHub-42", r.URL.RawQuery)
		w.WriteHeader(http.StatusUnauthorized)
	}))
	defer upstream.Close()
	personal := func(context.Context) (string, error) { localCalls.Add(1); return "personal", nil }
	id, inst := "one", "first"
	p := &sessionGatewayProxy{
		transport: upstream.Client().Transport, now: time.Now,
		sessionMeta: func() (string, string) { return id, inst },
		upstream: &GatewayUpstream{BaseURL: upstream.URL, Token: personal, Refresh: personal,
			MintSessionToken: func(context.Context, string, string) (HostGatewayToken, error) {
				tenant := "GitHub-42"
				if mints.Add(1) > 1 {
					tenant = "GitHub-99"
				}
				return HostGatewayToken{Token: "scoped", ExpiresAt: time.Now().Add(time.Minute), BaseURL: upstream.URL, TenantID: tenant}, nil
			}},
	}
	call := func(method, path string) int {
		req := httptest.NewRequest(method, path, strings.NewReader("{}"))
		req.Header.Set("Cookie", "untrusted")
		req.Header.Set("Authorization", "Bearer personal")
		req.Header.Set("Validated-Token-Sha256", "untrusted")
		req.Header.Set(gatewayclient.SessionHeader, "two")
		out := httptest.NewRecorder()
		p.serveHTTP(out, req)
		return out.Code
	}
	for _, path := range []string{"/other", gatewayclient.MCPPath + "?tenantId=GitHub-99", gatewayclient.MCPPath + "/", gatewayclient.MCPPath + "/../foo", gatewayclient.ToolsPath} {
		require.Equal(t, http.StatusForbidden, call(http.MethodPost, path))
	}
	require.Equal(t, http.StatusForbidden, call(http.MethodGet, gatewayclient.MCPPath))
	require.Zero(t, mints.Load())
	require.Equal(t, http.StatusUnauthorized, call(http.MethodPost, gatewayclient.MCPPath))
	require.EqualValues(t, 2, mints.Load())
	require.EqualValues(t, 1, attempts.Load())
	id, inst = "", ""
	require.Equal(t, http.StatusForbidden, call(http.MethodPost, gatewayclient.MCPPath))
	id, inst = "two", "other"
	require.Equal(t, http.StatusForbidden, call(http.MethodPost, gatewayclient.MCPPath))
	id, inst = "one", "first"
	p.upstream.MintSessionToken = nil
	require.Equal(t, http.StatusBadGateway, call(http.MethodPost, gatewayclient.MCPPath))
	require.Zero(t, localCalls.Load())
}
