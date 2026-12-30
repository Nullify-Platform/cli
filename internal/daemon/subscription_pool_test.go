package daemon

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/nullify-platform/cli/internal/agentlink"
	"github.com/nullify-platform/cli/internal/agentwire"
)

func TestSubscriptionPoolLinkedSessions(t *testing.T) {
	fakeClaude(t)
	fakeCodex(t)
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("USERPROFILE", home)
	t.Setenv("CLAUDE_CONFIG_DIR", "/unrelated")
	t.Setenv("CODEX_HOME", "/unrelated")
	t.Setenv("OPENAI_API_KEY", "ambient")
	t.Setenv("ANTHROPIC_AUTH_TOKEN", "ambient")
	base := filepath.Join(home, ".nullify", "subscriptions")
	for _, dir := range []string{"claude/a", "claude/b", "codex/c", "codex/auto"} {
		require.NoError(t, os.MkdirAll(filepath.Join(base, dir), 0700))
	}

	work, err := filepath.EvalSymlinks(t.TempDir())
	require.NoError(t, err)
	srv, host, store := newLinkTestServer(t)
	cfg := agentlink.Config{AllowedRoots: []string{work}, SubscriptionPools: map[string]map[string][]string{
		testInstance: {"claude-code": {"a", "b"}, "codex": {"c", "auto"}},
	}}
	require.NoError(t, store.SaveConfig(cfg))
	launch := func(id, backend string) (string, string) {
		return host.Start(t.Context(), agentwire.SessionStart{
			SessionID: id, Backend: backend, Mode: "coding", Cwd: work,
			TokenSource: agentwire.TokenSourceCustomer, Actor: agentwire.Actor{UserID: "u1"},
		})
	}
	start := func(id, backend, want string) *managedSession {
		t.Helper()
		local, code := launch(id, backend)
		require.Empty(t, code)
		sess, err := srv.lookupSession(local)
		require.NoError(t, err)
		var env []string
		if backend == "codex" {
			env = sess.drv.(*codexDriver).env
		} else {
			env = sess.proc.spec.env
		}
		require.Contains(t, env, want)
		require.NotContains(t, env, "OPENAI_API_KEY=ambient")
		require.NotContains(t, env, "ANTHROPIC_AUTH_TOKEN=ambient")
		return sess
	}
	a := "CLAUDE_CONFIG_DIR=" + filepath.Join(base, "claude", "a")
	b := "CLAUDE_CONFIG_DIR=" + filepath.Join(base, "claude", "b")
	first := start("S1", "claude-code", a)
	second := start("S2", "claude-code", b)
	original := "CODEX_HOME=" + filepath.Join(base, "codex", "c")
	codex := start("S3", "codex", original)
	require.NoError(t, store.SetSubscriptionPin(testInstance, "codex", "auto"))
	start("S8", "codex", "CODEX_HOME="+filepath.Join(base, "codex", "auto"))
	start("S9", "codex", "CODEX_HOME="+filepath.Join(base, "codex", "auto"))
	require.Contains(t, codex.drv.(*codexDriver).env, original)

	require.NoError(t, srv.StopSession(second.journal.Info().ID, true))
	start("S4", "claude-code", b)
	require.Contains(t, first.proc.spec.env, a)

	require.NoError(t, os.WriteFile(filepath.Join(srv.baseDir, "sessions", "nl-blocked"), nil, 0600))
	_, failed := launch("BLOCKED", "claude-code")
	require.Equal(t, agentlink.AckFailed, failed)
	require.NoError(t, srv.StopSession(first.journal.Info().ID, true))
	start("S7", "claude-code", a)

	cfg.SubscriptionPools[testInstance]["claude-code"] = []string{"a", "missing"}
	require.NoError(t, store.SaveConfig(cfg))
	_, code := launch("S5", "claude-code")
	require.Equal(t, agentlink.AckFailed, code)
	cfg.SubscriptionPools[testInstance]["claude-code"] = nil
	require.NoError(t, store.SaveConfig(cfg))
	_, code = launch("S6", "claude-code")
	require.Equal(t, agentlink.AckFailed, code)

	local, err := srv.CreateSession(CreateSessionRequest{Agent: "claude-code", WorkDir: work})
	require.NoError(t, err)
	sess, err := srv.lookupSession(local.ID)
	require.NoError(t, err)
	require.Contains(t, sess.proc.spec.env, "CLAUDE_CONFIG_DIR=/unrelated")
}

func TestSubscriptionPoolScope(t *testing.T) {
	cfg := agentlink.Config{SubscriptionPools: map[string]map[string][]string{
		testInstance: {"codex": {"only"}},
	}}
	for _, tt := range []struct {
		name, instance, backend, source string
		guest                           bool
		want                            []string
	}{
		{"linked", testInstance, "codex", agentwire.TokenSourceCustomer, false, []string{"only"}},
		{"different backend", testInstance, "claude-code", agentwire.TokenSourceCustomer, false, nil},
		{"other instance", "other.nullify.ai", "codex", agentwire.TokenSourceCustomer, false, nil},
		{"gateway", testInstance, "codex", agentwire.TokenSourceNullify, false, nil},
		{"guest", testInstance, "codex", agentwire.TokenSourceCustomer, true, nil},
	} {
		t.Run(tt.name, func(t *testing.T) {
			h := LinkHost{s: &Server{}, instance: tt.instance, store: agentlink.Store{Dir: t.TempDir()}}
			if tt.guest {
				h.s.guest = &guestSlot{}
			}
			names, err := h.subscriptionPool(cfg, agentwire.SessionStart{TokenSource: tt.source, Backend: tt.backend})
			require.NoError(t, err)
			require.Equal(t, tt.want, names)
		})
	}
}

func TestSubscriptionPoolLivePin(t *testing.T) {
	store := agentlink.Store{Dir: t.TempDir()}
	cfg := agentlink.Config{SubscriptionPools: map[string]map[string][]string{
		testInstance:       {"codex": {"one", "two"}, "claude-code": {"team"}},
		"other.nullify.ai": {"codex": {"three"}},
	}}
	require.NoError(t, store.SaveConfig(cfg))
	h := LinkHost{s: &Server{}, instance: testInstance, store: store}
	start := agentwire.SessionStart{TokenSource: agentwire.TokenSourceCustomer, Backend: "codex"}
	require.NoError(t, store.SetSubscriptionPin(testInstance, "codex", "two"))
	require.NoError(t, store.SetSubscriptionPin(testInstance, "claude-code", "team"))
	names, err := h.subscriptionPool(cfg, start)
	require.NoError(t, err)
	require.Equal(t, []string{"two"}, names)
	h.instance = "other.nullify.ai"
	names, err = h.subscriptionPool(cfg, start)
	require.NoError(t, err)
	require.Equal(t, []string{"three"}, names)
	h.instance = testInstance
	cfg.SubscriptionPools[testInstance]["codex"] = []string{"one"}
	_, err = h.subscriptionPool(cfg, start)
	require.Error(t, err)
	delete(cfg.SubscriptionPools, testInstance)
	_, err = h.subscriptionPool(cfg, start)
	require.Error(t, err)
	require.NoError(t, store.SetSubscriptionPin(testInstance, "codex", ""))
	names, err = h.subscriptionPool(cfg, start)
	require.NoError(t, err)
	require.Nil(t, names)
	require.NoError(t, os.WriteFile(filepath.Join(store.Dir, "subscription-pins.json"), []byte("null"), 0600))
	_, err = h.subscriptionPool(cfg, start)
	require.Error(t, err)
	start.TokenSource = agentwire.TokenSourceNullify
	_, err = h.subscriptionPool(cfg, start)
	require.NoError(t, err)
}
