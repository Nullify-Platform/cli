package daemon

import (
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/nullify-platform/cli/internal/agentlink"
	"github.com/nullify-platform/cli/internal/agentwire"
)

func TestSubscriptionAutoUsesConfirmedCapacity(t *testing.T) {
	now := time.Now()
	cfg := agentlink.Config{SubscriptionUsageCLI: "/local/helper", SubscriptionPools: map[string]map[string][]string{testInstance: {"claude-code": {"a", "b", "c"}}}}
	_, h, _ := newLinkTestServer(t)
	capacity := func(name string, n int) agentwire.SubscriptionCapacity {
		return agentwire.SubscriptionCapacity{Profile: name, AgentBackend: "claude-code", CheckedAt: now.Unix(), State: "available", RemainingPercent: &n}
	}
	entry := &backendCapacity{}
	h.capacity.byBackend = map[string]*backendCapacity{"claude-code": entry}
	entry.rows = []agentwire.SubscriptionCapacity{capacity("a", 13), capacity("b", 55), capacity("c", 55), capacity("other", 99)}
	start := agentwire.SessionStart{Backend: "claude-code", TokenSource: agentwire.TokenSourceCustomer, SubscriptionProfile: "auto"}
	names, err := h.subscriptionPool(cfg, start)
	require.NoError(t, err)
	require.Equal(t, []string{"b", "c"}, names)
	start.SubscriptionProfile = "a"
	names, err = h.subscriptionPool(cfg, start)
	require.NoError(t, err)
	require.Equal(t, []string{"a"}, names)
	entry.rows[0].CheckedAt = now.Add(-11 * time.Minute).Unix()
	_, err = h.subscriptionPool(cfg, start)
	require.Error(t, err)
	start.SubscriptionProfile = "other"
	_, err = h.subscriptionPool(cfg, start)
	require.Error(t, err)
	start.SubscriptionProfile = "auto"
	entry.rows = nil
	_, err = h.subscriptionPool(cfg, start)
	require.Error(t, err)
}

func TestSubscriptionCapacityIndependentBackends(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("shell fixture")
	}

	dir := t.TempDir()
	helper := filepath.Join(dir, "usage")
	require.NoError(t, os.WriteFile(helper, []byte(`#!/bin/sh
if [ "$3" = claude ]; then
  touch "$0.waiting"
  while [ ! -f "$0.release" ]; do sleep 0.05; done
fi
printf '[{"profile":"%s","windows":[{"window":"Current week","used_percent":20}]}]' "$4"
`), 0700))

	cfg := agentlink.Config{SubscriptionUsageCLI: helper, SubscriptionPools: map[string]map[string][]string{
		testInstance: {"claude-code": {"team"}, "codex": {"work"}},
	}}
	h := LinkHost{s: &Server{}, instance: testInstance, store: agentlink.Store{Dir: dir}, config: func() (agentlink.Config, error) { return cfg, nil }}

	require.Empty(t, h.SubscriptionCapacity(t.Context()))
	require.Eventually(t, func() bool {
		_, err := os.Stat(helper + ".waiting")
		rows := h.SubscriptionCapacity(t.Context())
		return err == nil && len(rows) == 1 && rows[0].AgentBackend == "codex" && rows[0].Available(time.Now())
	}, 5*time.Second, 20*time.Millisecond)

	start := agentwire.SessionStart{Backend: "codex", TokenSource: agentwire.TokenSourceCustomer}
	names, err := h.subscriptionPool(cfg, start)
	require.NoError(t, err)
	require.Equal(t, []string{"work"}, names)

	require.NoError(t, os.WriteFile(helper+".release", nil, 0600))
	require.Eventually(t, func() bool {
		rows := h.SubscriptionCapacity(t.Context())
		return len(rows) == 2 && rows[0].AgentBackend == "claude-code" && rows[0].Available(time.Now())
	}, 5*time.Second, 20*time.Millisecond)
}

func TestSubscriptionReportingLimitsByBackend(t *testing.T) {
	store := agentlink.Store{Dir: t.TempDir()}
	pools := map[string][]string{"codex": {"work"}, "claude-code": {"auto"}}
	cfg := agentlink.Config{SubscriptionUsageCLI: "/local/helper", SubscriptionPools: map[string]map[string][]string{testInstance: pools}}

	_, err := store.SubscriptionSelection(cfg, testInstance, "claude-code")
	require.ErrorContains(t, err, "rename the auto profile")
	sel, err := store.SubscriptionSelection(cfg, testInstance, "codex")
	require.NoError(t, err)
	require.Equal(t, []string{"work"}, sel.Profiles)

	pools["claude-code"] = nil
	for i := range 16 {
		pools["claude-code"] = append(pools["claude-code"], strconv.Itoa(i))
	}
	_, err = store.SubscriptionSelection(cfg, testInstance, "claude-code")
	require.NoError(t, err)
	pools["claude-code"] = append(pools["claude-code"], "extra")
	_, err = store.SubscriptionSelection(cfg, testInstance, "claude-code")
	require.ErrorContains(t, err, "16 profiles")
}
