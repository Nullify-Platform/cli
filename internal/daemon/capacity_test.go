package daemon

import (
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
	h.capacity.rows = []agentwire.SubscriptionCapacity{capacity("a", 13), capacity("b", 55), capacity("c", 55), capacity("other", 99)}
	start := agentwire.SessionStart{Backend: "claude-code", TokenSource: agentwire.TokenSourceCustomer, SubscriptionProfile: "auto"}
	names, err := h.subscriptionPool(cfg, start)
	require.NoError(t, err)
	require.Equal(t, []string{"b", "c"}, names)
	start.SubscriptionProfile = "a"
	names, err = h.subscriptionPool(cfg, start)
	require.NoError(t, err)
	require.Equal(t, []string{"a"}, names)
	h.capacity.rows[0].CheckedAt = now.Add(-11 * time.Minute).Unix()
	_, err = h.subscriptionPool(cfg, start)
	require.Error(t, err)
	start.SubscriptionProfile = "other"
	_, err = h.subscriptionPool(cfg, start)
	require.Error(t, err)
	start.SubscriptionProfile = "auto"
	h.capacity.rows = nil
	_, err = h.subscriptionPool(cfg, start)
	require.Error(t, err)
}
