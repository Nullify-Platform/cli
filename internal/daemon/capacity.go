package daemon

import (
	"context"
	"errors"
	"slices"
	"sync"
	"time"

	"github.com/nullify-platform/cli/internal/agentlink"
	"github.com/nullify-platform/cli/internal/agentwire"
	"github.com/nullify-platform/cli/internal/providerhome"
)

type subscriptionCache struct {
	mu      sync.Mutex
	loading bool
	next    time.Time
	rows    []agentwire.SubscriptionCapacity
}

// SubscriptionCapacity refreshes in the background so a provider cannot stall a heartbeat.
func (h *LinkHost) SubscriptionCapacity(ctx context.Context) []agentwire.SubscriptionCapacity {
	if h.s.guest != nil || h.config == nil {
		return nil
	}
	cfg, err := h.config()
	if err != nil || cfg.SubscriptionUsageCLI == "" {
		return nil
	}
	var current []agentlink.SubscriptionSelection
	backends := []string{"claude-code", "codex"}
	for _, backend := range backends {
		sel, err := h.store.SubscriptionSelection(cfg, h.instance, backend)
		if err != nil {
			return nil
		}
		current = append(current, sel)
	}
	cache := &h.capacity
	cache.mu.Lock()
	defer cache.mu.Unlock()
	if !cache.loading && !time.Now().Before(cache.next) {
		cache.loading = true
		go func() {
			check, cancel := context.WithTimeout(providerhome.WithUsageCLI(ctx, cfg.SubscriptionUsageCLI), 90*time.Second)
			defer cancel()
			var rows []agentwire.SubscriptionCapacity
			for i, backend := range backends {
				if len(current[i].Profiles) > 0 {
					rows = append(rows, providerhome.LoadCapacity(check, backend, current[i].Profiles)...)
				}
			}
			cache.mu.Lock()
			defer cache.mu.Unlock()
			cache.loading = false
			if ctx.Err() == nil {
				cache.rows = rows
				cache.next = time.Now().Add(3 * time.Minute)
			}
		}()
	}
	var rows []agentwire.SubscriptionCapacity
	for _, row := range cache.rows {
		i := slices.Index(backends, row.AgentBackend)
		if i >= 0 && slices.Contains(current[i].Profiles, row.Profile) {
			row.Selected = current[i].Selected == row.Profile
			rows = append(rows, row)
		}
	}
	return rows
}

func (h *LinkHost) availableProfiles(backend string, names []string) ([]string, error) {
	h.capacity.mu.Lock()
	defer h.capacity.mu.Unlock()
	var best []string
	percent := 0
	now := time.Now()
	for _, row := range h.capacity.rows {
		if row.AgentBackend != backend || !slices.Contains(names, row.Profile) || !row.Available(now) {
			continue
		}
		if *row.RemainingPercent > percent {
			best = nil
			percent = *row.RemainingPercent
		}
		if *row.RemainingPercent == percent {
			best = append(best, row.Profile)
		}
	}
	if len(best) == 0 {
		return nil, errors.New("no confirmed subscription capacity; check daemon subscriptions list and daemon login")
	}
	return best, nil
}
