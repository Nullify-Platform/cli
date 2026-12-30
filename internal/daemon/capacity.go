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
	mu        sync.Mutex
	byBackend map[string]*backendCapacity
}

type backendCapacity struct {
	loading bool
	next    time.Time
	rows    []agentwire.SubscriptionCapacity
}

// SubscriptionCapacity refreshes each backend separately so slow checks do not delay other backends.
func (h *LinkHost) SubscriptionCapacity(ctx context.Context) []agentwire.SubscriptionCapacity {
	if h.s.guest != nil || h.config == nil {
		return nil
	}
	cfg, err := h.config()
	if err != nil || cfg.SubscriptionUsageCLI == "" {
		return nil
	}

	var rows []agentwire.SubscriptionCapacity
	for _, backend := range []string{"claude-code", "codex"} {
		sel, err := h.store.SubscriptionSelection(cfg, h.instance, backend)
		if err != nil || len(sel.Profiles) == 0 {
			continue
		}
		rows = append(rows, h.capacity.report(ctx, cfg.SubscriptionUsageCLI, backend, sel)...)
	}
	return rows
}

func (cache *subscriptionCache) report(ctx context.Context, helper, backend string, sel agentlink.SubscriptionSelection) []agentwire.SubscriptionCapacity {
	cache.mu.Lock()
	defer cache.mu.Unlock()
	if cache.byBackend == nil {
		cache.byBackend = make(map[string]*backendCapacity)
	}
	entry := cache.byBackend[backend]
	if entry == nil {
		entry = &backendCapacity{}
		cache.byBackend[backend] = entry
	}
	if !entry.loading && !time.Now().Before(entry.next) {
		entry.loading = true
		go func() {
			check, cancel := context.WithTimeout(providerhome.WithUsageCLI(ctx, helper), 90*time.Second)
			defer cancel()
			rows := providerhome.LoadCapacity(check, backend, sel.Profiles)

			cache.mu.Lock()
			defer cache.mu.Unlock()
			entry.loading = false
			if ctx.Err() == nil {
				entry.rows = rows
				entry.next = time.Now().Add(3 * time.Minute)
			}
		}()
	}

	var rows []agentwire.SubscriptionCapacity
	for _, row := range entry.rows {
		if slices.Contains(sel.Profiles, row.Profile) {
			row.Selected = sel.Selected == row.Profile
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
	entry := h.capacity.byBackend[backend]
	if entry != nil {
		for _, row := range entry.rows {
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
	}
	if len(best) == 0 {
		return nil, errors.New("no confirmed subscription capacity; check daemon subscriptions list and daemon login")
	}
	return best, nil
}
