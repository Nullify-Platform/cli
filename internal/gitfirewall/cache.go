package gitfirewall

import (
	"context"

	"github.com/nullify-platform/cli/internal/api"
	"github.com/nullify-platform/cli/internal/firewallcache"
)

const maxPolicyCacheBytes = 128 << 10

// WithNoCache returns a context that bypasses the on-disk policy cache.
func WithNoCache(ctx context.Context) context.Context {
	return firewallcache.WithNoCache(ctx)
}

type cachedPolicy struct {
	Revision int64  `json:"revision"`
	Policy   Policy `json:"policy"`
}

// FetchPolicyCached returns the tenant Git firewall policy using a short-TTL (60s) on-disk cache
// keyed by API host and tenant parameters. Cache hits are bypassed when WithNoCache(ctx) or
// NULLIFY_FIREWALL_NO_CACHE=1 is set.
func FetchPolicyCached(ctx context.Context, client *api.Client) (Policy, error) {
	entry, err := firewallcache.Fetch(
		ctx,
		"git",
		maxPolicyCacheBytes,
		client,
		func(c cachedPolicy) bool {
			return c.Policy.Kind == "git-firewall-policy" && c.Policy.Version == 1
		},
		func(ctx context.Context) (cachedPolicy, error) {
			p, fetchErr := FetchPolicy(ctx, client)
			if fetchErr != nil {
				return cachedPolicy{}, fetchErr
			}
			return cachedPolicy{Revision: p.Revision, Policy: p}, nil
		},
	)
	if err != nil {
		return Policy{}, err
	}
	entry.Policy.Revision = entry.Revision
	return entry.Policy.withRequiredBlocks(), nil
}
