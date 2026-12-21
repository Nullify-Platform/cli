package pkgpolicy

import (
	"context"

	"github.com/nullify-platform/cli/internal/api"
	"github.com/nullify-platform/cli/internal/firewallcache"
)

const maxPolicyCacheBytes = 64 << 10

// WithNoCache returns a context that bypasses the on-disk policy cache.
func WithNoCache(ctx context.Context) context.Context {
	return firewallcache.WithNoCache(ctx)
}

// FetchPolicySettingsCached reads Package Firewall enforcement settings using a 60s
// atomic on-disk cache keyed by API host and tenant parameters.
func FetchPolicySettingsCached(ctx context.Context, apiClient *api.Client) (PolicySettings, error) {
	return firewallcache.Fetch(ctx, "pkg", maxPolicyCacheBytes, apiClient, nil, func(ctx context.Context) (PolicySettings, error) {
		return FetchPolicySettings(ctx, apiClient)
	})
}
