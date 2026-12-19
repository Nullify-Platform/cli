package pkgpolicy

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/nullify-platform/cli/internal/api"
)

const (
	policyCacheTTL      = 60 * time.Second
	maxPolicyCacheBytes = 64 << 10
)

type noCacheKey struct{}

// WithNoCache returns a context that bypasses the on-disk policy cache.
func WithNoCache(ctx context.Context) context.Context {
	return context.WithValue(ctx, noCacheKey{}, true)
}

func cacheBypassed(ctx context.Context) bool {
	if v, ok := ctx.Value(noCacheKey{}).(bool); ok && v {
		return true
	}
	return os.Getenv("NULLIFY_FIREWALL_NO_CACHE") == "1"
}

type cachedPolicySettings struct {
	FetchedAt time.Time      `json:"fetchedAt"`
	Settings  PolicySettings `json:"settings"`
}

func policySettingsCachePath(apiClient *api.Client) (string, error) {
	if apiClient == nil || apiClient.BaseURL == "" {
		return "", errors.New("missing client")
	}
	home, err := os.UserHomeDir()
	if err != nil || home == "" {
		return "", errors.New("missing home directory")
	}
	h := sha256.New()
	_, _ = h.Write([]byte(strings.TrimRight(strings.ToLower(apiClient.BaseURL), "/")))
	_, _ = h.Write([]byte{0})
	for _, k := range slices.Sorted(maps.Keys(apiClient.DefaultParams)) {
		_, _ = h.Write([]byte(k))
		_, _ = h.Write([]byte{'='})
		_, _ = h.Write([]byte(apiClient.DefaultParams[k]))
		_, _ = h.Write([]byte{0})
	}
	sum := hex.EncodeToString(h.Sum(nil))[:24]
	return filepath.Join(home, ".nullify", "cache", "firewall-policy-pkg-"+sum+".json"), nil
}

func readCachedPolicySettings(path string, now time.Time) (PolicySettings, bool) {
	info, err := os.Lstat(path)
	if err != nil || !info.Mode().IsRegular() || info.Size() <= 0 || info.Size() > maxPolicyCacheBytes {
		return PolicySettings{}, false
	}
	f, err := os.Open(path)
	if err != nil {
		return PolicySettings{}, false
	}
	defer func() { _ = f.Close() }()

	data, err := io.ReadAll(io.LimitReader(f, maxPolicyCacheBytes+1))
	if err != nil || len(data) > maxPolicyCacheBytes {
		return PolicySettings{}, false
	}
	var env cachedPolicySettings
	if err := json.Unmarshal(data, &env); err != nil {
		return PolicySettings{}, false
	}
	age := now.Sub(env.FetchedAt)
	if env.FetchedAt.IsZero() || age < -5*time.Second || age > policyCacheTTL {
		return PolicySettings{}, false
	}
	return env.Settings, true
}

func writeCachedPolicySettings(path string, s PolicySettings, now time.Time) {
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return
	}
	payload, err := json.Marshal(cachedPolicySettings{
		FetchedAt: now.UTC(),
		Settings:  s,
	})
	if err != nil {
		return
	}
	tmp, err := os.CreateTemp(dir, ".firewall-policy-pkg-*.tmp")
	if err != nil {
		return
	}
	tmpName := tmp.Name()
	if err := tmp.Chmod(0o600); err != nil {
		_ = tmp.Close()
		_ = os.Remove(tmpName)
		return
	}
	if _, err := tmp.Write(payload); err != nil {
		_ = tmp.Close()
		_ = os.Remove(tmpName)
		return
	}
	if err := tmp.Close(); err != nil {
		_ = os.Remove(tmpName)
		return
	}
	if err := os.Rename(tmpName, path); err != nil {
		_ = os.Remove(tmpName)
	}
}

// FetchPolicySettingsCached reads Package Firewall v2 enforcement settings using a 60s
// atomic on-disk cache keyed by API host and tenant parameters.
func FetchPolicySettingsCached(ctx context.Context, apiClient *api.Client) (PolicySettings, error) {
	if !cacheBypassed(ctx) {
		if path, err := policySettingsCachePath(apiClient); err == nil {
			if s, ok := readCachedPolicySettings(path, time.Now()); ok {
				return s, nil
			}
		}
	}

	s, err := FetchPolicySettings(ctx, apiClient)
	if err != nil {
		return s, err
	}
	if !cacheBypassed(ctx) {
		if path, pathErr := policySettingsCachePath(apiClient); pathErr == nil {
			writeCachedPolicySettings(path, s, time.Now())
		}
	}
	return s, nil
}
