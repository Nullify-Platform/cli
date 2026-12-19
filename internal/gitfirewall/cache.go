package gitfirewall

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
	maxPolicyCacheBytes = 128 << 10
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

type cachedPolicyEnvelope struct {
	FetchedAt time.Time `json:"fetchedAt"`
	Revision  int64     `json:"revision"`
	Policy    Policy    `json:"policy"`
}

func policyCachePath(client *api.Client) (string, error) {
	if client == nil || client.BaseURL == "" {
		return "", errors.New("missing client")
	}
	home, err := os.UserHomeDir()
	if err != nil || home == "" {
		return "", errors.New("missing home directory")
	}
	h := sha256.New()
	_, _ = h.Write([]byte(strings.TrimRight(strings.ToLower(client.BaseURL), "/")))
	_, _ = h.Write([]byte{0})
	for _, k := range slices.Sorted(maps.Keys(client.DefaultParams)) {
		_, _ = h.Write([]byte(k))
		_, _ = h.Write([]byte{'='})
		_, _ = h.Write([]byte(client.DefaultParams[k]))
		_, _ = h.Write([]byte{0})
	}
	sum := hex.EncodeToString(h.Sum(nil))[:24]
	return filepath.Join(home, ".nullify", "cache", "firewall-policy-git-"+sum+".json"), nil
}

func readCachedPolicy(path string, now time.Time) (Policy, bool) {
	info, err := os.Lstat(path)
	if err != nil || !info.Mode().IsRegular() || info.Size() <= 0 || info.Size() > maxPolicyCacheBytes {
		return Policy{}, false
	}
	f, err := os.Open(path)
	if err != nil {
		return Policy{}, false
	}
	defer func() { _ = f.Close() }()

	data, err := io.ReadAll(io.LimitReader(f, maxPolicyCacheBytes+1))
	if err != nil || len(data) > maxPolicyCacheBytes {
		return Policy{}, false
	}
	var env cachedPolicyEnvelope
	if err := json.Unmarshal(data, &env); err != nil {
		return Policy{}, false
	}
	age := now.Sub(env.FetchedAt)
	if env.FetchedAt.IsZero() || age < -5*time.Second || age > policyCacheTTL {
		return Policy{}, false
	}
	env.Policy.Revision = env.Revision
	if env.Policy.Kind != "git-firewall-policy" || env.Policy.Version != 1 {
		return Policy{}, false
	}
	return env.Policy, true
}

func writeCachedPolicy(path string, p Policy, now time.Time) {
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return
	}
	payload, err := json.Marshal(cachedPolicyEnvelope{
		FetchedAt: now.UTC(),
		Revision:  p.Revision,
		Policy:    p,
	})
	if err != nil {
		return
	}
	tmp, err := os.CreateTemp(dir, ".firewall-policy-git-*.tmp")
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

// FetchPolicyCached returns the tenant Git firewall policy using a short-TTL (60s) on-disk cache
// keyed by API host and tenant parameters. Cache hits are bypassed when WithNoCache(ctx) or
// NULLIFY_FIREWALL_NO_CACHE=1 is set.
func FetchPolicyCached(ctx context.Context, client *api.Client) (Policy, error) {
	if !cacheBypassed(ctx) {
		if path, err := policyCachePath(client); err == nil {
			if p, ok := readCachedPolicy(path, time.Now()); ok {
				return p, nil
			}
		}
	}

	p, err := FetchPolicy(ctx, client)
	if err != nil {
		return Policy{}, err
	}
	if !cacheBypassed(ctx) {
		if path, pathErr := policyCachePath(client); pathErr == nil {
			writeCachedPolicy(path, p, time.Now())
		}
	}
	return p, nil
}
