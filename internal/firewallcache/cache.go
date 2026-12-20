// Package firewallcache provides a shared on-disk short-TTL cache and validation helpers for firewall policies.
package firewallcache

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

// DefaultTTL is the lifetime of a cached firewall policy on disk.
const DefaultTTL = 60 * time.Second

type noCacheKey struct{}

// WithNoCache returns a context that bypasses the on-disk firewall policy cache.
func WithNoCache(ctx context.Context) context.Context {
	return context.WithValue(ctx, noCacheKey{}, true)
}

// Bypassed reports whether the on-disk firewall policy cache is bypassed by ctx or NULLIFY_FIREWALL_NO_CACHE=1.
func Bypassed(ctx context.Context) bool {
	if ctx != nil {
		if v, ok := ctx.Value(noCacheKey{}).(bool); ok && v {
			return true
		}
	}
	return os.Getenv("NULLIFY_FIREWALL_NO_CACHE") == "1"
}

type envelope[T any] struct {
	FetchedAt time.Time `json:"fetchedAt"`
	Value     T         `json:"value"`
}

// Path returns the cache file path for kind scoped to the API host and tenant parameters of client.
func Path(kind string, client *api.Client) (string, error) {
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
	return filepath.Join(home, ".nullify", "cache", "firewall-policy-"+kind+"-"+sum+".json"), nil
}

// Read loads a cached entry from path when it exists, fits within maxBytes, is within DefaultTTL of now, and passes valid.
func Read[T any](path string, maxBytes int64, now time.Time, valid func(T) bool) (T, bool) {
	var zero T
	info, err := os.Lstat(path)
	if err != nil || !info.Mode().IsRegular() || info.Size() <= 0 || info.Size() > maxBytes {
		return zero, false
	}
	f, err := os.Open(path)
	if err != nil {
		return zero, false
	}
	defer func() { _ = f.Close() }()

	data, err := io.ReadAll(io.LimitReader(f, maxBytes+1))
	if err != nil || int64(len(data)) > maxBytes {
		return zero, false
	}
	var env envelope[T]
	if err := json.Unmarshal(data, &env); err != nil {
		return zero, false
	}
	age := now.Sub(env.FetchedAt)
	if env.FetchedAt.IsZero() || age < -5*time.Second || age > DefaultTTL {
		return zero, false
	}
	if valid != nil && !valid(env.Value) {
		return zero, false
	}
	return env.Value, true
}

// Write atomically persists value to path with 0600 permissions.
func Write[T any](path, kind string, value T, now time.Time) {
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return
	}
	payload, err := json.Marshal(envelope[T]{
		FetchedAt: now.UTC(),
		Value:     value,
	})
	if err != nil {
		return
	}
	tmp, err := os.CreateTemp(dir, ".firewall-policy-"+kind+"-*.tmp")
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

// Fetch returns a cached value for kind and client when valid and not bypassed, or calls fetch and caches the result.
func Fetch[T any](
	ctx context.Context,
	kind string,
	maxBytes int64,
	client *api.Client,
	valid func(T) bool,
	fetch func(context.Context) (T, error),
) (T, error) {
	bypass := Bypassed(ctx)
	if !bypass {
		if path, err := Path(kind, client); err == nil {
			if val, ok := Read(path, maxBytes, time.Now(), valid); ok {
				return val, nil
			}
		}
	}

	val, err := fetch(ctx)
	if err != nil {
		return val, err
	}
	if !bypass {
		if path, pathErr := Path(kind, client); pathErr == nil {
			Write(path, kind, val, time.Now())
		}
	}
	return val, nil
}
