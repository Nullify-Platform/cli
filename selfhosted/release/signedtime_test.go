package release

import (
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

// retired returns the key of s trusted from 2026-01-01 until 2026-06-01.
func retired(s signer) Key {
	key := s.key
	key.NotBefore = time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	key.NotAfter = time.Date(2026, 6, 1, 0, 0, 0, 0, time.UTC)
	return key
}

func TestVerifyIndexAtItsGeneratedTime(t *testing.T) {
	s := newSigner(t)
	now := time.Date(2026, 12, 15, 0, 0, 0, 0, time.UTC)

	tests := []struct {
		name      string
		generated time.Time
		wantErr   error
	}{
		{name: "signed while the key was valid", generated: time.Date(2026, 3, 1, 0, 0, 0, 0, time.UTC)},
		{name: "signed after the key retired", generated: time.Date(2026, 7, 1, 0, 0, 0, 0, time.UTC), wantErr: ErrNoTrustedKeys},
		{name: "signed before the key was valid", generated: time.Date(2025, 12, 1, 0, 0, 0, 0, time.UTC), wantErr: ErrNoTrustedKeys},
		{name: "generated far after now", generated: now.Add(MaxClockSkew + time.Hour), wantErr: ErrInvalidManifest},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			raw := mustJSON(t, testIndex(tt.generated, entry("1.2.0", []byte("a"))))
			_, err := VerifyIndex(Keys{retired(s)}, now, raw, s.sign(t, raw))
			require.ErrorIs(t, err, tt.wantErr)
		})
	}
}

func TestVerifyManifestAtItsPublicationTime(t *testing.T) {
	s := newSigner(t)
	now := time.Date(2026, 12, 15, 0, 0, 0, 0, time.UTC)
	inWindow := time.Date(2026, 3, 1, 0, 0, 0, 0, time.UTC)

	tests := []struct {
		name      string
		published time.Time
		at        time.Time
		wantErr   error
	}{
		{name: "release.json signs its time", published: inWindow, at: now},
		{name: "the index entry gives the time", at: inWindow},
		{name: "no signed time, checked now", at: now, wantErr: ErrNoTrustedKeys},
		{name: "release.json time wins over at", published: time.Date(2026, 8, 1, 0, 0, 0, 0, time.UTC), at: inWindow, wantErr: ErrNoTrustedKeys},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			m := testManifest(s, "1.2.0", []byte("chart"))
			m.PublishedAt = tt.published
			raw := mustJSON(t, m)
			_, err := VerifyManifest(Keys{retired(s)}, tt.at, raw, s.sign(t, raw))
			require.ErrorIs(t, err, tt.wantErr)
		})
	}
}

// cacheWithRelease caches an index generated at generated that pins pinned for 1.2.0, published at generated,
// and release.json raw of 1.2.0 with its signature.
func cacheWithRelease(t *testing.T, s signer, keys Keys, generated time.Time, pinned, raw []byte) *Cache {
	t.Helper()
	cache := NewCache(t.TempDir())
	pin := entry("1.2.0", pinned)
	pin.PublishedAt = generated
	index := testIndex(generated, pin)
	indexRaw := mustJSON(t, index)
	_, err := cache.StoreIndex(keys, generated, indexRaw, s.sign(t, indexRaw))
	require.NoError(t, err)
	_, err = cache.WriteFile("1.2.0", ManifestFile, raw)
	require.NoError(t, err)
	_, err = cache.WriteFile("1.2.0", ManifestSignatureFile, s.sign(t, raw))
	require.NoError(t, err)
	return cache
}

func TestCacheManifestChecksTheIndexPin(t *testing.T) {
	s := newSigner(t)
	now := time.Date(2026, 12, 15, 0, 0, 0, 0, time.UTC)
	raw := mustJSON(t, testManifest(s, "1.2.0", []byte("chart")))
	other := testManifest(s, "1.2.0", []byte("other chart"))
	otherRaw := mustJSON(t, other)

	tests := []struct {
		name    string
		keys    Keys
		pinned  []byte
		wantErr error
	}{
		{name: "pinned release.json", keys: Keys{s.key}, pinned: raw},
		{name: "signed release.json the index does not pin", keys: Keys{s.key}, pinned: otherRaw, wantErr: ErrDigestMismatch},
		{name: "retired key, index publication time in its window", keys: Keys{retired(s)}, pinned: raw},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			generated := time.Date(2026, 3, 1, 0, 0, 0, 0, time.UTC)
			cache := cacheWithRelease(t, s, tt.keys, generated, tt.pinned, raw)

			_, err := cache.Manifest(tt.keys, now, "1.2.0")
			require.ErrorIs(t, err, tt.wantErr)
		})
	}
}

func TestStoreIndexKeepsAnIndexThatNoLongerVerifiesAsTheFloor(t *testing.T) {
	old := newSigner(t)
	current := newSigner(t)
	now := time.Date(2026, 12, 15, 0, 0, 0, 0, time.UTC)
	day := time.Date(2026, 12, 10, 0, 0, 0, 0, time.UTC)
	cachedRaw := mustJSON(t, testIndex(day, entry("1.3.0", []byte("b"))))

	tests := []struct {
		name    string
		fresh   *Index
		wantErr error
	}{
		{name: "older index", fresh: testIndex(day.Add(-time.Hour), entry("1.2.0", []byte("a"))), wantErr: ErrIndexReplayed},
		{name: "newer index", fresh: testIndex(day.Add(time.Hour), entry("1.3.0", []byte("b")), entry("1.4.0", []byte("c")))},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			cache := NewCache(t.TempDir())
			_, err := cache.StoreIndex(Keys{old.key}, now, cachedRaw, old.sign(t, cachedRaw))
			require.NoError(t, err)

			raw := mustJSON(t, tt.fresh)
			_, err = cache.StoreIndex(Keys{current.key}, now, raw, current.sign(t, raw))
			require.ErrorIs(t, err, tt.wantErr)
			if err != nil {
				require.NotContains(t, err.Error(), "remove")
			}
		})
	}
}

func TestStoreIndexReplacesAnIndexThatDoesNotDecode(t *testing.T) {
	s := newSigner(t)
	now := time.Date(2026, 12, 15, 0, 0, 0, 0, time.UTC)
	cache := NewCache(t.TempDir())
	require.NoError(t, os.MkdirAll(cache.Root(), 0o700))
	require.NoError(t, os.WriteFile(filepath.Join(cache.Root(), indexFile), []byte("{"), 0o600))

	raw := mustJSON(t, testIndex(now, entry("1.2.0", []byte("a"))))
	_, err := cache.StoreIndex(Keys{s.key}, now, raw, s.sign(t, raw))
	require.NoError(t, err)
}
