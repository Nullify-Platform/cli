package release

import (
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/nullify-platform/cli/selfhosted/trust"
)

// retired returns the key of s trusted from 2026-01-01 until 2026-06-01.
func retired(s signer) trust.Key {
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
		{name: "signed after the key retired", generated: time.Date(2026, 7, 1, 0, 0, 0, 0, time.UTC), wantErr: trust.ErrKeyNotValid},
		{name: "signed before the key was valid", generated: time.Date(2025, 12, 1, 0, 0, 0, 0, time.UTC), wantErr: trust.ErrKeyNotValid},
		{name: "generated far after now", generated: now.Add(MaxClockSkew + time.Hour), wantErr: ErrInvalidManifest},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			raw := mustJSON(t, testIndex(tt.generated, entry("1.2.0", []byte("a"))))
			_, err := VerifyIndex(trust.KeySet{retired(s)}, now, raw, s.sign(t, raw))
			require.ErrorIs(t, err, tt.wantErr)
		})
	}
}

func TestVerifyManifestAtItsPublicationTime(t *testing.T) {
	s := newSigner(t)
	now := time.Date(2026, 12, 15, 0, 0, 0, 0, time.UTC)
	inWindow := time.Date(2026, 3, 1, 0, 0, 0, 0, time.UTC)

	tests := []struct {
		name    string
		at      time.Time
		wantErr error
	}{
		{name: "the index entry gives the time", at: inWindow},
		{name: "no signed time, checked now", at: now, wantErr: trust.ErrKeyNotValid},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			m := testManifest(s, "1.2.0", []byte("chart"))
			raw := mustJSON(t, m)
			_, err := VerifyManifest(trust.KeySet{retired(s)}, tt.at, raw, s.sign(t, raw))
			require.ErrorIs(t, err, tt.wantErr)
		})
	}
}

// cacheWithRelease caches an index generated at generated that pins pinned for 1.2.0, published at generated,
// and release.json raw of 1.2.0 with its signature.
func cacheWithRelease(t *testing.T, s signer, keys trust.KeySet, generated time.Time, pinned, raw []byte) *Cache {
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
		keys    trust.KeySet
		pinned  []byte
		wantErr error
	}{
		{name: "pinned release.json", keys: trust.KeySet{s.key}, pinned: raw},
		{name: "signed release.json the index does not pin", keys: trust.KeySet{s.key}, pinned: otherRaw, wantErr: ErrDigestMismatch},
		{name: "retired key, index publication time in its window", keys: trust.KeySet{retired(s)}, pinned: raw},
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
			_, err := cache.StoreIndex(trust.KeySet{old.key}, now, cachedRaw, old.sign(t, cachedRaw))
			require.NoError(t, err)

			raw := mustJSON(t, tt.fresh)
			_, err = cache.StoreIndex(trust.KeySet{current.key}, now, raw, current.sign(t, raw))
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
	require.NoError(t, cache.writeIndex(signedIndex{Index: []byte("{")}))

	raw := mustJSON(t, testIndex(now, entry("1.2.0", []byte("a"))))
	_, err := cache.StoreIndex(trust.KeySet{s.key}, now, raw, s.sign(t, raw))
	require.NoError(t, err)
}
