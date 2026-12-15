package release

import (
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

func TestStoreIndexRefusesReplay(t *testing.T) {
	s := newSigner(t)
	now := time.Now()
	day := time.Date(2026, 12, 10, 0, 0, 0, 0, time.UTC)
	cachedIndex := testIndex(day, entry("1.2.0", []byte("a")), entry("1.3.0", []byte("b")))

	tests := []struct {
		name    string
		fresh   *Index
		wantErr error
	}{
		{name: "newer index", fresh: testIndex(day.Add(24*time.Hour), entry("1.2.0", []byte("a")), entry("1.3.0", []byte("b")), entry("1.4.0", []byte("c")))},
		{name: "same index again", fresh: cachedIndex},
		{name: "generated earlier", fresh: testIndex(day.Add(-24*time.Hour), entry("1.2.0", []byte("a")), entry("1.3.0", []byte("b"))), wantErr: ErrIndexReplayed},
		{name: "later but older latest release", fresh: testIndex(day.Add(time.Hour), entry("1.2.0", []byte("a"))), wantErr: ErrIndexReplayed},
		{name: "later but empty", fresh: testIndex(day.Add(time.Hour)), wantErr: ErrIndexReplayed},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			cache := NewCache(t.TempDir())
			cachedRaw := mustJSON(t, cachedIndex)
			_, err := cache.StoreIndex(Keys{s.key}, now, cachedRaw, s.sign(t, cachedRaw))
			require.NoError(t, err)

			raw := mustJSON(t, tt.fresh)
			_, err = cache.StoreIndex(Keys{s.key}, now, raw, s.sign(t, raw))
			require.ErrorIs(t, err, tt.wantErr)

			stored, err := os.ReadFile(filepath.Join(cache.Root(), indexFile))
			require.NoError(t, err)
			if tt.wantErr == nil {
				require.Equal(t, raw, stored)
			} else {
				require.Equal(t, cachedRaw, stored)
			}
		})
	}
}

func TestStoreIndexRefusesBadSignature(t *testing.T) {
	s := newSigner(t)
	other := newSigner(t)
	cache := NewCache(t.TempDir())
	raw := mustJSON(t, testIndex(time.Now(), entry("1.2.0", []byte("a"))))

	_, err := cache.StoreIndex(Keys{s.key}, time.Now(), raw, other.sign(t, raw))
	require.ErrorIs(t, err, ErrBadSignature)

	_, err = cache.Index(Keys{s.key}, time.Now())
	require.ErrorIs(t, err, ErrNotCached)
}

func TestCacheIndexChecksSignatureAgain(t *testing.T) {
	s := newSigner(t)
	cache := NewCache(t.TempDir())
	raw := mustJSON(t, testIndex(time.Now(), entry("1.2.0", []byte("a"))))
	_, err := cache.StoreIndex(Keys{s.key}, time.Now(), raw, s.sign(t, raw))
	require.NoError(t, err)

	forged := mustJSON(t, testIndex(time.Now(), entry("9.0.0", []byte("x"))))
	require.NoError(t, os.WriteFile(filepath.Join(cache.Root(), indexFile), forged, 0o600))

	_, err = cache.Index(Keys{s.key}, time.Now())
	require.ErrorIs(t, err, ErrBadSignature)
}

func TestCacheRefusesUnsafeNames(t *testing.T) {
	cache := NewCache(t.TempDir())

	tests := []struct {
		name    string
		version string
		file    string
	}{
		{name: "version with traversal", version: "../1.2.3", file: "release.json"},
		{name: "file with traversal", version: "1.2.3", file: "../index.json"},
		{name: "file with a directory", version: "1.2.3", file: "a/b"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, err := cache.WriteFile(tt.version, tt.file, []byte("x"))
			require.ErrorIs(t, err, ErrInvalidManifest)
		})
	}
}

func TestIndexBetween(t *testing.T) {
	index := testIndex(time.Now(), entry("1.4.0", []byte("c")), entry("1.2.0", []byte("a")), entry("1.3.0", []byte("b")))
	parsed, err := ParseIndex(mustJSON(t, index))
	require.NoError(t, err)

	var got []string
	for _, e := range parsed.Between("1.2.0", "1.4.0") {
		got = append(got, e.Version)
	}
	require.Equal(t, []string{"1.3.0", "1.4.0"}, got)
}
