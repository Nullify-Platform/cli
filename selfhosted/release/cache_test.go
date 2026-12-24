package release

import (
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/nullify-platform/cli/selfhosted/trust"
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
			_, err := cache.StoreIndex(trust.KeySet{s.key}, now, cachedRaw, s.sign(t, cachedRaw))
			require.NoError(t, err)

			raw := mustJSON(t, tt.fresh)
			_, err = cache.StoreIndex(trust.KeySet{s.key}, now, raw, s.sign(t, raw))
			require.ErrorIs(t, err, tt.wantErr)

			stored, err := cache.readIndex()
			require.NoError(t, err)
			require.Equal(t, map[bool][]byte{true: raw, false: cachedRaw}[tt.wantErr == nil], stored.Index)
		})
	}
}

func TestStoreIndexRefusesBadSignature(t *testing.T) {
	s := newSigner(t)
	other := newSigner(t)
	cache := NewCache(t.TempDir())
	raw := mustJSON(t, testIndex(time.Now(), entry("1.2.0", []byte("a"))))

	_, err := cache.StoreIndex(trust.KeySet{s.key}, time.Now(), raw, other.sign(t, raw))
	require.ErrorIs(t, err, trust.ErrBadSignature)

	_, err = cache.Index(trust.KeySet{s.key}, time.Now())
	require.ErrorIs(t, err, ErrNotCached)
}

func TestCacheIndexChecksSignatureAgain(t *testing.T) {
	s := newSigner(t)
	cache := NewCache(t.TempDir())
	raw := mustJSON(t, testIndex(time.Now(), entry("1.2.0", []byte("a"))))
	forged := mustJSON(t, testIndex(time.Now(), entry("9.0.0", []byte("x"))))
	require.NoError(t, cache.writeIndex(signedIndex{Index: forged, Signature: s.sign(t, raw)}))

	_, err := cache.Index(trust.KeySet{s.key}, time.Now())
	require.ErrorIs(t, err, trust.ErrBadSignature)
}

func TestCacheMovesTheTwoIndexFilesIntoOne(t *testing.T) {
	s := newSigner(t)
	now := time.Now()
	raw := mustJSON(t, testIndex(now.Add(-time.Hour), entry("1.2.0", []byte("a"))))
	older := mustJSON(t, testIndex(now.Add(-2*time.Hour), entry("1.2.0", []byte("a"))))
	cache := NewCache(t.TempDir())
	require.NoError(t, os.WriteFile(filepath.Join(cache.Root(), "index.json"), raw, 0o600))
	require.NoError(t, os.WriteFile(filepath.Join(cache.Root(), "index.json.sig"), s.sign(t, raw), 0o600))

	_, err := cache.StoreIndex(trust.KeySet{s.key}, now, older, s.sign(t, older))
	require.ErrorIs(t, err, ErrIndexReplayed)
	index, err := cache.Index(trust.KeySet{s.key}, now)
	require.NoError(t, err)
	_, found := index.Entry("1.2.0")
	require.True(t, found)

	files, err := filepath.Glob(filepath.Join(cache.Root(), "*"))
	require.NoError(t, err)
	require.Equal(t, []string{filepath.Join(cache.Root(), signedIndexFile)}, files)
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
