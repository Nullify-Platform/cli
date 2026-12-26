package bundle

import (
	"archive/tar"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"testing"
	"time"

	v1 "github.com/google/go-containerregistry/pkg/v1"
	"github.com/google/go-containerregistry/pkg/v1/empty"
	"github.com/google/go-containerregistry/pkg/v1/layout"
	"github.com/google/go-containerregistry/pkg/v1/random"
	"github.com/stretchr/testify/require"

	"github.com/nullify-platform/cli/selfhosted/release"
	"github.com/nullify-platform/cli/selfhosted/trust"
)

type signer struct {
	private *ecdsa.PrivateKey
	key     trust.Key
}

func newSigner(t *testing.T) signer {
	t.Helper()
	private, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	der, err := x509.MarshalPKIXPublicKey(&private.PublicKey)
	require.NoError(t, err)
	key := trust.Key{PublicKey: &private.PublicKey, Purpose: trust.PurposeRelease, Fingerprint: fmt.Sprintf("%x", sha256.Sum256(der))}
	return signer{private: private, key: key}
}

func (s signer) sign(t *testing.T, blob []byte) []byte {
	t.Helper()
	sum := sha256.Sum256(blob)
	sig, err := ecdsa.SignASN1(rand.Reader, s.private, sum[:])
	require.NoError(t, err)
	return []byte(base64.StdEncoding.EncodeToString(sig))
}

func sha256Hex(data []byte) string {
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}

func mustJSON(t *testing.T, v any) []byte {
	t.Helper()
	raw, err := json.Marshal(v)
	require.NoError(t, err)
	return raw
}

// entry is one tar entry of a test bundle.
type entry struct {
	name     string
	typeflag byte
	data     []byte
	linkname string
}

// arm64Format is the bundle.json of a bundle with the arm64 images.
const arm64Format = `{"format":"nullify-offline-bundle/v2","architecture":"arm64"}`

// fixture is a release 1.3.0 whose arm64 offline bundle holds release.json, the chart, an index and the OCI layout
// of the image of nullify/api with its signature.
type fixture struct {
	signer   signer
	manifest *release.Manifest
	image    v1.Image
	sigImage v1.Image
	entries  []entry
}

func newFixture(t *testing.T, generated time.Time) *fixture {
	t.Helper()
	s := newSigner(t)
	image, err := random.Image(256, 1)
	require.NoError(t, err)
	sigImage, err := random.Image(64, 1)
	require.NoError(t, err)

	archive := chartArchive(t, string(mustJSON(t, map[string]map[string]string{pinnedDigest("a"): {"arm64": digestOf(t, image)}})))
	m := &release.Manifest{
		SchemaVersion: release.SchemaV2,
		Version:       "1.3.0",
		Registries:    release.Registries{Distribution: "registry.example.com"},
		Chart: release.Chart{
			Reference: "oci://registry.example.com/nullify/charts/nullify", Version: "1.3.0",
			Digest: "sha256:" + hex.EncodeToString(make([]byte, 32)), ArchiveSHA256: sha256Hex(archive),
		},
		Images:  []release.Image{{Name: "api", Digest: pinnedDigest("a")}},
		Signing: release.Signing{KeyFingerprint: s.key.Fingerprint, Algorithm: release.SigningAlgorithm},
	}
	raw := mustJSON(t, m)
	index := mustJSON(t, release.Index{SchemaVersion: release.IndexSchemaV1, GeneratedAt: generated, Releases: []release.IndexEntry{
		{Version: "1.3.0", PublishedAt: generated, ReleaseJSONSHA256: sha256Hex(raw)},
	}})

	top := "nullify-1.3.0-offline-arm64/"
	entries := []entry{
		{name: top, typeflag: tar.TypeDir},
		{name: top + "release.json", typeflag: tar.TypeReg, data: raw},
		{name: top + "release.json.sig", typeflag: tar.TypeReg, data: s.sign(t, raw)},
		{name: top + "nullify-1.3.0.tgz", typeflag: tar.TypeReg, data: archive},
		{name: top + formatFile, typeflag: tar.TypeReg, data: []byte(arm64Format)},
		{name: top + "index.json", typeflag: tar.TypeReg, data: index},
		{name: top + "index.json.sig", typeflag: tar.TypeReg, data: s.sign(t, index)},
	}
	entries = append(entries, layoutEntries(t, top+"images/", image, sigImage)...)
	return &fixture{signer: s, manifest: m, image: image, sigImage: sigImage, entries: entries}
}

// layoutEntries writes the OCI layout of a bundle with image and its signature and returns its files as tar entries
// under prefix.
func layoutEntries(t *testing.T, prefix string, image, sigImage v1.Image) []entry {
	t.Helper()
	dir := t.TempDir()
	writeLayout(t, dir, bundleImage{"nullify/api", cosignImage, image}, bundleImage{"nullify/api", cosignSignatures, sigImage})

	var entries []entry
	require.NoError(t, filepath.WalkDir(dir, func(p string, d fs.DirEntry, err error) error {
		require.NoError(t, err)
		rel, err := filepath.Rel(dir, p)
		require.NoError(t, err)
		if rel == "." {
			return nil
		}
		name := prefix + filepath.ToSlash(rel)
		if d.IsDir() {
			entries = append(entries, entry{name: name + "/", typeflag: tar.TypeDir})
			return nil
		}
		data, err := os.ReadFile(p)
		require.NoError(t, err)
		entries = append(entries, entry{name: name, typeflag: tar.TypeReg, data: data})
		return nil
	}))
	return entries
}

// bundleImage is one image, signature or attestation of the OCI layout of a bundle.
type bundleImage struct {
	repository string
	kind       string
	image      v1.Image
}

func writeLayout(t *testing.T, dir string, images ...bundleImage) {
	t.Helper()
	path, err := layout.Write(dir, empty.Index)
	require.NoError(t, err)
	for _, i := range images {
		require.NoError(t, path.AppendImage(i.image, layout.WithAnnotations(map[string]string{
			cosignKindAnnotation: i.kind, repositoryAnnotation: i.repository})))
	}
}

// write writes the bundle tar, its sha256sum file and its signature into dir and returns the bundle path.
func (f *fixture) write(t *testing.T, dir string, entries []entry) string {
	t.Helper()
	path := filepath.Join(dir, "nullify-1.3.0-offline-arm64.tar")
	file, err := os.Create(path)
	require.NoError(t, err)
	writer := tar.NewWriter(file)
	for _, e := range entries {
		header := &tar.Header{Name: e.name, Typeflag: e.typeflag, Mode: 0o644, Size: int64(len(e.data)), Linkname: e.linkname}
		if e.typeflag != tar.TypeReg {
			header.Size = 0
		}
		require.NoError(t, writer.WriteHeader(header))
		if e.typeflag == tar.TypeReg {
			_, err := writer.Write(e.data)
			require.NoError(t, err)
		}
	}
	require.NoError(t, writer.Close())
	require.NoError(t, file.Close())

	data, err := os.ReadFile(path)
	require.NoError(t, err)
	require.NoError(t, os.WriteFile(path+".sha256", fmt.Appendf(nil, "%s  nullify-1.3.0-offline-arm64.tar\n", sha256Hex(data)), 0o600))
	require.NoError(t, os.WriteFile(path+".sig", f.signer.sign(t, data), 0o600))
	return path
}

func TestImport(t *testing.T) {
	generated := time.Date(2026, 12, 10, 0, 0, 0, 0, time.UTC)
	f := newFixture(t, generated)
	path := f.write(t, t.TempDir(), f.entries)
	cache := release.NewCache(filepath.Join(t.TempDir(), "releases"))

	imported, err := Import(context.Background(), path, trust.KeySet{f.signer.key}, cache, Options{})
	require.NoError(t, err)
	require.Equal(t, "1.3.0", imported.Version)
	require.Equal(t, filepath.Join(cache.Root(), "1.3.0"), imported.Dir)
	require.Equal(t, f.manifest, imported.Manifest)
	require.NoError(t, imported.IndexNotStored)
	require.Equal(t, generated, imported.Index.GeneratedAt)

	cached, err := cache.Manifest(trust.KeySet{f.signer.key}, time.Now(), "1.3.0")
	require.NoError(t, err)
	require.Equal(t, f.manifest, cached)

	again, err := Import(context.Background(), path, trust.KeySet{f.signer.key}, cache, Options{})
	require.NoError(t, err)
	require.Equal(t, imported.Dir, again.Dir)

	leftovers, err := filepath.Glob(filepath.Join(cache.Root(), ".import-*"))
	require.NoError(t, err)
	require.Empty(t, leftovers)
}

func TestImportKeepsNewerCachedIndex(t *testing.T) {
	f := newFixture(t, time.Date(2026, 12, 10, 0, 0, 0, 0, time.UTC))
	cache := release.NewCache(t.TempDir())
	newer := mustJSON(t, release.Index{SchemaVersion: release.IndexSchemaV1, GeneratedAt: time.Date(2026, 12, 14, 0, 0, 0, 0, time.UTC),
		Releases: []release.IndexEntry{{Version: "1.4.0", ReleaseJSONSHA256: sha256Hex([]byte("x"))}}})
	_, err := cache.StoreIndex(trust.KeySet{f.signer.key}, time.Now(), newer, f.signer.sign(t, newer))
	require.NoError(t, err)

	imported, err := Import(context.Background(), f.write(t, t.TempDir(), f.entries), trust.KeySet{f.signer.key}, cache, Options{})
	require.NoError(t, err)
	require.ErrorIs(t, imported.IndexNotStored, release.ErrIndexReplayed)
	require.Nil(t, imported.Index)

	index, err := cache.Index(trust.KeySet{f.signer.key}, time.Now())
	require.NoError(t, err)
	latest, _ := index.Latest()
	require.Equal(t, "1.4.0", latest.Version)
}

func TestImportRefusesBadSignatures(t *testing.T) {
	tests := []struct {
		name    string
		change  func(t *testing.T, f *fixture, path string) trust.KeySet
		wantErr error
	}{
		{
			name: "tampered signature",
			change: func(t *testing.T, f *fixture, path string) trust.KeySet {
				require.NoError(t, os.WriteFile(path+".sig", newSigner(t).sign(t, []byte("other")), 0o600))
				return trust.KeySet{f.signer.key}
			},
			wantErr: trust.ErrBadSignature,
		},
		{
			name: "wrong key",
			change: func(t *testing.T, _ *fixture, _ string) trust.KeySet {
				return trust.KeySet{newSigner(t).key}
			},
			wantErr: trust.ErrBadSignature,
		},
		{
			name: "sha256 file does not match",
			change: func(t *testing.T, f *fixture, path string) trust.KeySet {
				require.NoError(t, os.WriteFile(path+".sha256", []byte(hex.EncodeToString(make([]byte, 32))+"  x\n"), 0o600))
				return trust.KeySet{f.signer.key}
			},
			wantErr: release.ErrDigestMismatch,
		},
		{
			name: "bundle changed after signing",
			change: func(t *testing.T, f *fixture, path string) trust.KeySet {
				file, err := os.OpenFile(path, os.O_APPEND|os.O_WRONLY, 0)
				require.NoError(t, err)
				_, err = file.Write(make([]byte, 512))
				require.NoError(t, err)
				require.NoError(t, file.Close())
				return trust.KeySet{f.signer.key}
			},
			wantErr: release.ErrDigestMismatch,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			f := newFixture(t, time.Now())
			path := f.write(t, t.TempDir(), f.entries)
			keys := tt.change(t, f, path)
			cache := release.NewCache(t.TempDir())

			_, err := Import(context.Background(), path, keys, cache, Options{})
			require.ErrorIs(t, err, tt.wantErr)
			_, err = os.Stat(filepath.Join(cache.Root(), "1.3.0"))
			require.ErrorIs(t, err, os.ErrNotExist)
		})
	}
}

func TestImportRefusesUnsafeEntries(t *testing.T) {
	top := "nullify-1.3.0-offline-arm64/"
	tests := []struct {
		name    string
		extra   entry
		wantErr error
	}{
		{name: "parent directory", extra: entry{name: top + "../escaped", typeflag: tar.TypeReg, data: []byte("x")}, wantErr: ErrUnsafeEntry},
		{name: "deep parent directory", extra: entry{name: top + "images/../../../escaped", typeflag: tar.TypeReg, data: []byte("x")}, wantErr: ErrUnsafeEntry},
		{name: "absolute path", extra: entry{name: "/tmp/escaped", typeflag: tar.TypeReg, data: []byte("x")}, wantErr: ErrUnsafeEntry},
		{name: "backslash path", extra: entry{name: top + `..\escaped`, typeflag: tar.TypeReg, data: []byte("x")}, wantErr: ErrUnsafeEntry},
		{name: "symlink", extra: entry{name: top + "link", typeflag: tar.TypeSymlink, linkname: "/etc"}, wantErr: ErrUnsafeEntry},
		{name: "hard link", extra: entry{name: top + "hard", typeflag: tar.TypeLink, linkname: "/etc/passwd"}, wantErr: ErrUnsafeEntry},
		{name: "second top directory", extra: entry{name: "other/file", typeflag: tar.TypeReg, data: []byte("x")}, wantErr: ErrUnsafeEntry},
		{name: "duplicate file", extra: entry{name: top + "release.json", typeflag: tar.TypeReg, data: []byte("{}")}, wantErr: ErrUnsafeEntry},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			f := newFixture(t, time.Now())
			work := t.TempDir()
			path := f.write(t, work, append(append([]entry{}, f.entries...), tt.extra))
			cache := release.NewCache(filepath.Join(work, "cache", "releases"))

			_, err := Import(context.Background(), path, trust.KeySet{f.signer.key}, cache, Options{})
			require.ErrorIs(t, err, tt.wantErr)

			for _, escaped := range []string{filepath.Join(work, "escaped"), filepath.Join(work, "cache", "escaped"), filepath.Join(cache.Root(), "escaped")} {
				_, err = os.Stat(escaped)
				require.ErrorIs(t, err, os.ErrNotExist)
			}
			_, err = os.Stat(filepath.Join(cache.Root(), "1.3.0"))
			require.ErrorIs(t, err, os.ErrNotExist)
		})
	}
}

func TestImportRefusesContentMismatch(t *testing.T) {
	tests := []struct {
		name    string
		replace entry
		wantErr error
	}{
		{name: "chart archive differs from the pin", replace: entry{name: "nullify-1.3.0-offline-arm64/nullify-1.3.0.tgz", typeflag: tar.TypeReg, data: []byte("other chart")}, wantErr: release.ErrDigestMismatch},
		{name: "release.json signature of another key", replace: entry{name: "nullify-1.3.0-offline-arm64/release.json.sig", typeflag: tar.TypeReg, data: []byte("bm90IGEgc2lnbmF0dXJl")}, wantErr: trust.ErrBadSignature},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			f := newFixture(t, time.Now())
			entries := append([]entry{}, f.entries...)
			for i := range entries {
				if entries[i].name == tt.replace.name {
					entries[i] = tt.replace
				}
			}

			_, err := Import(context.Background(), f.write(t, t.TempDir(), entries), trust.KeySet{f.signer.key}, release.NewCache(t.TempDir()), Options{})
			require.ErrorIs(t, err, tt.wantErr)
		})
	}
}

func TestImportRefusesWrongTopDirectory(t *testing.T) {
	f := newFixture(t, time.Now())
	entries := []entry{{name: "bundle/", typeflag: tar.TypeDir}, {name: "bundle/release.json", typeflag: tar.TypeReg, data: []byte("{}")}}

	_, err := Import(context.Background(), f.write(t, t.TempDir(), entries), trust.KeySet{f.signer.key}, release.NewCache(t.TempDir()), Options{})
	require.ErrorIs(t, err, ErrBadBundle)
}

func TestImportChecksTheKeyAtThePublicationTime(t *testing.T) {
	now := time.Date(2026, 12, 15, 0, 0, 0, 0, time.UTC)
	tests := []struct {
		name      string
		published time.Time
		wantErr   error
	}{
		{name: "published while the key was valid", published: time.Date(2026, 3, 1, 0, 0, 0, 0, time.UTC)},
		{name: "published after the key retired", published: time.Date(2026, 7, 1, 0, 0, 0, 0, time.UTC), wantErr: trust.ErrKeyNotValid},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			f := newFixture(t, tt.published)
			key := f.signer.key
			key.NotBefore = time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
			key.NotAfter = time.Date(2026, 6, 1, 0, 0, 0, 0, time.UTC)

			_, err := Import(context.Background(), f.write(t, t.TempDir(), f.entries), trust.KeySet{key}, release.NewCache(t.TempDir()),
				Options{Now: func() time.Time { return now }})
			require.ErrorIs(t, err, tt.wantErr)
		})
	}
}

func TestImportRefusesAWithdrawnRelease(t *testing.T) {
	f := newFixture(t, time.Date(2026, 12, 10, 0, 0, 0, 0, time.UTC))
	keys := trust.KeySet{f.signer.key}
	cache := release.NewCache(t.TempDir())
	newer := mustJSON(t, release.Index{SchemaVersion: release.IndexSchemaV1, GeneratedAt: time.Date(2026, 12, 14, 0, 0, 0, 0, time.UTC),
		Releases: []release.IndexEntry{{Version: "1.3.0", ReleaseJSONSHA256: sha256Hex([]byte("x")), Withdrawn: "it loses scans"}}})
	_, err := cache.StoreIndex(keys, time.Now(), newer, f.signer.sign(t, newer))
	require.NoError(t, err)

	_, err = Import(context.Background(), f.write(t, t.TempDir(), f.entries), keys, cache, Options{})

	require.ErrorIs(t, err, release.ErrWithdrawn)
	require.ErrorContains(t, err, "it loses scans")
	require.NoDirExists(t, filepath.Join(cache.Root(), "1.3.0"))
}

// cancelAfter ends a context after a number of checks, so that the import stops
// in the middle of the bundle.
type cancelAfter struct {
	context.Context
	checks int
}

func (c *cancelAfter) Err() error {
	c.checks--
	if c.checks < 0 {
		return context.Canceled
	}
	return nil
}

func TestInterruptedImportLeavesNoFiles(t *testing.T) {
	f := newFixture(t, time.Date(2026, 12, 10, 0, 0, 0, 0, time.UTC))
	path := f.write(t, t.TempDir(), f.entries)
	for _, checks := range []int{0, 3, 6} {
		cache := release.NewCache(filepath.Join(t.TempDir(), "releases"))

		_, err := Import(&cancelAfter{Context: context.Background(), checks: checks}, path, trust.KeySet{f.signer.key}, cache, Options{})

		require.ErrorIs(t, err, context.Canceled)
		files, err := filepath.Glob(filepath.Join(cache.Root(), "*"))
		require.NoError(t, err)
		hidden, err := filepath.Glob(filepath.Join(cache.Root(), stagingPrefix+"*"))
		require.NoError(t, err)
		require.Empty(t, append(files, hidden...))
	}
}

func TestImportNeedsDiskSpace(t *testing.T) {
	path := filepath.Join(t.TempDir(), "nullify-1.3.0-offline-arm64.tar")
	require.NoError(t, os.WriteFile(path, nil, 0o600))
	require.NoError(t, os.Truncate(path, 1<<43), "a sparse file takes no space")

	_, err := Import(t.Context(), path, trust.KeySet{newSigner(t).key}, release.NewCache(t.TempDir()), Options{})

	require.ErrorIs(t, err, release.ErrNoSpace)
}

func TestOneImportRunsAtATime(t *testing.T) {
	f := newFixture(t, time.Now())
	path := f.write(t, t.TempDir(), f.entries)
	cache := release.NewCache(t.TempDir())
	unlock, err := cache.LockImport()
	require.NoError(t, err)

	_, err = Import(t.Context(), path, trust.KeySet{f.signer.key}, cache, Options{})
	require.ErrorIs(t, err, release.ErrDownloadInUse)

	unlock()
	_, err = Import(t.Context(), path, trust.KeySet{f.signer.key}, cache, Options{})
	require.NoError(t, err)
}

func TestImportRemovesTheLeftoversOfAStoppedImport(t *testing.T) {
	tests := []struct {
		name string
		dirs []string
		want []string
	}{
		{name: "staging directory", dirs: []string{".import-1"}},
		{name: "old copy of a version that has its directory", dirs: []string{"1.2.0", "1.2.0.old-.import-1"}, want: []string{"1.2.0"}},
		{name: "only copy of a version", dirs: []string{"1.2.0.old-.import-1"}, want: []string{"1.2.0"}},
		{name: "directories of the operator", dirs: []string{"1.2.0", "notes", "x.old-.import-1"}, want: []string{"1.2.0", "notes", "x.old-.import-1"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			f := newFixture(t, time.Now())
			root := t.TempDir()
			for _, dir := range tt.dirs {
				require.NoError(t, os.MkdirAll(filepath.Join(root, dir), 0o700))
			}

			_, err := Import(t.Context(), f.write(t, t.TempDir(), f.entries), trust.KeySet{f.signer.key}, release.NewCache(root), Options{})
			require.NoError(t, err)

			entries, err := os.ReadDir(root)
			require.NoError(t, err)
			var dirs []string
			for _, entry := range entries {
				if entry.IsDir() {
					dirs = append(dirs, entry.Name())
				}
			}
			require.ElementsMatch(t, append([]string{"1.3.0"}, tt.want...), dirs)
		})
	}
}
