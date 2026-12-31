package bundle

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	v1 "github.com/google/go-containerregistry/pkg/v1"
	"github.com/google/go-containerregistry/pkg/v1/random"
	"github.com/stretchr/testify/require"

	"github.com/nullify-platform/cli/selfhosted/release"
	"github.com/nullify-platform/cli/selfhosted/trust"
)

// splitFixture is an imported bundle of release 1.3.0 with the arm64 images of two repositories in one OCI layout.
type splitFixture struct {
	signer   signer
	dir      string
	manifest *release.Manifest
	api      v1.Image
	worker   v1.Image
	sigImage v1.Image
}

func pinnedDigest(digit string) string { return "sha256:" + strings.Repeat(digit, 64) }

func newSplitFixture(t *testing.T) *splitFixture {
	t.Helper()
	f := &splitFixture{signer: newSigner(t), dir: t.TempDir()}
	for _, image := range []*v1.Image{&f.api, &f.worker, &f.sigImage} {
		created, err := random.Image(64, 1)
		require.NoError(t, err)
		*image = created
	}

	archive := chartArchive(t, string(mustJSON(t, map[string]map[string]string{
		pinnedDigest("a"): {"amd64": pinnedDigest("1"), "arm64": digestOf(t, f.api)},
		pinnedDigest("b"): {"amd64": pinnedDigest("2"), "arm64": digestOf(t, f.worker)},
	})))
	f.manifest = &release.Manifest{
		SchemaVersion: release.SchemaV2,
		Version:       "1.3.0",
		Registries:    release.Registries{Distribution: "registry.example.com"},
		Chart: release.Chart{Reference: "oci://registry.example.com/nullify/charts/nullify", Version: "1.3.0",
			Digest: pinnedDigest("c"), ArchiveSHA256: sha256Hex(archive)},
		Images:  []release.Image{{Name: "api", Digest: pinnedDigest("a")}, {Name: "worker", Digest: pinnedDigest("b")}},
		Signing: release.Signing{KeyFingerprint: f.signer.key.Fingerprint, Algorithm: release.SigningAlgorithm},
	}
	raw := mustJSON(t, f.manifest)
	for name, data := range map[string][]byte{
		"release.json":      raw,
		"release.json.sig":  f.signer.sign(t, raw),
		"nullify-1.3.0.tgz": archive,
		formatFile:          []byte(arm64Format),
	} {
		require.NoError(t, os.WriteFile(filepath.Join(f.dir, name), data, 0o600))
	}

	writeLayout(t, filepath.Join(f.dir, "images"), bundleImage{"nullify/api", cosignImage, f.api},
		bundleImage{"nullify/api", cosignSignatures, f.sigImage}, bundleImage{"nullify/worker", cosignImage, f.worker})
	return f
}

// tarEntries returns the files of the bundle under the top directory top.
func (f *splitFixture) tarEntries(t *testing.T, top string) []entry {
	t.Helper()
	var entries []entry
	require.NoError(t, filepath.WalkDir(f.dir, func(p string, d os.DirEntry, err error) error {
		require.NoError(t, err)
		if d.IsDir() {
			return nil
		}
		rel, err := filepath.Rel(f.dir, p)
		require.NoError(t, err)
		data, err := os.ReadFile(p)
		require.NoError(t, err)
		entries = append(entries, entry{name: top + "/" + filepath.ToSlash(rel), typeflag: tar.TypeReg, data: data})
		return nil
	}))
	return entries
}

func chartArchive(t *testing.T, platforms string) []byte {
	t.Helper()
	var out bytes.Buffer
	zipped := gzip.NewWriter(&out)
	writer := tar.NewWriter(zipped)
	require.NoError(t, writer.WriteHeader(&tar.Header{Name: platformsFile, Typeflag: tar.TypeReg, Mode: 0o644, Size: int64(len(platforms))}))
	_, err := writer.Write([]byte(platforms))
	require.NoError(t, err)
	require.NoError(t, writer.Close())
	require.NoError(t, zipped.Close())
	return out.Bytes()
}

func TestImportBundleOfOneArchitecture(t *testing.T) {
	tests := []struct {
		name    string
		top     string
		change  func(t *testing.T, f *splitFixture)
		wantErr error
	}{
		{name: "valid", top: "nullify-1.3.0-offline-arm64"},
		{name: "top directory of another architecture", top: "nullify-1.3.0-offline-amd64", wantErr: ErrBadBundle},
		{name: "top directory without the architecture", top: "nullify-1.3.0-offline", wantErr: ErrBadBundle},
		{name: "bundle without a format", top: "nullify-1.3.0-offline-arm64", wantErr: ErrBadBundle, change: func(t *testing.T, f *splitFixture) {
			require.NoError(t, os.Remove(filepath.Join(f.dir, formatFile)))
		}},
		{name: "newer bundle format", top: "nullify-1.3.0-offline-arm64", wantErr: ErrBadBundle, change: func(t *testing.T, f *splitFixture) {
			require.NoError(t, os.WriteFile(filepath.Join(f.dir, formatFile), []byte(`{"format":"nullify-offline-bundle/v3","architecture":"arm64"}`), 0o600))
		}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			f := newSplitFixture(t)
			if tt.change != nil {
				tt.change(t, f)
			}
			bundlePath := (&fixture{signer: f.signer}).write(t, t.TempDir(), f.tarEntries(t, tt.top))

			imported, err := Import(context.Background(), bundlePath, trust.KeySet{f.signer.key}, release.NewCache(t.TempDir()), Options{Now: time.Now})

			require.ErrorIs(t, err, tt.wantErr)
			if tt.wantErr == nil {
				require.Equal(t, "arm64", imported.Architecture)
				require.Equal(t, "1.3.0", imported.Version)
			}
		})
	}
}

func TestMirrorBundleOfOneArchitecture(t *testing.T) {
	f := newSplitFixture(t)
	target := newRegistry(t)

	mirrored, err := MirrorBundle(context.Background(), f.dir, f.manifest, nil, Target{Registry: target, Prefix: "corp"})

	require.NoError(t, err)
	require.Equal(t, []Mirrored{
		{Path: "nullify/api", Digest: digestOf(t, f.api), Pinned: f.manifest.Images[0].Digest, Tag: "1.3.0", ReleaseTag: "1.3.0", Signatures: 1},
		{Path: "nullify/worker", Digest: digestOf(t, f.worker), Pinned: f.manifest.Images[1].Digest, Tag: "1.3.0", ReleaseTag: "1.3.0"},
	}, mirrored)
	got, err := remoteDigest(t, target, "corp/nullify/api:"+signatureRef(digestOf(t, f.api), ".sig"))
	require.NoError(t, err)
	require.Equal(t, digestOf(t, f.sigImage), got)
}

func TestMirrorBundleOfOneArchitectureCopiesExactlyThePinnedImages(t *testing.T) {
	tests := []struct {
		name    string
		change  func(t *testing.T, f *splitFixture)
		skip    map[string]bool
		want    []string
		wantErr error
	}{
		{name: "overridden image", skip: map[string]bool{"nullify/api": true}, want: []string{"nullify/worker"}},
		{name: "image that release.json does not pin", wantErr: ErrBadBundle, change: func(_ *testing.T, f *splitFixture) {
			f.manifest.Images = f.manifest.Images[:1]
		}},
		{name: "pinned image that the bundle does not have", wantErr: ErrBadBundle, change: func(_ *testing.T, f *splitFixture) {
			f.manifest.Images = append(f.manifest.Images, release.Image{Name: "scanner", Digest: pinnedDigest("a")})
		}},
		{name: "image that the chart does not name", wantErr: ErrBadBundle, change: func(_ *testing.T, f *splitFixture) {
			f.manifest.Images[1].Digest = pinnedDigest("d")
		}},
		{name: "image of another digest", wantErr: release.ErrDigestMismatch, change: func(_ *testing.T, f *splitFixture) {
			f.manifest.Images[0].Digest, f.manifest.Images[1].Digest = f.manifest.Images[1].Digest, f.manifest.Images[0].Digest
		}},
		{name: "changed chart archive", wantErr: release.ErrDigestMismatch, change: func(t *testing.T, f *splitFixture) {
			require.NoError(t, os.WriteFile(filepath.Join(f.dir, "nullify-1.3.0.tgz"), chartArchive(t, "{}"), 0o600))
		}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			f := newSplitFixture(t)
			if tt.change != nil {
				tt.change(t, f)
			}

			mirrored, err := MirrorBundle(context.Background(), f.dir, f.manifest, tt.skip, Target{Registry: newRegistry(t)})

			require.ErrorIs(t, err, tt.wantErr)
			if tt.wantErr == nil {
				var paths []string
				for _, image := range mirrored {
					paths = append(paths, image.Path)
				}
				require.Equal(t, tt.want, paths)
			}
		})
	}
}

func TestImportAndMirrorV1MultiArchBundle(t *testing.T) {
	s := newSigner(t)
	apiImg, err := random.Image(64, 1)
	require.NoError(t, err)
	sigImg, err := random.Image(64, 1)
	require.NoError(t, err)

	archive := chartArchive(t, "{}")
	m := &release.Manifest{
		SchemaVersion: release.SchemaV2,
		Version:       "1.3.0",
		Registries:    release.Registries{Distribution: "registry.example.com"},
		Chart: release.Chart{
			Reference: "oci://registry.example.com/nullify/charts/nullify", Version: "1.3.0",
			Digest: pinnedDigest("c"), ArchiveSHA256: sha256Hex(archive),
		},
		Images:  []release.Image{{Name: "api", Digest: digestOf(t, apiImg)}},
		Signing: release.Signing{KeyFingerprint: s.key.Fingerprint, Algorithm: release.SigningAlgorithm},
	}
	raw := mustJSON(t, m)

	srcDir := t.TempDir()
	for name, data := range map[string][]byte{
		"release.json":      raw,
		"release.json.sig":  s.sign(t, raw),
		"nullify-1.3.0.tgz": archive,
	} {
		require.NoError(t, os.WriteFile(filepath.Join(srcDir, name), data, 0o600))
	}
	writeLayout(t, filepath.Join(srcDir, "images", "nullify", "api"),
		bundleImage{"", cosignImage, apiImg},
		bundleImage{"", cosignSignatures, sigImg},
	)

	f := &splitFixture{signer: s, dir: srcDir}
	bundlePath := (&fixture{signer: s}).write(t, t.TempDir(), f.tarEntries(t, "nullify-1.3.0-offline"))

	imported, err := Import(t.Context(), bundlePath, trust.KeySet{s.key}, release.NewCache(t.TempDir()), Options{Now: time.Now})
	require.NoError(t, err)
	require.Equal(t, "1.3.0", imported.Version)
	require.Empty(t, imported.Architecture)

	target := newRegistry(t)
	mirrored, err := MirrorBundle(t.Context(), imported.Dir, imported.Manifest, nil, Target{Registry: target, Prefix: "corp"})
	require.NoError(t, err)
	require.Equal(t, []Mirrored{
		{Path: "nullify/api", Digest: digestOf(t, apiImg), Pinned: digestOf(t, apiImg), Tag: "1.3.0", ReleaseTag: "1.3.0", Signatures: 1},
	}, mirrored)
}
