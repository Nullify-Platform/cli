package bundle

import (
	"context"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/google/go-containerregistry/pkg/name"
	"github.com/google/go-containerregistry/pkg/registry"
	v1 "github.com/google/go-containerregistry/pkg/v1"
	"github.com/google/go-containerregistry/pkg/v1/random"
	"github.com/google/go-containerregistry/pkg/v1/remote"
	"github.com/stretchr/testify/require"

	"github.com/nullify-platform/cli/selfhosted/release"
)

func newRegistry(t *testing.T) release.Registry {
	t.Helper()
	server := httptest.NewServer(registry.New())
	t.Cleanup(server.Close)
	return release.Registry{Host: strings.TrimPrefix(server.URL, "http://"), Insecure: true}
}

func digestOf(t *testing.T, item interface{ Digest() (v1.Hash, error) }) string {
	t.Helper()
	digest, err := item.Digest()
	require.NoError(t, err)
	return digest.String()
}

// remoteDigest returns the digest that reference names in r.
func remoteDigest(t *testing.T, r release.Registry, reference string) (string, error) {
	t.Helper()
	ref, err := name.ParseReference(r.Host+"/"+reference, r.NameOptions()...)
	require.NoError(t, err)
	desc, err := remote.Head(ref, r.RemoteOptions(context.Background())...)
	if err != nil {
		return "", err
	}
	return desc.Digest.String(), nil
}

func push(t *testing.T, r release.Registry, reference string, image v1.Image) {
	t.Helper()
	ref, err := name.ParseReference(r.Host+"/"+reference, r.NameOptions()...)
	require.NoError(t, err)
	require.NoError(t, remote.Write(ref, image, r.RemoteOptions(context.Background())...))
}

func signatureRef(digest, suffix string) string {
	return strings.Replace(digest, ":", "-", 1) + suffix
}

func TestMirrorRelease(t *testing.T) {
	source := newRegistry(t)
	target := newRegistry(t)

	api, err := random.Image(128, 1)
	require.NoError(t, err)
	apiSig, err := random.Image(32, 1)
	require.NoError(t, err)
	tool, err := random.Index(64, 1, 2)
	require.NoError(t, err)
	chart, err := random.Image(64, 1)
	require.NoError(t, err)
	apiDigest, toolDigest, chartDigest := digestOf(t, api), digestOf(t, tool), digestOf(t, chart)

	push(t, source, "nullify/api:1.3.0", api)
	push(t, source, "nullify/api:"+signatureRef(apiDigest, ".sig"), apiSig)
	toolRef, err := name.ParseReference(source.Host+"/nullify/third-party/org/tool:2", source.NameOptions()...)
	require.NoError(t, err)
	require.NoError(t, remote.WriteIndex(toolRef, tool, source.RemoteOptions(context.Background())...))
	push(t, source, "nullify/charts/nullify:1.3.0", chart)

	m := &release.Manifest{
		Version:    "1.3.0",
		Registries: release.Registries{Distribution: "registry.example.com"},
		Chart:      release.Chart{Reference: "oci://registry.example.com/nullify/charts/nullify", Digest: chartDigest},
		Images:     []release.Image{{Name: "api", Digest: apiDigest}},
		ThirdParty: []release.ThirdParty{{Source: "quay.io/org/tool:2@" + toolDigest, Mirror: "registry.example.com/nullify/third-party/org/tool:2"}},
	}

	mirrored, err := MirrorRelease(context.Background(), m, source, Target{Registry: target, Prefix: "mirror"})
	require.NoError(t, err)
	require.Equal(t, []Mirrored{
		{Path: "nullify/api", Digest: apiDigest, Tag: "1.3.0", Signatures: 1},
		{Path: "nullify/third-party/org/tool", Digest: toolDigest, Tag: "2"},
		{Path: "nullify/charts/nullify", Digest: chartDigest, Tag: "1.3.0"},
	}, mirrored)

	tests := []struct {
		reference string
		want      string
	}{
		{reference: "mirror/nullify/api:1.3.0", want: apiDigest},
		{reference: "mirror/nullify/api:" + signatureRef(apiDigest, ".sig"), want: digestOf(t, apiSig)},
		{reference: "mirror/nullify/third-party/org/tool:2", want: toolDigest},
		{reference: "mirror/nullify/charts/nullify:1.3.0", want: chartDigest},
	}
	for _, tt := range tests {
		t.Run(tt.reference, func(t *testing.T) {
			got, err := remoteDigest(t, target, tt.reference)
			require.NoError(t, err)
			require.Equal(t, tt.want, got)
		})
	}
}

func TestMirrorReleaseFailsOnMissingImage(t *testing.T) {
	source := newRegistry(t)
	target := newRegistry(t)
	missing, err := random.Image(16, 1)
	require.NoError(t, err)
	m := &release.Manifest{
		Version: "1.3.0",
		Chart:   release.Chart{Reference: "oci://registry.example.com/nullify/charts/nullify", Digest: digestOf(t, missing)},
	}

	_, err = MirrorRelease(context.Background(), m, source, Target{Registry: target})
	require.Error(t, err)
}

func TestMirrorBundle(t *testing.T) {
	f := newFixture(t, time.Now())
	cache := release.NewCache(t.TempDir())
	imported, err := Import(context.Background(), f.write(t, t.TempDir(), f.entries), release.Keys{f.signer.key}, cache, Options{})
	require.NoError(t, err)
	target := newRegistry(t)

	mirrored, err := MirrorBundle(context.Background(), imported.Dir, imported.Manifest, Target{Registry: target, Prefix: "corp/nullify"})
	require.NoError(t, err)
	imageDigest := digestOf(t, f.image)
	require.Equal(t, []Mirrored{{Path: "nullify/api", Digest: imageDigest, Tag: "1.3.0", Signatures: 1}}, mirrored)

	got, err := remoteDigest(t, target, "corp/nullify/nullify/api:1.3.0")
	require.NoError(t, err)
	require.Equal(t, imageDigest, got)
	got, err = remoteDigest(t, target, "corp/nullify/nullify/api:"+signatureRef(imageDigest, ".sig"))
	require.NoError(t, err)
	require.Equal(t, digestOf(t, f.sigImage), got)
}

// TestMirrorBundleSkipsOverriddenImages checks that a mirror with values
// that override an image leaves its layout out instead of refusing the
// bundle.
func TestMirrorBundleSkipsOverriddenImages(t *testing.T) {
	f := newFixture(t, time.Now())
	cache := release.NewCache(t.TempDir())
	imported, err := Import(context.Background(), f.write(t, t.TempDir(), f.entries), release.Keys{f.signer.key}, cache, Options{})
	require.NoError(t, err)

	mirrored, err := MirrorBundleSkipping(context.Background(), imported.Dir, imported.Manifest, map[string]bool{"nullify/api": true}, Target{Registry: newRegistry(t)})

	require.NoError(t, err)
	require.Empty(t, mirrored)
}

func TestMirrorBundleRefusesUnpinnedDigest(t *testing.T) {
	f := newFixture(t, time.Now())
	cache := release.NewCache(t.TempDir())
	imported, err := Import(context.Background(), f.write(t, t.TempDir(), f.entries), release.Keys{f.signer.key}, cache, Options{})
	require.NoError(t, err)
	m := *imported.Manifest
	m.Images = []release.Image{{Name: "api", Digest: "sha256:" + strings.Repeat("cd", 32)}}

	_, err = MirrorBundle(context.Background(), imported.Dir, &m, Target{Registry: newRegistry(t)})
	require.ErrorIs(t, err, release.ErrDigestMismatch)
}

func TestMirrorBundleCopiesExactlyThePinnedImages(t *testing.T) {
	tests := []struct {
		name   string
		images func(pinned release.Image) []release.Image
	}{
		{name: "layout that release.json does not pin", images: func(release.Image) []release.Image { return nil }},
		{name: "pinned image without a layout", images: func(pinned release.Image) []release.Image {
			return []release.Image{pinned, {Name: "worker", Digest: "sha256:" + strings.Repeat("ab", 32)}}
		}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			f := newFixture(t, time.Now())
			cache := release.NewCache(t.TempDir())
			imported, err := Import(context.Background(), f.write(t, t.TempDir(), f.entries), release.Keys{f.signer.key}, cache, Options{})
			require.NoError(t, err)
			m := *imported.Manifest
			m.Images = tt.images(imported.Manifest.Images[0])

			_, err = MirrorBundle(context.Background(), imported.Dir, &m, Target{Registry: newRegistry(t)})
			require.ErrorIs(t, err, ErrBadBundle)
		})
	}
}
