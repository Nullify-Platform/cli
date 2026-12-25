package bundle

import (
	"context"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/google/go-containerregistry/pkg/name"
	"github.com/google/go-containerregistry/pkg/registry"
	v1 "github.com/google/go-containerregistry/pkg/v1"
	"github.com/google/go-containerregistry/pkg/v1/empty"
	"github.com/google/go-containerregistry/pkg/v1/layout"
	"github.com/google/go-containerregistry/pkg/v1/random"
	"github.com/google/go-containerregistry/pkg/v1/remote"
	"github.com/stretchr/testify/require"

	"github.com/nullify-platform/cli/selfhosted/release"
	"github.com/nullify-platform/cli/selfhosted/trust"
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
		{Path: "nullify/api", Digest: apiDigest, Pinned: apiDigest, Tag: "1.3.0", ReleaseTag: "1.3.0", Signatures: 1},
		{Path: "nullify/third-party/org/tool", Digest: toolDigest, Pinned: toolDigest, Tag: "2", ReleaseTag: "2"},
		{Path: "nullify/charts/nullify", Digest: chartDigest, Pinned: chartDigest, Tag: "1.3.0", ReleaseTag: "1.3.0"},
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

// TestMirrorChecksTheTargetForEachDigest copies to a registry that accepts an
// image and does not keep it.
func TestMirrorChecksTheTargetForEachDigest(t *testing.T) {
	image, err := random.Image(16, 1)
	require.NoError(t, err)
	digest := digestOf(t, image)
	m := &release.Manifest{Version: "1.3.0", Chart: release.Chart{Reference: "oci://registry.example.com/nullify/charts/nullify", Digest: digest}}
	tests := []struct {
		name    string
		refused string
		status  int
		want    bool
		wantErr error
	}{
		{name: "the registry has the image", refused: "none"},
		{name: "the registry lost the image", refused: digest, status: http.StatusNotFound, wantErr: ErrNotMirrored},
		{name: "the login can only write", refused: digest, status: http.StatusForbidden, want: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			source := newRegistry(t)
			push(t, source, "nullify/charts/nullify:1.3.0", image)
			backend := registry.New()
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if strings.HasSuffix(r.URL.Path, "/manifests/"+tt.refused) {
					w.WriteHeader(tt.status)
					return
				}
				backend.ServeHTTP(w, r)
			}))
			t.Cleanup(server.Close)

			mirrored, err := MirrorRelease(context.Background(), m, source, Target{Registry: release.Registry{Host: strings.TrimPrefix(server.URL, "http://"), Insecure: true}})

			require.ErrorIs(t, err, tt.wantErr)
			require.Equal(t, tt.want, mirrored[0].Unread)
		})
	}
}

// TestMirrorOfARebuiltThirdPartyImage checks that a mirror never moves the tag of an older third-party image.
func TestMirrorOfARebuiltThirdPartyImage(t *testing.T) {
	const repository = "nullify/third-party/org/tool"
	older, err := random.Image(64, 1)
	require.NoError(t, err)
	newer, err := random.Image(64, 1)
	require.NoError(t, err)
	pinned := "pinned-" + strings.TrimPrefix(digestOf(t, newer), "sha256:")[:12]
	m := &release.Manifest{
		Version:    "1.3.0",
		Chart:      release.Chart{Reference: "oci://registry.example.com/nullify/charts/nullify", Digest: digestOf(t, older)},
		ThirdParty: []release.ThirdParty{{Source: "quay.io/org/tool:2@" + digestOf(t, newer), Mirror: "registry.example.com/" + repository + ":2"}},
	}
	fromRegistry := func(t *testing.T, to Target) ([]Mirrored, error) {
		source := newRegistry(t)
		push(t, source, repository+":2", newer)
		push(t, source, "nullify/charts/nullify:1.3.0", older)
		return MirrorRelease(t.Context(), m, source, to)
	}
	fromBundle := func(t *testing.T, to Target) ([]Mirrored, error) {
		dir := t.TempDir()
		path, err := layout.Write(filepath.Join(dir, "images", filepath.FromSlash(repository)), empty.Index)
		require.NoError(t, err)
		require.NoError(t, path.AppendImage(newer, layout.WithAnnotations(map[string]string{cosignKindAnnotation: cosignImage})))
		return MirrorBundle(t.Context(), dir, m, to)
	}
	tests := []struct {
		name     string
		mirror   func(*testing.T, Target) ([]Mirrored, error)
		held     map[string]v1.Image
		wantTag  string
		wantHeld map[string]string
	}{
		{name: "registry, free tag", mirror: fromRegistry, wantTag: "2", wantHeld: map[string]string{"2": digestOf(t, newer)}},
		{name: "registry, the tag names the image", mirror: fromRegistry, held: map[string]v1.Image{"2": newer}, wantTag: "2",
			wantHeld: map[string]string{"2": digestOf(t, newer)}},
		{name: "registry, the tag names an older image", mirror: fromRegistry, held: map[string]v1.Image{"2": older}, wantTag: pinned,
			wantHeld: map[string]string{"2": digestOf(t, older), pinned: digestOf(t, newer)}},
		{name: "registry, second run", mirror: fromRegistry, held: map[string]v1.Image{"2": older, pinned: newer}, wantTag: pinned,
			wantHeld: map[string]string{"2": digestOf(t, older), pinned: digestOf(t, newer)}},
		{name: "bundle, free tag", mirror: fromBundle, wantTag: "2", wantHeld: map[string]string{"2": digestOf(t, newer)}},
		{name: "bundle, the tag names an older image", mirror: fromBundle, held: map[string]v1.Image{"2": older}, wantTag: pinned,
			wantHeld: map[string]string{"2": digestOf(t, older), pinned: digestOf(t, newer)}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			target := newRegistry(t)
			for tag, image := range tt.held {
				push(t, target, "corp/"+repository+":"+tag, image)
			}

			mirrored, err := tt.mirror(t, Target{Registry: target, Prefix: "corp"})

			require.NoError(t, err)
			require.Equal(t, Mirrored{Path: repository, Digest: digestOf(t, newer), Pinned: digestOf(t, newer), Tag: tt.wantTag, ReleaseTag: "2"}, mirrored[0])
			for tag, want := range tt.wantHeld {
				got, err := remoteDigest(t, target, "corp/"+repository+":"+tag)
				require.NoError(t, err)
				require.Equal(t, want, got)
			}
		})
	}
}

// TestMirrorWhenTheTargetDoesNotShowATag checks that a tag that cannot be read never counts as free.
func TestMirrorWhenTheTargetDoesNotShowATag(t *testing.T) {
	const repository = "nullify/third-party/org/tool"
	image, err := random.Image(64, 1)
	require.NoError(t, err)
	digest, err := image.Digest()
	require.NoError(t, err)
	tests := []struct {
		name    string
		status  int
		wantTag string
		wantErr require.ErrorAssertionFunc
	}{
		{name: "login that cannot read", status: http.StatusForbidden, wantTag: "pinned-" + digest.Hex[:12], wantErr: require.NoError},
		{name: "registry fault", status: http.StatusBadRequest, wantErr: require.Error},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				status := map[bool]int{true: tt.status, false: http.StatusOK}[strings.HasSuffix(r.URL.Path, "/manifests/2")]
				w.WriteHeader(status)
			}))
			t.Cleanup(server.Close)
			target := release.Registry{Host: strings.TrimPrefix(server.URL, "http://"), Insecure: true}
			to, err := target.Repository(repository)
			require.NoError(t, err)

			tag, err := freeTag(t.Context(), to, release.KindThirdParty, "2", digest, target)

			tt.wantErr(t, err)
			require.Equal(t, tt.wantTag, tag)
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
	imported, err := Import(context.Background(), f.write(t, t.TempDir(), f.entries), trust.KeySet{f.signer.key}, cache, Options{})
	require.NoError(t, err)
	target := newRegistry(t)

	mirrored, err := MirrorBundle(context.Background(), imported.Dir, imported.Manifest, Target{Registry: target, Prefix: "corp/nullify"})
	require.NoError(t, err)
	imageDigest := digestOf(t, f.image)
	require.Equal(t, []Mirrored{{Path: "nullify/api", Digest: imageDigest, Pinned: imageDigest, Tag: "1.3.0", ReleaseTag: "1.3.0", Signatures: 1}}, mirrored)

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
	imported, err := Import(context.Background(), f.write(t, t.TempDir(), f.entries), trust.KeySet{f.signer.key}, cache, Options{})
	require.NoError(t, err)

	mirrored, err := MirrorBundleSkipping(context.Background(), imported.Dir, imported.Manifest, map[string]bool{"nullify/api": true}, Target{Registry: newRegistry(t)})

	require.NoError(t, err)
	require.Empty(t, mirrored)
}

func TestMirrorBundleRefusesUnpinnedDigest(t *testing.T) {
	f := newFixture(t, time.Now())
	cache := release.NewCache(t.TempDir())
	imported, err := Import(context.Background(), f.write(t, t.TempDir(), f.entries), trust.KeySet{f.signer.key}, cache, Options{})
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
			imported, err := Import(context.Background(), f.write(t, t.TempDir(), f.entries), trust.KeySet{f.signer.key}, cache, Options{})
			require.NoError(t, err)
			m := *imported.Manifest
			m.Images = tt.images(imported.Manifest.Images[0])

			_, err = MirrorBundle(context.Background(), imported.Dir, &m, Target{Registry: newRegistry(t)})
			require.ErrorIs(t, err, ErrBadBundle)
		})
	}
}

// TestMirrorBundleWithThreeImagesOfOnePath has three pinned
// versions of one third-party image, as a release with three versions of one tool.
func TestMirrorBundleWithThreeImagesOfOnePath(t *testing.T) {
	const repository = "nullify/third-party/tools/admin"
	first, err := random.Image(64, 1)
	require.NoError(t, err)
	second, err := random.Image(64, 1)
	require.NoError(t, err)
	last, err := random.Image(64, 1)
	require.NoError(t, err)
	signature, err := random.Image(32, 1)
	require.NoError(t, err)
	pin := func(tag string, image v1.Image) release.ThirdParty {
		return release.ThirdParty{Source: "docker.io/tools/admin:" + tag + "@" + digestOf(t, image), Mirror: "registry.example.com/" + repository + ":" + tag}
	}
	m := &release.Manifest{Version: "1.3.0", Registries: release.Registries{Distribution: "registry.example.com"}, ThirdParty: []release.ThirdParty{pin("1.0", first), pin("2.0", second), pin("3.0", last)}}
	digestDir := func(image v1.Image) string { return "/" + strings.Replace(digestOf(t, image), ":", "-", 1) }

	for _, tt := range []struct {
		name    string
		layouts map[string]v1.Image
		skip    map[string]bool
		want    []string
		wantErr error
	}{
		{name: "the last image in the directory of the path", layouts: map[string]v1.Image{"": last, digestDir(first): first, digestDir(second): second}, want: []string{"1.0", "2.0", "3.0"}},
		{name: "a bundle that lost one image", layouts: map[string]v1.Image{"": last, digestDir(first): first}, want: []string{"1.0", "3.0"}, wantErr: ErrBadBundle},
		{name: "a path that the values override", layouts: map[string]v1.Image{"": last, digestDir(first): first, digestDir(second): second}, skip: map[string]bool{repository: true}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			dir := t.TempDir()
			for suffix, image := range tt.layouts {
				layoutDir := filepath.Join(dir, "images", filepath.FromSlash(repository+suffix))
				require.NoError(t, os.MkdirAll(layoutDir, 0o755))
				path, err := layout.Write(layoutDir, empty.Index)
				require.NoError(t, err)
				require.NoError(t, path.AppendImage(image, layout.WithAnnotations(map[string]string{cosignKindAnnotation: cosignImage})))
				require.NoError(t, path.AppendImage(signature, layout.WithAnnotations(map[string]string{cosignKindAnnotation: cosignSignatures})))
			}

			mirrored, err := MirrorBundleSkipping(t.Context(), dir, m, tt.skip, Target{Registry: newRegistry(t)})

			require.ErrorIs(t, err, tt.wantErr)
			var tags []string
			for _, image := range mirrored {
				tags = append(tags, image.Tag)
				require.Equal(t, 1, image.Signatures)
			}
			require.ElementsMatch(t, tt.want, tags)
		})
	}
}
