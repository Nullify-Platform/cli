package bundle

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"maps"
	"net/http"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"slices"
	"strings"

	"github.com/google/go-containerregistry/pkg/name"
	v1 "github.com/google/go-containerregistry/pkg/v1"
	"github.com/google/go-containerregistry/pkg/v1/empty"
	"github.com/google/go-containerregistry/pkg/v1/layout"
	"github.com/google/go-containerregistry/pkg/v1/mutate"
	"github.com/google/go-containerregistry/pkg/v1/remote"
	"github.com/google/go-containerregistry/pkg/v1/remote/transport"
	"github.com/google/go-containerregistry/pkg/v1/static"
	"github.com/google/go-containerregistry/pkg/v1/types"

	"github.com/nullify-platform/cli/selfhosted/release"
)

// Annotations that `cosign save` writes on the entries of its OCI layout.
const (
	cosignKindAnnotation = "kind"
	cosignImage          = "dev.cosignproject.cosign/image"
	cosignImageIndex     = "dev.cosignproject.cosign/imageIndex"
	cosignSignatures     = "dev.cosignproject.cosign/sigs"
	cosignAttestations   = "dev.cosignproject.cosign/atts"
)

const (
	// CollectorChartPath is the repository path of the chart of the Kubernetes collector in a mirror.
	CollectorChartPath = "nullify/charts/nullify-k8s-collector"
	helmChartConfig    = "application/vnd.cncf.helm.config.v1+json"
)

// signatureSuffixes are the cosign tag suffixes of signatures and attestations.
var signatureSuffixes = []string{".sig", ".att"}

// Target is the private registry and the path prefix that receive a mirror.
type Target struct {
	Registry release.Registry
	// Prefix is the repository path under which the release paths go, for example mirror/nullify-release.
	// Empty puts them at the registry root.
	Prefix string
}

// Mirrored is one artifact that a mirror copied.
type Mirrored struct {
	Path   string
	Digest string
	// Pinned is the digest in release.json. It is not Digest for a copy from a bundle, which has one architecture
	// of a multi-architecture image.
	Pinned string
	// Tag is the tag of the copy. It is not ReleaseTag when that tag names another image in the target.
	Tag        string
	ReleaseTag string
	// Unread is true when the login can write the copy but not read it, so nothing checked that the target has it.
	Unread bool
	// Signatures counts the signature and attestation manifests copied with it.
	Signatures int
}

// MirrorRelease copies every image and the chart of m, with their cosign signatures and attestations, from
// the release registry to the target. Each copy keeps its digest.
func MirrorRelease(ctx context.Context, m *release.Manifest, from release.Registry, to Target) ([]Mirrored, error) {
	var out []Mirrored
	for _, ref := range m.ImageList() {
		mirrored, err := mirrorRemote(ctx, ref, from, to)
		if err != nil {
			return out, fmt.Errorf("mirror %s: %w", ref.Path, err)
		}
		out = append(out, mirrored)
	}
	return out, checkMirrored(ctx, out, to)
}

// checkMirrored asks the target for each copied digest. Two images of one repository path can have one tag, and
// a registry can delete a manifest that lost its tag. A login that can only write gets a 403, which marks the copy
// as Unread.
func checkMirrored(ctx context.Context, mirrored []Mirrored, to Target) error {
	var missing []string
	for i, m := range mirrored {
		target, err := to.repository(m.Path)
		if err != nil {
			return err
		}
		_, err = remote.Head(target.Digest(m.Digest), to.Registry.RemoteOptions(ctx)...)
		switch {
		case isNotFound(err):
			missing = append(missing, m.Path+"@"+m.Digest)
		case isForbidden(err):
			mirrored[i].Unread = true
		case err != nil:
			return fmt.Errorf("check %s@%s in the target registry: %w", m.Path, m.Digest, err)
		}
	}
	if len(missing) > 0 {
		return fmt.Errorf("%w: %s", ErrNotMirrored, strings.Join(missing, ", "))
	}
	return nil
}

// MirrorBundle copies the images of the imported bundle in dir, with their signatures and attestations, to the
// target. For v2 single-architecture bundles it copies the architecture's images from the shared OCI layout;
// for v1 multi-architecture bundles it copies the per-repository OCI layouts under images/. It refuses an image
// that m does not pin or whose digest differs, and fails when a first-party or third-party image of m is missing.
// The chart image is optional, because the bundle also carries the chart archive. It leaves out the images whose
// repository paths skip names, such as the images that the values override.
func MirrorBundle(ctx context.Context, dir string, m *release.Manifest, skip map[string]bool, to Target) ([]Mirrored, error) {
	architecture, err := Architecture(dir)
	if err != nil {
		return nil, err
	}
	if architecture == "" {
		return mirrorLegacyBundle(ctx, dir, m, skip, to)
	}
	digests, err := platformDigests(dir, m, architecture)
	if err != nil {
		return nil, err
	}
	index, manifest, err := readLayout(filepath.Join(dir, "images"))
	if err != nil {
		return nil, err
	}
	entries := map[string][]v1.Descriptor{}
	for _, desc := range manifest.Manifests {
		repository := desc.Annotations[repositoryAnnotation]
		entries[repository] = append(entries[repository], desc)
	}

	var out []Mirrored
	var missing []string
	used, pinned := map[string]bool{}, map[string]bool{}
	for _, ref := range m.ImageList() {
		if err := ctx.Err(); err != nil {
			return out, err
		}
		found, ok := entries[ref.Path]
		used[ref.Path] = true
		switch {
		case !ok && ref.Kind != release.KindChart:
			missing = append(missing, ref.Path)
			continue
		case !ok || skip[ref.Path]:
			continue
		}
		released := ref.Digest
		if ref.Kind != release.KindChart {
			ref.Digest = digests[ref.Digest]
		}
		pinned[ref.Path+"@"+ref.Digest] = true
		mirrored, err := mirrorEntries(ctx, index, found, ref.Path, ref, m.Version, to)
		if err != nil {
			return out, fmt.Errorf("mirror %s: %w", ref.Path, err)
		}
		mirrored.Pinned = released
		out = append(out, mirrored)
	}
	if len(missing) > 0 {
		return out, fmt.Errorf("%w: the bundle has no image for these images of release.json: %s", ErrBadBundle, strings.Join(missing, ", "))
	}
	maps.DeleteFunc(entries, func(repository string, found []v1.Descriptor) bool {
		return used[repository] && (skip[repository] || !slices.ContainsFunc(found, func(desc v1.Descriptor) bool {
			return isImage(desc) && !pinned[repository+"@"+desc.Digest.String()]
		}))
	})
	if len(entries) > 0 {
		return out, fmt.Errorf("%w: these images of the bundle are not in release.json: %s", ErrBadBundle,
			strings.Join(slices.Sorted(maps.Keys(entries)), ", "))
	}
	return out, checkMirrored(ctx, out, to)
}

func mirrorLegacyBundle(ctx context.Context, dir string, m *release.Manifest, skip map[string]bool, to Target) ([]Mirrored, error) {
	pins := map[string][]release.ImageRef{}
	for _, ref := range m.ImageList() {
		pins[ref.Path] = append(pins[ref.Path], ref)
	}
	found := map[string]bool{}
	images := filepath.Join(dir, "images")

	var out []Mirrored
	err := filepath.WalkDir(images, func(p string, entry fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if !entry.IsDir() {
			return nil
		}
		if _, err := os.Stat(filepath.Join(filepath.Dir(p), "oci-layout")); err == nil && entry.Name() == "blobs" {
			return filepath.SkipDir
		}
		if _, err := os.Stat(filepath.Join(p, "oci-layout")); err != nil {
			return nil
		}
		if err := ctx.Err(); err != nil {
			return err
		}

		rel, err := filepath.Rel(images, p)
		if err != nil || !filepath.IsLocal(rel) {
			return fmt.Errorf("%w: image directory %s", ErrUnsafeEntry, p)
		}
		repoPath := filepath.ToSlash(rel)
		if digestDirectory.MatchString(path.Base(repoPath)) {
			repoPath = path.Dir(repoPath)
		}
		pinned, ok := pins[repoPath]
		if !ok {
			return fmt.Errorf("%w: the image layout %s is not in release.json", ErrBadBundle, repoPath)
		}
		if skip[repoPath] {
			for _, pin := range pinned {
				found[pin.Path+"@"+pin.Digest] = true
			}
			return nil
		}
		mirrored, err := mirrorLayout(ctx, p, repoPath, pinned, m.Version, to)
		if err != nil {
			return fmt.Errorf("mirror %s: %w", repoPath, err)
		}
		out = append(out, mirrored)
		found[mirrored.Path+"@"+mirrored.Digest] = true
		return nil
	})
	if err != nil {
		return out, err
	}
	if len(found) == 0 {
		return nil, fmt.Errorf("%w: no OCI layout under %s", ErrBadBundle, images)
	}

	var missing []string
	for _, ref := range m.ImageList() {
		if ref.Kind != release.KindChart && !found[ref.Path+"@"+ref.Digest] {
			missing = append(missing, ref.Path+"@"+ref.Digest)
		}
	}
	if len(missing) > 0 {
		return out, fmt.Errorf("%w: the bundle has no image layout for these images of release.json: %s", ErrBadBundle, strings.Join(missing, ", "))
	}
	return out, checkMirrored(ctx, out, to)
}

func mirrorLayout(ctx context.Context, dir, repoPath string, pinned []release.ImageRef, version string, to Target) (Mirrored, error) {
	index, manifest, err := readLayout(dir)
	if err != nil {
		return Mirrored{}, err
	}
	pin, images := pinned[0], 0
	for _, desc := range manifest.Manifests {
		if !isImage(desc) {
			continue
		}
		images++
		if i := slices.IndexFunc(pinned, func(ref release.ImageRef) bool { return ref.Digest == desc.Digest.String() }); i >= 0 {
			pin = pinned[i]
		}
	}
	if images > 1 {
		return Mirrored{}, fmt.Errorf("%w: %s has more than one image", ErrBadBundle, repoPath)
	}
	return mirrorEntries(ctx, index, manifest.Manifests, repoPath, pin, version, to)
}

var digestDirectory = regexp.MustCompile(`^sha256-[0-9a-f]{64}$`)

func readLayout(dir string) (v1.ImageIndex, *v1.IndexManifest, error) {
	layoutPath, err := layout.FromPath(dir)
	if err != nil {
		return nil, nil, err
	}
	index, err := layoutPath.ImageIndex()
	if err != nil {
		return nil, nil, err
	}
	manifest, err := index.IndexManifest()
	return index, manifest, err
}

// mirrorRemote copies one artifact by digest from the release registry and then its signatures.
func mirrorRemote(ctx context.Context, ref release.ImageRef, from release.Registry, to Target) (Mirrored, error) {
	source, err := from.Repository(ref.Path)
	if err != nil {
		return Mirrored{}, err
	}
	target, err := to.repository(ref.Path)
	if err != nil {
		return Mirrored{}, err
	}

	desc, err := remote.Get(source.Digest(ref.Digest), from.RemoteOptions(ctx)...)
	if err != nil {
		return Mirrored{}, err
	}
	tag, err := freeTag(ctx, target, ref.Kind, ref.Tag, desc.Digest, to.Registry)
	if err != nil {
		return Mirrored{}, err
	}
	children, err := writeDescriptor(ctx, desc, target, tag, to.Registry)
	if err != nil {
		return Mirrored{}, err
	}

	copied := 0
	for _, digest := range append([]v1.Hash{desc.Digest}, children...) {
		for _, suffix := range signatureSuffixes {
			tag := signatureTag(digest, suffix)
			signature, err := remote.Image(source.Tag(tag), from.RemoteOptions(ctx)...)
			if isNotFound(err) {
				continue
			}
			if err != nil {
				return Mirrored{}, fmt.Errorf("read %s: %w", tag, err)
			}
			if err := remote.Write(target.Tag(tag), signature, to.Registry.RemoteOptions(ctx)...); err != nil {
				return Mirrored{}, fmt.Errorf("write %s: %w", tag, err)
			}
			copied++
		}
	}
	return Mirrored{Path: ref.Path, Digest: desc.Digest.String(), Pinned: ref.Digest, Tag: tag, ReleaseTag: ref.Tag, Signatures: copied}, nil
}

// freeTag returns the tag for an image of target. The project of a third-party image can rebuild it under the
// same tag, so an earlier mirror can have given that tag to an older image, which a rollback still needs. The
// older image keeps the tag, and the image gets pinned-<the first 12 hex digits of its digest>, as in the release
// registry. The chart reads every image by digest. A login that can write but not read gets a 403, which does not
// say that the tag is free, so the image gets the pinned tag then too.
func freeTag(ctx context.Context, target name.Repository, kind release.ImageKind, tag string, digest v1.Hash, registry release.Registry) (string, error) {
	if kind != release.KindThirdParty {
		return tag, nil
	}

	published, err := remote.Head(target.Tag(tag), registry.RemoteOptions(ctx)...)
	switch {
	case isNotFound(err) || (err == nil && published.Digest == digest):
		return tag, nil
	case err == nil || isForbidden(err):
		return "pinned-" + digest.Hex[:12], nil
	}
	return "", fmt.Errorf("read the tag %s of the target: %w", tag, err)
}

// isForbidden reports a login that has no right to read.
func isForbidden(err error) bool {
	var refused *transport.Error
	return errors.As(err, &refused) && refused.StatusCode == http.StatusForbidden
}

// writeDescriptor writes an image or an image index to target under tag and returns the digests of the
// manifests of an index.
func writeDescriptor(ctx context.Context, desc *remote.Descriptor, target name.Repository, tag string, registry release.Registry) ([]v1.Hash, error) {
	if desc.MediaType.IsIndex() {
		index, err := desc.ImageIndex()
		if err != nil {
			return nil, err
		}
		return writeIndex(ctx, index, target, tag, registry)
	}
	image, err := desc.Image()
	if err != nil {
		return nil, err
	}
	return nil, remote.Write(target.Tag(tag), image, registry.RemoteOptions(ctx)...)
}

func writeIndex(ctx context.Context, index v1.ImageIndex, target name.Repository, tag string, registry release.Registry) ([]v1.Hash, error) {
	manifest, err := index.IndexManifest()
	if err != nil {
		return nil, err
	}
	if err := remote.WriteIndex(target.Tag(tag), index, registry.RemoteOptions(ctx)...); err != nil {
		return nil, err
	}
	children := make([]v1.Hash, 0, len(manifest.Manifests))
	for _, child := range manifest.Manifests {
		children = append(children, child.Digest)
	}
	return children, nil
}

func isImage(desc v1.Descriptor) bool {
	kind := desc.Annotations[cosignKindAnnotation]
	return kind == cosignImage || kind == cosignImageIndex
}

// mirrorEntries copies the image of entries that has the digest of pin, then its signatures and
// attestations, which follow it in the layout. index is the OCI layout that holds entries.
func mirrorEntries(ctx context.Context, index v1.ImageIndex, entries []v1.Descriptor, repoPath string, pin release.ImageRef, version string, to Target) (Mirrored, error) {
	target, err := to.repository(repoPath)
	if err != nil {
		return Mirrored{}, err
	}

	var main *v1.Descriptor
	var signatures []v1.Descriptor
	var others []string
	wanted := false
	for i, desc := range entries {
		switch kind := desc.Annotations[cosignKindAnnotation]; {
		case isImage(desc):
			if wanted = desc.Digest.String() == pin.Digest; wanted {
				main = &entries[i]
			} else {
				others = append(others, desc.Digest.String())
			}
		case wanted && (kind == cosignSignatures || kind == cosignAttestations):
			signatures = append(signatures, desc)
		}
	}
	switch {
	case main == nil && len(others) == 0:
		return Mirrored{}, fmt.Errorf("%w: %s has no image", ErrBadBundle, repoPath)
	case main == nil:
		return Mirrored{}, fmt.Errorf("%w: %s is %s in the bundle, release.json pins %s", release.ErrDigestMismatch, repoPath, strings.Join(others, ", "), pin.Digest)
	}

	tag := pin.Tag
	if tag == "" {
		tag = version
	}
	releaseTag := tag
	tag, err = freeTag(ctx, target, pin.Kind, tag, main.Digest, to.Registry)
	if err != nil {
		return Mirrored{}, err
	}
	if main.Annotations[cosignKindAnnotation] == cosignImageIndex {
		child, err := index.ImageIndex(main.Digest)
		if err != nil {
			return Mirrored{}, err
		}
		if _, err := writeIndex(ctx, child, target, tag, to.Registry); err != nil {
			return Mirrored{}, err
		}
	} else {
		image, err := index.Image(main.Digest)
		if err != nil {
			return Mirrored{}, err
		}
		if err := remote.Write(target.Tag(tag), image, to.Registry.RemoteOptions(ctx)...); err != nil {
			return Mirrored{}, err
		}
	}

	for _, desc := range signatures {
		suffix := ".sig"
		if desc.Annotations[cosignKindAnnotation] == cosignAttestations {
			suffix = ".att"
		}
		image, err := index.Image(desc.Digest)
		if err != nil {
			return Mirrored{}, err
		}
		if err := remote.Write(target.Tag(signatureTag(main.Digest, suffix)), image, to.Registry.RemoteOptions(ctx)...); err != nil {
			return Mirrored{}, err
		}
	}
	return Mirrored{Path: repoPath, Digest: main.Digest.String(), Pinned: pin.Digest, Tag: tag, ReleaseTag: releaseTag, Signatures: len(signatures)}, nil
}

// MirrorCollectorChart pushes archive, the verified chart archive of the Kubernetes collector, to the target as a
// Helm chart, where a cluster that reaches only the target gets it.
func MirrorCollectorChart(ctx context.Context, chart release.CollectorChart, archive []byte, to Target) (Mirrored, error) {
	image, err := mutate.Append(empty.Image, mutate.Addendum{Layer: static.NewLayer(archive, release.HelmChartLayer)})
	if err != nil {
		return Mirrored{}, fmt.Errorf("build the chart image: %w", err)
	}
	image = mutate.ConfigMediaType(mutate.MediaType(image, types.OCIManifestSchema1), helmChartConfig)
	digest, err := image.Digest()
	if err != nil {
		return Mirrored{}, fmt.Errorf("build the chart image: %w", err)
	}

	target, err := to.repository(CollectorChartPath)
	if err != nil {
		return Mirrored{}, err
	}
	if err := remote.Write(target.Tag(chart.Version), image, to.Registry.RemoteOptions(ctx)...); err != nil {
		return Mirrored{}, fmt.Errorf("mirror %s: %w", CollectorChartPath, err)
	}
	return Mirrored{Path: CollectorChartPath, Digest: digest.String(), Pinned: digest.String(), Tag: chart.Version, ReleaseTag: chart.Version}, nil
}

func (t Target) repository(repoPath string) (name.Repository, error) {
	return t.Registry.Repository(path.Join(strings.Trim(t.Prefix, "/"), repoPath))
}

// signatureTag is the cosign tag of the signature or attestation of digest: sha256-<hex><suffix>.
func signatureTag(digest v1.Hash, suffix string) string {
	return digest.Algorithm + "-" + digest.Hex + suffix
}

func isNotFound(err error) bool {
	var terr *transport.Error
	return errors.As(err, &terr) && terr.StatusCode == http.StatusNotFound
}
