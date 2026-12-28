package release

import (
	"fmt"
	"slices"
	"strings"
)

// Architectures are the architectures of the images of a release. An offline bundle has the images of one.
var Architectures = []string{"amd64", "arm64"}

// CheckArchitecture refuses a value that is not one of Architectures.
func CheckArchitecture(architecture string) error {
	if slices.Contains(Architectures, architecture) {
		return nil
	}
	return fmt.Errorf("%w, the architecture of the cluster nodes: %s, not %q", ErrArchitecture, strings.Join(Architectures, " or "), architecture)
}

// ImageKind says what an ImageRef is.
type ImageKind string

// Kinds of release artifacts in the registry.
const (
	KindFirstParty ImageKind = "first-party"
	KindThirdParty ImageKind = "third-party"
	KindChart      ImageKind = "chart"
)

// ImageRef is one OCI artifact of a release, by its path in the release registry.
type ImageRef struct {
	Kind ImageKind
	// Name is the image name, or the upstream reference of a third-party image.
	Name string
	// Path is the repository path without the registry host, for example nullify/api. A mirror keeps it under
	// its prefix.
	Path   string
	Digest string
	// Tag is the tag that the release registry gives the artifact.
	Tag string
}

// ImageList returns every image and the chart of the release, by their paths in the release registry.
func (m *Manifest) ImageList() []ImageRef {
	refs := make([]ImageRef, 0, len(m.Images)+len(m.ThirdParty)+1)
	for _, image := range m.Images {
		refs = append(refs, ImageRef{Kind: KindFirstParty, Name: image.Name, Path: "nullify/" + image.Name, Digest: image.Digest, Tag: m.Version})
	}
	for _, image := range m.ThirdParty {
		path, tag := m.thirdPartyTarget(image)
		_, digest, _ := strings.Cut(image.Source, "@")
		refs = append(refs, ImageRef{Kind: KindThirdParty, Name: image.Source, Path: path, Digest: digest, Tag: tag})
	}
	refs = append(refs, ImageRef{Kind: KindChart, Name: "nullify", Path: m.chartPath(), Digest: m.Chart.Digest, Tag: m.Version})
	return refs
}

// thirdPartyTarget returns the repository path and tag of the copy of a third-party image, as the release
// pipeline names them: the upstream tag when the source has one, otherwise pinned-<digest hex>.
func (m *Manifest) thirdPartyTarget(image ThirdParty) (string, string) {
	source, digest, _ := strings.Cut(image.Source, "@")
	repository := image.Mirror
	tag := "pinned-" + strings.TrimPrefix(digest, "sha256:")

	lastSlash := strings.LastIndex(source, "/")
	if i := strings.LastIndex(source, ":"); i > lastSlash {
		tag = source[i+1:]
		repository = strings.TrimSuffix(repository, ":"+tag)
	}
	if len(tag) > 128 {
		tag = tag[:128]
	}
	return m.stripRegistry(repository), tag
}

func (m *Manifest) chartPath() string {
	return m.stripRegistry(strings.TrimPrefix(m.Chart.Reference, "oci://"))
}

// stripRegistry removes the registry host from a repository.
func (m *Manifest) stripRegistry(repository string) string {
	first, rest, ok := strings.Cut(repository, "/")
	if ok && (m.ServesFrom(first) || strings.ContainsAny(first, ".:") || first == "localhost") {
		return rest
	}
	return repository
}

// WithoutOverridden returns a copy of m without the images whose OverrideKey is in keys, and the names of the
// images it leaves out. An image with no OverrideKey stays.
func (m *Manifest) WithoutOverridden(keys map[string]bool) (*Manifest, []string) {
	out := *m
	out.Images = nil
	out.ThirdParty = nil
	var skipped []string
	for _, image := range m.Images {
		if image.OverrideKey != "" && keys[image.OverrideKey] {
			skipped = append(skipped, image.Name)
			continue
		}
		out.Images = append(out.Images, image)
	}
	for _, image := range m.ThirdParty {
		if image.OverrideKey != "" && keys[image.OverrideKey] {
			skipped = append(skipped, image.Source)
			continue
		}
		out.ThirdParty = append(out.ThirdParty, image)
	}
	return &out, skipped
}
