package operator

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"

	offline "github.com/nullify-platform/cli/selfhosted/bundle"
	"github.com/nullify-platform/cli/selfhosted/release"
)

// imagePlatformValue is the chart value that selects the images of one
// architecture.
const imagePlatformValue = "advanced.images.platform"

const nodeArchLabel = "kubernetes.io/arch"

// ErrBundleArchitecture is returned when no node of the cluster can run the
// images of the offline bundle.
var ErrBundleArchitecture = errors.New("the offline bundle has the images of another architecture than the cluster")

// bundlePlatform returns the architecture of the images of the release m that
// a customer registry holds, and a sentence about it for the operator. It
// returns "" when the registry holds the images of every architecture: the
// release pulls from a Nullify registry, or dir, the directory of m in the
// release cache, has no offline bundle with the images of one architecture.
func bundlePlatform(ctx context.Context, k *kube, m *release.Manifest, dir string, planned *chartValues) (platform, note string, err error) {
	if m.ServesFrom(registryHost(planned.Advanced.Images.Registry)) {
		return "", "", nil
	}
	platform, err = offline.Architecture(dir)
	if err != nil || platform == "" {
		return "", "", err
	}

	var nodes nodeList
	if err := k.getAny(ctx, &nodes, "nodes"); err != nil {
		return "", "", fmt.Errorf("read the architecture of the nodes: %w", err)
	}
	architectures := nodeArchitectures(nodes)
	switch {
	case len(architectures) == 0 || slices.Equal(architectures, []string{platform}):
		return platform, fmt.Sprintf("Images: %s, the architecture of the imported offline bundle (%s)", platform, imagePlatformValue), nil
	case slices.Contains(architectures, platform):
		return platform, fmt.Sprintf("Images: the cluster has %s nodes. The imported offline bundle has the %s images, so the release runs only on the %s nodes (%s)",
			strings.Join(architectures, " and "), platform, platform, imagePlatformValue), nil
	}
	return "", "", fmt.Errorf("%w: the bundle of release %s is for %s, and the nodes are %s. Download the bundle for the nodes with nullify selfhosted release download %s --bundle --arch %s, import it and mirror its images",
		ErrBundleArchitecture, m.Version, platform, strings.Join(architectures, " and "), m.Version, architectures[0])
}

// nodeArchitectures returns the architectures of the Ready, uncordoned nodes,
// sorted and without duplicates.
func nodeArchitectures(nodes nodeList) []string {
	var architectures []string
	for _, n := range nodes.Items {
		if architecture := n.Metadata.Labels[nodeArchLabel]; architecture != "" && n.ready() && !n.Spec.Unschedulable {
			architectures = appendNew(architectures, architecture)
		}
	}
	slices.Sort(architectures)
	return architectures
}

// chartSupportsImagePlatform reports whether the target chart's
// values.schema.json declares advanced.images.platform. Charts without that
// property reject it under additionalProperties: false.
func chartSupportsImagePlatform(ctx context.Context, chart chartSource) bool {
	if chart.ref == "" {
		return false
	}
	raw, err := readChartFile(ctx, chart, "values.schema.json")
	if err != nil {
		return false
	}
	return schemaDeclaresImagePlatform(raw)
}

func schemaDeclaresImagePlatform(raw []byte) bool {
	var schema struct {
		Properties struct {
			Advanced struct {
				Properties struct {
					Images struct {
						Properties map[string]json.RawMessage `json:"properties"`
					} `json:"images"`
				} `json:"properties"`
			} `json:"advanced"`
		} `json:"properties"`
	}
	if err := json.Unmarshal(raw, &schema); err != nil {
		return false
	}
	_, ok := schema.Properties.Advanced.Properties.Images.Properties["platform"]
	return ok
}

// selectBundlePlatform makes an upgrade to m use the architecture of its
// offline bundle when the target chart schema declares advanced.images.platform.
// It reports whether it changed the options.
func selectBundlePlatform(ctx context.Context, k *kube, m *release.Manifest, dir string, o *releaseOptions, planned *chartValues) (bool, error) {
	platform, note, err := bundlePlatform(ctx, k, m, dir, planned)
	if err != nil || platform == "" || platform == planned.Advanced.Images.Platform {
		return false, err
	}
	if !chartSupportsImagePlatform(ctx, o.chart) {
		return false, nil
	}
	o.set = append(o.set, imagePlatformValue+"="+platform)
	_, _ = fmt.Fprintf(k.stderr, "nullify selfhosted: %s\n", note)
	return true, nil
}
