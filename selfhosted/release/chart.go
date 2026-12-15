package release

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"

	"github.com/google/go-containerregistry/pkg/v1/remote"
	"github.com/google/go-containerregistry/pkg/v1/types"
)

// HelmChartLayer is the media type of the chart archive layer of a Helm OCI artifact.
const HelmChartLayer types.MediaType = "application/vnd.cncf.helm.chart.content.v1.tar+gzip"

// ChartArchiveName returns the file name of the chart archive of release version.
func ChartArchiveName(version string) string {
	return "nullify-" + version + ".tgz"
}

// PullChart pulls the chart of m from registry by its digest, checks the archive against
// chart.archiveSHA256, and returns the archive.
func PullChart(ctx context.Context, m *Manifest, registry Registry) ([]byte, error) {
	repository, err := registry.Repository(m.chartPath())
	if err != nil {
		return nil, fmt.Errorf("chart repository: %w", err)
	}
	ref := repository.Digest(m.Chart.Digest)

	image, err := remote.Image(ref, registry.RemoteOptions(ctx)...)
	if err != nil {
		return nil, fmt.Errorf("pull chart %s: %w", ref, err)
	}
	digest, err := image.Digest()
	if err != nil {
		return nil, fmt.Errorf("pull chart %s: %w", ref, err)
	}
	if digest.String() != m.Chart.Digest {
		return nil, fmt.Errorf("%w: chart manifest %s, release.json pins %s", ErrDigestMismatch, digest, m.Chart.Digest)
	}

	layers, err := image.Layers()
	if err != nil {
		return nil, fmt.Errorf("read chart layers: %w", err)
	}
	for _, layer := range layers {
		mediaType, err := layer.MediaType()
		if err != nil || mediaType != HelmChartLayer {
			continue
		}
		archive, err := readLayer(layer.Compressed)
		if err != nil {
			return nil, fmt.Errorf("read chart archive: %w", err)
		}
		if err := CheckChartArchive(m, archive); err != nil {
			return nil, err
		}
		return archive, nil
	}
	return nil, fmt.Errorf("%w: chart %s has no %s layer", ErrInvalidManifest, ref, HelmChartLayer)
}

// CheckChartArchive checks a chart archive against chart.archiveSHA256 of m.
func CheckChartArchive(m *Manifest, archive []byte) error {
	sum := sha256.Sum256(archive)
	if got := hex.EncodeToString(sum[:]); got != m.Chart.ArchiveSHA256 {
		return fmt.Errorf("%w: chart archive sha256 %s, release.json pins %s", ErrDigestMismatch, got, m.Chart.ArchiveSHA256)
	}
	return nil
}

func readLayer(open func() (io.ReadCloser, error)) ([]byte, error) {
	reader, err := open()
	if err != nil {
		return nil, err
	}
	defer reader.Close()
	return io.ReadAll(io.LimitReader(reader, MaxFileBytes))
}
