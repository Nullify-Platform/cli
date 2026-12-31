package bundle

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"

	"github.com/nullify-platform/cli/selfhosted/release"
)

const (
	// formatFile names the format of an offline bundle and the architecture of its images.
	formatFile = "bundle.json"
	// formatV2 is a bundle with the images of one architecture in one OCI layout, images/.
	formatV2 = "nullify-offline-bundle/v2"
	// repositoryAnnotation names the repository of an entry of the OCI layout of a formatV2 bundle.
	repositoryAnnotation = "ai.nullify.bundle.repository"
	// platformsFile of the chart names the image of each architecture in each image that release.json pins.
	platformsFile    = "nullify/files/image-platforms.json"
	maxPlatformBytes = 8 << 20
)

// Architecture returns the architecture of the images of the imported bundle in dir, or "" when dir holds no
// single-architecture bundle (either a v1 multi-architecture bundle or a release download without a bundle).
func Architecture(dir string) (string, error) {
	raw, err := os.ReadFile(filepath.Join(dir, formatFile))
	if errors.Is(err, os.ErrNotExist) {
		return "", nil
	}
	if err != nil {
		return "", fmt.Errorf("read %s: %w", formatFile, err)
	}

	var content struct {
		Format       string `json:"format"`
		Architecture string `json:"architecture"`
	}
	if err := json.Unmarshal(raw, &content); err != nil {
		return "", fmt.Errorf("%w: %s: %w", ErrBadBundle, formatFile, err)
	}
	if content.Format != formatV2 {
		return "", fmt.Errorf("%w: the bundle format is %q; update the CLI to read this bundle", ErrBadBundle, content.Format)
	}
	if err := release.CheckArchitecture(content.Architecture); err != nil {
		return "", fmt.Errorf("%w: %s: %w", ErrBadBundle, formatFile, err)
	}
	return content.Architecture, nil
}

// parseTop reads the release version and the optional architecture from the top directory name of a bundle:
// nullify-<version>-offline or nullify-<version>-offline-<architecture>.
func parseTop(top string) (version, architecture string, err error) {
	name, found := strings.CutPrefix(top, "nullify-")
	if !found {
		return "", "", fmt.Errorf("%w: top directory %q is not nullify-<version>-offline[-<architecture>]", ErrBadBundle, top)
	}
	if v, ok := strings.CutSuffix(name, "-offline"); ok && release.ValidVersion(v) {
		return v, "", nil
	}
	version, architecture, hasOffline := strings.Cut(name, "-offline-")
	if !hasOffline || !release.ValidVersion(version) || release.CheckArchitecture(architecture) != nil {
		return "", "", fmt.Errorf("%w: top directory %q is not nullify-<version>-offline[-<architecture>]", ErrBadBundle, top)
	}
	return version, architecture, nil
}

// platformDigests returns the digest of the image of architecture for each image digest that m pins. The chart
// archive in dir names them, and release.json pins the chart archive.
func platformDigests(dir string, m *release.Manifest, architecture string) (map[string]string, error) {
	archive, err := os.ReadFile(filepath.Join(dir, release.ChartArchiveName(m.Version)))
	if err != nil {
		return nil, fmt.Errorf("%w: no chart archive: %w", ErrBadBundle, err)
	}
	if err := release.CheckChartArchive(m, archive); err != nil {
		return nil, err
	}
	raw, err := chartFile(archive, platformsFile)
	if err != nil {
		return nil, err
	}

	var platforms map[string]map[string]string
	if err := json.Unmarshal(raw, &platforms); err != nil {
		return nil, fmt.Errorf("%w: %s of the chart: %w", ErrBadBundle, platformsFile, err)
	}
	digests := make(map[string]string, len(platforms))
	for _, ref := range m.ImageList() {
		if ref.Kind == release.KindChart {
			continue
		}
		digest := platforms[ref.Digest][architecture]
		if digest == "" {
			return nil, fmt.Errorf("%w: the chart names no %s image of %s", ErrBadBundle, architecture, ref.Path)
		}
		digests[ref.Digest] = digest
	}
	return digests, nil
}

// chartFile returns the file name of a chart archive.
func chartFile(archive []byte, name string) ([]byte, error) {
	unzipped, err := gzip.NewReader(bytes.NewReader(archive))
	if err != nil {
		return nil, fmt.Errorf("%w: chart archive: %w", ErrBadBundle, err)
	}
	defer unzipped.Close()

	reader := tar.NewReader(unzipped)
	for {
		header, err := reader.Next()
		if errors.Is(err, io.EOF) {
			return nil, fmt.Errorf("%w: the chart has no %s", ErrBadBundle, name)
		}
		if err != nil {
			return nil, fmt.Errorf("%w: chart archive: %w", ErrBadBundle, err)
		}
		if header.Name == name && header.Typeflag == tar.TypeReg {
			return io.ReadAll(io.LimitReader(reader, maxPlatformBytes))
		}
	}
}
