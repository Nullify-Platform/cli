package operator

import (
	"bytes"
	"compress/gzip"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
)

// errNoStoredChart means that the chart of the installed release cannot be
// read from the cluster.
var errNoStoredChart = errors.New("helm holds no usable chart of the release in the cluster")

// storedChartLimit is far above the size of a chart that helm can keep in a
// Secret.
const storedChartLimit = 64 << 20

// storedChart writes the chart of the installed revision to a private
// directory. helm keeps the whole chart in the Secret of the revision, so this
// needs no chart file, no licence and no network to Nullify. cleanup removes
// the directory.
func storedChart(ctx context.Context, k *kube) (chartSource, func(), error) {
	metadata, err := readReleaseMetadata(ctx, k)
	if err != nil {
		return chartSource{}, nil, err
	}
	secret := fmt.Sprintf("sh.helm.release.v1.%s.v%d", k.release, metadata.Revision)
	_, data, found, err := readSecret(ctx, k, secret)
	if err != nil {
		return chartSource{}, nil, err
	}
	if !found {
		return chartSource{}, nil, fmt.Errorf("%w: Secret %s does not exist", errNoStoredChart, secret)
	}

	dir, err := os.MkdirTemp("", "nullify-chart-")
	if err != nil {
		return chartSource{}, nil, fmt.Errorf("create a private chart directory: %w", err)
	}
	cleanup := func() { _ = os.RemoveAll(dir) }
	if err := writeStoredChart(data["release"], dir); err != nil {
		cleanup()
		return chartSource{}, nil, fmt.Errorf("read the chart in Secret %s: %w", secret, err)
	}
	return chartSource{ref: dir, fromCluster: true}, cleanup, nil
}

// writeStoredChart writes the chart of an encoded helm release to dir.
func writeStoredChart(encoded []byte, dir string) error {
	compressed, err := base64.StdEncoding.DecodeString(string(encoded))
	if err != nil {
		return fmt.Errorf("%w: %w", errNoStoredChart, err)
	}
	reader, err := gzip.NewReader(bytes.NewReader(compressed))
	if err != nil {
		return fmt.Errorf("%w: %w", errNoStoredChart, err)
	}
	raw, err := io.ReadAll(io.LimitReader(reader, storedChartLimit))
	if err != nil {
		return fmt.Errorf("%w: %w", errNoStoredChart, err)
	}

	type file struct {
		Name string `json:"name"`
		Data []byte `json:"data"`
	}
	var release struct {
		Chart struct {
			Metadata  json.RawMessage `json:"metadata"`
			Values    json.RawMessage `json:"values"`
			Schema    []byte          `json:"schema"`
			Templates []file          `json:"templates"`
			Files     []file          `json:"files"`
		} `json:"chart"`
	}
	if err := json.Unmarshal(raw, &release); err != nil {
		return fmt.Errorf("%w: %w", errNoStoredChart, err)
	}
	var metadata struct {
		Dependencies []json.RawMessage `json:"dependencies"`
	}
	if err := json.Unmarshal(release.Chart.Metadata, &metadata); err != nil {
		return fmt.Errorf("%w: %w", errNoStoredChart, err)
	}
	if len(metadata.Dependencies) > 0 {
		return fmt.Errorf("%w: it has subcharts, which helm does not keep", errNoStoredChart)
	}

	// JSON is YAML, so helm reads the metadata and the values as they are.
	files := append([]file{{Name: "Chart.yaml", Data: release.Chart.Metadata}, {Name: "values.yaml", Data: release.Chart.Values}}, release.Chart.Templates...)
	if len(release.Chart.Schema) > 0 {
		files = append(files, file{Name: "values.schema.json", Data: release.Chart.Schema})
	}
	root, err := os.OpenRoot(dir)
	if err != nil {
		return fmt.Errorf("open the chart directory: %w", err)
	}
	defer func() { _ = root.Close() }()
	for _, f := range append(files, release.Chart.Files...) {
		if err := root.MkdirAll(filepath.Dir(f.Name), 0o700); err != nil {
			return fmt.Errorf("write %s: %w", f.Name, err)
		}
		if err := root.WriteFile(f.Name, f.Data, 0o600); err != nil {
			return fmt.Errorf("write %s: %w", f.Name, err)
		}
	}
	return nil
}
