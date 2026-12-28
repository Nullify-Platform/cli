package operator

import (
	"context"
	_ "embed"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"golang.org/x/mod/semver"

	"github.com/nullify-platform/cli/selfhosted/chartarchive"
)

// Catalog is the part of files/catalog.json of a chart that the CLI reads: the
// models, features and presets that the chart accepts or takes.
type Catalog struct {
	// BYOKModelIDs are the models that an install can use with its own
	// provider keys.
	BYOKModelIDs []string `json:"byokModelIds"`
	// GatewayModels are the models that the Nullify AI gateway serves.
	GatewayModels []string `json:"gatewayModels"`
	// ProviderBaseURLs is the public endpoint of each provider type that has a
	// fixed one.
	ProviderBaseURLs map[string]string `json:"providerBaseURLs"`
	// Features has a key for each key of the features value.
	Features map[string]string `json:"features"`
	// Platforms are the presets of each value of platform.
	Platforms map[string]PlatformPreset `json:"platforms"`
	// RuntimeClasses maps the known RuntimeClass names to their isolation
	// kind: gvisor, kata, kata-fc or none.
	RuntimeClasses map[string]string `json:"runtimeClasses"`
	// SmallestGuest is the memory and the ephemeral storage of the smallest
	// sandbox. Its CPU is advanced.jobs.sandbox.minimumCPU.
	SmallestGuest map[string]string `json:"smallestGuest"`
}

// PlatformPreset is what the chart takes for a platform when a value is empty.
// An empty name means that the values must name the class, or that the default
// of the cluster applies.
type PlatformPreset struct {
	// Ingress is the internal ingress class.
	Ingress string `json:"ingress"`
	// PublicIngress is the internet-facing class of the webhook ingress.
	PublicIngress string `json:"publicIngress"`
	Storage       string `json:"storage"`
	// Sandbox is the RuntimeClass of the sandbox Jobs.
	Sandbox string `json:"sandbox"`
	// InternalLB are the annotations that make a Service of type LoadBalancer
	// internal.
	InternalLB map[string]string `json:"internal"`
}

const catalogFile = "files/catalog.json"

//go:embed catalog.json
var defaultCatalog []byte

// DefaultCatalog returns the catalog of the chart that this CLI was built for.
func DefaultCatalog() *Catalog {
	catalog, err := ParseCatalog(defaultCatalog)
	if err != nil {
		panic(err)
	}
	return catalog
}

// ParseCatalog reads a catalog document, for example files/catalog.json of a
// chart.
func ParseCatalog(raw []byte) (*Catalog, error) {
	var catalog Catalog
	if err := json.Unmarshal(raw, &catalog); err != nil {
		return nil, fmt.Errorf("read the model catalog: %w", err)
	}
	if len(catalog.BYOKModelIDs) == 0 || len(catalog.GatewayModels) == 0 {
		return nil, fmt.Errorf("%w: the model catalog lists no model", ErrInvalidOption)
	}
	if len(catalog.Features) == 0 || len(catalog.Platforms) == 0 || len(catalog.RuntimeClasses) == 0 || len(catalog.SmallestGuest) == 0 {
		return nil, fmt.Errorf("%w: the catalog lists no feature, platform, RuntimeClass or sandbox size", ErrInvalidOption)
	}
	slices.Sort(catalog.BYOKModelIDs)
	slices.Sort(catalog.GatewayModels)
	return &catalog, nil
}

// chartCatalog reads the catalog of chart.
func chartCatalog(ctx context.Context, chart chartSource) (*Catalog, error) {
	raw, err := readChartFile(ctx, chart, catalogFile)
	if errors.Is(err, fs.ErrNotExist) || errors.Is(err, chartarchive.ErrNoFile) {
		return nil, fmt.Errorf("%w: the chart %s has no %s, so it is not a chart that this CLI can use: %w", ErrInvalidOption, chart.ref, catalogFile, err)
	}
	if err != nil {
		return nil, fmt.Errorf("read %s of the chart: %w", catalogFile, err)
	}
	return ParseCatalog(raw)
}

// readChartFile reads a file of a chart directory, a chart archive or an OCI
// reference.
func readChartFile(ctx context.Context, chart chartSource, name string) ([]byte, error) {
	dir := chart.ref
	info, err := os.Stat(chart.ref)
	switch {
	case err == nil && info.Mode().IsRegular():
		return chartarchive.ReadFile(chart.ref, name)
	case err != nil:
		pulled, err := os.MkdirTemp("", "nullify-chart-")
		if err != nil {
			return nil, fmt.Errorf("create chart directory: %w", err)
		}
		defer func() { _ = os.RemoveAll(pulled) }()
		if dir, err = pullChart(ctx, chart, pulled); err != nil {
			return nil, err
		}
	}
	return os.ReadFile(filepath.Join(dir, filepath.FromSlash(name)))
}

// loadCatalog makes the catalog of chart the one of this run, unless the
// Options give one.
func (s *settings) loadCatalog(ctx context.Context, chart chartSource) (*Catalog, error) {
	if s.opts.Catalog == nil {
		catalog, err := chartCatalog(ctx, chart)
		if err != nil {
			return nil, err
		}
		s.opts.Catalog = catalog
	}
	return s.opts.Catalog, nil
}

// newestModels returns the models whose id starts with family, such as
// sonnet-, the newest first.
func (c *Catalog) newestModels(family string) []string {
	ids := slices.DeleteFunc(slices.Clone(c.BYOKModelIDs), func(id string) bool { return !strings.HasPrefix(id, family) })
	slices.SortFunc(ids, func(a, b string) int {
		return semver.Compare("v"+strings.TrimPrefix(b, family), "v"+strings.TrimPrefix(a, family))
	})
	return ids
}

// newestModel returns the newest model of family, for an example.
func (c *Catalog) newestModel(family string) string {
	return firstNonEmpty(c.newestModels(family)...)
}

func (c *Catalog) featureNames() []string { return slices.Sorted(maps.Keys(c.Features)) }
