package operator

import (
	"context"
	"encoding/json"
	"fmt"
	"net/url"
	"path"
	"strings"
)

// chartSource is the chart that install, upgrade, doctor and restore use: a
// directory, an archive or an OCI reference, with an optional version.
type chartSource struct {
	ref     string
	version string
	// fromCluster marks the chart that helm keeps in the cluster. Anyone who
	// can write Secrets in the namespace can change it, so its scripts never
	// run on this machine.
	fromCluster bool
}

func (c chartSource) versionArgs() []string {
	if c.version == "" {
		return nil
	}
	return []string{"--version", c.version}
}

// resolveChart returns the --chart value, else the default chart of the
// build. A build without a default chart returns ErrNoChart.
func resolveChart(ref, version, defaultChart string) (chartSource, error) {
	if ref != "" {
		return chartSource{ref: ref, version: version}, nil
	}
	if defaultChart == "" {
		return chartSource{}, ErrNoChart
	}
	return chartSource{ref: defaultChart, version: version}, nil
}

// chartSourceDescription starts the helm revision description that records
// the OCI source of the chart. Releases of earlier CLI builds wrote it too.
const chartSourceDescription = "nullify-k8s chart source: "

func chartDescriptionArgs(chart chartSource) []string {
	if !reusableOCIChart(chart.ref) {
		return nil
	}
	return []string{"--description", chartSourceDescription + chart.ref}
}

func reusableOCIChart(ref string) bool {
	u, err := url.Parse(ref)
	if err != nil || u.Scheme != "oci" || u.Hostname() == "" || u.User != nil ||
		u.RawQuery != "" || u.ForceQuery || strings.ContainsAny(ref, "#%\\") {
		return false
	}
	if u.Path == "/" || u.Path != path.Clean(u.Path) {
		return false
	}
	for _, c := range u.Path {
		if (c < 'a' || c > 'z') && (c < '0' || c > '9') && !strings.ContainsRune("/._-", c) {
			return false
		}
	}
	return true
}

// resolveInstalledChart reads the source of the current Helm revision. Older
// releases and revisions made outside this CLI have no recorded OCI source;
// they use the default chart of the build.
func resolveInstalledChart(ctx context.Context, k *kube, ref, version string) (chartSource, error) {
	if ref != "" {
		return chartSource{ref: ref, version: version}, nil
	}
	out, err := k.helm(ctx, "history", k.release, "--max", "1", "--output", "json")
	if err != nil {
		return chartSource{}, fmt.Errorf("read the chart source of release %s: %w; pass --chart to choose the source", k.release, err)
	}
	var history []struct {
		Status      string `json:"status"`
		Description string `json:"description"`
	}
	if err := json.Unmarshal(out, &history); err != nil {
		return chartSource{}, fmt.Errorf("decode helm history: %w", err)
	}
	if len(history) == 1 && history[0].Status == "deployed" {
		recorded, ok := strings.CutPrefix(history[0].Description, chartSourceDescription)
		if ok && reusableOCIChart(recorded) {
			_, _ = fmt.Fprintf(k.stderr, "nullify selfhosted: using the recorded chart source %s for release %s; pass --chart to choose another source\n", recorded, k.release)
			return chartSource{ref: recorded, version: version}, nil
		}
	}
	if k.opts.DefaultChart != "" {
		return chartSource{ref: k.opts.DefaultChart, version: version}, nil
	}
	return chartSource{}, fmt.Errorf("%w: release %s has no recorded OCI source; pass --chart with the chart directory, archive or registry you use", ErrNoChart, k.release)
}
