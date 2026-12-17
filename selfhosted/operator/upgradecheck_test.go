package operator

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/nullify-platform/cli/selfhosted/release"
)

type noChartSource struct{ *fakeSource }

func (noChartSource) Chart(context.Context, *release.Manifest) (string, error) {
	return "", errors.New("the registry did not answer")
}

func TestUpgradeCheckRendersTheNextChart(t *testing.T) {
	chart := chartArchive(t, nil)
	sum, err := fileSHA256(chart)
	require.NoError(t, err)
	src := &fakeSource{index: &release.Index{SchemaVersion: release.IndexSchemaV1, GeneratedAt: time.Now(), Releases: []release.IndexEntry{{Version: "1.3.0"}, {Version: "1.2.0"}}}, manifests: map[string]*release.Manifest{"1.3.0": testManifest("1.3.0", sum)}, chart: chart}

	tests := []struct {
		name     string
		src      releaseSource
		helm     response
		want     string
		wantText string
		wantCode int
	}{
		{name: "the chart accepts the values", src: src, want: valuesAccepted, wantText: "accepts the values", wantCode: ExitUpdateAvailable},
		{name: "the chart refuses the values", src: src, want: valuesRefused, wantText: "2 problems in the values", wantCode: ExitValuesRefused,
			helm: response{match: "helm*--dry-run=client*", stderr: "Error: execution error at (nullify/templates/validate.yaml:1:1): 2 problems in the values", exit: 1}},
		{name: "helm cannot run", src: src, want: valuesUnknown, wantText: "was not rendered", wantCode: ExitUpdateAvailable,
			helm: response{match: "helm*--dry-run=client*", stderr: "Error: Kubernetes cluster unreachable", exit: 1}},
		{name: "the chart cannot be fetched", src: noChartSource{src}, want: valuesUnknown, wantText: "the registry did not answer", wantCode: ExitUpdateAvailable},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var extra []response
			if tt.helm.match != "" {
				extra = append(extra, tt.helm)
			}
			calls := fakeToolsWithInput(t, upgradeResponses(t, "", extra...))
			check := UpgradeCheck{Installed: "1.2.0", Latest: "1.3.0", Next: "1.3.0", Path: []string{"1.3.0"}}

			check.renderNext(t.Context(), testKube(), tt.src, upgradeOptions{cliVersion: "0.44.0"})

			require.Equal(t, tt.want, check.Values)
			var out strings.Builder
			check.print(&out)
			require.Contains(t, out.String(), tt.wantText)
			var outcome *outcomeError
			require.ErrorAs(t, check.outcome(), &outcome)
			require.Equal(t, tt.wantCode, outcome.ExitCode())
			for _, call := range loggedCalls(t, calls) {
				require.NotContains(t, call, " apply ")
				if strings.Contains(call, " upgrade ") {
					require.Contains(t, call, "--dry-run=client")
				}
			}
		})
	}
}
