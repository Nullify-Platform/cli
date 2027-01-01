package operator

import (
	"context"
	"errors"
	"io"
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
		gitOps   bool
		values   []string
		want     string
		wantText string
		wantCode int
	}{
		{name: "GitOps with values", src: src, gitOps: true, values: []string{writeFile(t, t.TempDir(), "gitops.yaml", "{}")}, want: valuesAccepted, wantText: "accepts the values", wantCode: ExitUpdateAvailable},
		{name: "GitOps without values", src: src, gitOps: true, want: valuesUnknown, wantText: "with -f", wantCode: ExitUpdateAvailable},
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
			if tt.gitOps {
				extra = append(extra,
					response{match: "helm*list*", out: "[]"},
					response{match: "kubectl*get configmaps*nullify-operator*", out: "configmap/nullify-operator"},
				)
			}
			if tt.helm.match != "" {
				extra = append(extra, tt.helm)
			}
			calls := fakeToolsWithInput(t, upgradeResponses(t, "", extra...))
			check := UpgradeCheck{Installed: "1.2.0", Latest: "1.3.0", Next: "1.3.0", Path: []string{"1.3.0"}}

			check.renderNext(t.Context(), testKube(), tt.src, upgradeOptions{cliVersion: "0.44.0", release: releaseOptions{values: tt.values}})

			require.Equal(t, tt.want, check.Values)
			var out strings.Builder
			check.print(&out)
			require.Contains(t, out.String(), tt.wantText)
			var outcome *outcomeError
			require.ErrorAs(t, check.outcome(), &outcome)
			require.Equal(t, tt.wantCode, outcome.ExitCode())
			log := loggedCalls(t, calls)
			if tt.gitOps && len(tt.values) > 0 {
				require.Contains(t, strings.Join(log, "\n"), " install nullify ")
				require.Contains(t, strings.Join(log, "\n"), "--values "+tt.values[0])
			}
			for _, call := range log {
				require.NotContains(t, call, " apply ")
				if strings.Contains(call, " upgrade ") || strings.Contains(call, " install ") {
					require.Contains(t, call, "--dry-run=client")
				}
			}
		})
	}
}

func TestUpgradeRefusesToMoveADataStore(t *testing.T) {
	for _, tt := range []struct {
		name      string
		installed string
		planned   func(*chartValues)
		allow     bool
		move      bool
		want      string
	}{
		{name: "the same stores", installed: `{"postgresql":{"mode":"internal"},"objectStore":{"mode":"internal"}}`,
			planned: func(v *chartValues) { v.PostgreSQL.Mode, v.ObjectStore.Mode = "internal", "internal" }},
		{name: "the database moves out", installed: `{"postgresql":{"mode":"internal"}}`, planned: func(v *chartValues) { v.PostgreSQL.Mode = "external" }, want: "empty database"},
		{name: "the database moves in", installed: `{"postgresql":{"mode":"external"}}`, planned: func(v *chartValues) { v.PostgreSQL.Mode = "internal" }, want: "empty database"},
		{name: "the database moves to another one in the cluster", installed: `{"postgresql":{"mode":"internal"}}`, planned: func(v *chartValues) { v.PostgreSQL.Mode = "cloudnativepg" }, want: "empty database"},
		{name: "the buckets move out", installed: `{"objectStore":{"mode":"internal"}}`, planned: func(v *chartValues) { v.ObjectStore.Mode = "external" }, want: "empty object store"},
		{name: "the upgrade copies the buckets", installed: `{"objectStore":{"mode":"internal"}}`, planned: func(v *chartValues) { v.ObjectStore.Mode = "external" }, move: true},
		{name: "the copy of the buckets moves no database", installed: `{"postgresql":{"mode":"internal"}}`, planned: func(v *chartValues) { v.PostgreSQL.Mode = "external" }, move: true, want: "empty database"},
		{name: "the operator copied the data", installed: `{"postgresql":{"mode":"internal"}}`, planned: func(v *chartValues) { v.PostgreSQL.Mode = "external" }, allow: true},
	} {
		t.Run(tt.name, func(t *testing.T) {
			fakeTools(t, []response{{match: "helm * get values *", out: tt.installed}})
			planned := &chartValues{}
			tt.planned(planned)

			err := refuseDataStoreChange(t.Context(), &kube{context: "prod", namespace: "nullify", release: "nullify", stderr: io.Discard}, planned, tt.allow, tt.move)

			if tt.want == "" {
				require.NoError(t, err)
				return
			}
			require.ErrorIs(t, err, ErrInvalidOption)
			require.ErrorContains(t, err, tt.want)
			require.ErrorContains(t, err, "--allow-data-store-change")
		})
	}
}

func TestUpgradeCheckSupportWindow(t *testing.T) {
	index := &release.Index{
		SchemaVersion: release.IndexSchemaV1,
		Releases: []release.IndexEntry{
			{Version: "1.3.0"},
			{Version: "1.2.0", SupportedUntil: "2026-06-01"},
		},
	}

	check := compareIndex(index, "1.2.0")
	require.Equal(t, "2026-06-01", check.SupportedUntil)
	require.False(t, check.Unsupported)

	var futureOut strings.Builder
	check.print(&futureOut)
	require.Contains(t, futureOut.String(), "Nullify supports 1.2.0 until 2026-06-01.")
	require.NotContains(t, futureOut.String(), "support window of 1.2.0 has ended")

	check.Unsupported = true
	var pastOut strings.Builder
	check.print(&pastOut)
	require.Contains(t, pastOut.String(), "The support window of 1.2.0 has ended: upgrade to 1.3.0.")

	upToDate := UpgradeCheck{Installed: "1.2.0", Latest: "1.2.0", UpToDate: true, SupportedUntil: "2026-06-01", Unsupported: true}
	var eolOut strings.Builder
	upToDate.print(&eolOut)
	require.Contains(t, eolOut.String(), "The support window of 1.2.0 has ended: ask Nullify for a licence that allows a newer release.")
}

func TestGitHubDataResidencyHelpers(t *testing.T) {
	a := &answers{scm: scmGitHub, githubBaseURL: "https://acme.ghe.com", webhooks: "direct", ingressMode: "ingress"}
	require.True(t, a.saasWebhooks())

	ghes := &answers{scm: scmGitHub, githubBaseURL: "https://github.acme.internal", webhooks: "direct", ingressMode: "ingress"}
	require.False(t, ghes.saasWebhooks())

	_, err := resolveGitHubCreateConfig(&githubCreateOptions{
		domain:        "nullify.acme.example",
		githubBaseURL: "https://acme.ghe.com",
		webhooks:      "direct",
	}, nil)
	require.ErrorIs(t, err, ErrInvalidOption)
	require.ErrorContains(t, err, "--webhook-host is required for https://acme.ghe.com")
}

func TestCloudModuleAdditionalPlatforms(t *testing.T) {
	for _, platform := range []string{"eks", "gke", "aks", "oke", "iks", "ack", "openshift"} {
		require.Equal(t, platform, cloudModule(&chartValues{Platform: platform}))
	}
	require.Empty(t, cloudModule(&chartValues{Platform: "generic"}))
}
