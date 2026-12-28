package operator

import (
	"testing"

	"github.com/stretchr/testify/require"
)

func TestOldWorkerBuilds(t *testing.T) {
	const deployments = `{"items":[
		{"metadata":{"name":"acme-pipelineworker-v1-2-0-0a1b2c3d"},"spec":{"template":{"spec":{"containers":[{"name":"pipelineworker","env":[
			{"name":"PIPELINEWORKER_TEMPORAL_BUILD_ID","value":"v1.2.0"},{"name":"PIPELINEWORKER_TEMPORAL_DEPLOYMENT_NAME","value":"acme-pipelineworker"}]}]}}}},
		{"metadata":{"name":"acme-pipelineworker-v1-3-0-4e5f6a7b"},"spec":{"template":{"spec":{"containers":[{"name":"pipelineworker","env":[
			{"name":"PIPELINEWORKER_TEMPORAL_BUILD_ID","value":"v1.3.0"},{"name":"PIPELINEWORKER_TEMPORAL_DEPLOYMENT_NAME","value":"acme-pipelineworker"}]}]}}}},
		{"metadata":{"name":"acme-pipelineworker"},"spec":{"template":{"spec":{"containers":[{"name":"pipelineworker","env":[]}]}}}}]}`
	tests := []struct {
		name    string
		current []string
		want    []workerBuild
	}{
		{name: "the build before the current one", current: []string{"acme-api", "acme-pipelineworker-v1-3-0-4e5f6a7b"},
			want: []workerBuild{{deployment: "acme-pipelineworker-v1-2-0-0a1b2c3d", deploymentName: "acme-pipelineworker", buildID: "v1.2.0"}}},
		{name: "every build is current", current: []string{"acme-pipelineworker-v1-2-0-0a1b2c3d", "acme-pipelineworker-v1-3-0-4e5f6a7b"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			require.Equal(t, tt.want, oldWorkerBuilds(decodeJSON[workerDeploymentList](t, deployments), tt.current))
		})
	}
}

func TestRenderedDeployments(t *testing.T) {
	tests := []struct {
		name     string
		manifest string
		want     []string
	}{
		{name: "Deployments only", manifest: "---\nkind: Service\nmetadata: {name: acme-api}\n---\nkind: Deployment\nmetadata: {name: acme-api}\n---\n" +
			"kind: Deployment\nmetadata: {name: acme-pipelineworker-v1-3-0-4e5f6a7b}\n", want: []string{"acme-api", "acme-pipelineworker-v1-3-0-4e5f6a7b"}},
		{name: "an empty manifest", manifest: ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := renderedDeployments(tt.manifest)
			require.ErrorIs(t, err, nil)
			require.Equal(t, tt.want, got)
		})
	}
}

func TestVersionDrained(t *testing.T) {
	tests := []struct {
		name    string
		out     string
		want    bool
		wantErr error
	}{
		{name: "drained", out: `{"deploymentName":"acme-pipelineworker","buildId":"v1.2.0","drainageInfo":{"drainageStatus":"drained"}}`, want: true},
		{name: "the API enum", out: `{"workerDeploymentVersionInfo":{"drainageInfo":{"status":"VERSION_DRAINAGE_STATUS_DRAINED"}}}`, want: true},
		{name: "draining", out: `{"drainageInfo":{"drainageStatus":"draining"}}`},
		{name: "the current version has no drainage", out: `{"buildId":"v1.3.0"}`},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := versionDrained([]byte(tt.out))
			require.ErrorIs(t, err, tt.wantErr)
			require.Equal(t, tt.want, got)
		})
	}
}

func TestBuildsWithoutDeployment(t *testing.T) {
	builds := []workerBuild{{deployment: "acme-pipelineworker-v1-3-0-4e5f6a7b", deploymentName: "acme-pipelineworker", buildID: "v1.3.0"}}
	tests := []struct {
		name string
		out  string
		want []string
	}{
		{name: "the build of the backup still has runs", out: `{"versionSummaries":[{"BuildID":"v1.3.0","drainageStatus":""},{"BuildID":"v1.2.0","drainageStatus":"draining"}]}`, want: []string{"v1.2.0"}},
		{name: "every run of the earlier build ended", out: `{"versionSummaries":[{"BuildID":"v1.3.0"},{"BuildID":"v1.2.0","drainageStatus":"drained"}]}`},
		{name: "one build", out: `{"versionSummaries":[{"BuildID":"v1.3.0"}]}`},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := buildsWithoutDeployment([]byte(tt.out), builds)
			require.NoError(t, err)
			require.Equal(t, tt.want, got)
		})
	}
}
