package operator

import (
	"bytes"
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/nullify-platform/cli/selfhosted/release"
)

const (
	amd64Node = `{"metadata":{"name":"a","labels":{"kubernetes.io/arch":"amd64"}},"status":{"conditions":[{"type":"Ready","status":"True"}]}}`
	arm64Node = `{"metadata":{"name":"b","labels":{"kubernetes.io/arch":"arm64"}},"status":{"conditions":[{"type":"Ready","status":"True"}]}}`
)

func TestUpgradeUsesTheArchitectureOfTheBundle(t *testing.T) {
	const arm64Bundle = `{"format":"nullify-offline-bundle/v2","architecture":"arm64"}`
	const schemaWithPlatform = `{"properties":{"advanced":{"properties":{"images":{"properties":{"platform":{"type":"string"}}}}}}}`
	const schemaWithoutPlatform = `{"properties":{"advanced":{"properties":{"images":{"additionalProperties":false,"properties":{"registry":{"type":"string"}}}}}}}`
	tests := []struct {
		name      string
		bundle    string
		schema    string
		registry  string
		installed string
		nodes     string
		wantSet   []string
		wantNote  string
		wantErr   error
	}{
		{name: "arm64 cluster", bundle: arm64Bundle, schema: schemaWithPlatform, registry: "mirror.example/nullify", nodes: arm64Node,
			wantSet: []string{"advanced.images.platform=arm64"}, wantNote: "arm64, the architecture of the imported offline bundle"},
		{name: "cluster with both", bundle: arm64Bundle, schema: schemaWithPlatform, registry: "mirror.example/nullify", nodes: amd64Node + "," + arm64Node,
			wantSet: []string{"advanced.images.platform=arm64"}, wantNote: "the cluster has amd64 and arm64 nodes"},
		{name: "chart schema without platform skips injection", bundle: arm64Bundle, schema: schemaWithoutPlatform, registry: "mirror.example/nullify", nodes: arm64Node},
		{name: "cluster of another architecture", bundle: arm64Bundle, schema: schemaWithoutPlatform, registry: "mirror.example/nullify", nodes: amd64Node, wantErr: ErrBundleArchitecture},
		{name: "values that name it already", bundle: arm64Bundle, schema: schemaWithPlatform, registry: "mirror.example/nullify", installed: "arm64", nodes: arm64Node},
		{name: "release without a bundle", schema: schemaWithPlatform, registry: "mirror.example/nullify", nodes: arm64Node},
		{name: "images from the Nullify registry", bundle: arm64Bundle, schema: schemaWithPlatform, registry: "registry.example.com/nullify", nodes: amd64Node},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			fakeTools(t, []response{{match: "kubectl *get nodes *", out: `{"items":[` + tt.nodes + `]}`}})
			dir := t.TempDir()
			if tt.bundle != "" {
				require.NoError(t, os.WriteFile(filepath.Join(dir, "bundle.json"), []byte(tt.bundle), 0o600))
			}
			chartDir := t.TempDir()
			if tt.schema != "" {
				require.NoError(t, os.WriteFile(filepath.Join(chartDir, "values.schema.json"), []byte(tt.schema), 0o600))
			}
			m := &release.Manifest{Version: "1.3.0", Registries: release.Registries{Distribution: "registry.example.com"}}
			planned := &chartValues{}
			planned.Advanced.Images.Registry, planned.Advanced.Images.Platform = tt.registry, tt.installed
			stderr := &bytes.Buffer{}
			k := &kube{namespace: "nullify", release: "nullify", stdout: &bytes.Buffer{}, stderr: stderr}
			o := releaseOptions{chart: chartSource{ref: chartDir}}

			changed, err := selectBundlePlatform(t.Context(), k, m, dir, &o, planned)

			require.ErrorIs(t, err, tt.wantErr)
			require.Equal(t, len(tt.wantSet) > 0, changed)
			require.Equal(t, tt.wantSet, o.set)
			require.Contains(t, stderr.String(), tt.wantNote)
		})
	}
}
