package operator

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestParseCatalog(t *testing.T) {
	const presets = `,"features":{"sast":"sast"},"platforms":{"eks":{"ingress":"alb"}},"runtimeClasses":{"runc":"none"},"smallestGuest":{"memory":"8Gi"}}`
	tests := []struct {
		name    string
		raw     string
		wantErr error
	}{
		{name: "the catalog of the CLI", raw: string(defaultCatalog)},
		{name: "a complete catalog", raw: `{"byokModelIds":["opus-5.6"],"gatewayModels":["opus-5.6"]` + presets},
		{name: "no model of a customer key", raw: `{"byokModelIds":[],"gatewayModels":["opus-5.6"]` + presets, wantErr: ErrInvalidOption},
		{name: "no gateway model", raw: `{"byokModelIds":["opus-5.6"]` + presets, wantErr: ErrInvalidOption},
		{name: "no sandbox size", raw: `{"byokModelIds":["opus-5.6"],"gatewayModels":["opus-5.6"],"features":{"sast":"sast"},"platforms":{"eks":{"ingress":"alb"}},"runtimeClasses":{"runc":"none"}}`, wantErr: ErrInvalidOption},
		{name: "no platform", raw: `{"byokModelIds":["opus-5.6"],"gatewayModels":["opus-5.6"],"features":{"sast":"sast"}}`, wantErr: ErrInvalidOption},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, err := ParseCatalog([]byte(tt.raw))

			require.ErrorIs(t, err, tt.wantErr)
		})
	}
}

func TestChartCatalog(t *testing.T) {
	directory, archives, empty := t.TempDir(), t.TempDir(), t.TempDir()
	require.NoError(t, os.Mkdir(filepath.Join(directory, "files"), 0o700))
	require.NoError(t, os.WriteFile(filepath.Join(directory, catalogFile), defaultCatalog, 0o600))
	archive := filepath.Join(archives, "nullify-1.2.0.tgz")
	require.NoError(t, os.WriteFile(archive, testChartArchive(t), 0o600))
	tests := []struct {
		name    string
		ref     string
		want    *Catalog
		wantErr error
	}{
		{name: "a directory", ref: directory, want: DefaultCatalog()},
		{name: "an archive", ref: archive, want: DefaultCatalog()},
		{name: "a chart without the file", ref: empty, wantErr: ErrInvalidOption},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			catalog, err := chartCatalog(t.Context(), chartSource{ref: tt.ref})

			require.ErrorIs(t, err, tt.wantErr)
			require.Equal(t, tt.want, catalog)
		})
	}
}

func TestNewestModels(t *testing.T) {
	catalog := &Catalog{BYOKModelIDs: []string{"opus-5.6", "sonnet-4.5", "sonnet-5", "sonnet-5.10", "sonnet-5.9"}}

	require.Equal(t, []string{"sonnet-5.10", "sonnet-5.9", "sonnet-5", "sonnet-4.5"}, catalog.newestModels("sonnet-"))
	require.Empty(t, catalog.newestModel("haiku-"))
}

// TestTheModelsComeFromTheCatalog takes a model that only the catalog of the
// chart lists.
func TestTheModelsComeFromTheCatalog(t *testing.T) {
	catalog := DefaultCatalog()
	catalog.BYOKModelIDs, catalog.GatewayModels = []string{"opus-9.1"}, []string{"opus-9.2"}
	bedrock := answers{platform: "eks", aiProviders: "bedrock"}
	tests := []struct {
		name    string
		answers answers
		bedrock string
		large   string
		wantErr error
	}{
		{name: "a Bedrock model", answers: bedrock, bedrock: "opus-9.1=us.anthropic.claude-opus-9-1:4:20", large: "opus-9.1"},
		{name: "a Bedrock model that the chart does not have", answers: bedrock, bedrock: "opus-5.5=us.anthropic.claude-opus-5-5:4:20", wantErr: ErrInvalidOption},
		{name: "a model of the Nullify AI gateway", answers: answers{aiProviders: aiProviderNullify, licenseAIMode: aiModeGateway}, large: "opus-9.2"},
		{name: "a model that the Nullify AI gateway does not serve", answers: answers{aiProviders: aiProviderNullify, licenseAIMode: aiModeGateway}, large: "opus-9.1", wantErr: ErrInvalidOption},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			a := tt.answers
			a.catalog, a.ai[aiBedrock].modelSpec, a.modelLarge = catalog, tt.bedrock, tt.large

			require.ErrorIs(t, a.validateAI(), tt.wantErr)
		})
	}
}

// TestEmbeddedCatalogMatchesTheChart keeps the catalog of the CLI, which it
// uses without a chart, equal to the file of the chart.
func TestEmbeddedCatalogMatchesTheChart(t *testing.T) {
	chart, err := os.ReadFile(filepath.Join(chartDir(t), catalogFile))
	require.NoError(t, err)

	require.JSONEq(t, string(chart), string(defaultCatalog))
	require.ElementsMatch(t, sortedKeys(DefaultCatalog().Platforms), platforms)
}

// TestTheChartHasTheSandboxNetworkRefusal keeps the refusal that setup prints
// before it renders the chart equal to the one of the chart.
func TestTheChartHasTheSandboxNetworkRefusal(t *testing.T) {
	templates, err := os.ReadFile(filepath.Join(chartDir(t), "templates", "validate.yaml"))
	require.NoError(t, err)

	require.Contains(t, string(templates), sandboxNetworkRefusal)
}
