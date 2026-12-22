package main

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/nullify-platform/cli/internal/commands"
)

func TestCheckCoverage(t *testing.T) {
	dir := t.TempDir()
	bundle := filepath.Join(dir, "bundle.yaml")
	require.NoError(t, os.WriteFile(bundle, []byte(`paths:
  /things:
    get: {}
    post: {}
  /secrets/findings/allowlist:
    post: {}
  /secrets/credentials/findings/allowlist:
    post: {}
  /auth/logout:
    get: {}
  /pkgfirewall/policy:
    get: {}
`), 0o600))
	service := filepath.Join(dir, "service.yaml")
	require.NoError(t, os.WriteFile(service, []byte(`paths:
  /pkgfirewall/policy:
    get: {}
  /pkgfirewall/devices:
    get: {}
`), 0o600))
	surface := []commands.SurfaceEntry{
		{Command: "nullify api things list", Route: "GET /things"},
		{Command: "nullify api secrets allowlist", Route: "POST /secrets/credentials/findings/allowlist"},
		{Command: "nullify api pkgfirewall get-policy", Route: "GET /pkgfirewall/policy"},
		{Command: "nullify status"},
	}

	tests := []struct {
		name     string
		services serviceSpecFlag
		want     Coverage
	}{
		{
			name: "bundle only",
			want: Coverage{Uncovered: 1, Excluded: 2, Operations: []CoverageOperation{
				{Operation: "GET /auth/logout", Classification: "excluded: auth handshake that the CLI drives through its sign-in"},
				{Operation: "POST /secrets/findings/allowlist", Classification: "excluded: deprecated alias of POST /secrets/credentials/findings/allowlist"},
				{Operation: "POST /things", Classification: classUncovered},
			}},
		},
		{
			name:     "service spec owns its prefix",
			services: serviceSpecFlag{{prefix: "/pkgfirewall", file: service}},
			want: Coverage{Uncovered: 2, Excluded: 2, Operations: []CoverageOperation{
				{Operation: "GET /auth/logout", Classification: "excluded: auth handshake that the CLI drives through its sign-in"},
				{Operation: "GET /pkgfirewall/devices", Classification: classUncovered},
				{Operation: "POST /secrets/findings/allowlist", Classification: "excluded: deprecated alias of POST /secrets/credentials/findings/allowlist"},
				{Operation: "POST /things", Classification: classUncovered},
			}},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			spec, err := loadSpec(bundle)
			require.NoError(t, err)
			spec, err = withServiceSpecs(spec, tt.services, surface)
			require.NoError(t, err)

			require.Equal(t, &tt.want, checkCoverage(surface, spec))
		})
	}
}

func TestVendoredSpecHasNoUncoveredOperation(t *testing.T) {
	text, err := os.ReadFile("../../spec/command-surface.tsv")
	require.NoError(t, err)
	surface, err := commands.ParseSurface(string(text))
	require.NoError(t, err)
	spec, err := loadSpec("../../spec/nullify-openapi-bundle.yaml")
	require.NoError(t, err)
	services := serviceSpecFlag{{prefix: "/pkgfirewall", file: "../../spec/pkgfirewall-openapi-public.yaml"}}
	spec, err = withServiceSpecs(spec, services, surface)
	require.NoError(t, err)

	for _, operation := range checkCoverage(surface, spec).Operations {
		require.NotEqual(t, classUncovered, operation.Classification,
			"%s has no command; run make generate-api and make command-surface, or add a reason to scripts/internal/apiexclude", operation.Operation)
	}
}
