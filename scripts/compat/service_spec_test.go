package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/nullify-platform/cli/internal/commands"
	"github.com/stretchr/testify/require"
)

const testMainSpec = `paths:
  /things:
    get: {}
  /svc/policy:
    get: {}
    post: {}
  /svcx/policy:
    get: {}
`

const testServiceSpec = `paths:
  /svc/policy:
    get: {}
  /svc/policy/{id}:
    delete: {}
  /other:
    get: {}
`

func writeSpecFile(t *testing.T, name, text string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), name)
	require.NoError(t, os.WriteFile(path, []byte(text), 0o600))
	return path
}

func TestServiceSpecFlag(t *testing.T) {
	tests := []struct {
		name    string
		values  []string
		want    serviceSpecFlag
		wantErr string
	}{
		{name: "one", values: []string{"/svc=svc.yaml"}, want: serviceSpecFlag{{prefix: "/svc", file: "svc.yaml"}}},
		{name: "two", values: []string{"/a=a.yaml", "/b/c=b.yaml"}, want: serviceSpecFlag{{prefix: "/a", file: "a.yaml"}, {prefix: "/b/c", file: "b.yaml"}}},
		{name: "file with equals sign", values: []string{"/svc=dir=x/svc.yaml"}, want: serviceSpecFlag{{prefix: "/svc", file: "dir=x/svc.yaml"}}},
		{name: "no separator", values: []string{"/svc"}, wantErr: "want <route prefix>=<OpenAPI file>"},
		{name: "empty file", values: []string{"/svc="}, wantErr: "want <route prefix>=<OpenAPI file>"},
		{name: "empty prefix", values: []string{"=svc.yaml"}, wantErr: "must be a static path"},
		{name: "relative prefix", values: []string{"svc=svc.yaml"}, wantErr: "must be a static path"},
		{name: "root prefix", values: []string{"/=svc.yaml"}, wantErr: "must be a static path"},
		{name: "trailing slash", values: []string{"/svc/=svc.yaml"}, wantErr: "must be a static path"},
		{name: "parameter prefix", values: []string{"/svc/{id}=svc.yaml"}, wantErr: "must be a static path"},
		{name: "duplicate prefix", values: []string{"/svc=a.yaml", "/svc=b.yaml"}, wantErr: `route prefix "/svc" overlaps "/svc"`},
		{name: "nested prefix", values: []string{"/svc=a.yaml", "/svc/policy=b.yaml"}, wantErr: `route prefix "/svc/policy" overlaps "/svc"`},
		{name: "parent prefix", values: []string{"/svc/policy=a.yaml", "/svc=b.yaml"}, wantErr: `route prefix "/svc" overlaps "/svc/policy"`},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var f serviceSpecFlag
			var err error
			for _, v := range tt.values {
				if err = f.Set(v); err != nil {
					break
				}
			}
			if tt.wantErr != "" {
				require.ErrorContains(t, err, tt.wantErr)
				return
			}
			require.NoError(t, err)
			require.Equal(t, tt.want, f)
		})
	}
}

func TestServiceSpecContracts(t *testing.T) {
	main, err := loadSpec(writeSpecFile(t, "main.yaml", testMainSpec))
	require.NoError(t, err)
	services := []serviceSpec{{prefix: "/svc", file: writeSpecFile(t, "svc.yaml", testServiceSpec)}}
	surface := []commands.SurfaceEntry{
		{Command: "nullify api svc get-policy", Route: "GET /svc/policy"},
		{Command: "nullify api svc delete-policy", Route: "DELETE /svc/policy/{id}", Args: "<id>"},
		{Command: "nullify api svc create-policy", Route: "POST /svc/policy"},
		{Command: "nullify api svc list-rules", Route: "GET /svc/rules"},
		{Command: "nullify api svcx get-policy", Route: "GET /svcx/policy"},
		{Command: "nullify api other", Route: "GET /other"},
		{Command: "nullify api things", Route: "GET /things"},
	}
	spec, err := withServiceSpecs(main, services, surface)
	require.NoError(t, err)

	want := []Result{
		{Name: "nullify api svc get-policy", Kind: kindCommandContract, Status: statusPass, ServiceSpec: "/svc"},
		{Name: "nullify api svc delete-policy", Kind: kindCommandContract, Status: statusPass, ServiceSpec: "/svc"},
		{Name: "nullify api svc create-policy", Kind: kindCommandContract, Status: statusFail, ServiceSpec: "/svc", Error: "POST /svc/policy: method not in the /svc service spec for this path"},
		{Name: "nullify api svc list-rules", Kind: kindCommandContract, Status: statusFail, ServiceSpec: "/svc", Error: "GET /svc/rules: path not in the /svc service spec"},
		{Name: "nullify api svcx get-policy", Kind: kindCommandContract, Status: statusPass},
		{Name: "nullify api other", Kind: kindCommandContract, Status: statusFail, Error: "GET /other: path not in the spec"},
		{Name: "nullify api things", Kind: kindCommandContract, Status: statusPass},
	}
	require.Equal(t, want, checkCommandContracts(surface, spec))

	unchanged, err := withServiceSpecs(main, nil, surface)
	require.NoError(t, err)
	require.Same(t, main, unchanged)
	require.Equal(t, statusPass, checkCommandContracts(surface[2:3], unchanged)[0].Status)
}

func TestServiceSpecRefusals(t *testing.T) {
	main, err := loadSpec(writeSpecFile(t, "main.yaml", testMainSpec))
	require.NoError(t, err)
	svc := writeSpecFile(t, "svc.yaml", testServiceSpec)
	surface := []commands.SurfaceEntry{{Command: "nullify api svc get-policy", Route: "GET /svc/policy"}}
	tests := []struct {
		name    string
		service serviceSpec
		wantErr string
	}{
		{name: "prefix owns no command", service: serviceSpec{prefix: "/unused", file: svc}, wantErr: "--service-spec /unused: no command route in the command surface is under this prefix"},
		{name: "spec has no route under prefix", service: serviceSpec{prefix: "/svc", file: writeSpecFile(t, "x.yaml", "paths:\n  /other:\n    get: {}\n")}, wantErr: "has no path under this prefix"},
		{name: "spec without paths", service: serviceSpec{prefix: "/svc", file: writeSpecFile(t, "empty.yaml", "openapi: 3.0.0\n")}, wantErr: "has no paths"},
		{name: "invalid spec", service: serviceSpec{prefix: "/svc", file: writeSpecFile(t, "bad.yaml", "paths: [\n")}, wantErr: "--service-spec /svc: read spec"},
		{name: "missing spec", service: serviceSpec{prefix: "/svc", file: filepath.Join(t.TempDir(), "missing.yaml")}, wantErr: "no such file"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, err := withServiceSpecs(main, []serviceSpec{tt.service}, surface)
			require.ErrorContains(t, err, tt.wantErr)
		})
	}
}

// TestPackageFirewallServiceSpec checks the vendored package firewall commands
// against the vendored package firewall spec, as the bundle does not carry them.
func TestPackageFirewallServiceSpec(t *testing.T) {
	bundle, err := loadSpec("../../spec/nullify-openapi-bundle.yaml")
	require.NoError(t, err)
	text, err := os.ReadFile("../../spec/command-surface.tsv")
	require.NoError(t, err)
	surface, err := commands.ParseSurface(string(text))
	require.NoError(t, err)
	spec, err := withServiceSpecs(bundle, []serviceSpec{{prefix: "/pkgfirewall", file: "../../spec/pkgfirewall-openapi-public.yaml"}}, surface)
	require.NoError(t, err)

	before := map[string]Result{}
	for _, r := range checkCommandContracts(surface, bundle) {
		before[r.Name] = r
	}
	after := checkCommandContracts(surface, spec)
	require.Len(t, after, len(before))
	firewall := 0
	for _, r := range after {
		if !strings.HasPrefix(r.Name, "nullify api pkgfirewall ") {
			require.Equal(t, before[r.Name], r)
			continue
		}
		firewall++
		require.Equal(t, statusFail, before[r.Name].Status)
		require.Equal(t, Result{Name: r.Name, Kind: kindCommandContract, Status: statusPass, ServiceSpec: "/pkgfirewall"}, r)
	}
	require.Equal(t, 42, firewall)
}
