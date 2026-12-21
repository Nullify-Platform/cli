package main

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/nullify-platform/cli/internal/commands"
	"github.com/stretchr/testify/require"
)

func TestRunRouteContractReport(t *testing.T) {
	var hits atomic.Int32
	live := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		hits.Add(1)
		w.WriteHeader(http.StatusInternalServerError)
	}))
	defer live.Close()
	t.Setenv("HOME", t.TempDir())
	t.Setenv("NULLIFY_HOST", live.URL)
	t.Setenv("NULLIFY_TOKEN", shapeToken)
	t.Setenv("COMPAT_PARENT_SECRET", "")
	dir := t.TempDir()
	surface := filepath.Join(dir, "surface.tsv")
	tools := filepath.Join(dir, "tools.tsv")
	supported := filepath.Join(dir, "supported.yaml")
	require.NoError(t, os.WriteFile(surface, []byte("nullify api pkgfirewall get-policy\t<id>\tGET /pkgfirewall/policy/{id}\t\tactive\n"), 0o600))
	require.NoError(t, os.WriteFile(tools, []byte("start_pentest\tdestructive\tall\n"), 0o600))
	require.NoError(t, os.WriteFile(supported, []byte("paths:\n  /things:\n    get: {}\n    post: {}\n  /pkgfirewall/policy/{id}:\n    get: {}\n"), 0o600))
	service := filepath.Join(dir, "service.yaml")
	require.NoError(t, os.WriteFile(service, []byte("paths:\n  /pkgfirewall/policy/{id}:\n    get: {}\n"), 0o600))
	tests := []struct {
		name, spec                  string
		services                    serviceSpecFlag
		wantContracts, wantFailures int
	}{
		{name: "without spec"},
		{name: "supplemental route absent", spec: writeTestSpec(t), wantContracts: 1, wantFailures: 1},
		{name: "route deployed", spec: supported, wantContracts: 1},
		{name: "route in service spec", spec: writeTestSpec(t), services: serviceSpecFlag{{prefix: "/pkgfirewall", file: service}}, wantContracts: 1},
		{name: "route absent from service spec", spec: supported, services: serviceSpecFlag{{prefix: "/pkgfirewall", file: writeTestSpec(t)}}, wantFailures: -1},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			report, err := run(context.Background(), config{bin: os.Args[0], surface: surface, tools: tools, spec: tt.spec, services: tt.services, timeout: time.Second, parallel: 1, host: live.URL, token: shapeToken})
			if tt.wantFailures < 0 {
				require.ErrorContains(t, err, "has no path under this prefix")
				return
			}
			require.NoError(t, err)
			contracts := 0
			for _, r := range report.Results {
				if r.Kind == "command_contract" {
					contracts++
					require.Equal(t, "nullify api pkgfirewall get-policy", r.Name)
				}
			}
			require.Equal(t, tt.wantContracts, contracts)
			require.Equal(t, tt.spec != "", report.Coverage != nil)
			require.Equal(t, tt.wantFailures, report.Totals[statusFail], "%+v", report.Results)
			require.Zero(t, hits.Load())
			args := []string{"--bin", os.Args[0], "--surface", surface, "--tools", tools, "--parallel", "1"}
			if tt.spec != "" {
				args = append(args, "--spec", tt.spec)
			}
			for _, svc := range tt.services {
				args = append(args, "--service-spec", svc.prefix+"="+svc.file)
			}
			cmd := exec.CommandContext(t.Context(), os.Args[0], args...)
			cmd.Env = append(os.Environ(), "COMPAT_RUN_HARNESS=1")
			output, err := cmd.Output()
			require.NotNil(t, cmd.ProcessState, "%v", err)
			require.Equal(t, tt.wantFailures, cmd.ProcessState.ExitCode(), "%s: %v", output, err)
			var childReport Report
			require.NoError(t, json.Unmarshal(output, &childReport))
			require.Equal(t, tt.wantFailures, childReport.Totals[statusFail])
			require.Zero(t, hits.Load())
		})
	}
}

func TestRunServiceSpecRequiresSpec(t *testing.T) {
	_, err := run(context.Background(), config{bin: os.Args[0], services: serviceSpecFlag{{prefix: "/pkgfirewall", file: "x.yaml"}}, parallel: 1, host: "h", token: "t"})
	require.EqualError(t, err, "--service-spec requires --spec")
}

func TestCommandContracts(t *testing.T) {
	spec, err := loadSpec(writeTestSpec(t))
	require.NoError(t, err)
	tests := []struct {
		name, route, args, wantStatus, wantError string
	}{
		{name: "read", route: "GET /things", wantStatus: statusPass},
		{name: "write", route: "POST /things", wantStatus: statusPass},
		{name: "required path argument", route: "DELETE /things/{id}", args: "<id>", wantStatus: statusPass},
		{name: "absent path", route: "GET /supplemental/policy", wantStatus: statusFail, wantError: "GET /supplemental/policy: path not in the spec"},
		{name: "absent method", route: "PATCH /things", wantStatus: statusFail, wantError: "PATCH /things: method not in the spec for this path"},
		{name: "static does not match parameter", route: "DELETE /things/export", wantStatus: statusFail, wantError: "DELETE /things/export: method not in the spec for this path"},
		{name: "unknown static does not match parameter", route: "DELETE /things/unknown", wantStatus: statusFail, wantError: "DELETE /things/unknown: path not in the spec"},
		{name: "parameter does not match static", route: "POST /things/{id}", wantStatus: statusFail, wantError: "POST /things/{id}: method not in the spec for this path"},
		{name: "unclosed parameter", route: "GET /things/{id", wantStatus: statusFail, wantError: "invalid method/path template in command surface"},
		{name: "empty parameter", route: "GET /things/{}", wantStatus: statusFail, wantError: "invalid method/path template in command surface"},
		{name: "extra fields", route: "GET /things extra", wantStatus: statusFail, wantError: "invalid method/path template in command surface"},
		{name: "no path", route: "GET", wantStatus: statusFail, wantError: "invalid method/path template in command surface"},
		{name: "query", route: "GET /things?x=1", wantStatus: statusFail, wantError: "invalid method/path template in command surface"},
		{name: "fragment", route: "GET /things#fragment", wantStatus: statusFail, wantError: "invalid method/path template in command surface"},
		{name: "relative path", route: "GET things", wantStatus: statusFail, wantError: "invalid method/path template in command surface"},
		{name: "invalid method", route: "INVALID /things", wantStatus: statusFail, wantError: "invalid method/path template in command surface"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			surface := []commands.SurfaceEntry{{Command: "nullify api fixture", Route: tt.route, Args: tt.args}}
			want := []Result{{Name: "nullify api fixture", Kind: kindCommandContract, Status: tt.wantStatus, Error: tt.wantError}}
			require.Equal(t, want, checkCommandContracts(surface, spec))
		})
	}
	surface := []commands.SurfaceEntry{
		{Command: "nullify api"},
		{Command: "nullify api z", Route: "GET /things"},
		{Command: "nullify api a", Route: "POST /things"},
	}
	want := []Result{
		{Name: "nullify api z", Kind: kindCommandContract, Status: statusPass},
		{Name: "nullify api a", Kind: kindCommandContract, Status: statusPass},
	}
	require.Equal(t, want, checkCommandContracts(surface, spec))
}

func TestSupplementalCommandContracts(t *testing.T) {
	spec, err := loadSpec("../../spec/nullify-openapi-bundle.yaml")
	require.NoError(t, err)
	text, err := os.ReadFile("../../spec/command-surface.tsv")
	require.NoError(t, err)
	surface, err := commands.ParseSurface(string(text))
	require.NoError(t, err)
	var supplemental []commands.SurfaceEntry
	for _, entry := range surface {
		if strings.Contains(entry.Route, " /pkgfirewall/") {
			supplemental = append(supplemental, entry)
		}
	}
	require.Len(t, supplemental, 44)
	results := checkCommandContracts(supplemental, spec)
	require.Len(t, results, 44)
	for i, result := range results {
		require.Equal(t, Result{Name: supplemental[i].Command, Kind: kindCommandContract, Status: statusFail, Error: supplemental[i].Route + ": path not in the spec"}, result)
	}
}
