package cmd

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"sync"
	"testing"

	"github.com/nullify-platform/cli/internal/api"
	"github.com/nullify-platform/cli/internal/managed"
	"github.com/spf13/cobra"
	"github.com/stretchr/testify/require"
)

func TestAPIDeviceReporter(t *testing.T) {
	report := managed.DeviceReport{CLIDeviceID: "3f0c9a52-6b7e-4d0a", Hostname: "alice-mbp", Platform: "macos",
		Integrations: managed.ReportState{CLIVersion: "0.34.0", ManagedSources: []string{}, Failures: []string{}}}
	linked := report
	linked.FirewallDevice = &managed.FirewallDevice{DeviceID: "01JDEVICE", Token: "npfd_secret"}

	tests := []struct {
		name    string
		report  managed.DeviceReport
		status  int
		body    string
		want    managed.DeviceReportResult
		wantErr error
	}{
		{name: "a stored report", report: report, status: 200,
			body: `{"reportId":"01JREPORT","complianceState":"unmanaged","stored":true,"changed":true}`,
			want: managed.DeviceReportResult{ReportID: "01JREPORT", ComplianceState: "unmanaged", Stored: true, Changed: true}},
		{name: "a server without the route", report: report, status: 404, body: `{"error":"not found"}`, wantErr: errDeviceReportRoute},
		{name: "a server with only the GET device route", report: report, status: 405, body: `{"error":"method not allowed"}`, wantErr: errDeviceReportRoute},
		{name: "a server that does not implement the route", report: report, status: 501, body: `{"error":"not implemented"}`, wantErr: errDeviceReportRoute},
		{name: "a refused device link", report: linked, status: 403, body: `{"error":"device credential does not match"}`, wantErr: managed.ErrDeviceLinkRefused},
		{name: "an API token or a role without permission", report: report, status: 403, body: `{"error":"insufficient permissions"}`, wantErr: errDeviceReportRefused},
		{name: "too many devices", report: report, status: 409, body: `{"error":"device limit"}`, wantErr: errDeviceReportLimit},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var (
				mu   sync.Mutex
				seen []string
				sent managed.DeviceReport
			)
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				data, _ := io.ReadAll(r.Body)
				mu.Lock()
				seen = append(seen, r.Method+" "+r.URL.Path)
				_ = json.Unmarshal(data, &sent)
				mu.Unlock()
				w.Header().Set("Content-Type", "application/json")
				w.WriteHeader(tt.status)
				_, _ = io.WriteString(w, tt.body)
			}))
			t.Cleanup(srv.Close)
			reporter := apiDeviceReporter{client: api.NewClient(srv.URL, "user-token", nil, api.WithHTTPClient(srv.Client()))}
			reporter.client.BaseURL = srv.URL

			got, err := reporter.ReportDevice(context.Background(), tt.report)

			mu.Lock()
			defer mu.Unlock()
			require.Equal(t, []string{"POST /pkgfirewall/devices/checks"}, seen)
			require.Equal(t, tt.report, sent)
			require.Equal(t, tt.want, got)
			require.ErrorIs(t, err, tt.wantErr)
		})
	}
}

// linkRefusingReporter refuses the device helper link and accepts the report without it.
type linkRefusingReporter struct{}

func (linkRefusingReporter) ReportDevice(_ context.Context, r managed.DeviceReport) (managed.DeviceReportResult, error) {
	if r.FirewallDevice != nil {
		return managed.DeviceReportResult{}, managed.ErrDeviceLinkRefused
	}
	return managed.DeviceReportResult{ComplianceState: "drift"}, nil
}

func TestSendDeviceReportSaysTheLinkWasRefused(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("XDG_CONFIG_HOME", "")
	device := managed.FirewallDevicePaths(runtime.GOOS, home, os.Getenv)[0]
	require.ErrorIs(t, os.MkdirAll(filepath.Dir(device), 0o700), nil)
	require.ErrorIs(t, os.WriteFile(device, []byte(`{"device_id":"01JDEV","token":"npfd_x"}`), 0o600), nil)
	var stderr bytes.Buffer
	cmd := &cobra.Command{}
	cmd.SetErr(&stderr)

	err := sendDeviceReport(context.Background(), cmd, managed.Report{}, nil, managed.AuditConfig{}, linkRefusingReporter{},
		deviceReportDestination("api.acme.nullify.ai", map[string]string{"tenantId": "acme"}))

	require.ErrorIs(t, err, nil)
	require.Equal(t, "Sent the device report without the device helper link, because Nullify did not accept the device "+
		"helper credential of this device. Nullify says this device is drift.\n", stderr.String())
}

func TestDeviceReportDestination(t *testing.T) {
	tests := []struct {
		name  string
		host  string
		query map[string]string
		want  string
	}{
		{name: "a host alone", host: "api.acme.nullify.ai", want: "api.acme.nullify.ai"},
		{name: "the organisation of the query, in key order", host: "api.nullify.ai",
			query: map[string]string{"tenantId": "acme", "githubOwnerId": "7"},
			want:  "api.nullify.ai\x00githubOwnerId=7\x00tenantId=acme"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			require.Equal(t, tt.want, deviceReportDestination(tt.host, tt.query))
		})
	}
}

func TestGitHookStates(t *testing.T) {
	tests := []struct {
		name       string
		git        [][]string        // git commands to run in the folder
		files      map[string]string // files to write after them
		wantStates map[string]string
		wantInRepo bool
		wantFailed bool
	}{
		{name: "not a git repository has no hooks"},
		{name: "a repository without hooks", git: [][]string{{"init", "-q"}},
			wantStates: map[string]string{"pre-commit": "not installed"}, wantInRepo: true},
		{name: "a repository that git cannot read is an error", git: [][]string{{"init", "-q"}},
			files: map[string]string{".git/config": "[core"}, wantFailed: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			dir := t.TempDir()
			t.Setenv("GIT_CEILING_DIRECTORIES", filepath.Dir(dir))
			for _, args := range tt.git {
				setup := exec.Command("git", args...)
				setup.Dir = dir
				out, err := setup.CombinedOutput()
				require.ErrorIs(t, err, nil, string(out))
			}
			for name, content := range tt.files {
				require.ErrorIs(t, os.WriteFile(filepath.Join(dir, name), []byte(content), 0o600), nil)
			}
			t.Chdir(dir)

			states, inRepo, err := gitHookStates(context.Background(), []string{"pre-commit"})

			require.Equal(t, tt.wantStates, states)
			require.Equal(t, tt.wantInRepo, inRepo)
			require.Equal(t, tt.wantFailed, err != nil)
		})
	}
}

func TestManagedPackageLauncherIdentity(t *testing.T) {
	dir := t.TempDir()
	self, launcher, native, other := filepath.Join(dir, "nullify"), filepath.Join(dir, "npm"), filepath.Join(dir, "native"), filepath.Join(dir, "stale")
	for _, file := range []string{self, native, other} {
		require.NoError(t, os.WriteFile(file, []byte("executable"), 0o700))
	}
	require.NoError(t, os.Link(self, launcher))
	require.NoError(t, verifyManagedPackageTarget(self, launcher, native))
	require.ErrorIs(t, verifyManagedPackageTarget(self, other, native), errManagedPackage)
	require.ErrorIs(t, verifyManagedPackageTarget(self, launcher, self), errManagedPackage)
	require.NoError(t, os.Remove(native))
	require.ErrorIs(t, verifyManagedPackageTarget(self, launcher, native), errManagedPackage)
}

func TestManagedDoctorRejectsMissingPinnedManager(t *testing.T) {
	settings := &managed.Settings{Files: []string{"test.json"}, RequiredGuardrails: managed.Guardrails{
		PackageGateway:      "tenant.pkg.example",
		PackageManagerPaths: map[string]string{"npm": filepath.Join(t.TempDir(), "missing")},
	}}
	eco, err := auditManagedPackageRoute(settings, "npm")
	require.Equal(t, "npm", eco)
	require.Error(t, err)
}
