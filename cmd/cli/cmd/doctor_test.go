package cmd

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"

	"github.com/nullify-platform/cli/internal/api"
	"github.com/nullify-platform/cli/internal/managed"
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
