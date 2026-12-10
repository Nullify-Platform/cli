package managed

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

func TestBuildDeviceReport(t *testing.T) {
	settings := &Settings{Files: []string{"/etc/nullify/managed-settings.json", "/etc/nullify/managed-settings.d/50-acme.json"},
		RequiredIntegrations: []string{"claude-code", "codex"}}
	report := Report{Present: true, Files: settings.Files, Checks: []Check{
		{Name: "Managed settings", Status: StatusOK},
		{Name: "Integration codex", Status: StatusDrift, Detail: "Codex requirements do not run the check.\nAsk IT."},
	}}
	installed := map[string]bool{"claude-code": true, "codex": true, "vscode": true}

	got := BuildDeviceReport(ReportInput{
		Report: report, Settings: settings, CLIVersion: "0.34.0", Hostname: "alice-mbp", GOOS: "darwin",
		DeviceID: "3f0c9a52-6b7e-4d0a-9a51-0e5d2c7b1f44", Firewall: &FirewallDevice{DeviceID: "01JDEV", Token: "npfd_x"},
		Installed: func(target string) bool { return installed[target] },
		Integrations: map[string]Check{
			"claude-code": {Status: StatusOK, Detail: "hooks in place"},
			"codex":       {Status: StatusDrift, Detail: "no hook"},
			"cursor":      {Status: StatusDrift, Detail: "no hooks.json"},
			"vscode":      {Status: StatusUnknown, Detail: "cannot read"},
		},
	})

	require.Equal(t, DeviceReport{
		CLIDeviceID: "3f0c9a52-6b7e-4d0a-9a51-0e5d2c7b1f44", Hostname: "alice-mbp", Platform: "macos",
		FirewallDevice: &FirewallDevice{DeviceID: "01JDEV", Token: "npfd_x"},
		Integrations: ReportState{
			CLIVersion:      "0.34.0",
			ManagedSources:  settings.Files,
			ClaudeCode:      IntegrationReport{State: "configured", Required: true, Detail: "hooks in place"},
			Codex:           IntegrationReport{State: "missing", Required: true, Detail: "no hook"},
			Cursor:          IntegrationReport{State: "not_installed", Detail: "no hooks.json"},
			VSCodeExtension: IntegrationReport{State: "error", Detail: "cannot read"},
			Failures:        []string{"Integration codex: Codex requirements do not run the check. Ask IT."},
		},
	}, got)
}

// recordingReporter records the reports that it gets and answers with errs in order.
type recordingReporter struct {
	got  []DeviceReport
	errs []error
}

func (r *recordingReporter) ReportDevice(_ context.Context, d DeviceReport) (DeviceReportResult, error) {
	r.got = append(r.got, d)
	err := r.errs[0]
	r.errs = r.errs[1:]
	return DeviceReportResult{ComplianceState: "compliant"}, err
}

func TestSendDeviceReport(t *testing.T) {
	now := time.Date(2026, 12, 10, 9, 0, 0, 0, time.UTC)
	base := DeviceReport{CLIDeviceID: "3f0c9a52-6b7e", Hostname: "alice-mbp", Platform: "linux",
		FirewallDevice: &FirewallDevice{DeviceID: "01JDEV", Token: "npfd_x"},
		Integrations:   ReportState{CLIVersion: "0.34.0", ManagedSources: []string{}, Failures: []string{}}}
	changed := base
	changed.Hostname = "alice-new"
	baseHash, err := reportHash(base)
	require.NoError(t, err)

	tests := []struct {
		name         string
		last         *sentState
		report       DeviceReport
		errs         []error
		wantSent     bool
		wantErr      error
		wantPosts    int
		wantLastLink bool
		wantStored   bool
	}{
		{name: "the first report is sent", report: base, errs: []error{nil}, wantSent: true, wantPosts: 1, wantLastLink: true, wantStored: true},
		{name: "the same report within a day is not sent", last: &sentState{Hash: baseHash, SentAt: now.Add(-23 * time.Hour)}, report: base},
		{name: "the same report after a day is sent", last: &sentState{Hash: baseHash, SentAt: now.Add(-24 * time.Hour)}, report: base,
			errs: []error{nil}, wantSent: true, wantPosts: 1, wantLastLink: true, wantStored: true},
		{name: "a changed report is sent at once", last: &sentState{Hash: baseHash, SentAt: now.Add(-time.Minute)}, report: changed,
			errs: []error{nil}, wantSent: true, wantPosts: 1, wantLastLink: true, wantStored: true},
		{name: "a refused device link is sent again without it", report: base, errs: []error{ErrDeviceLinkRefused, nil},
			wantSent: true, wantPosts: 2, wantStored: true},
		{name: "a failed send stores nothing", report: base, errs: []error{errors.New("HTTP 503")}, wantErr: errors.New("HTTP 503"), wantPosts: 1, wantLastLink: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			state := filepath.Join(t.TempDir(), "device-report.json")
			data, _ := json.Marshal(tt.last)
			require.NoError(t, os.WriteFile(state, data, 0o600))
			reporter := &recordingReporter{errs: tt.errs}

			_, sent, err := SendDeviceReport(context.Background(), reporter, tt.report, state, now)

			require.Equal(t, tt.wantErr, err)
			require.Equal(t, tt.wantSent, sent)
			require.Len(t, reporter.got, tt.wantPosts)
			require.Equal(t, tt.wantLastLink, tt.wantPosts > 0 && reporter.got[len(reporter.got)-1].FirewallDevice != nil)
			stored, err := os.ReadFile(state)
			require.NoError(t, err)
			var last sentState
			_ = json.Unmarshal(stored, &last)
			require.Equal(t, tt.wantStored, last.SentAt.Equal(now))
		})
	}
}

func TestLoadDeviceIDIsStable(t *testing.T) {
	path := filepath.Join(t.TempDir(), "nullify", "device-id")

	first, err := LoadDeviceID(path)
	require.NoError(t, err)
	second, err := LoadDeviceID(path)
	require.NoError(t, err)
	info, err := os.Stat(path)
	require.NoError(t, err)

	require.Regexp(t, deviceIDPattern, first)
	require.Equal(t, first, second)
	require.Equal(t, os.FileMode(0o600), info.Mode().Perm())
}

func TestReadFirewallDevice(t *testing.T) {
	dir := t.TempDir()
	user, system := filepath.Join(dir, "user.json"), filepath.Join(dir, "system.json")
	require.NoError(t, os.WriteFile(system, []byte(`{"device_id":"01JSYS","token":"npfd_sys","gateway_host":"g"}`), 0o644))
	tests := []struct {
		name    string
		user    string
		want    *FirewallDevice
		wantErr bool
	}{
		{name: "the user file wins", user: `{"device_id":"01JUSER","token":"npfd_user"}`, want: &FirewallDevice{DeviceID: "01JUSER", Token: "npfd_user"}},
		{name: "no user file reads the machine-wide file", want: &FirewallDevice{DeviceID: "01JSYS", Token: "npfd_sys"}},
		{name: "a user file without a token is an error", user: `{"device_id":"01JUSER"}`, wantErr: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_ = os.Remove(user)
			require.NoError(t, os.WriteFile(user, []byte(tt.user), 0o644))
			paths := map[bool][]string{true: {user, system}, false: {filepath.Join(dir, "missing.json"), system}}[tt.user != ""]

			got, err := ReadFirewallDevice(paths)

			require.Equal(t, tt.want, got)
			require.Equal(t, tt.wantErr, err != nil)
		})
	}
}

func TestBuildDeviceReportCleansText(t *testing.T) {
	tests := []struct {
		name, in, want string
	}{
		{name: "a tab", in: "alice\tmbp", want: "alice mbp"},
		{name: "an escape sequence", in: "alice\x1b[2Jmbp", want: "alice [2Jmbp"},
		{name: "a text-direction override", in: "alice\u202embp", want: "alicembp"},
		{name: "a zero-width space", in: "alice\u200bmbp", want: "alicembp"},
		{name: "invalid UTF-8", in: "alice\xffmbp", want: "alicembp"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := BuildDeviceReport(ReportInput{
				Report:     Report{Checks: []Check{{Name: "Codex", Status: StatusDrift, Detail: tt.in}}},
				CLIVersion: tt.in, Hostname: tt.in, GOOS: "linux", Installed: func(string) bool { return false },
			})

			require.Equal(t, tt.want, got.Hostname)
			require.Equal(t, tt.want, got.Integrations.CLIVersion)
			require.Equal(t, []string{"Codex: " + tt.want}, got.Integrations.Failures)
		})
	}
}
