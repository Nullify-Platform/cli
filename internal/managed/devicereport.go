package managed

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"
)

// reportInterval is how often the device report is sent when nothing changed.
const reportInterval = 24 * time.Hour

// Limits of the device report fields.
const (
	maxReportEntries = 32
	maxReportLine    = 1024
)

// ErrDeviceLinkRefused is returned by a DeviceReporter when Nullify refuses the firewall device link of a report:
// HTTP 403 for a report with FirewallDevice.
var ErrDeviceLinkRefused = errors.New("the device helper link was not accepted")

// DeviceReport is the body of POST /pkgfirewall/devices/checks: the self-attested integrations state of this device.
type DeviceReport struct {
	CLIDeviceID    string          `json:"cliDeviceId"`
	Hostname       string          `json:"hostname"`
	Platform       string          `json:"platform"`
	ReportedAt     string          `json:"reportedAt,omitempty"`
	FirewallDevice *FirewallDevice `json:"firewallDevice,omitempty"`
	Integrations   ReportState     `json:"integrations"`
}

// FirewallDevice is the device helper credential that links a report to a firewall device.
type FirewallDevice struct {
	DeviceID string `json:"deviceId"`
	Token    string `json:"token"`
}

// ReportState is the integrations block of a device report.
type ReportState struct {
	CLIVersion      string            `json:"cliVersion"`
	ManagedSources  []string          `json:"managedSources"`
	ClaudeCode      IntegrationReport `json:"claudeCode"`
	Codex           IntegrationReport `json:"codex"`
	Cursor          IntegrationReport `json:"cursor"`
	VSCodeExtension IntegrationReport `json:"vscodeExtension"`
	Failures        []string          `json:"failures"`
}

// IntegrationReport is the state of one integration: configured, missing, not_installed or error.
type IntegrationReport struct {
	State    string `json:"state"`
	Required bool   `json:"required"`
	Detail   string `json:"detail,omitempty"`
}

// DeviceReportResult is the answer of Nullify to a device report.
type DeviceReportResult struct {
	ReportID        string `json:"reportId"`
	ComplianceState string `json:"complianceState"`
	DeviceID        string `json:"deviceId,omitempty"`
	Stored          bool   `json:"stored"`
	Changed         bool   `json:"changed"`
}

// DeviceReporter sends a device report to Nullify as the signed-in user.
type DeviceReporter interface {
	ReportDevice(ctx context.Context, r DeviceReport) (DeviceReportResult, error)
}

// ReportInput is the input of BuildDeviceReport.
type ReportInput struct {
	Report   Report
	Settings *Settings
	// LoadErr is the error of Load. A managed settings file that cannot be read makes the device drift, not unmanaged.
	LoadErr    error
	CLIVersion string
	Hostname   string
	// GOOS is the operating system, as runtime.GOOS.
	GOOS string
	// DeviceID is the stable id of this device for the CLI, see LoadDeviceID.
	DeviceID string
	// Firewall is the device helper credential, or nil when nullify-pkg is not set up.
	Firewall *FirewallDevice
	// Installed reports whether an integration's tool is on this device: claude-code, codex, cursor or vscode.
	Installed func(target string) bool
	// Integrations are the checks of every integration, also the ones that the settings do not require.
	Integrations map[string]Check
}

// BuildDeviceReport makes the device report from the compliance report and the integration checks.
func BuildDeviceReport(in ReportInput) DeviceReport {
	platform := map[string]string{"darwin": "macos", "windows": "windows"}[in.GOOS]
	if platform == "" {
		platform = "linux"
	}
	state := ReportState{CLIVersion: oneLine(in.CLIVersion, 64), ManagedSources: []string{}, Failures: []string{}}
	if in.Report.Present {
		for _, f := range in.Settings.Files {
			if f = oneLine(f, maxReportLine); !slices.Contains(state.ManagedSources, f) && len(state.ManagedSources) < maxReportEntries {
				state.ManagedSources = append(state.ManagedSources, f)
			}
		}
	}
	if in.LoadErr != nil {
		source := "managed settings that could not be read"
		var fileErr *FileError
		if errors.As(in.LoadErr, &fileErr) {
			source = oneLine(fileErr.Path, maxReportLine)
		}
		state.ManagedSources = append(state.ManagedSources, source)
		state.Failures = append(state.Failures, oneLine("Managed settings: "+in.LoadErr.Error(), maxReportLine))
	}
	for _, c := range in.Report.Checks {
		if (c.Status == StatusDrift || c.Status == StatusUnknown) && len(state.Failures) < maxReportEntries {
			state.Failures = append(state.Failures, oneLine(c.Name+": "+c.Detail, maxReportLine))
		}
	}

	integration := func(target string) IntegrationReport {
		r := IntegrationReport{Required: in.Report.Present && slices.Contains(in.Settings.RequiredIntegrations, target)}
		c, checked := in.Integrations[target]
		switch {
		case checked && c.Status == StatusOK:
			r.State = "configured"
		case !in.Installed(target):
			r.State = "not_installed"
		case !checked, c.Status == StatusUnknown:
			r.State = "error"
		default:
			r.State = "missing"
		}
		if checked {
			r.Detail = oneLine(c.Detail, maxReportLine)
		}
		return r
	}
	state.ClaudeCode, state.Codex = integration("claude-code"), integration("codex")
	state.Cursor, state.VSCodeExtension = integration("cursor"), integration("vscode")

	return DeviceReport{
		CLIDeviceID: in.DeviceID, Hostname: oneLine(in.Hostname, 255), Platform: platform,
		FirewallDevice: in.Firewall, Integrations: state,
	}
}

// oneLine returns s on one line with no control or format characters, cut to at most limit bytes. Nullify refuses a
// report value that holds a control character or a text-direction character such as U+202E.
func oneLine(s string, limit int) string {
	s = strings.Map(func(r rune) rune {
		switch {
		case unicode.IsControl(r):
			return ' '
		case unicode.Is(unicode.Cf, r):
			return -1
		}
		return r
	}, strings.ToValidUTF8(s, ""))
	s = strings.Join(strings.Fields(s), " ")
	if len(s) <= limit {
		return s
	}
	s = s[:limit]
	for !utf8.ValidString(s) {
		s = s[:len(s)-1]
	}
	return s
}

// deviceIDPattern is the form of a cliDeviceId.
var deviceIDPattern = regexp.MustCompile(`^[A-Za-z0-9._:-]{8,128}$`)

// LoadDeviceID returns the stable id of this device for the CLI, kept in path. The first call makes one.
func LoadDeviceID(path string) (string, error) {
	data, err := os.ReadFile(path)
	if id := strings.TrimSpace(string(data)); err == nil && deviceIDPattern.MatchString(id) {
		return id, nil
	}
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return "", err
	}
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", err
	}
	b[6], b[8] = b[6]&0x0f|0x40, b[8]&0x3f|0x80
	h := hex.EncodeToString(b[:])
	id := h[:8] + "-" + h[8:12] + "-" + h[12:16] + "-" + h[16:20] + "-" + h[20:]
	if err := writePrivate(path, []byte(id+"\n")); err != nil {
		return "", err
	}
	return id, nil
}

// FirewallDevicePaths returns the device.json files of the device helper: the user state folder first, then the
// machine-wide one, the order of 'nullify-pkg status'.
func FirewallDevicePaths(goos, home string, env func(string) string) []string {
	var user, system string
	switch goos {
	case "windows":
		user = absOr(env("APPDATA"), filepath.Join(home, "AppData", "Roaming"))
		programData := env("ProgramData")
		if programData == "" {
			programData = `C:\ProgramData`
		}
		system = filepath.Join(programData, "Nullify", "pkgfirewall")
	case "darwin":
		user = filepath.Join(home, "Library", "Application Support")
		system = "/Library/Application Support/Nullify/pkgfirewall"
	default:
		user = absOr(env("XDG_CONFIG_HOME"), filepath.Join(home, ".config"))
		system = "/var/lib/nullify-pkg"
	}
	return []string{filepath.Join(user, "nullify", "pkgfirewall", "device.json"), filepath.Join(system, "device.json")}
}

func absOr(dir, fallback string) string {
	if filepath.IsAbs(dir) {
		return filepath.Clean(dir)
	}
	return fallback
}

// ReadFirewallDevice returns the credential of the first device.json in paths, or nil when there is none.
func ReadFirewallDevice(paths []string) (*FirewallDevice, error) {
	for _, p := range paths {
		data, err := os.ReadFile(p)
		switch {
		case errors.Is(err, fs.ErrNotExist):
			continue
		case err != nil:
			return nil, fmt.Errorf("read %s: %w", p, err)
		}
		var d struct {
			DeviceID string `json:"device_id"`
			Token    string `json:"token"`
		}
		if err := json.Unmarshal(data, &d); err != nil {
			return nil, fmt.Errorf("read %s: %w", p, err)
		}
		if d.DeviceID == "" || d.Token == "" {
			return nil, fmt.Errorf("read %s: it has no device id or token", p)
		}
		return &FirewallDevice{DeviceID: d.DeviceID, Token: d.Token}, nil
	}
	return nil, nil
}

// DeviceReportSend is what SendDeviceReport did.
type DeviceReportSend struct {
	// Result is the answer of Nullify, when Sent is true.
	Result DeviceReportResult
	// Sent is false when the report was not sent, because nothing changed since the last report.
	Sent bool
	// LinkRefused is true when Nullify did not accept the device helper credential, so the report was sent again
	// without the firewall device link.
	LinkRefused bool
}

// sentState is what the CLI keeps about the last device report that it sent.
type sentState struct {
	Hash   string    `json:"hash"`
	SentAt time.Time `json:"sentAt"`
}

// SendDeviceReport sends r with reporter to destination, the API host and organisation, when the report or the
// destination differs from the last report sent, or when the last one is 24 hours old or older. statePath keeps the
// last report's hash and time. When Nullify refuses the firewall device link, it sends the report again without the
// link and with the reason in its failures.
func SendDeviceReport(ctx context.Context, reporter DeviceReporter, r DeviceReport, destination, statePath string, now time.Time) (DeviceReportSend, error) {
	var out DeviceReportSend
	hash, err := reportHash(r, destination)
	if err != nil {
		return out, err
	}
	var last sentState
	if data, err := os.ReadFile(statePath); err == nil {
		_ = json.Unmarshal(data, &last)
	}
	if last.Hash == hash && now.Sub(last.SentAt) < reportInterval && !now.Before(last.SentAt) {
		return out, nil
	}

	r.ReportedAt = now.UTC().Format(time.RFC3339)
	out.Result, err = reporter.ReportDevice(ctx, r)
	if errors.Is(err, ErrDeviceLinkRefused) && r.FirewallDevice != nil {
		out.LinkRefused = true
		r.FirewallDevice = nil
		if len(r.Integrations.Failures) < maxReportEntries {
			r.Integrations.Failures = append(r.Integrations.Failures, "device helper: Nullify did not accept its device credential")
		}
		out.Result, err = reporter.ReportDevice(ctx, r)
	}
	if err != nil {
		return DeviceReportSend{}, err
	}
	out.Sent = true

	data, err := json.Marshal(sentState{Hash: hash, SentAt: now.UTC()})
	if err != nil {
		return out, err
	}
	return out, writePrivate(statePath, data)
}

// reportHash is the hash of a report without its time and device token, with the destination it goes to.
func reportHash(r DeviceReport, destination string) (string, error) {
	r.ReportedAt = ""
	if r.FirewallDevice != nil {
		r.FirewallDevice = &FirewallDevice{DeviceID: r.FirewallDevice.DeviceID}
	}
	data, err := json.Marshal(r)
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256(append([]byte(destination+"\x00"), data...))
	return hex.EncodeToString(sum[:]), nil
}

// writePrivate writes data to path with mode 0600, in a folder with mode 0700.
func writePrivate(path string, data []byte) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(filepath.Dir(path), "."+filepath.Base(path)+".*")
	if err != nil {
		return err
	}
	defer func() { _ = os.Remove(tmp.Name()) }()
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Chmod(0o600); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	return os.Rename(tmp.Name(), path)
}
