package remotehosts

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"os/exec"
	"strconv"
	"strings"
	"time"
)

const (
	officialInstallScriptURL = "https://raw.githubusercontent.com/Nullify-Platform/cli/main/install.sh"
	minRecommendedDiskFreeKB = 512 * 1024
)

// SSHRunner executes an SSH command and returns stdout, stderr, and any error.
type SSHRunner func(ctx context.Context, args []string) (stdout, stderr string, err error)

// CheckResult reports the status of one diagnostic probe on a remote host.
type CheckResult struct {
	Name   string `json:"name"`
	OK     bool   `json:"ok"`
	Detail string `json:"detail,omitempty"`
}

// DoctorReport aggregates connectivity and capability checks for a remote host.
type DoctorReport struct {
	Host           string          `json:"host"`
	SSH            string          `json:"ssh"`
	Transport      string          `json:"transport"`
	SSHReachable   bool            `json:"sshReachable"`
	LatencyMs      int64           `json:"latencyMs,omitempty"`
	OS             string          `json:"os,omitempty"`
	RemoteBinFound bool            `json:"remoteBinFound"`
	RemoteVersion  string          `json:"remoteVersion,omitempty"`
	DaemonRunning  bool            `json:"daemonRunning"`
	TmuxAvailable  bool            `json:"tmuxAvailable"`
	DiskFreeKB     int64           `json:"diskFreeKb,omitempty"`
	LingerEnabled  *bool           `json:"lingerEnabled,omitempty"`
	InstalledCLIs  map[string]bool `json:"installedClis"`
	Checks         []CheckResult   `json:"checks"`
}

// InstallDaemonOptions controls remote daemon and CLI installation behavior.
type InstallDaemonOptions struct {
	InstallService bool
	InstallCLI     bool
}

// DefaultSSHRunner runs OpenSSH locally.
func DefaultSSHRunner(ctx context.Context, args []string) (string, string, error) {
	cmd := exec.CommandContext(ctx, "ssh", args...)
	var outBuf, errBuf bytes.Buffer
	cmd.Stdout = &outBuf
	cmd.Stderr = &errBuf
	err := cmd.Run()
	return strings.TrimSpace(outBuf.String()), strings.TrimSpace(errBuf.String()), err
}

func sshBaseArgs(dest string) []string {
	return []string{
		"-T",
		"-o", "BatchMode=yes",
		"-o", "ForwardAgent=no",
		"-o", "ConnectTimeout=10",
		"--",
		dest,
	}
}

func runRemote(ctx context.Context, runner SSHRunner, dest, script string) (string, string, error) {
	if runner == nil {
		runner = DefaultSSHRunner
	}
	args := append(sshBaseArgs(dest), script)
	return runner(ctx, args)
}

func buildDoctorProbeScript(remoteBin string) string {
	qBin := shellQuote(remoteBin)
	return fmt.Sprintf(`
printf '===NULLIFY_SECTION:OS===\n'
uname -s 2>/dev/null || true
printf '===NULLIFY_SECTION:NULLIFY===\n'
if bin_path=$(command -v %s 2>/dev/null); then
  printf '%%s\n' "$bin_path"
  %s version 2>/dev/null || true
fi
printf '===NULLIFY_SECTION:DAEMON===\n'
if command -v %s >/dev/null 2>&1; then
  %s daemon status --json 2>/dev/null || true
fi
printf '===NULLIFY_SECTION:TMUX===\n'
if tmux_path=$(command -v tmux 2>/dev/null); then
  printf '%%s\n' "$tmux_path"
  tmux -V 2>/dev/null || true
fi
printf '===NULLIFY_SECTION:CLIS===\n'
for tool in claude codex cursor-agent agy antigravity; do
  if command -v "$tool" >/dev/null 2>&1; then
    printf '%%s=1\n' "$tool"
  else
    printf '%%s=0\n' "$tool"
  fi
done
printf '===NULLIFY_SECTION:DISK===\n'
df -Pk "$HOME" 2>/dev/null | awk 'NR==2 {print $4}' || true
printf '===NULLIFY_SECTION:LINGER===\n'
if command -v loginctl >/dev/null 2>&1; then
  u="${USER:-$(id -un 2>/dev/null)}"
  loginctl show-user "$u" -p Linger 2>/dev/null || true
fi
`, qBin, qBin, qBin, qBin)
}

func parseDoctorSections(out string) map[string]string {
	sections := make(map[string]string)
	const prefix = "===NULLIFY_SECTION:"
	const suffix = "==="

	var current string
	var buf []string
	flush := func() {
		if current != "" {
			sections[current] = strings.TrimSpace(strings.Join(buf, "\n"))
		}
	}

	for _, line := range strings.Split(out, "\n") {
		trimmed := strings.TrimSpace(line)
		if strings.HasPrefix(trimmed, prefix) && strings.HasSuffix(trimmed, suffix) {
			flush()
			current = strings.TrimSuffix(strings.TrimPrefix(trimmed, prefix), suffix)
			buf = nil
			continue
		}
		if current != "" {
			buf = append(buf, line)
		}
	}
	flush()
	return sections
}

// Doctor checks SSH reachability, latency, remote nullify binary, daemon
// status, tmux availability, installed coding CLIs, disk space, and Linux
// systemd linger state in a single SSH round-trip.
func Doctor(ctx context.Context, cfg HostConfig, runner SSHRunner) DoctorReport {
	remoteBin := cfg.RemoteBin
	if remoteBin == "" {
		remoteBin = "nullify"
	}

	report := DoctorReport{
		Host:          cfg.Name,
		SSH:           cfg.SSH,
		Transport:     cfg.Transport,
		InstalledCLIs: make(map[string]bool),
	}

	start := time.Now()
	out, stderr, err := runRemote(ctx, runner, cfg.SSH, buildDoctorProbeScript(remoteBin))
	report.LatencyMs = time.Since(start).Milliseconds()
	if err != nil {
		detail := err.Error()
		if stderr != "" {
			detail = stderr
		}
		report.Checks = append(report.Checks, CheckResult{Name: "ssh", OK: false, Detail: detail})
		return report
	}

	report.SSHReachable = true
	report.Checks = append(report.Checks, CheckResult{
		Name:   "ssh",
		OK:     true,
		Detail: fmt.Sprintf("reachable (%dms)", report.LatencyMs),
	})

	sections := parseDoctorSections(out)
	report.OS = strings.TrimSpace(sections["OS"])

	// Remote nullify binary.
	nullifyOut := sections["NULLIFY"]
	if nullifyOut != "" {
		lines := strings.Split(nullifyOut, "\n")
		report.RemoteBinFound = true
		detail := strings.TrimSpace(lines[0])
		if len(lines) > 1 && strings.TrimSpace(lines[1]) != "" {
			report.RemoteVersion = strings.TrimSpace(lines[1])
			detail = fmt.Sprintf("%s (%s)", detail, report.RemoteVersion)
		}
		report.Checks = append(report.Checks, CheckResult{Name: "nullify", OK: true, Detail: detail})
	} else {
		report.Checks = append(report.Checks, CheckResult{
			Name:   "nullify",
			OK:     false,
			Detail: "not found on PATH (run 'nullify hosts install-daemon --install-cli " + cfg.Name + "')",
		})
	}

	// Remote daemon status.
	if report.RemoteBinFound {
		statusOut := sections["DAEMON"]
		var parsed struct {
			Running bool `json:"running"`
			PID     int  `json:"pid"`
		}
		if statusOut != "" && json.Unmarshal([]byte(statusOut), &parsed) == nil && parsed.Running {
			report.DaemonRunning = true
			report.Checks = append(report.Checks, CheckResult{
				Name:   "daemon",
				OK:     true,
				Detail: fmt.Sprintf("running (pid %d)", parsed.PID),
			})
		} else {
			report.Checks = append(report.Checks, CheckResult{
				Name:   "daemon",
				OK:     false,
				Detail: "not running (run 'nullify hosts install-daemon " + cfg.Name + "')",
			})
		}
	} else {
		report.Checks = append(report.Checks, CheckResult{
			Name:   "daemon",
			OK:     false,
			Detail: "requires nullify binary on remote host",
		})
	}

	// tmux availability.
	tmuxOut := sections["TMUX"]
	if tmuxOut != "" {
		report.TmuxAvailable = true
		report.Checks = append(report.Checks, CheckResult{
			Name:   "tmux",
			OK:     true,
			Detail: strings.ReplaceAll(tmuxOut, "\n", " "),
		})
	} else {
		report.Checks = append(report.Checks, CheckResult{
			Name:   "tmux",
			OK:     false,
			Detail: "not installed (optional when transport=daemon)",
		})
	}

	// Installed coding CLIs.
	var found []string
	for _, line := range strings.Split(sections["CLIS"], "\n") {
		k, v, ok := strings.Cut(strings.TrimSpace(line), "=")
		if !ok {
			continue
		}
		present := v == "1"
		report.InstalledCLIs[k] = present
		if present {
			found = append(found, k)
		}
	}
	if len(found) > 0 {
		report.Checks = append(report.Checks, CheckResult{
			Name:   "coding-clis",
			OK:     true,
			Detail: strings.Join(found, ", "),
		})
	} else {
		report.Checks = append(report.Checks, CheckResult{
			Name:   "coding-clis",
			OK:     false,
			Detail: "no coding CLIs found (claude, codex, cursor-agent, agy)",
		})
	}

	// Free disk space on remote $HOME.
	if diskRaw := strings.TrimSpace(sections["DISK"]); diskRaw != "" {
		if kb, pErr := strconv.ParseInt(diskRaw, 10, 64); pErr == nil && kb >= 0 {
			report.DiskFreeKB = kb
			report.Checks = append(report.Checks, CheckResult{
				Name:   "disk",
				OK:     kb >= minRecommendedDiskFreeKB,
				Detail: formatDiskFree(kb),
			})
		}
	}

	// Linux systemd linger state.
	if strings.EqualFold(report.OS, "linux") {
		lingerRaw := strings.ToLower(strings.TrimSpace(sections["LINGER"]))
		switch {
		case strings.Contains(lingerRaw, "yes"):
			enabled := true
			report.LingerEnabled = &enabled
			report.Checks = append(report.Checks, CheckResult{
				Name:   "linger",
				OK:     true,
				Detail: "enabled (daemon survives SSH disconnect)",
			})
		case strings.Contains(lingerRaw, "no"):
			enabled := false
			report.LingerEnabled = &enabled
			report.Checks = append(report.Checks, CheckResult{
				Name:   "linger",
				OK:     false,
				Detail: "disabled (run 'loginctl enable-linger $USER' so systemd user daemon survives SSH disconnect)",
			})
		default:
			report.Checks = append(report.Checks, CheckResult{
				Name:   "linger",
				OK:     false,
				Detail: "unknown (loginctl unavailable; ensure daemon persists after SSH logout)",
			})
		}
	}

	return report
}

func formatDiskFree(kb int64) string {
	switch {
	case kb >= 1024*1024:
		return fmt.Sprintf("%.1f GiB free", float64(kb)/(1024*1024))
	case kb >= 1024:
		return fmt.Sprintf("%.1f MiB free", float64(kb)/1024)
	default:
		return fmt.Sprintf("%d KiB free", kb)
	}
}

// InstallDaemon starts the remote daemon over SSH and optionally installs the
// persistent user service (systemd/launchd).
func InstallDaemon(ctx context.Context, cfg HostConfig, installService bool, runner SSHRunner) (string, error) {
	return InstallDaemonWithOptions(ctx, cfg, InstallDaemonOptions{
		InstallService: installService,
	}, runner)
}

// InstallDaemonWithOptions bootstraps the Nullify CLI (when InstallCLI is set),
// installs the user service (when InstallService is set), and ensures the
// remote daemon is running without racing systemd/launchd activation.
func InstallDaemonWithOptions(ctx context.Context, cfg HostConfig, opts InstallDaemonOptions, runner SSHRunner) (string, error) {
	remoteBin := cfg.RemoteBin
	if remoteBin == "" {
		remoteBin = "nullify"
	}
	qBin := shellQuote(remoteBin)

	var steps []string
	if opts.InstallCLI {
		steps = append(steps, fmt.Sprintf(
			`if ! command -v %s >/dev/null 2>&1; then curl -sSfL %s | sh; fi`,
			qBin, shellQuote(officialInstallScriptURL),
		))
	}
	if opts.InstallService {
		// install-service activates systemd (--now) or launchd (RunAtLoad), so only
		// call daemon start if the daemon is not already running.
		steps = append(steps, fmt.Sprintf(
			`%s daemon install-service && (%s daemon status --json 2>/dev/null | grep -q '"running":[[:space:]]*true' || %s daemon start)`,
			qBin, qBin, qBin,
		))
	} else {
		steps = append(steps, fmt.Sprintf("%s daemon start", qBin))
	}

	remoteCmd := strings.Join(steps, " && ")
	stdout, stderr, err := runRemote(ctx, runner, cfg.SSH, remoteCmd)
	if err != nil {
		msg := strings.TrimSpace(stderr)
		if msg == "" {
			msg = strings.TrimSpace(stdout)
		}
		return stdout, fmt.Errorf("install daemon on %s: %w (%s)", cfg.Name, err, msg)
	}
	return stdout, nil
}

func shellQuote(s string) string {
	return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'"
}
