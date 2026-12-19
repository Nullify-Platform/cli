package remotehosts

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"os/exec"
	"strings"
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
	RemoteBinFound bool            `json:"remoteBinFound"`
	RemoteVersion  string          `json:"remoteVersion,omitempty"`
	DaemonRunning  bool            `json:"daemonRunning"`
	TmuxAvailable  bool            `json:"tmuxAvailable"`
	InstalledCLIs  map[string]bool `json:"installedClis"`
	Checks         []CheckResult   `json:"checks"`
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

// Doctor checks SSH reachability, remote nullify binary, daemon status, tmux
// availability, and installed coding CLIs on cfg.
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

	// 1. SSH reachability.
	_, stderr, err := runRemote(ctx, runner, cfg.SSH, "true")
	if err != nil {
		detail := err.Error()
		if stderr != "" {
			detail = stderr
		}
		report.Checks = append(report.Checks, CheckResult{Name: "ssh", OK: false, Detail: detail})
		return report
	}
	report.SSHReachable = true
	report.Checks = append(report.Checks, CheckResult{Name: "ssh", OK: true, Detail: "reachable"})

	// 2. Remote nullify binary.
	out, stderr, err := runRemote(ctx, runner, cfg.SSH, fmt.Sprintf("command -v %s && %s version 2>/dev/null || true", shellQuote(remoteBin), shellQuote(remoteBin)))
	if err == nil && out != "" {
		lines := strings.Split(out, "\n")
		report.RemoteBinFound = true
		detail := lines[0]
		if len(lines) > 1 && strings.TrimSpace(lines[1]) != "" {
			report.RemoteVersion = strings.TrimSpace(lines[1])
			detail = fmt.Sprintf("%s (%s)", lines[0], report.RemoteVersion)
		}
		report.Checks = append(report.Checks, CheckResult{Name: "nullify", OK: true, Detail: detail})
	} else {
		detail := "not found on PATH"
		if stderr != "" {
			detail = stderr
		}
		report.Checks = append(report.Checks, CheckResult{Name: "nullify", OK: false, Detail: detail})
	}

	// 3. Remote daemon status.
	if report.RemoteBinFound {
		statusOut, _, sErr := runRemote(ctx, runner, cfg.SSH, fmt.Sprintf("%s daemon status --json 2>/dev/null || true", shellQuote(remoteBin)))
		var parsed struct {
			Running bool `json:"running"`
			PID     int  `json:"pid"`
		}
		if sErr == nil && json.Unmarshal([]byte(statusOut), &parsed) == nil && parsed.Running {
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

	// 4. tmux availability.
	tmuxOut, _, tErr := runRemote(ctx, runner, cfg.SSH, "command -v tmux && tmux -V 2>/dev/null || true")
	if tErr == nil && tmuxOut != "" {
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

	// 5. Installed coding CLIs.
	probeScript := `for tool in claude codex cursor-agent agy antigravity; do if command -v "$tool" >/dev/null 2>&1; then echo "$tool=1"; else echo "$tool=0"; fi; done`
	cliOut, _, _ := runRemote(ctx, runner, cfg.SSH, probeScript)
	var found []string
	for _, line := range strings.Split(cliOut, "\n") {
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

	return report
}

// InstallDaemon starts the remote daemon over SSH and optionally installs the
// persistent user service (systemd/launchd).
func InstallDaemon(ctx context.Context, cfg HostConfig, installService bool, runner SSHRunner) (string, error) {
	remoteBin := cfg.RemoteBin
	if remoteBin == "" {
		remoteBin = "nullify"
	}

	var remoteCmd string
	if installService {
		remoteCmd = fmt.Sprintf("%s daemon install-service && %s daemon start", shellQuote(remoteBin), shellQuote(remoteBin))
	} else {
		remoteCmd = fmt.Sprintf("%s daemon start", shellQuote(remoteBin))
	}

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
