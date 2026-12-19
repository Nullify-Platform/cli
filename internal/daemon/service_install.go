package daemon

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"runtime"
	"strings"
)

const (
	systemdUnitName  = "nullify-daemon.service"
	launchdPlistName = "ai.nullify.daemon.plist"
)

// ServiceInstallOptions configures generation and registration of a user service.
type ServiceInstallOptions struct {
	BinaryPath string
	BaseDir    string
	HomeDir    string
	GOOS       string
	DryRun     bool
	Enable     bool
	RunCommand func(ctx context.Context, name string, args ...string) error
}

// ServiceInstallResult describes the generated service file and its contents.
type ServiceInstallResult struct {
	Platform      string `json:"platform"`
	Path          string `json:"path"`
	Content       string `json:"content"`
	Written       bool   `json:"written"`
	Enabled       bool   `json:"enabled"`
	LingerEnabled bool   `json:"lingerEnabled,omitempty"`
	LingerNote    string `json:"lingerNote,omitempty"`
}

// RenderSystemdUnit builds a systemd user unit file for Linux hosts.
func RenderSystemdUnit(binPath, baseDir string) (string, error) {
	if err := validateServicePath(binPath, true); err != nil {
		return "", fmt.Errorf("invalid binary path: %w", err)
	}
	if err := validateServicePath(baseDir, false); err != nil {
		return "", fmt.Errorf("invalid base directory: %w", err)
	}

	execStart := systemdQuoteArg(binPath) + " daemon serve"
	if baseDir != "" {
		execStart += " --dir " + systemdQuoteArg(baseDir)
	}
	return fmt.Sprintf(`[Unit]
Description=Nullify Agent Daemon
After=network.target

[Service]
Type=simple
ExecStart=%s
Restart=on-failure
RestartSec=3

[Install]
WantedBy=default.target
`, execStart), nil
}

func validateServicePath(p string, required bool) error {
	if required && strings.TrimSpace(p) == "" {
		return ErrInvalidServicePath
	}
	if strings.ContainsAny(p, "\r\n\x00") {
		return ErrInvalidServicePath
	}
	return nil
}

func systemdQuoteArg(s string) string {
	var b strings.Builder
	b.Grow(len(s) + 2)
	b.WriteByte('"')
	for i := 0; i < len(s); i++ {
		switch s[i] {
		case '\\':
			b.WriteString(`\\`)
		case '"':
			b.WriteString(`\"`)
		case '%':
			b.WriteString(`%%`)
		default:
			b.WriteByte(s[i])
		}
	}
	b.WriteByte('"')
	return b.String()
}

// RenderLaunchdPlist builds a launchd user agent plist for macOS hosts.
func RenderLaunchdPlist(binPath, baseDir string) string {
	var args []string
	args = append(args,
		fmt.Sprintf("    <string>%s</string>", xmlEscape(binPath)),
		"    <string>daemon</string>",
		"    <string>serve</string>",
	)
	if baseDir != "" {
		args = append(args,
			"    <string>--dir</string>",
			fmt.Sprintf("    <string>%s</string>", xmlEscape(baseDir)),
		)
	}

	logDir := baseDir
	if logDir == "" {
		logDir = defaultLaunchdLogDir()
	} else {
		logDir = filepath.Join(logDir, "logs")
	}

	return fmt.Sprintf(`<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>Label</key>
  <string>ai.nullify.daemon</string>
  <key>ProgramArguments</key>
  <array>
%s
  </array>
  <key>RunAtLoad</key>
  <true/>
  <key>KeepAlive</key>
  <true/>
  <key>StandardOutPath</key>
  <string>%s</string>
  <key>StandardErrorPath</key>
  <string>%s</string>
</dict>
</plist>
`, strings.Join(args, "\n"), xmlEscape(filepath.Join(logDir, "daemon.log")), xmlEscape(filepath.Join(logDir, "daemon.err.log")))
}

// InstallService writes the platform user service definition and optionally
// activates it via systemd or launchctl.
func InstallService(ctx context.Context, opts ServiceInstallOptions) (ServiceInstallResult, error) {
	goos := opts.GOOS
	if goos == "" {
		goos = runtime.GOOS
	}

	homeDir := opts.HomeDir
	if homeDir == "" {
		var err error
		homeDir, err = os.UserHomeDir()
		if err != nil {
			return ServiceInstallResult{}, fmt.Errorf("resolve home directory: %w", err)
		}
	}

	binPath := opts.BinaryPath
	if binPath == "" {
		var err error
		binPath, err = os.Executable()
		if err != nil {
			return ServiceInstallResult{}, fmt.Errorf("resolve executable path: %w", err)
		}
	}

	baseDir := opts.BaseDir
	if baseDir == "" {
		baseDir = filepath.Join(homeDir, ".nullify", "daemon")
	}

	run := opts.RunCommand
	if run == nil {
		run = func(ctx context.Context, name string, args ...string) error {
			cmd := exec.CommandContext(ctx, name, args...)
			out, err := cmd.CombinedOutput()
			if err != nil {
				return fmt.Errorf("run %s %s: %w: %s", name, strings.Join(args, " "), err, strings.TrimSpace(string(out)))
			}
			return nil
		}
	}

	if err := validateServicePath(binPath, true); err != nil {
		return ServiceInstallResult{}, fmt.Errorf("invalid binary path: %w", err)
	}
	if err := validateServicePath(baseDir, false); err != nil {
		return ServiceInstallResult{}, fmt.Errorf("invalid base directory: %w", err)
	}

	var path, content string
	switch goos {
	case "linux":
		var err error
		path = filepath.Join(homeDir, ".config", "systemd", "user", systemdUnitName)
		content, err = RenderSystemdUnit(binPath, baseDir)
		if err != nil {
			return ServiceInstallResult{}, err
		}
	case "darwin":
		path = filepath.Join(homeDir, "Library", "LaunchAgents", launchdPlistName)
		content = RenderLaunchdPlist(binPath, baseDir)
	default:
		return ServiceInstallResult{}, fmt.Errorf("%w: %s", ErrUnsupportedPlatform, goos)
	}

	res := ServiceInstallResult{
		Platform: goos,
		Path:     path,
		Content:  content,
	}
	if opts.DryRun {
		return res, nil
	}

	if err := writeFileAtomic(path, []byte(content), 0o600); err != nil {
		return res, fmt.Errorf("write service file: %w", err)
	}
	res.Written = true

	if opts.Enable {
		switch goos {
		case "linux":
			if err := run(ctx, "systemctl", "--user", "daemon-reload"); err != nil {
				return res, err
			}
			if err := run(ctx, "systemctl", "--user", "enable", "--now", systemdUnitName); err != nil {
				return res, err
			}
			res.Enabled = true
			username := currentUsername()
			if username != "" {
				if err := run(ctx, "loginctl", "enable-linger", username); err == nil {
					res.LingerEnabled = true
				} else {
					res.LingerNote = fmt.Sprintf("could not enable systemd linger automatically (%v); run 'loginctl enable-linger %s' so the daemon survives SSH disconnect", err, username)
				}
			}
		case "darwin":
			if err := os.MkdirAll(filepath.Join(baseDir, "logs"), journalDirPerm); err != nil {
				return res, fmt.Errorf("create daemon log directory: %w", err)
			}
			domain := fmt.Sprintf("gui/%d", os.Getuid())
			_ = run(ctx, "launchctl", "bootout", domain+"/ai.nullify.daemon")
			if err := run(ctx, "launchctl", "bootstrap", domain, path); err != nil {
				_ = run(ctx, "launchctl", "unload", path)
				if loadErr := run(ctx, "launchctl", "load", "-w", path); loadErr != nil {
					return res, fmt.Errorf("launchctl bootstrap (%v) and load fallback failed: %w", err, loadErr)
				}
			}
			res.Enabled = true
		}
	}

	return res, nil
}

func defaultLaunchdLogDir() string {
	if cacheDir, err := os.UserCacheDir(); err == nil && cacheDir != "" {
		return filepath.Join(cacheDir, "nullify", "daemon")
	}
	if homeDir, err := os.UserHomeDir(); err == nil && homeDir != "" {
		return filepath.Join(homeDir, ".nullify", "daemon", "logs")
	}
	return filepath.Join(".", ".nullify", "daemon", "logs")
}

func currentUsername() string {
	if u, err := user.Current(); err == nil && u.Username != "" {
		return u.Username
	}
	return strings.TrimSpace(os.Getenv("USER"))
}

func xmlEscape(s string) string {
	r := strings.NewReplacer(
		"&", "&amp;",
		"<", "&lt;",
		">", "&gt;",
		`"`, "&quot;",
		"'", "&apos;",
	)
	return r.Replace(s)
}
