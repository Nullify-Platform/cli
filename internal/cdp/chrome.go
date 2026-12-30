package cdp

import (
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
)

const snapChromium = "/snap/bin/chromium"

// ChromePath looks for the configured browser first, then browsers on the host.
func ChromePath(configured string) string {
	return chromePath(configured, runtime.GOOS, exec.LookPath)
}

func chromePath(configured, platform string, lookup func(string) (string, error)) string {
	candidates := []string{configured, "chromium", "chromium-browser", "google-chrome", "google-chrome-stable",
		"/Applications/Google Chrome.app/Contents/MacOS/Google Chrome", "/Applications/Chromium.app/Contents/MacOS/Chromium"}
	if platform == "linux" && configured == "" {
		candidates = append(candidates, snapChromium)
	}
	for _, name := range candidates {
		if name != "" {
			if path, err := lookup(name); err == nil {
				return path
			}
		}
	}
	return ""
}

// DisposableProfile is the flag of a browser with a disposable profile. It
// keeps no login, so it needs no key from the keyring of the desktop. Without
// the flag, a locked keyring stops every page for 25 seconds.
const DisposableProfile = "--password-store=basic"

// TempProfile creates a private disposable profile. Snap Chromium has a separate
// temporary filesystem, so both processes need a shared path for DevToolsActivePort.
func TempProfile(browser, pattern string) (string, error) {
	if filepath.Clean(browser) != snapChromium {
		return os.MkdirTemp("", pattern)
	}
	base, err := os.UserHomeDir()
	if err != nil {
		return "", err
	}
	for _, part := range []string{"snap", "chromium", "common"} {
		base = filepath.Join(base, part)
		if err := os.Mkdir(base, 0700); err != nil && !errors.Is(err, os.ErrExist) {
			return "", err
		}
		info, err := os.Lstat(base)
		if err != nil {
			return "", err
		}
		if !info.IsDir() || info.Mode().Perm()&0022 != 0 {
			return "", fmt.Errorf("unsafe Chromium profile parent %s", base)
		}
	}
	return os.MkdirTemp(base, pattern)
}
