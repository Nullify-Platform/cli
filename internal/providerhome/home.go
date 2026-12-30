// Package providerhome resolves the provider login directory before a session starts.
package providerhome

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"

	"github.com/nullify-platform/cli/internal/statefile"
)

var validName = regexp.MustCompile(`^[a-z0-9][a-z0-9_-]{0,63}$`)

// Home describes the selected provider configuration. Named profiles use subscription login.
type Home struct {
	Key, Dir string
	Named    bool
}

// Resolve preserves an explicit directory and otherwise checks the user's selected profile.
func Resolve(agent string) (Home, error) {
	return resolve(agent, "")
}

// LoginHome resolves a named subscription and can create private directories for interactive login.
func LoginHome(agent, name string, create bool) (Home, error) {
	if err := ValidatePoolNames(agent, []string{name}); err != nil {
		return Home{}, err
	}
	return resolveHome(agent, name, create)
}

func resolve(agent, name string) (Home, error) {
	return resolveHome(agent, name, false)
}

func resolveHome(agent, name string, create bool) (Home, error) {
	var key, provider string
	switch agent {
	case "claude-code":
		key, provider = "CLAUDE_CONFIG_DIR", "claude"
	case "codex":
		key, provider = "CODEX_HOME", "codex"
	case "antigravity":
		key, provider = "ANTIGRAVITY_CONFIG_DIR", "antigravity"
	default:
		return Home{}, nil
	}
	if dir := os.Getenv(key); name == "" && dir != "" {
		path, err := filepath.Abs(dir)
		return Home{Key: key, Dir: path}, err
	}

	home, err := os.UserHomeDir()
	if err != nil {
		return Home{}, err
	}
	stateDir := filepath.Join(home, ".nullify")
	root := filepath.Join(stateDir, "subscriptions")
	base := filepath.Join(root, provider)
	if name == "" {
		data, err := statefile.Read(filepath.Join(base, ".active"), 65)
		if errors.Is(err, os.ErrNotExist) {
			return Home{}, nil
		}
		if err != nil {
			return Home{}, fmt.Errorf("read selected %s profile: %w", provider, err)
		}
		name = strings.TrimSpace(string(data))
		if name == "default" {
			return Home{}, nil
		}
	}
	if !validName.MatchString(name) {
		return Home{}, fmt.Errorf("invalid selected %s profile", provider)
	}

	dir := filepath.Join(base, name)
	for _, path := range []string{stateDir, root, base, dir} {
		if create {
			if err := os.Mkdir(path, 0700); err != nil && !errors.Is(err, os.ErrExist) {
				return Home{}, err
			}
		}
		info, err := os.Lstat(path)
		if err != nil {
			return Home{}, fmt.Errorf("check selected %s profile: %w", provider, err)
		}
		if !info.IsDir() || path != stateDir && runtime.GOOS != "windows" && info.Mode().Perm()&0077 != 0 {
			return Home{}, fmt.Errorf("%s must be a private directory", path)
		}
	}
	return Home{Key: key, Dir: dir, Named: true}, nil
}
