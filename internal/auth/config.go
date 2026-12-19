package auth

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"

	"github.com/nullify-platform/cli/internal/statefile"
)

type Config struct {
	Host    string `json:"host"`
	Backend string `json:"backend,omitempty"`
	// Adapter is an executable and literal arguments, never a shell command.
	Adapter []string    `json:"adapter,omitempty"`
	Mode    PersonaMode `json:"mode,omitempty"`
}

func configDir() (string, error) {
	home, err := os.UserHomeDir()
	if err != nil {
		return "", err
	}
	return filepath.Join(home, ".nullify"), nil
}

// MCPRemotePath returns the private file that holds the hosted MCP relay's
// sign-in, and creates ~/.nullify with mode 0700 when it is missing.
func MCPRemotePath() (string, error) {
	if err := ensureConfigDir(); err != nil {
		return "", err
	}
	dir, err := configDir()
	if err != nil {
		return "", err
	}
	return filepath.Join(dir, "mcp-remote.json"), nil
}

func configPath() (string, error) {
	dir, err := configDir()
	if err != nil {
		return "", err
	}
	return filepath.Join(dir, "config.json"), nil
}

// ensureConfigDir creates ~/.nullify with mode 0700, and tightens an
// existing one to 0700: it holds tokens, and MkdirAll leaves the mode of a
// directory that already exists alone. A symlink to a directory, as dotfile
// managers make, is followed and its target tightened.
func ensureConfigDir() error {
	dir, err := configDir()
	if err != nil {
		return err
	}
	if err := os.MkdirAll(dir, 0700); err != nil {
		return err
	}
	info, err := os.Stat(dir)
	if err != nil {
		return err
	}
	if !info.IsDir() {
		return fmt.Errorf("%s must be a directory - move the file away and try again", dir)
	}
	if info.Mode().Perm()&0077 != 0 {
		return os.Chmod(dir, 0700)
	}
	return nil
}

func LoadConfig() (*Config, error) {
	path, err := configPath()
	if err != nil {
		return nil, err
	}

	data, err := statefile.Read(path, maxAuthBytes)
	if err != nil {
		return nil, err
	}

	var cfg Config
	err = json.Unmarshal(data, &cfg)
	if err != nil {
		return nil, err
	}

	return &cfg, nil
}

func SaveConfig(cfg *Config) error {
	return saveAuthFiles(authFile{configPath, cfg})
}

// SelectHost updates the host without changing the other user settings.
func SelectHost(host string) error {
	return withStoreLock(func() error {
		cfg, err := configForUpdate()
		if err != nil {
			return err
		}
		cfg.Host = host
		return SaveConfig(cfg)
	})
}
