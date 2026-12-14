package auth

import (
	"errors"
	"fmt"
	"os"
)

// BackendConfig reads the user configuration, defaulting older installations
// to the hosted WebSocket backend. Invalid selections fail closed.
func BackendConfig() (*Config, error) {
	cfg, err := LoadConfig()
	if errors.Is(err, os.ErrNotExist) {
		cfg, err = &Config{}, nil
	}
	if err != nil {
		return nil, err
	}
	if cfg.Backend == "" {
		cfg.Backend = "websocket"
	}
	return cfg, ValidateBackend(cfg.Backend, cfg.Adapter)
}

// ValidateBackend accepts only supported backends and a configured adapter.
func ValidateBackend(name string, adapter []string) error {
	switch name {
	case "websocket", "claude-code", "codex":
		return nil
	case "adapter":
		if len(adapter) > 0 && adapter[0] != "" {
			return nil
		}
		return fmt.Errorf("configure adapter as an executable and arguments in ~/.nullify/config.json first")
	default:
		return fmt.Errorf("unknown backend %q; choose websocket, claude-code, codex or adapter", name)
	}
}

// SelectBackend preserves host and adapter settings under the auth store lock.
func SelectBackend(name string) error {
	return withStoreLock(func() error {
		cfg, err := configForUpdate()
		if err != nil {
			return err
		}
		if err := ValidateBackend(name, cfg.Adapter); err != nil {
			return err
		}
		cfg.Backend = name
		return SaveConfig(cfg)
	})
}

func configForUpdate() (*Config, error) {
	cfg, err := LoadConfig()
	if errors.Is(err, os.ErrNotExist) {
		return &Config{}, nil
	}
	return cfg, err
}
