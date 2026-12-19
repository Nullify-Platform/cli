package auth

import (
	"cmp"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"

	"github.com/nullify-platform/cli/internal/statefile"
)

const (
	// BackendWebSocket uses the hosted Nullify WebSocket chat backend.
	BackendWebSocket = "websocket"
	// BackendGateway connects directly to the Nullify AI Gateway with in-process tools.
	BackendGateway = "gateway"
	// BackendClaudeCode runs the local Claude Code CLI.
	BackendClaudeCode = "claude-code"
	// BackendCodex runs the local Codex CLI.
	BackendCodex = "codex"
	// BackendCursorAgent runs the local Cursor Agent CLI.
	BackendCursorAgent = "cursor-agent"
	// BackendAntigravity runs the local Antigravity CLI.
	BackendAntigravity = "antigravity"
	// BackendAdapter runs a user-configured executable adapter.
	BackendAdapter = "adapter"
)

// BackendOptions holds saved execution preferences for chat backends.
type BackendOptions struct {
	ViaGateway bool `json:"viaGateway,omitempty"`
	CodingMode bool `json:"codingMode,omitempty"`
}

// SupportedBackends returns the supported backend identifiers in display order.
func SupportedBackends() []string {
	return []string{
		BackendWebSocket,
		BackendGateway,
		BackendClaudeCode,
		BackendCodex,
		BackendCursorAgent,
		BackendAntigravity,
		BackendAdapter,
	}
}

// BackendConfig reads the user configuration, defaulting older installations
// to the hosted WebSocket backend. Invalid selections fail closed.
func BackendConfig() (*Config, error) {
	return ResolveBackend("", "")
}

// ResolveBackend applies the device requirement, user selection and device default in that order.
func ResolveBackend(required, fallback string) (*Config, error) {
	cfg, err := configForUpdate()
	if err != nil {
		return nil, err
	}
	cfg.Backend = cmp.Or(required, cfg.Backend, fallback, BackendWebSocket)
	return cfg, ValidateBackend(cfg.Backend, cfg.Adapter)
}

// ResolveBackendWithOptions resolves the backend configuration and saved backend options.
func ResolveBackendWithOptions(required, fallback string) (*Config, BackendOptions, error) {
	cfg, err := ResolveBackend(required, fallback)
	if err != nil {
		return nil, BackendOptions{}, err
	}
	opts, err := LoadBackendOptions()
	if err != nil {
		return nil, BackendOptions{}, err
	}
	return cfg, opts, nil
}

// ValidateBackend accepts only supported backends and a configured adapter.
func ValidateBackend(name string, adapter []string) error {
	switch name {
	case BackendWebSocket, BackendGateway, BackendClaudeCode, BackendCodex, BackendCursorAgent, BackendAntigravity:
		return nil
	case BackendAdapter:
		if len(adapter) > 0 && adapter[0] != "" {
			return nil
		}
		return fmt.Errorf("configure adapter as an executable and arguments in ~/.nullify/config.json first")
	default:
		return fmt.Errorf("unknown backend %q; choose websocket, gateway, claude-code, codex, cursor-agent, antigravity or adapter", name)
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

// SelectBackendWithOptions updates the selected backend and optional execution flags under the auth store lock.
func SelectBackendWithOptions(name string, viaGateway, codingMode *bool) error {
	return withStoreLock(func() error {
		var files []authFile
		if name != "" {
			cfg, err := configForUpdate()
			if err != nil {
				return err
			}
			if err := ValidateBackend(name, cfg.Adapter); err != nil {
				return err
			}
			cfg.Backend = name
			files = append(files, authFile{configPath, cfg})
		}

		if viaGateway != nil || codingMode != nil {
			opts, err := LoadBackendOptions()
			if err != nil {
				return err
			}
			if viaGateway != nil {
				opts.ViaGateway = *viaGateway
			}
			if codingMode != nil {
				opts.CodingMode = *codingMode
			}
			files = append(files, authFile{backendOptionsPath, opts})
		}

		if len(files) == 0 {
			return nil
		}
		return saveAuthFiles(files...)
	})
}

// LoadBackendOptions reads saved backend execution flags from ~/.nullify/backend.json,
// falling back to viaGateway and codingMode keys in ~/.nullify/config.json when absent.
func LoadBackendOptions() (BackendOptions, error) {
	path, err := backendOptionsPath()
	if err != nil {
		return BackendOptions{}, err
	}

	data, err := statefile.Read(path, maxAuthBytes)
	if err == nil {
		var opts BackendOptions
		if err := json.Unmarshal(data, &opts); err != nil {
			return BackendOptions{}, err
		}
		return opts, nil
	}
	if !errors.Is(err, os.ErrNotExist) {
		return BackendOptions{}, err
	}

	cfgPath, err := configPath()
	if err != nil {
		return BackendOptions{}, err
	}
	cfgData, err := statefile.Read(cfgPath, maxAuthBytes)
	if errors.Is(err, os.ErrNotExist) {
		return BackendOptions{}, nil
	}
	if err != nil {
		return BackendOptions{}, err
	}

	var opts BackendOptions
	if err := json.Unmarshal(cfgData, &opts); err != nil {
		return BackendOptions{}, err
	}
	return opts, nil
}

// SaveBackendOptions persists backend execution preferences under the auth store lock.
func SaveBackendOptions(opts BackendOptions) error {
	return withStoreLock(func() error {
		return saveAuthFiles(authFile{backendOptionsPath, opts})
	})
}

func backendOptionsPath() (string, error) {
	dir, err := configDir()
	if err != nil {
		return "", err
	}
	return filepath.Join(dir, "backend.json"), nil
}

func configForUpdate() (*Config, error) {
	cfg, err := LoadConfig()
	if errors.Is(err, os.ErrNotExist) {
		return &Config{}, nil
	}
	return cfg, err
}
