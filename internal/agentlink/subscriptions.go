package agentlink

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"slices"

	"github.com/nullify-platform/cli/internal/providerhome"
	"github.com/nullify-platform/cli/internal/statefile"
)

// SubscriptionSelection reports configured names and the optional pin for future sessions.
type SubscriptionSelection struct {
	Profiles []string `json:"profiles"`
	Selected string   `json:"selected,omitempty"`
	Stale    bool     `json:"stale"`
}

type subscriptionPins map[string]map[string]string

func (s Store) pinsPath() string { return filepath.Join(s.Dir, "subscription-pins.json") }

func (s Store) readPins() (subscriptionPins, error) {
	raw, err := statefile.Read(s.pinsPath(), maxStateBytes)
	if errors.Is(err, os.ErrNotExist) {
		return subscriptionPins{}, nil
	}
	if err != nil {
		return nil, err
	}
	var pins subscriptionPins
	if json.Unmarshal(raw, &pins) != nil || pins == nil {
		return nil, errors.New("invalid subscription pin file")
	}
	for key, providers := range pins {
		if key == "" || len(providers) == 0 {
			return nil, errors.New("invalid subscription pin entry")
		}
		for backend, name := range providers {
			if err := providerhome.ValidatePoolNames(backend, []string{name}); err != nil {
				return nil, err
			}
		}
	}
	return pins, nil
}

func subscriptionProfiles(cfg Config, key, backend string) ([]string, error) {
	if key == "" || (backend != "claude-code" && backend != "codex") {
		return nil, errors.New("specify an instance and either claude-code or codex")
	}
	pools, configured := cfg.SubscriptionPools[key]
	if configured && len(pools) == 0 {
		return nil, errors.New("empty subscription pools for this instance")
	}
	for provider, names := range pools {
		if err := providerhome.ValidatePoolNames(provider, names); err != nil {
			return nil, err
		}
	}

	names := pools[backend]
	if cfg.SubscriptionUsageCLI != "" {
		if slices.Contains(names, "auto") {
			return nil, errors.New("rename the auto profile before using subscription capacity reporting")
		}
		if len(names) > 16 {
			return nil, errors.New("subscription capacity reporting supports up to 16 profiles per backend")
		}
	}
	return names, nil
}

// SubscriptionSelection checks the pin against the current pool, even if the pool was removed.
func (s Store) SubscriptionSelection(cfg Config, key, backend string) (SubscriptionSelection, error) {
	names, err := subscriptionProfiles(cfg, key, backend)
	if err != nil {
		return SubscriptionSelection{}, err
	}
	pins, err := s.readPins()
	if err != nil {
		return SubscriptionSelection{}, err
	}
	name := pins[key][backend]
	return SubscriptionSelection{Profiles: names, Selected: name, Stale: name != "" && !slices.Contains(names, name)}, nil
}

// SetSubscriptionPin restricts new linked sessions to one configured name. An empty name restores automatic selection.
func (s Store) SetSubscriptionPin(key, backend, name string) error {
	if err := s.ensureDir(); err != nil {
		return err
	}
	return statefile.WithLock(s.pinsPath(), func() error {
		pins, err := s.readPins()
		if err != nil {
			return err
		}
		cfg, err := s.LoadConfig()
		if err != nil {
			return err
		}
		names, err := subscriptionProfiles(cfg, key, backend)
		if err != nil {
			return err
		}
		if name == "" {
			delete(pins[key], backend)
			if len(pins[key]) == 0 {
				delete(pins, key)
			}
		} else {
			if !slices.Contains(names, name) {
				return errors.New("profile is not in this instance's configured subscription pool")
			}
			if pins[key] == nil {
				pins[key] = map[string]string{}
			}
			pins[key][backend] = name
		}
		raw, err := json.MarshalIndent(pins, "", "  ")
		if err != nil {
			return err
		}
		return statefile.Replace(s.pinsPath(), raw, maxStateBytes)
	})
}
