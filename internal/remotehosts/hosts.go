// Package remotehosts manages the registry of customer dev servers in ~/.nullify/remote-hosts.json.
package remotehosts

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"unicode"

	"github.com/nullify-platform/cli/internal/statefile"
)

const (
	// TransportDaemon uses the nullify-daemon/1 resumable NDJSON protocol over SSH stdio.
	TransportDaemon = "daemon"

	// TransportTmux uses tmux sessions over SSH.
	TransportTmux = "tmux"

	maxHostsFileSize = 1 << 20
)

var (
	hostNamePattern = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$`)
	sshDestPattern  = regexp.MustCompile(`^([A-Za-z0-9][A-Za-z0-9._-]*@)?[A-Za-z0-9][A-Za-z0-9._-]*$`)
)

// HostConfig describes one customer-configured remote dev machine.
type HostConfig struct {
	Name         string            `json:"name"`
	SSH          string            `json:"ssh"`
	Transport    string            `json:"transport"`
	RemoteBin    string            `json:"remoteBin,omitempty"`
	DefaultDir   string            `json:"defaultDir,omitempty"`
	Env          map[string]string `json:"env,omitempty"`
	DefaultAgent string            `json:"defaultAgent,omitempty"`
}

// Validate checks that every configured field on HostConfig is well-formed.
func (h *HostConfig) Validate() error {
	h.Name = strings.TrimSpace(h.Name)
	h.SSH = strings.TrimSpace(h.SSH)
	h.Transport = strings.ToLower(strings.TrimSpace(h.Transport))
	h.RemoteBin = strings.TrimSpace(h.RemoteBin)
	h.DefaultDir = strings.TrimSpace(h.DefaultDir)
	h.DefaultAgent = strings.TrimSpace(h.DefaultAgent)

	if !hostNamePattern.MatchString(h.Name) || h.Name == "local" {
		return fmt.Errorf("%w: %q", ErrInvalidHostName, h.Name)
	}
	if len(h.SSH) > 255 || !sshDestPattern.MatchString(h.SSH) {
		return fmt.Errorf("%w: %q", ErrInvalidSSH, h.SSH)
	}
	if h.Transport == "" {
		h.Transport = TransportDaemon
	}
	if h.Transport != TransportDaemon && h.Transport != TransportTmux {
		return fmt.Errorf("%w: %q", ErrInvalidTransport, h.Transport)
	}
	if h.RemoteBin == "" {
		h.RemoteBin = "nullify"
	} else if !ValidRemoteBin(h.RemoteBin) {
		return fmt.Errorf("%w: %q", ErrInvalidRemoteBin, h.RemoteBin)
	}
	if h.DefaultAgent != "" && !ValidAgent(h.DefaultAgent) {
		return fmt.Errorf("%w: %q", ErrInvalidAgent, h.DefaultAgent)
	}
	return nil
}

// ValidRemoteBin reports whether bin is a safe remote executable name or path
// free of control characters, whitespace, and shell metacharacters.
func ValidRemoteBin(bin string) bool {
	if bin == "" || len(bin) > 512 || strings.HasPrefix(bin, "-") {
		return false
	}
	for _, r := range bin {
		if r < 0x20 || r == 0x7f || unicode.IsSpace(r) {
			return false
		}
		switch r {
		case ';', '|', '&', '$', '`', '\'', '"', '(', ')', '<', '>', '\\', '*', '?', '[', ']', '{', '}', '!', '#':
			return false
		}
	}
	return true
}

// ValidAgent reports whether agent is supported for remote sessions.
func ValidAgent(agent string) bool {
	switch agent {
	case "claude-code", "codex", "cursor-agent", "antigravity", "gateway":
		return true
	default:
		return false
	}
}

type hostsFile struct {
	Hosts []HostConfig `json:"hosts"`
}

// Store persists HostConfig entries in a private JSON file.
type Store struct {
	path string
}

// DefaultPath returns ~/.nullify/remote-hosts.json.
func DefaultPath() (string, error) {
	home, err := os.UserHomeDir()
	if err != nil {
		return "", fmt.Errorf("resolve home directory: %w", err)
	}
	return filepath.Join(home, ".nullify", "remote-hosts.json"), nil
}

// DefaultStore returns a Store backed by ~/.nullify/remote-hosts.json.
func DefaultStore() (*Store, error) {
	path, err := DefaultPath()
	if err != nil {
		return nil, err
	}
	return NewStore(path), nil
}

// NewStore returns a Store backed by path.
func NewStore(path string) *Store {
	return &Store{path: path}
}

// Path returns the backing file path.
func (s *Store) Path() string {
	return s.path
}

// List returns all registered hosts sorted by name.
func (s *Store) List() ([]HostConfig, error) {
	hosts, err := s.readHosts()
	if err != nil {
		return nil, err
	}
	sort.Slice(hosts, func(i, j int) bool {
		return hosts[i].Name < hosts[j].Name
	})
	return hosts, nil
}

// Get looks up a single host by alias name.
func (s *Store) Get(name string) (HostConfig, error) {
	hosts, err := s.readHosts()
	if err != nil {
		return HostConfig{}, err
	}
	for _, h := range hosts {
		if h.Name == name {
			return h, nil
		}
	}
	return HostConfig{}, fmt.Errorf("%w: %s", ErrHostNotFound, name)
}

// LookupByNameOrSSH matches a host either by alias name or exact SSH destination.
func (s *Store) LookupByNameOrSSH(target string) (HostConfig, bool, error) {
	hosts, err := s.readHosts()
	if err != nil {
		return HostConfig{}, false, err
	}
	for _, h := range hosts {
		if h.Name == target {
			return h, true, nil
		}
	}
	for _, h := range hosts {
		if h.SSH == target {
			return h, true, nil
		}
	}
	return HostConfig{}, false, nil
}

// Add registers or updates a host configuration atomically.
func (s *Store) Add(cfg HostConfig) (HostConfig, error) {
	if err := cfg.Validate(); err != nil {
		return HostConfig{}, err
	}

	err := statefile.WithLock(s.path, func() error {
		hosts, err := s.readHosts()
		if err != nil {
			return err
		}
		replaced := false
		for i := range hosts {
			if hosts[i].Name == cfg.Name {
				hosts[i] = cfg
				replaced = true
				break
			}
		}
		if !replaced {
			hosts = append(hosts, cfg)
		}
		sort.Slice(hosts, func(i, j int) bool {
			return hosts[i].Name < hosts[j].Name
		})
		return s.writeHostsLocked(hosts)
	})
	if err != nil {
		return HostConfig{}, err
	}
	return cfg, nil
}

// Remove deletes a registered host by name.
func (s *Store) Remove(name string) error {
	return statefile.WithLock(s.path, func() error {
		hosts, err := s.readHosts()
		if err != nil {
			return err
		}
		kept := make([]HostConfig, 0, len(hosts))
		found := false
		for _, h := range hosts {
			if h.Name == name {
				found = true
				continue
			}
			kept = append(kept, h)
		}
		if !found {
			return fmt.Errorf("%w: %s", ErrHostNotFound, name)
		}
		return s.writeHostsLocked(kept)
	})
}

func (s *Store) readHosts() ([]HostConfig, error) {
	data, err := statefile.Read(s.path, maxHostsFileSize)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("read hosts registry: %w", err)
	}
	if len(strings.TrimSpace(string(data))) == 0 {
		return nil, nil
	}

	var f hostsFile
	if err := json.Unmarshal(data, &f); err != nil {
		return nil, fmt.Errorf("decode hosts registry: %w", err)
	}
	for i := range f.Hosts {
		if f.Hosts[i].Transport == "" {
			f.Hosts[i].Transport = TransportDaemon
		}
		if f.Hosts[i].RemoteBin == "" {
			f.Hosts[i].RemoteBin = "nullify"
		}
	}
	return f.Hosts, nil
}

func (s *Store) writeHostsLocked(hosts []HostConfig) error {
	if err := os.MkdirAll(filepath.Dir(s.path), 0o700); err != nil {
		return fmt.Errorf("create hosts directory: %w", err)
	}
	data, err := json.MarshalIndent(hostsFile{Hosts: hosts}, "", "  ")
	if err != nil {
		return fmt.Errorf("encode hosts registry: %w", err)
	}
	data = append(data, '\n')
	if err := statefile.CheckWrite(s.path, data, maxHostsFileSize); err != nil {
		return err
	}
	if err := statefile.Replace(s.path, data, maxHostsFileSize); err != nil {
		return fmt.Errorf("write hosts registry: %w", err)
	}
	_ = os.Chmod(s.path, 0o600)
	return nil
}
