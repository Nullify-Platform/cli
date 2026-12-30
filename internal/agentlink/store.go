// Package agentlink links this machine to Nullify as an agent host: host
// enrolment and token rotation, and the outbound agent link client that
// reports sessions and takes commands, answers and streams.
package agentlink

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/nullify-platform/cli/internal/agentwire"
	"github.com/nullify-platform/cli/internal/instance"
	"github.com/nullify-platform/cli/internal/statefile"
)

const (
	maxStateBytes = 1 << 20
	dirPerm       = 0o700
)

// Host kinds.
const (
	KindLaptop  = "laptop"
	KindServer  = "server"
	KindSandbox = "sandbox"
)

// Answers of the owner of a machine that Config keeps.
const (
	ConsentAccepted = "accepted"
	ConsentRefused  = "refused"
)

// Enrolment is the host credential of one Nullify instance.
type Enrolment struct {
	// Instance is the instance key (instance.Key) of the host that enrolled.
	Instance    string    `json:"instance"`
	HostID      string    `json:"hostId"`
	Kind        string    `json:"kind"`
	OwnerUserID string    `json:"ownerUserId,omitempty"`
	TenantID    string    `json:"tenantId,omitempty"`
	Token       string    `json:"hostToken"`
	IssuedAt    time.Time `json:"issuedAt"`
	ExpiresAt   time.Time `json:"expiresAt"`
	EnrolledAt  time.Time `json:"enrolledAt"`
}

// RenewAt is the half-life of the token, when the daemon renews it.
func (e Enrolment) RenewAt() time.Time {
	return e.IssuedAt.Add(e.ExpiresAt.Sub(e.IssuedAt) / 2)
}

// Config is the host owner's local agent settings.
type Config struct {
	// AllowedRoots are the directories where a session that Nullify starts
	// may run. None by default, so no remote start works until the owner
	// adds one.
	AllowedRoots []string `json:"allowedRoots"`
	// SyncLevel caps what the host sends: metadata or full. The stricter of
	// this and the customer setting applies.
	SyncLevel string `json:"syncLevel,omitempty"`
	// DefaultInstance is the enrolled instance that gets the sessions the
	// user starts on this machine. Other instances get only the sessions
	// they start.
	DefaultInstance string `json:"defaultInstance,omitempty"`
	// MembersMayWatch lets shared members of a laptop session watch its live
	// terminal or browser streams when Nullify authorizes them.
	MembersMayWatch bool `json:"membersMayWatch,omitempty"`
	// RequireApprovals makes each agent on this machine ask before it acts,
	// whatever the start of the session says.
	RequireApprovals bool `json:"requireApprovals,omitempty"`
	// ClaudeConsent is the answer of the owner to the question of Claude Code
	// about running with no approvals on this machine: ConsentAccepted or
	// ConsentRefused, and empty while Claude Code did not ask.
	ClaudeConsent string `json:"claudeConsent,omitempty"`
	// SubscriptionPools lists named logins by enrolled instance and backend.
	SubscriptionPools map[string]map[string][]string `json:"subscriptionPools,omitempty"`
	// SubscriptionUsageCLI is an optional local CLI for subscription usage.
	SubscriptionUsageCLI string `json:"subscriptionUsageCLI,omitempty"`
	// ChromeProfile is the default persistent Chrome profile name for browser
	// streams and agent browsers. Empty uses an ephemeral temporary directory.
	ChromeProfile string `json:"chromeProfile,omitempty"`
	// ChromeProfiles maps named profiles to optional custom directories.
	ChromeProfiles map[string]string `json:"chromeProfiles,omitempty"`
}

// DefaultInstance returns the instance that gets local sessions: the one
// the user chose while it is enrolled, else the only enrolment. With several
// enrolments and no enrolled choice, no instance gets them.
func DefaultInstance(cfg Config, enrolments []Enrolment) string {
	chosen := instance.Key(cfg.DefaultInstance)
	if cfg.DefaultInstance != "" && slices.ContainsFunc(enrolments, func(e Enrolment) bool { return e.Instance == chosen }) {
		return chosen
	}
	if len(enrolments) == 1 {
		return enrolments[0].Instance
	}
	return ""
}

// Store keeps the host enrolments and the agent config in a private folder,
// by default ~/.nullify/agent.
type Store struct {
	Dir string
}

// DefaultStore returns the store in ~/.nullify/agent.
func DefaultStore() (Store, error) {
	home, err := os.UserHomeDir()
	if err != nil {
		return Store{}, fmt.Errorf("resolve home directory: %w", err)
	}
	return Store{Dir: filepath.Join(home, ".nullify", "agent")}, nil
}

func (s Store) hostPath() string   { return filepath.Join(s.Dir, "host.json") }
func (s Store) configPath() string { return filepath.Join(s.Dir, "config.json") }

// ErrNotEnrolled means the machine has no host credential for the instance.
var ErrNotEnrolled = errors.New("this machine is not enrolled as an agent host: run 'nullify agent enroll'")

// Load returns the enrolment of host.
func (s Store) Load(host string) (Enrolment, error) {
	all, err := s.loadAll()
	if err != nil {
		return Enrolment{}, err
	}
	e, ok := all[instance.Key(host)]
	if !ok {
		return Enrolment{}, ErrNotEnrolled
	}
	return e, nil
}

// List returns every enrolment, sorted by instance.
func (s Store) List() ([]Enrolment, error) {
	all, err := s.loadAll()
	if err != nil {
		return nil, err
	}
	out := make([]Enrolment, 0, len(all))
	for _, e := range all {
		out = append(out, e)
	}
	slices.SortFunc(out, func(a, b Enrolment) int { return strings.Compare(a.Instance, b.Instance) })
	return out, nil
}

// Save stores e under its instance.
func (s Store) Save(e Enrolment) error {
	if e.Instance == "" || e.HostID == "" || e.Token == "" {
		return fmt.Errorf("save enrolment: instance, host id and token are required")
	}
	return s.update(func(all map[string]Enrolment) { all[instance.Key(e.Instance)] = e })
}

// Delete removes the enrolment of host.
func (s Store) Delete(host string) error {
	return s.update(func(all map[string]Enrolment) { delete(all, instance.Key(host)) })
}

func (s Store) update(fn func(map[string]Enrolment)) error {
	if err := s.ensureDir(); err != nil {
		return err
	}
	return statefile.WithLock(s.hostPath(), func() error {
		all, err := s.loadAll()
		if err != nil {
			return err
		}
		fn(all)
		raw, err := json.MarshalIndent(all, "", "  ")
		if err != nil {
			return fmt.Errorf("encode enrolments: %w", err)
		}
		if err := statefile.CheckWrite(s.hostPath(), raw, maxStateBytes); err != nil {
			return err
		}
		return statefile.Replace(s.hostPath(), raw, maxStateBytes)
	})
}

func (s Store) loadAll() (map[string]Enrolment, error) {
	raw, err := statefile.Read(s.hostPath(), maxStateBytes)
	if errors.Is(err, os.ErrNotExist) {
		return map[string]Enrolment{}, nil
	}
	if err != nil {
		return nil, fmt.Errorf("read %s: %w", s.hostPath(), err)
	}
	all := map[string]Enrolment{}
	if err := json.Unmarshal(raw, &all); err != nil {
		return nil, fmt.Errorf("decode %s: %w", s.hostPath(), err)
	}
	return all, nil
}

// LoadConfig returns the agent config. A missing file is the default: no
// allowed roots.
func (s Store) LoadConfig() (Config, error) {
	raw, err := statefile.Read(s.configPath(), maxStateBytes)
	if errors.Is(err, os.ErrNotExist) {
		return Config{AllowedRoots: []string{}}, nil
	}
	if err != nil {
		return Config{}, fmt.Errorf("read %s: %w", s.configPath(), err)
	}
	var cfg Config
	if err := json.Unmarshal(raw, &cfg); err != nil {
		return Config{}, fmt.Errorf("decode %s: %w", s.configPath(), err)
	}
	if cfg.SyncLevel != "" && cfg.SyncLevel != agentwire.SyncMetadata && cfg.SyncLevel != agentwire.SyncFull {
		return Config{}, fmt.Errorf("%s: syncLevel must be %s or %s", s.configPath(), agentwire.SyncMetadata, agentwire.SyncFull)
	}
	if cfg.AllowedRoots == nil {
		cfg.AllowedRoots = []string{}
	}
	return cfg, nil
}

// SaveConfig stores cfg.
func (s Store) SaveConfig(cfg Config) error {
	return s.UpdateConfig(func(now *Config) { *now = cfg })
}

// UpdateConfig changes the stored config with change. No other change is lost.
func (s Store) UpdateConfig(change func(*Config)) error {
	if err := s.ensureDir(); err != nil {
		return err
	}
	return statefile.WithLock(s.configPath(), func() error {
		cfg, err := s.LoadConfig()
		if err != nil {
			return err
		}
		change(&cfg)
		raw, err := json.MarshalIndent(cfg, "", "  ")
		if err != nil {
			return fmt.Errorf("encode agent config: %w", err)
		}
		return statefile.Replace(s.configPath(), raw, maxStateBytes)
	})
}

func (s Store) ensureDir() error {
	if err := os.MkdirAll(s.Dir, dirPerm); err != nil {
		return fmt.Errorf("create %s: %w", s.Dir, err)
	}
	if err := os.Chmod(s.Dir, dirPerm); err != nil {
		return fmt.Errorf("protect %s: %w", s.Dir, err)
	}
	return nil
}

// RootAllowed reports whether dir is inside one of roots. Both are cleaned
// absolute paths after symbolic links resolve; a path that does not resolve
// is refused.
func RootAllowed(roots []string, dir string) bool {
	return AllowedRoot(roots, dir) != ""
}

// AllowedRoot returns the deepest of roots that holds dir, with symbolic
// links resolved, or "" when no root holds it.
func AllowedRoot(roots []string, dir string) string {
	target, err := resolvePath(dir)
	if err != nil {
		return ""
	}
	best := ""
	for _, root := range roots {
		r, err := resolvePath(root)
		if err != nil {
			continue
		}
		rel, err := filepath.Rel(r, target)
		if err == nil && rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator)) && !filepath.IsAbs(rel) && len(r) > len(best) {
			best = r
		}
	}
	return best
}

func resolvePath(p string) (string, error) {
	if !filepath.IsAbs(p) {
		return "", fmt.Errorf("%q is not absolute", p)
	}
	return filepath.EvalSymlinks(filepath.Clean(p))
}
