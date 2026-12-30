package auth

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/gofrs/flock"

	"github.com/nullify-platform/cli/internal/statefile"
)

// PersonaMode selects the CLI experience between developer, security engineer, and workforce workflows.
type PersonaMode string

const (
	// ModeDev selects the Developer persona (autonomous software factory with built-in security).
	ModeDev PersonaMode = "dev"
	// ModeSec selects the Security Engineer persona (autonomous product security and SecOps command center).
	ModeSec PersonaMode = "sec"
	// ModeWorkforce selects the Workforce persona (enterprise AI assistant with built-in security guidance).
	ModeWorkforce PersonaMode = "workforce"
)

// Canonical server userType values returned by GET /admin/access/me and accepted by PUT /admin/access/me/user-type.
const (
	UserTypeSecurityLeader    = "security_leader"
	UserTypeEngineeringLeader = "engineering_leader"
	UserTypeSecurityEngineer  = "security_engineer"
	UserTypeSoftwareEngineer  = "software_engineer"
	UserTypeEmployee          = "employee"
)

// AllUserTypes returns the five canonical userType values in display order.
func AllUserTypes() []string {
	return []string{
		UserTypeSecurityLeader,
		UserTypeEngineeringLeader,
		UserTypeSecurityEngineer,
		UserTypeSoftwareEngineer,
		UserTypeEmployee,
	}
}

// ParseUserType normalizes a canonical userType value (accepting underscores, hyphens, or spaces).
func ParseUserType(raw string) (string, bool) {
	norm := strings.ToLower(strings.TrimSpace(raw))
	norm = strings.ReplaceAll(norm, "-", "_")
	norm = strings.Join(strings.Fields(norm), "_")
	switch norm {
	case UserTypeSecurityLeader, UserTypeEngineeringLeader, UserTypeSecurityEngineer, UserTypeSoftwareEngineer, UserTypeEmployee:
		return norm, true
	default:
		return "", false
	}
}

// UserTypeDisplayName returns the human-readable display label for a canonical userType.
func UserTypeDisplayName(ut string) string {
	canonical, ok := ParseUserType(ut)
	if !ok {
		return ""
	}
	switch canonical {
	case UserTypeSecurityLeader:
		return "Security leader"
	case UserTypeEngineeringLeader:
		return "Engineering leader"
	case UserTypeSecurityEngineer:
		return "Security engineer"
	case UserTypeSoftwareEngineer:
		return "Software engineer"
	case UserTypeEmployee:
		return "Employee"
	default:
		return ""
	}
}

// ModeForUserType maps a canonical userType to its default CLI PersonaMode.
// It returns an empty PersonaMode for unset or unrecognized values.
func ModeForUserType(ut string) PersonaMode {
	canonical, ok := ParseUserType(ut)
	if !ok {
		return ""
	}
	switch canonical {
	case UserTypeSecurityLeader, UserTypeSecurityEngineer:
		return ModeSec
	case UserTypeEngineeringLeader, UserTypeSoftwareEngineer:
		return ModeDev
	case UserTypeEmployee:
		return ModeWorkforce
	default:
		return ""
	}
}

// ErrInvalidMode reports an unsupported persona mode value.
var ErrInvalidMode = errors.New("invalid persona mode")

// ValidateMode accepts only ModeDev, ModeSec, and ModeWorkforce.
func ValidateMode(mode PersonaMode) error {
	switch mode {
	case ModeDev, ModeSec, ModeWorkforce:
		return nil
	default:
		return fmt.Errorf("%w %q; choose dev, sec, or workforce", ErrInvalidMode, mode)
	}
}

// ParsePersonaMode normalizes user input such as "dev", "sec", "workforce", aliases, or canonical userType values.
func ParsePersonaMode(raw string) (PersonaMode, error) {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "dev", "developer":
		return ModeDev, nil
	case "sec", "security", "appsec", "secops":
		return ModeSec, nil
	case "workforce", "work", "employee", "general":
		return ModeWorkforce, nil
	}
	if ut, ok := ParseUserType(raw); ok {
		return ModeForUserType(ut), nil
	}
	return "", fmt.Errorf("%w %q; choose dev, sec, or workforce", ErrInvalidMode, raw)
}

// Label returns the human-readable name for the persona mode.
func (m PersonaMode) Label() string {
	switch m {
	case ModeDev:
		return "Developer"
	case ModeSec:
		return "Security Engineer"
	case ModeWorkforce:
		return "Workforce"
	default:
		return ""
	}
}

// ShortLabel returns the compact badge text for the persona mode.
func (m PersonaMode) ShortLabel() string {
	switch m {
	case ModeDev:
		return "DEV"
	case ModeSec:
		return "SEC"
	case ModeWorkforce:
		return "WORK"
	default:
		return ""
	}
}

// LoadMode reads the saved persona mode from ~/.nullify/config.json.
// It returns an empty mode and nil error when no mode is saved yet.
func LoadMode() (PersonaMode, error) {
	dir, err := configDir()
	if err != nil {
		return "", err
	}
	return LoadModeIn(dir)
}

// LoadModeIn reads the saved persona mode from <dir>/config.json.
// It returns an empty mode and nil error when no mode is saved yet.
func LoadModeIn(dir string) (PersonaMode, error) {
	if dir == "" {
		return "", nil
	}
	raw, err := readConfigMapAt(filepath.Join(dir, "config.json"))
	if err != nil {
		return "", err
	}
	encoded, ok := raw["mode"]
	if !ok || len(encoded) == 0 || string(encoded) == "null" {
		return "", nil
	}
	var mode PersonaMode
	if err := json.Unmarshal(encoded, &mode); err != nil {
		return "", fmt.Errorf("parse persona mode: %w", err)
	}
	if mode == "" {
		return "", nil
	}
	if err := ValidateMode(mode); err != nil {
		return "", err
	}
	return mode, nil
}

// ResolveMode applies override, saved config, fallback, and ModeDev default in order.
func ResolveMode(override, fallback PersonaMode) (PersonaMode, error) {
	dir, err := configDir()
	if err != nil {
		return "", err
	}
	return ResolveModeIn(dir, override, fallback)
}

// ResolveModeIn applies override, saved config in dir, fallback, and ModeDev default in order.
func ResolveModeIn(dir string, override, fallback PersonaMode) (PersonaMode, error) {
	saved, err := LoadModeIn(dir)
	if err != nil {
		return "", err
	}
	mode := cmp.Or(override, saved, fallback, ModeDev)
	if err := ValidateMode(mode); err != nil {
		return "", err
	}
	return mode, nil
}

// SelectMode persists mode to ~/.nullify/config.json under the auth store lock while preserving other fields.
func SelectMode(mode PersonaMode) error {
	if err := ValidateMode(mode); err != nil {
		return err
	}
	return withStoreLock(func() error {
		path, err := configPath()
		if err != nil {
			return err
		}
		raw, err := readConfigMapAt(path)
		if err != nil {
			return err
		}
		encoded, err := json.Marshal(mode)
		if err != nil {
			return err
		}
		raw["mode"] = encoded
		return saveAuthFiles(authFile{configPath, raw})
	})
}

// SelectModeIn persists mode to <dir>/config.json while preserving existing settings.
func SelectModeIn(dir string, mode PersonaMode) error {
	if err := ValidateMode(mode); err != nil {
		return err
	}
	if dir == "" {
		return SelectMode(mode)
	}
	defaultDir, err := configDir()
	if err == nil && filepath.Clean(dir) == filepath.Clean(defaultDir) {
		return SelectMode(mode)
	}
	if err := ensureDir0700(dir); err != nil {
		return err
	}

	lock := flock.New(filepath.Join(dir, ".lock"))
	ctx, cancel := context.WithTimeout(context.Background(), storeLockWait)
	defer cancel()
	locked, err := lock.TryLockContext(ctx, 20*time.Millisecond)
	if err != nil {
		return fmt.Errorf("lock %s: %w", dir, err)
	}
	if !locked {
		return fmt.Errorf("lock %s: timed out", dir)
	}
	defer func() { _ = lock.Unlock() }()

	path := filepath.Join(dir, "config.json")
	raw, err := readConfigMapAt(path)
	if err != nil {
		return err
	}
	encoded, err := json.Marshal(mode)
	if err != nil {
		return err
	}
	raw["mode"] = encoded

	data, err := json.MarshalIndent(raw, "", "  ")
	if err != nil {
		return err
	}
	if err := statefile.CheckWrite(path, data, maxAuthBytes); err != nil {
		return err
	}
	return statefile.Replace(path, data, maxAuthBytes)
}

func readConfigMapAt(path string) (map[string]json.RawMessage, error) {
	data, err := statefile.Read(path, maxAuthBytes)
	if errors.Is(err, os.ErrNotExist) {
		return map[string]json.RawMessage{}, nil
	}
	if err != nil {
		return nil, err
	}
	var raw map[string]json.RawMessage
	if err := json.Unmarshal(data, &raw); err != nil {
		return nil, fmt.Errorf("decode %s: %w", path, err)
	}
	if raw == nil {
		raw = map[string]json.RawMessage{}
	}
	return raw, nil
}

func ensureDir0700(dir string) error {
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
