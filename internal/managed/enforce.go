package managed

import (
	"cmp"
	"fmt"
	"strings"

	"github.com/nullify-platform/cli/internal/lib"
)

// PinHost returns the managed host, or "" when the settings set none. A given host (a --host flag, NULLIFY_HOST)
// that names another host returns a *LockedError. Empty given values are skipped.
func (s *Settings) PinHost(given ...string) (string, error) {
	if !s.Present() || s.Host == "" {
		return "", nil
	}
	want, err := lib.SanitizeNullifyHost(s.Host)
	if err != nil {
		return "", &FileError{Path: s.Origin("host"), Err: fmt.Errorf("%w: host %q: %w", ErrInvalid, s.Host, err)}
	}
	for _, g := range given {
		if g == "" {
			continue
		}
		if got, err := lib.SanitizeNullifyHost(g); err != nil || got != want {
			return "", s.Locked("host")
		}
	}
	return want, nil
}

// PinOrg returns the managed organisation, or "" when the settings set none. A --org flag that names another
// organisation returns a *LockedError. The names are compared without case; an id for the same organisation is
// refused too, because the settings cannot tell.
func (s *Settings) PinOrg(flag string) (string, error) {
	if !s.Present() || s.Org == "" {
		return "", nil
	}
	if flag != "" && !strings.EqualFold(flag, s.Org) {
		return "", &LockedError{Key: "org", Path: cmp.Or(s.Origin("org"), s.Files[0])}
	}
	return s.Org, nil
}

// CheckMode returns a *LockedError for a permission mode that the settings do not allow at start: acceptEdits when
// bypass modes are turned off, and any mode other than the managed default mode. An empty mode is allowed.
func (s *Settings) CheckMode(mode string) error {
	if mode == "" || !s.Present() {
		return nil
	}
	if s.NoBypass() && mode == "acceptEdits" {
		return s.Locked("permissions.disableBypassPermissionsMode")
	}
	if s.Permissions.DefaultMode != "" && mode != s.Permissions.DefaultMode {
		return s.Locked("permissions.defaultMode")
	}
	return nil
}
