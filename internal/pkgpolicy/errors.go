package pkgpolicy

import "errors"

var (
	// ErrInvalidSpec is returned for a package argument that is not <ecosystem>:<name>[@version].
	ErrInvalidSpec = errors.New("invalid package")
	// ErrUnknownEcosystem is returned for an ecosystem that the check does not know.
	ErrUnknownEcosystem = errors.New("unknown ecosystem")
	// ErrNotInstall is returned for a command that installs no named package.
	ErrNotInstall = errors.New("the command installs no named package")
	// ErrNoPolicy is returned when the organisation has no package policy.
	ErrNoPolicy = errors.New("no package policy for this organisation")
	// ErrNoFirewall is returned when this Nullify server does not have the package policy route.
	ErrNoFirewall = errors.New("this Nullify server does not offer the package firewall yet")
	// ErrAccessRefused is returned with ErrFirewall when Nullify refused access to the package policy (HTTP 401 or
	// 403): the user is signed out, or signed in to another organisation.
	ErrAccessRefused = errors.New("refused access")
	// ErrFirewall is returned when the package policy could not be read.
	ErrFirewall = errors.New("the package policy could not be read")
	// ErrOverride is returned when a package firewall break-glass override could not be recorded.
	ErrOverride = errors.New("the package firewall override could not be recorded")
	// ErrListOverrides is returned when package firewall break-glass overrides could not be read.
	ErrListOverrides = errors.New("the package firewall overrides could not be read")
	// ErrRegistry is returned when the public registry could not give a version.
	ErrRegistry = errors.New("the public registry could not give a version")
	// ErrNoMatchingVersion is returned when no published version matches the requested range.
	ErrNoMatchingVersion = errors.New("no published version matches")
)
