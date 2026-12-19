// Package pkgpolicy checks packages against the organisation's package firewall policy before they are installed:
// packages that an install command names, and dependencies that a change to a manifest adds or changes.
package pkgpolicy

import (
	"fmt"
	"regexp"
	"strings"

	"golang.org/x/mod/module"
	"golang.org/x/mod/semver"
)

// Ecosystem is a package ecosystem.
type Ecosystem string

const (
	EcosystemNPM     Ecosystem = "npm"
	EcosystemPyPI    Ecosystem = "pypi"
	EcosystemConda   Ecosystem = "conda"
	EcosystemPyTorch Ecosystem = "pytorch"
	EcosystemGo      Ecosystem = "go"
	EcosystemCargo   Ecosystem = "cargo"
	EcosystemGem     Ecosystem = "gem"
	EcosystemBrew    Ecosystem = "brew"
	// EcosystemJSR is the JSR registry of Deno packages, which the package firewall does not cover.
	EcosystemJSR Ecosystem = "jsr"
)

// Covered reports whether the package firewall has policy for the ecosystem.
func (e Ecosystem) Covered() bool {
	switch e {
	case EcosystemNPM, EcosystemPyPI, EcosystemConda, EcosystemPyTorch, EcosystemGo, EcosystemCargo, EcosystemGem, EcosystemBrew:
		return true
	default:
		return false
	}
}

func (e Ecosystem) requiresPin() bool {
	return e == EcosystemGo || e == EcosystemCargo || e == EcosystemGem
}

// ParseEcosystem parses an ecosystem name. It accepts pip and python as pypi, crates and rubygems as cargo
// and gem, and homebrew as brew.
func ParseEcosystem(s string) (Ecosystem, error) {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "npm", "node", "yarn", "pnpm":
		return EcosystemNPM, nil
	case "pypi", "pip", "python", "py":
		return EcosystemPyPI, nil
	case "conda":
		return EcosystemConda, nil
	case "pytorch", "torch":
		return EcosystemPyTorch, nil
	case "go", "golang":
		return EcosystemGo, nil
	case "cargo", "crates", "rust":
		return EcosystemCargo, nil
	case "gem", "rubygems", "ruby":
		return EcosystemGem, nil
	case "brew", "homebrew":
		return EcosystemBrew, nil
	}
	return "", fmt.Errorf("%w %q: use npm, pypi, conda, pytorch, go, cargo, gem or brew", ErrUnknownEcosystem, s)
}

// Package is one package to check. Spec is the version or range as the command or manifest gives it; Version is
// the exact version, when known.
type Package struct {
	Ecosystem Ecosystem
	Name      string
	Spec      string
	Version   string
	// Problem is why the package cannot be checked, for example a git URL or a name made at run time.
	Problem string

	gatewayHost string
}

// String returns "<ecosystem> <name>[ <version or spec>]".
func (p Package) String() string {
	s := string(p.Ecosystem) + " " + p.Name
	switch {
	case p.Version != "":
		s += " " + p.Version
	case p.Spec != "":
		s += " " + p.Spec
	}
	return s
}

// ParseSpec parses <ecosystem>:<name>[@version], for example npm:lodash@4.17.21, npm:@types/node or
// pypi:requests@2.31.0. A pypi name can also take ==<version>.
func ParseSpec(s string) (Package, error) {
	eco, rest, ok := strings.Cut(strings.TrimSpace(s), ":")
	if !ok || rest == "" {
		return Package{}, fmt.Errorf("%w %q: write <ecosystem>:<name>[@version], for example npm:lodash@4.17.21", ErrInvalidSpec, s)
	}
	e, err := ParseEcosystem(eco)
	if err != nil {
		return Package{}, err
	}

	name, spec := splitAt(rest)
	if e == EcosystemPyPI || e == EcosystemPyTorch || e == EcosystemConda {
		if n, v, ok := strings.Cut(rest, "=="); ok {
			name, spec = n, "=="+v
		}
	}
	if spec != "" && spec[0] >= '0' && spec[0] <= '9' && (e == EcosystemPyPI || e == EcosystemPyTorch || e == EcosystemConda) {
		spec = "==" + spec
	}
	if name == "" || strings.ContainsAny(name, " \t\n") {
		return Package{}, fmt.Errorf("%w %q: the name is empty or has spaces", ErrInvalidSpec, s)
	}
	p := Package{Ecosystem: e, Name: name, Spec: spec}
	if v, ok := exactVersion(e, spec); ok {
		p.Version = v
	}
	return p, nil
}

// splitAt splits name@version. A leading @ belongs to an npm scope.
func splitAt(s string) (name, spec string) {
	i := strings.LastIndex(s, "@")
	if i <= 0 {
		return s, ""
	}
	return s[:i], s[i+1:]
}

var (
	gemVersion  = regexp.MustCompile(`^[0-9]+(?:\.[0-9A-Za-z]+)*(?:-[0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*)?$`)
	brewVersion = regexp.MustCompile(`^[0-9]+(?:\.[0-9A-Za-z_-]+)*$`)
)

// exactVersion returns the version that spec pins, if it pins one.
func exactVersion(e Ecosystem, spec string) (string, bool) {
	spec = strings.TrimSpace(spec)
	switch e {
	case EcosystemNPM:
		v := strings.TrimPrefix(strings.TrimPrefix(spec, "="), "v")
		if _, ok := parseVersion(v); ok && strings.Count(v, ".") == 2 && !strings.ContainsAny(v, " <>|^~*xX") {
			return v, true
		}
	case EcosystemPyPI, EcosystemPyTorch:
		for _, op := range []string{"===", "=="} {
			if v, ok := strings.CutPrefix(spec, op); ok && !strings.ContainsAny(v, ",*;") {
				return strings.TrimSpace(v), true
			}
		}
	case EcosystemConda:
		if v, ok := strings.CutPrefix(spec, "=="); ok && !strings.ContainsAny(v, ",*|") {
			return strings.TrimSpace(v), true
		}
	case EcosystemGo:
		if spec != "" && module.CanonicalVersion(spec) == spec {
			return spec, true
		}
	case EcosystemCargo:
		v := strings.TrimPrefix(spec, "=")
		if semver.IsValid("v"+v) && semver.Canonical("v"+v)+semver.Build("v"+v) == "v"+v {
			return v, true
		}
	case EcosystemGem:
		v := strings.TrimSpace(strings.TrimPrefix(spec, "="))
		if gemVersion.MatchString(v) {
			return v, true
		}
	case EcosystemBrew:
		v := strings.TrimSpace(strings.TrimPrefix(spec, "="))
		if brewVersion.MatchString(v) {
			return v, true
		}
	}
	return "", false
}
