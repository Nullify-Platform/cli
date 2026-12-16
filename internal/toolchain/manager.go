package toolchain

import (
	"context"
	"crypto/ed25519"
	"errors"
	"fmt"
	"net/http"
	"runtime"
	"slices"
	"sort"
	"strings"

	"golang.org/x/mod/semver"

	"github.com/nullify-platform/cli/internal/managed"
)

var (
	errDenied  = errors.New("tool or version is not approved by the current device policy")
	errMissing = errors.New("approved tool is not installed, ask IT to run nullify tools sync")
)

// Status describes a version available to this machine.
type Status struct {
	Name      string `json:"name"`
	Version   string `json:"version"`
	Path      string `json:"path"`
	Installed bool   `json:"installed"`
	Selected  bool   `json:"selected"`
}

// Manager verifies the current device policy and tool catalogue for each operation.
type Manager struct {
	guard           managed.Guardrails
	key             ed25519.PublicKey
	client          *http.Client
	fetch           func(context.Context, string) (Response, error)
	checkDirectory  func(string) error
	checkExecutable func(string) error
}

// New configures a manager from machine settings.
func New(g managed.Guardrails) (*Manager, error) {
	if !g.ManagedTools || g.PackageGateway == "" {
		return nil, errors.New("managed tools require managedTools and a packageGateway in machine settings")
	}
	m := &Manager{guard: g, client: newHTTPClient(), fetch: Fetch, checkDirectory: managed.VerifyPackageDirectory, checkExecutable: managed.VerifyPackageExecutable}
	if g.ToolCatalog != "" || g.ToolDirectory != "" || g.ToolCatalogKey != "" {
		var err error
		m.key, err = g.ToolKey()
		if err != nil {
			return nil, err
		}
	}
	return m, nil
}

type selection struct {
	revision  int64
	policy    Policy
	pins      map[string]string
	available []artifact
}

func (m *Manager) selectTools(ctx context.Context, dir, name string) (selection, error) {
	resp, err := m.fetch(ctx, m.guard.PackageGateway)
	if err != nil {
		return selection{}, err
	}
	p := resp.ManagedTools
	s := selection{policy: p, revision: resp.Revision}
	if name == "docker" && !p.DockerEnabled {
		return s, errDenied
	}
	switch p.Mode {
	case "existing":
		return s, nil
	case "managed", "locked":
	default:
		return s, errDenied
	}
	s.pins, err = projectPins(dir)
	if err != nil {
		return s, err
	}
	if name != "" {
		if _, listed := p.RuleFor(name); !listed {
			if p.Mode == "locked" || s.pins[name] != "" {
				return s, errDenied
			}
			return s, nil
		}
	} else {
		for tool := range s.pins {
			if _, listed := p.RuleFor(tool); !listed {
				return s, errDenied
			}
		}
	}
	if len(p.Tools) == 0 {
		return s, nil
	}
	if len(m.key) == 0 {
		return s, errors.New("managed tools require a signed tool catalogue in machine settings")
	}
	c, err := m.loadCatalog(ctx)
	if err != nil {
		return s, err
	}
	for _, a := range c.Artifacts {
		if a.OS != runtime.GOOS || a.Arch != runtime.GOARCH || name != "" && a.Name != name || a.Name == "docker" && !p.DockerEnabled {
			continue
		}
		if p.Allows(a.Name, a.Version, a.SHA256) {
			s.available = append(s.available, a)
		}
	}
	return s, nil
}

func (s selection) version(r Rule) string {
	if pin := s.pins[r.Name]; pin != "" {
		return pin
	}
	return r.DefaultVersion
}

func (s selection) find(name, version string) (artifact, error) {
	for _, a := range s.available {
		if a.Name == name && a.Version == version {
			return a, nil
		}
	}
	return artifact{}, fmt.Errorf("%w: %s@%s for %s/%s", errDenied, name, version, runtime.GOOS, runtime.GOARCH)
}

func (m *Manager) existing(p Policy, name string) (Status, error) {
	path := m.guard.PackageManagerPaths[name]
	s := Status{Name: name, Version: "existing", Path: path, Selected: true}
	if path == "" || p.Mode == "locked" || name == "docker" && !p.DockerEnabled {
		return s, errDenied
	}
	if err := m.checkExecutable(path); err != nil {
		return s, err
	}
	if len(p.RevokedDigests) > 0 {
		sum, _, err := m.digest(path, false)
		if err != nil {
			return s, err
		}
		if slices.Contains(p.RevokedDigests, sum) {
			return s, errRevoked
		}
	}
	s.Installed = true
	return s, nil
}

// Resolve checks the selected executable before launch and can install it under automatic policy.
func (m *Manager) Resolve(ctx context.Context, name, dir string) (string, error) {
	path, _, _, err := m.ResolveWithRevision(ctx, name, dir)
	return path, err
}

// ResolveWithRevision returns the verified path, policy revision and child command lock.
func (m *Manager) ResolveWithRevision(ctx context.Context, name, dir string) (string, int64, bool, error) {
	path, selection, err := m.resolve(ctx, name, dir)
	return path, selection.revision, selection.policy.Mode == "locked", err
}

func (m *Manager) resolve(ctx context.Context, name, dir string) (string, selection, error) {
	if !toolName.MatchString(name) {
		return "", selection{}, errDenied
	}
	s, err := m.selectTools(ctx, dir, name)
	if err != nil {
		return "", selection{}, err
	}
	r, listed := s.policy.RuleFor(name)
	if !listed || s.policy.Mode == "existing" {
		status, err := m.existing(s.policy, name)
		if err != nil {
			return "", selection{}, err
		}
		return status.Path, s, nil
	}
	a, err := s.find(name, s.version(r))
	if err != nil {
		return "", selection{}, err
	}
	status, err := m.installed(a)
	if err != nil {
		return "", selection{}, err
	}
	if !status.Installed {
		if !s.policy.AutomaticInstall {
			return "", selection{}, errMissing
		}
		status, err = m.install(ctx, a)
		if err != nil {
			return "", selection{}, err
		}
		current, err := m.selectTools(ctx, dir, name)
		if err != nil {
			return "", selection{}, err
		}
		r, ok := current.policy.RuleFor(name)
		if !ok {
			return "", selection{}, errDenied
		}
		selected, err := current.find(name, current.version(r))
		if err != nil || selected != a || s.policy.Mode != current.policy.Mode {
			return "", selection{}, errDenied
		}
		s = current
	}
	return status.Path, s, nil
}

// Install installs a single approved version without changing the project selection.
func (m *Manager) Install(ctx context.Context, name, version string) (Status, error) {
	if !toolName.MatchString(name) || !versionName.MatchString(version) {
		return Status{}, errDenied
	}
	s, err := m.selectTools(ctx, "", name)
	if err != nil {
		return Status{}, err
	}
	major := strings.TrimSuffix(version, ".x")
	if ruleMajorPattern.MatchString(major + ".x") {
		latest := ""
		for _, candidate := range s.available {
			if candidate.Name == name && strings.HasPrefix(candidate.Version, major+".") && semver.Compare("v"+candidate.Version, "v"+latest) > 0 {
				latest = candidate.Version
			}
		}
		if latest == "" {
			return Status{}, errDenied
		}
		version = latest
	}
	a, err := s.find(name, version)
	if err != nil {
		return Status{}, err
	}
	return m.install(ctx, a)
}

// List returns the allowed versions on this platform and the selected versions.
func (m *Manager) List(ctx context.Context, dir string) ([]Status, error) {
	_, rows, err := m.Inspect(ctx, dir)
	return rows, err
}

// Inspect returns the policy and tool selections for the same revision.
func (m *Manager) Inspect(ctx context.Context, dir string) (Response, []Status, error) {
	s, err := m.selectTools(ctx, dir, "")
	if err != nil {
		return Response{}, nil, err
	}
	rows, err := m.statuses(s)
	return Response{Revision: s.revision, ManagedTools: s.policy}, rows, err
}

func (m *Manager) statuses(s selection) ([]Status, error) {
	var result []Status
	if s.policy.Mode != "existing" {
		for _, r := range s.policy.Tools {
			if r.Name == "docker" && !s.policy.DockerEnabled {
				continue
			}
			if _, err := s.find(r.Name, s.version(r)); err != nil {
				return nil, err
			}
		}
		for _, a := range s.available {
			status, err := m.installed(a)
			if err != nil {
				return nil, err
			}
			r, _ := s.policy.RuleFor(a.Name)
			status.Selected = s.version(r) == a.Version
			result = append(result, status)
		}
	}
	if s.policy.Mode != "locked" {
		for name := range m.guard.PackageManagerPaths {
			if name == "docker" && !s.policy.DockerEnabled {
				continue
			}
			if _, listed := s.policy.RuleFor(name); listed && s.policy.Mode != "existing" {
				continue
			}
			status, err := m.existing(s.policy, name)
			if err != nil {
				return nil, err
			}
			result = append(result, status)
		}
	}
	sort.Slice(result, func(i, j int) bool {
		if result[i].Name == result[j].Name {
			return result[i].Version < result[j].Version
		}
		return result[i].Name < result[j].Name
	})
	return result, nil
}

// Sync installs each missing selection. Existing tools are never overwritten.
func (m *Manager) Sync(ctx context.Context, dir string) ([]Status, error) {
	rows, err := m.List(ctx, dir)
	if err != nil {
		return nil, err
	}
	for _, row := range rows {
		if !row.Selected || row.Installed {
			continue
		}
		if _, err := m.Install(ctx, row.Name, row.Version); err != nil {
			return nil, err
		}
	}
	return m.List(ctx, dir)
}
