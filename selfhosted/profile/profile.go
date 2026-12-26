// Package profile keeps the install profiles of `nullify selfhosted`: the
// cluster, API host, licence file and distribution service of each install,
// in ~/.nullify/selfhosted/installs.yaml.
package profile

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"slices"

	"gopkg.in/yaml.v3"

	"github.com/nullify-platform/cli/selfhosted/region"
)

// EnvInstall names the install profile to use when no --install flag is given.
const EnvInstall = "NULLIFY_SELFHOSTED_INSTALL"

// Connectivity values of an install.
const (
	Connected = "connected"
	Airgapped = "airgapped"
)

// Install is the profile of one self-hosted install. Empty fields use the
// defaults of the commands.
type Install struct {
	Name        string `yaml:"name" json:"name"`
	Host        string `yaml:"host,omitempty" json:"host,omitempty"`
	KubeContext string `yaml:"kubeContext,omitempty" json:"kubeContext,omitempty"`
	Kubeconfig  string `yaml:"kubeconfig,omitempty" json:"kubeconfig,omitempty"`
	Namespace   string `yaml:"namespace,omitempty" json:"namespace,omitempty"`
	Release     string `yaml:"release,omitempty" json:"release,omitempty"`
	// License is the path of the licence bundle file of the install.
	License string `yaml:"license,omitempty" json:"license,omitempty"`
	// Region is the licence region: au, eu or us.
	Region string `yaml:"region,omitempty" json:"region,omitempty"`
	// DistURL replaces the distribution service address of the region.
	DistURL string `yaml:"distURL,omitempty" json:"distURL,omitempty"`
	// Connectivity is connected or airgapped. An air-gapped profile makes
	// no network call to Nullify and turns off the self-update of the CLI.
	Connectivity string `yaml:"connectivity,omitempty" json:"connectivity,omitempty"`
	// ClusterID is the UID of the kube-system namespace of the cluster of
	// the install. The commands refuse a context of another cluster.
	ClusterID string `yaml:"clusterId,omitempty" json:"clusterId,omitempty"`
}

// Airgapped reports whether the install has no connection to Nullify.
func (i Install) Airgapped() bool {
	return i.Connectivity == Airgapped
}

// File is the content of installs.yaml.
type File struct {
	Current  string    `yaml:"current,omitempty" json:"current,omitempty"`
	Installs []Install `yaml:"installs" json:"installs"`
}

// Errors of the profile store.
var (
	ErrNotFound      = errors.New("no install profile with that name")
	ErrExists        = errors.New("an install profile with that name exists")
	ErrInvalidName   = errors.New("an install profile name has letters, digits, '.', '_' and '-' only, at most 63 characters")
	ErrInvalidConfig = errors.New("the install profile is not valid")
)

var namePattern = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,62}$`)

// ValidName reports whether name can name a profile.
func ValidName(name string) bool {
	return namePattern.MatchString(name)
}

// Validate checks the fields of the profile.
func (i Install) Validate() error {
	if !ValidName(i.Name) {
		return fmt.Errorf("%w: %q", ErrInvalidName, i.Name)
	}
	switch i.Connectivity {
	case "", Connected, Airgapped:
	default:
		return fmt.Errorf("%w: connectivity %q: use connected or airgapped", ErrInvalidConfig, i.Connectivity)
	}
	if i.Region != "" {
		if _, err := region.Parse(i.Region); err != nil {
			return fmt.Errorf("%w: %w", ErrInvalidConfig, err)
		}
	}
	return nil
}

// defaultName is the namespace and the release of a profile that names none.
const defaultName = "nullify"

// SameInstall reports whether i and p are profiles of one release: the same
// cluster, namespace and release. A profile i without a cluster id is on the
// cluster of its kube context.
func (i Install) SameInstall(p Install) bool {
	if firstNonEmpty(i.Namespace, defaultName) != firstNonEmpty(p.Namespace, defaultName) ||
		firstNonEmpty(i.Release, defaultName) != firstNonEmpty(p.Release, defaultName) {
		return false
	}
	if i.ClusterID == "" {
		return i.KubeContext == p.KubeContext
	}
	return i.ClusterID == p.ClusterID
}

// Get returns the profile name.
func (f *File) Get(name string) (Install, bool) {
	i := slices.IndexFunc(f.Installs, func(p Install) bool { return p.Name == name })
	if i < 0 {
		return Install{}, false
	}
	return f.Installs[i], true
}

// maxNameLength is the longest name that ValidName accepts.
const maxNameLength = 63

// NameFor returns the name for the profile p of an install: the name of its
// stored profile, else a free name made from base.
func (f *File) NameFor(base string, p Install) string {
	if i := slices.IndexFunc(f.Installs, func(q Install) bool { return q.SameInstall(p) }); i >= 0 {
		return f.Installs[i].Name
	}

	short := base[:min(len(base), maxNameLength)]
	if _, taken := f.Get(short); !taken {
		return short
	}
	sum := sha256.Sum256([]byte(p.ClusterID + "/" + p.Namespace + "/" + p.Release))
	suffix := "-" + hex.EncodeToString(sum[:4])
	return base[:min(len(base), maxNameLength-len(suffix))] + suffix
}

// Put adds the profile, or replaces the profile of the same name when replace
// is true. The first profile becomes the current profile.
func (f *File) Put(p Install, replace bool) error {
	if err := p.Validate(); err != nil {
		return err
	}
	i := slices.IndexFunc(f.Installs, func(q Install) bool { return q.Name == p.Name })
	switch {
	case i >= 0 && !replace:
		return fmt.Errorf("%w: %s", ErrExists, p.Name)
	case i >= 0:
		f.Installs[i] = p
	default:
		f.Installs = append(f.Installs, p)
	}
	if f.Current == "" {
		f.Current = p.Name
	}
	return nil
}

// Remove deletes the profile name. The current profile becomes empty when it
// is name.
func (f *File) Remove(name string) error {
	i := slices.IndexFunc(f.Installs, func(p Install) bool { return p.Name == name })
	if i < 0 {
		return fmt.Errorf("%w: %s", ErrNotFound, name)
	}
	f.Installs = slices.Delete(f.Installs, i, i+1)
	if f.Current == name {
		f.Current = ""
	}
	return nil
}

// Use makes name the current profile.
func (f *File) Use(name string) error {
	if _, ok := f.Get(name); !ok {
		return fmt.Errorf("%w: %s", ErrNotFound, name)
	}
	f.Current = name
	return nil
}

// Select returns the profile name, else the current profile. ok is false
// when name is empty and no profile is current.
func (f *File) Select(name string) (Install, bool, error) {
	if name == "" {
		name = f.Current
	}
	if name == "" {
		return Install{}, false, nil
	}
	p, ok := f.Get(name)
	if !ok {
		return Install{}, false, fmt.Errorf("%w: %s (nullify selfhosted install list shows the profiles)", ErrNotFound, name)
	}
	return p, true, nil
}

// Store reads and writes installs.yaml.
type Store struct {
	path string
}

// DefaultPath returns ~/.nullify/selfhosted/installs.yaml.
func DefaultPath() (string, error) {
	home, err := os.UserHomeDir()
	if err != nil {
		return "", fmt.Errorf("find the home directory: %w", err)
	}
	return filepath.Join(home, ".nullify", "selfhosted", "installs.yaml"), nil
}

// Open returns the store at path.
func Open(path string) *Store {
	return &Store{path: path}
}

// Default returns the store at DefaultPath.
func Default() (*Store, error) {
	path, err := DefaultPath()
	if err != nil {
		return nil, err
	}
	return Open(path), nil
}

// Path returns the file of the store.
func (s *Store) Path() string {
	return s.path
}

// Load reads the profiles. A missing file has no profiles.
func (s *Store) Load() (*File, error) {
	raw, err := os.ReadFile(s.path)
	if errors.Is(err, os.ErrNotExist) {
		return &File{}, nil
	}
	if err != nil {
		return nil, fmt.Errorf("read %s: %w", s.path, err)
	}
	var f File
	if err := yaml.Unmarshal(raw, &f); err != nil {
		return nil, fmt.Errorf("%w: %s: %w", ErrInvalidConfig, s.path, err)
	}
	for _, p := range f.Installs {
		if err := p.Validate(); err != nil {
			return nil, fmt.Errorf("%s: %w", s.path, err)
		}
	}
	return &f, nil
}

// Save writes the profiles with mode 0600, through a temporary file.
func (s *Store) Save(f *File) error {
	raw, err := yaml.Marshal(f)
	if err != nil {
		return fmt.Errorf("encode the install profiles: %w", err)
	}
	dir := filepath.Dir(s.path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return fmt.Errorf("create %s: %w", dir, err)
	}
	tmp, err := os.CreateTemp(dir, ".installs-*.yaml")
	if err != nil {
		return fmt.Errorf("write %s: %w", s.path, err)
	}
	defer os.Remove(tmp.Name())
	if _, err := tmp.Write(raw); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("write %s: %w", s.path, err)
	}
	if err := tmp.Close(); err != nil {
		return fmt.Errorf("write %s: %w", s.path, err)
	}
	if err := os.Chmod(tmp.Name(), 0o600); err != nil {
		return fmt.Errorf("write %s: %w", s.path, err)
	}
	if err := os.Rename(tmp.Name(), s.path); err != nil {
		return fmt.Errorf("write %s: %w", s.path, err)
	}
	return nil
}

// SelectedAirgapped reports whether the selected profile is air-gapped: the
// profile install (the --install flag), else $NULLIFY_SELFHOSTED_INSTALL, else
// the current profile. A missing store and no selected profile are not
// air-gapped. It fails closed: a store that cannot be read and a named profile
// that the store does not have count as air-gapped, so the CLI does not call
// out from an install it cannot identify.
func SelectedAirgapped(install string) bool {
	store, err := Default()
	if err != nil {
		return true
	}
	f, err := store.Load()
	if err != nil {
		return true
	}
	p, ok, err := f.Select(firstNonEmpty(install, os.Getenv(EnvInstall)))
	if err != nil {
		return true
	}
	return ok && p.Airgapped()
}

// SelectedKubeContext returns the kube context of the selected profile: the
// profile install, else $NULLIFY_SELFHOSTED_INSTALL, else the current
// profile. It returns "" when no profile is selected or the profile has no
// kube context, and an error when the store cannot be read or does not have
// the named profile.
func SelectedKubeContext(install string) (string, error) {
	store, err := Default()
	if err != nil {
		return "", err
	}
	f, err := store.Load()
	if err != nil {
		return "", err
	}
	p, _, err := f.Select(firstNonEmpty(install, os.Getenv(EnvInstall)))
	if err != nil {
		return "", err
	}
	return p.KubeContext, nil
}

func firstNonEmpty(values ...string) string {
	for _, v := range values {
		if v != "" {
			return v
		}
	}
	return ""
}
