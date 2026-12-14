package release

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"time"
)

const (
	indexFile          = "index.json"
	indexSignatureFile = "index.json.sig"
	// ManifestFile is the file name of release.json.
	ManifestFile = "release.json"
	// ManifestSignatureFile is the file name of the release.json signature.
	ManifestSignatureFile = "release.json.sig"
)

// Cache is the local release cache: the newest verified index at the root and one directory per release version.
type Cache struct {
	root string
}

// NewCache returns the cache at root.
func NewCache(root string) *Cache {
	return &Cache{root: root}
}

// DefaultCacheDir returns ~/.nullify/selfhosted/releases.
func DefaultCacheDir() (string, error) {
	home, err := os.UserHomeDir()
	if err != nil {
		return "", fmt.Errorf("find the home directory: %w", err)
	}
	return filepath.Join(home, ".nullify", "selfhosted", "releases"), nil
}

// Root returns the cache directory.
func (c *Cache) Root() string {
	return c.root
}

// Dir returns the directory of release version. It refuses a value that is not a release version.
func (c *Cache) Dir(version string) (string, error) {
	if !semverPattern.MatchString(version) {
		return "", fmt.Errorf("%w: version %q is not a release version", ErrInvalidManifest, version)
	}
	return filepath.Join(c.root, version), nil
}

// Index returns the cached index after it checks its signature again, or ErrNotCached.
func (c *Cache) Index(set KeySet, at time.Time) (*Index, error) {
	raw, err := os.ReadFile(filepath.Join(c.root, indexFile))
	if errors.Is(err, fs.ErrNotExist) {
		return nil, ErrNotCached
	}
	if err != nil {
		return nil, fmt.Errorf("read cached index: %w", err)
	}
	sig, err := os.ReadFile(filepath.Join(c.root, indexSignatureFile))
	if err != nil {
		return nil, fmt.Errorf("read cached index signature: %w", err)
	}
	return VerifyIndex(set, at, raw, sig)
}

// StoreIndex verifies a release index, refuses one that is older than the cached index, and caches it.
func (c *Cache) StoreIndex(set KeySet, at time.Time, raw, sig []byte) (*Index, error) {
	fresh, err := VerifyIndex(set, at, raw, sig)
	if err != nil {
		return nil, err
	}

	cached, err := c.Index(set, at)
	switch {
	case errors.Is(err, ErrNotCached):
		cached = nil
	case err != nil:
		return nil, fmt.Errorf("the cached index at %s does not verify; remove it to continue: %w", c.root, err)
	}
	if err := CheckNotOlder(cached, fresh); err != nil {
		return nil, err
	}

	if err := writeAtomic(c.root, indexSignatureFile, sig); err != nil {
		return nil, err
	}
	if err := writeAtomic(c.root, indexFile, raw); err != nil {
		return nil, err
	}
	return fresh, nil
}

// WriteFile writes one file of release version into the cache.
func (c *Cache) WriteFile(version, name string, data []byte) (string, error) {
	if !isFileName(name) {
		return "", fmt.Errorf("%w: file name %q", ErrInvalidManifest, name)
	}
	dir, err := c.Dir(version)
	if err != nil {
		return "", err
	}
	if err := writeAtomic(dir, name, data); err != nil {
		return "", err
	}
	return filepath.Join(dir, name), nil
}

// ReadFile reads one file of release version from the cache, or returns ErrNotCached.
func (c *Cache) ReadFile(version, name string) ([]byte, error) {
	if !isFileName(name) {
		return nil, fmt.Errorf("%w: file name %q", ErrInvalidManifest, name)
	}
	dir, err := c.Dir(version)
	if err != nil {
		return nil, err
	}
	data, err := os.ReadFile(filepath.Join(dir, name))
	if errors.Is(err, fs.ErrNotExist) {
		return nil, fmt.Errorf("%w: %s %s", ErrNotCached, version, name)
	}
	return data, err
}

// Manifest reads the cached release.json of version and checks its signature again.
func (c *Cache) Manifest(set KeySet, at time.Time, version string) (*Manifest, error) {
	raw, err := c.ReadFile(version, ManifestFile)
	if err != nil {
		return nil, err
	}
	sig, err := c.ReadFile(version, ManifestSignatureFile)
	if err != nil {
		return nil, err
	}
	m, err := VerifyManifest(set, at, raw, sig)
	if err != nil {
		return nil, err
	}
	if m.Version != version {
		return nil, fmt.Errorf("%w: cached release.json of %s names version %s", ErrInvalidManifest, version, m.Version)
	}
	return m, nil
}

// writeAtomic writes data to dir/name through a temporary file and a rename, so a reader never sees a part.
func writeAtomic(dir, name string, data []byte) error {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return fmt.Errorf("create %s: %w", dir, err)
	}
	tmp, err := os.CreateTemp(dir, "."+name+".*")
	if err != nil {
		return fmt.Errorf("write %s: %w", name, err)
	}
	defer os.Remove(tmp.Name())

	if _, err := tmp.Write(data); err != nil {
		tmp.Close()
		return fmt.Errorf("write %s: %w", name, err)
	}
	if err := tmp.Close(); err != nil {
		return fmt.Errorf("write %s: %w", name, err)
	}
	if err := os.Rename(tmp.Name(), filepath.Join(dir, name)); err != nil {
		return fmt.Errorf("write %s: %w", name, err)
	}
	return nil
}
