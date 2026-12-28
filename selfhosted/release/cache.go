package release

import (
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"time"

	"github.com/nullify-platform/cli/selfhosted/trust"
)

const (
	// signedIndexFile holds the index and its signature, so that one rename replaces both.
	signedIndexFile = "signed-index.json"
	// IndexFile is the file name of the signed release index in an offline bundle.
	IndexFile = "index.json"
	// IndexSignatureFile is the file name of the signature of index.json.
	IndexSignatureFile = "index.json.sig"
	// ManifestFile is the file name of release.json.
	ManifestFile = "release.json"
	// ManifestSignatureFile is the file name of the release.json signature.
	ManifestSignatureFile = "release.json.sig"

	importLockFile = ".import.lock"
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

// LockImport creates the cache directory and takes its import lock, so that one import at a time writes to it.
// It returns ErrDownloadInUse when another process has the lock. unlock gives the lock back.
func (c *Cache) LockImport() (unlock func(), err error) {
	if err := os.MkdirAll(c.root, 0o700); err != nil {
		return nil, fmt.Errorf("create %s: %w", c.root, err)
	}
	file, err := openOwnFile(filepath.Join(c.root, importLockFile), os.O_RDWR|os.O_CREATE)
	if err != nil {
		return nil, err
	}
	if err := lockFile(file); err != nil {
		return nil, errors.Join(fmt.Errorf("lock %s: %w", c.root, err), file.Close())
	}
	return func() { _ = file.Close() }, nil
}

// Dir returns the directory of release version. It refuses a value that is not a release version.
func (c *Cache) Dir(version string) (string, error) {
	if !semverPattern.MatchString(version) {
		return "", fmt.Errorf("%w: version %q is not a release version", ErrInvalidManifest, version)
	}
	return filepath.Join(c.root, version), nil
}

// signedIndex is the content of signedIndexFile: the exact bytes of the index and of its signature.
type signedIndex struct {
	Index     []byte `json:"index"`
	Signature []byte `json:"signature"`
}

// readIndex returns the cached index and its signature without a check, or ErrNotCached.
func (c *Cache) readIndex() (signedIndex, error) {
	var cached signedIndex
	raw, err := os.ReadFile(filepath.Join(c.root, signedIndexFile))
	if errors.Is(err, fs.ErrNotExist) {
		return c.joinIndexFiles()
	}
	if err != nil {
		return cached, fmt.Errorf("read cached index: %w", err)
	}
	if err := json.Unmarshal(raw, &cached); err != nil {
		return cached, fmt.Errorf("%w: decode the cached index: %w", ErrInvalidManifest, err)
	}
	return cached, nil
}

// joinIndexFiles moves the index.json and index.json.sig of a cache that has two files into signedIndexFile.
// An air-gapped install has no other copy of its index until the next bundle import.
func (c *Cache) joinIndexFiles() (signedIndex, error) {
	var joined signedIndex
	var err error
	indexPath, signaturePath := filepath.Join(c.root, IndexFile), filepath.Join(c.root, IndexSignatureFile)
	if joined.Index, err = os.ReadFile(indexPath); errors.Is(err, fs.ErrNotExist) {
		return joined, ErrNotCached
	} else if err != nil {
		return joined, fmt.Errorf("read cached index: %w", err)
	}
	if joined.Signature, err = os.ReadFile(signaturePath); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return joined, fmt.Errorf("read cached index signature: %w", err)
	}
	if err := c.writeIndex(joined); err != nil {
		return joined, err
	}
	if err := os.Remove(indexPath); err != nil {
		return joined, fmt.Errorf("remove %s, which %s replaces: %w", indexPath, signedIndexFile, err)
	}
	if err := os.Remove(signaturePath); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return joined, fmt.Errorf("remove %s, which %s replaces: %w", signaturePath, signedIndexFile, err)
	}
	return joined, nil
}

func (c *Cache) writeIndex(index signedIndex) error {
	raw, err := json.Marshal(index)
	if err != nil {
		return fmt.Errorf("encode the cached index: %w", err)
	}
	return writeAtomic(c.root, signedIndexFile, raw)
}

// Index returns the cached index after it checks its signature again, or ErrNotCached.
func (c *Cache) Index(set trust.KeySet, at time.Time) (*Index, error) {
	cached, err := c.readIndex()
	if err != nil {
		return nil, err
	}
	return VerifyIndex(set, at, cached.Index, cached.Signature)
}

// StoreIndex verifies a release index, refuses one that is older than the cached index, and caches it. A
// cached index that no longer verifies, for example because this CLI no longer trusts its key, still sets the
// oldest index that the cache accepts: it can only refuse more. A cached index that does not decode sets none.
func (c *Cache) StoreIndex(set trust.KeySet, at time.Time, raw, sig []byte) (*Index, error) {
	fresh, err := VerifyIndex(set, at, raw, sig)
	if err != nil {
		return nil, err
	}

	cached, err := c.Index(set, at)
	switch {
	case errors.Is(err, ErrNotCached):
		cached = nil
	case err != nil:
		cached = c.unverifiedIndex()
	}
	if err := CheckNotOlder(cached, fresh); err != nil {
		return nil, err
	}

	if err := c.writeIndex(signedIndex{Index: raw, Signature: sig}); err != nil {
		return nil, err
	}
	return fresh, nil
}

// unverifiedIndex decodes the cached index without a check of its signature, or returns nil.
func (c *Cache) unverifiedIndex() *Index {
	cached, err := c.readIndex()
	if err != nil {
		return nil
	}
	index, err := ParseIndex(cached.Index)
	if err != nil {
		return nil
	}
	return index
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

// Manifest reads the cached release.json of version and checks it again: against the SHA-256 that the cached
// index pins for version, and its signature at the publication time that the index or release.json signs.
// When the cached index has no entry for version, the signature is checked at at, the current time.
func (c *Cache) Manifest(set trust.KeySet, at time.Time, version string) (*Manifest, error) {
	raw, err := c.ReadFile(version, ManifestFile)
	if err != nil {
		return nil, err
	}
	sig, err := c.ReadFile(version, ManifestSignatureFile)
	if err != nil {
		return nil, err
	}

	signedAt := at
	index, err := c.Index(set, at)
	switch {
	case errors.Is(err, ErrNotCached):
	case err != nil:
		return nil, fmt.Errorf("check the cached release.json of %s against the cached index: %w", version, err)
	default:
		if entry, ok := index.Entry(version); ok {
			if got := sha256Hex(raw); got != entry.ReleaseJSONSHA256 {
				return nil, fmt.Errorf("%w: the cached release.json of %s has sha256 %s, the index pins %s; run nullify selfhosted release download %s again",
					ErrDigestMismatch, version, got, entry.ReleaseJSONSHA256, version)
			}
			signedAt = entry.publishedAt(at)
		}
	}
	m, err := VerifyManifest(set, signedAt, raw, sig)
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
