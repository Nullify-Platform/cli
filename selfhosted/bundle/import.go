// Package bundle imports offline release bundles into the local release cache and mirrors release images,
// with their signatures, to a private registry.
package bundle

import (
	"archive/tar"
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"hash"
	"io"
	"os"
	"path"
	"path/filepath"
	"strings"
	"time"

	"github.com/nullify-platform/cli/selfhosted/release"
	"github.com/nullify-platform/cli/selfhosted/trust"
)

const (
	maxEntries = 200_000
	// stagingPrefix starts the name of the directory that an import extracts into.
	stagingPrefix = ".import-"
	// oldCopySuffix goes between the version directory and the staging name, for the copy that an import replaces.
	oldCopySuffix = ".old-"
)

// Options changes how Import finds the bundle signature files.
type Options struct {
	// SHA256File is the sha256sum file of the bundle. Empty means <bundle>.sha256.
	SHA256File string
	// SignatureFile is the cosign signature of the bundle. Empty means <bundle>.sig.
	SignatureFile string
	// Now returns the time to check key validity. Nil means time.Now.
	Now func() time.Time
}

// Imported is an offline bundle in the release cache.
type Imported struct {
	Version string
	// Architecture is the architecture of the images of the bundle.
	Architecture string
	Dir          string
	Manifest     *release.Manifest
	// Index is the release index of the bundle when it is newer than the cached index.
	Index *release.Index
	// IndexNotStored says why the cache kept its index, when the bundle index is older.
	IndexNotStored error
}

// Import checks the SHA-256 and the signature of the offline bundle at bundlePath, extracts it into the
// release cache and checks release.json and the chart archive in it. The cache gets the bundle index when it
// is newer than the cached index. One import runs at a time: it first removes what a stopped import left.
func Import(ctx context.Context, bundlePath string, keys trust.KeySet, cache *release.Cache, opts Options) (*Imported, error) {
	now := time.Now
	if opts.Now != nil {
		now = opts.Now
	}
	unlock, err := cache.LockImport()
	if err != nil {
		return nil, err
	}
	defer unlock()
	if err := removeLeftovers(cache); err != nil {
		return nil, err
	}
	bundleFile, err := os.Stat(bundlePath)
	if err != nil {
		return nil, fmt.Errorf("read the bundle: %w", err)
	}
	if err := release.CheckFreeSpace(cache.Root(), bundleFile.Size()); err != nil {
		return nil, err
	}

	sum, bundleKey, err := checkBundle(ctx, bundlePath, keys, opts)
	if err != nil {
		return nil, err
	}
	staging, err := os.MkdirTemp(cache.Root(), stagingPrefix)
	if err != nil {
		return nil, fmt.Errorf("create a staging directory: %w", err)
	}
	defer os.RemoveAll(staging)

	top, err := extract(ctx, bundlePath, staging, sum)
	if err != nil {
		return nil, err
	}
	version, topArchitecture, err := parseTop(top)
	if err != nil {
		return nil, err
	}
	architecture, err := Architecture(staging)
	if err != nil {
		return nil, err
	}
	if architecture != topArchitecture {
		return nil, fmt.Errorf("%w: the top directory %s holds a bundle for architecture %q", ErrBadBundle, top, architecture)
	}

	imported, signedAt, err := checkContent(staging, version, keys, now())
	if err != nil {
		return nil, err
	}
	if err := bundleKey.CheckTime(signedAt); err != nil {
		return nil, fmt.Errorf("verify the bundle: %w", err)
	}
	imported.Architecture = architecture
	if architecture != "" {
		if _, err := platformDigests(staging, imported.Manifest, architecture); err != nil {
			return nil, err
		}
	}
	index, err := storeIndex(staging, keys, now(), cache)
	switch {
	case errors.Is(err, release.ErrIndexReplayed):
		imported.IndexNotStored = err
	case err != nil:
		return nil, err
	default:
		imported.Index = index
	}
	if err := checkNotWithdrawn(index, cache, keys, now(), version); err != nil {
		return nil, err
	}

	imported.Dir, err = replaceDir(cache, version, staging)
	if err != nil {
		return nil, err
	}
	return imported, nil
}

// checkBundle checks the bundle against its sha256sum file and its signature and returns its SHA-256 and the
// key that signed it. The signed time of the bundle is the publication time of its release, which only the
// content gives, so the caller checks that the key was valid then.
func checkBundle(ctx context.Context, bundlePath string, keys trust.KeySet, opts Options) ([sha256.Size]byte, trust.Key, error) {
	var sum [sha256.Size]byte
	sumPath, sigPath := opts.SHA256File, opts.SignatureFile
	if sumPath == "" {
		sumPath = bundlePath + ".sha256"
	}
	if sigPath == "" {
		sigPath = bundlePath + ".sig"
	}

	sumFile, err := os.ReadFile(sumPath)
	if err != nil {
		return sum, trust.Key{}, fmt.Errorf("read the bundle sha256 file: %w", err)
	}
	want, err := release.ParseSHA256File(sumFile)
	if err != nil {
		return sum, trust.Key{}, err
	}
	sig, err := os.ReadFile(sigPath)
	if err != nil {
		return sum, trust.Key{}, fmt.Errorf("read the bundle signature: %w", err)
	}

	file, err := os.Open(bundlePath)
	if err != nil {
		return sum, trust.Key{}, fmt.Errorf("open the bundle: %w", err)
	}
	defer file.Close()
	hasher := sha256.New()
	if _, err := io.Copy(hasher, contextReader{ctx, file}); err != nil {
		return sum, trust.Key{}, fmt.Errorf("read the bundle: %w", err)
	}
	copy(sum[:], hasher.Sum(nil))

	if sum != want {
		return sum, trust.Key{}, fmt.Errorf("%w: the bundle sha256 is %x, the sha256 file says %x", release.ErrDigestMismatch, sum, want)
	}
	key, err := keys.For(trust.PurposeRelease).Verify(sum, sig)
	if err != nil {
		return sum, trust.Key{}, fmt.Errorf("verify the bundle: %w", err)
	}
	return sum, key, nil
}

// contextReader stops a read of a bundle of many gigabytes when ctx ends.
type contextReader struct {
	ctx context.Context
	io.Reader
}

func (r contextReader) Read(p []byte) (int, error) {
	if err := r.ctx.Err(); err != nil {
		return 0, err
	}
	return r.Reader.Read(p)
}

// extract writes the bundle entries into dir and returns the name of the top directory of the bundle. It hashes
// the bundle again while it reads and returns ErrChanged when the
// content is not the content that checkBundle verified.
func extract(ctx context.Context, bundlePath, dir string, want [sha256.Size]byte) (string, error) {
	file, err := os.Open(bundlePath)
	if err != nil {
		return "", fmt.Errorf("open the bundle: %w", err)
	}
	defer file.Close()
	root, err := os.OpenRoot(dir)
	if err != nil {
		return "", fmt.Errorf("open %s: %w", dir, err)
	}
	defer root.Close()

	hasher := sha256.New()
	reader := tar.NewReader(io.TeeReader(contextReader{ctx, file}, hasher))
	top := ""
	for entries := 0; ; entries++ {
		if err := ctx.Err(); err != nil {
			return "", err
		}
		if entries > maxEntries {
			return "", fmt.Errorf("%w: more than %d entries", ErrBadBundle, maxEntries)
		}
		header, err := reader.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if ctx.Err() != nil {
			return "", ctx.Err()
		}
		if err != nil {
			return "", fmt.Errorf("%w: %w", ErrBadBundle, err)
		}
		if header.Typeflag == tar.TypeXGlobalHeader {
			continue
		}

		rel, entryTop, err := entryPath(header.Name)
		if err != nil {
			return "", err
		}
		if top == "" {
			top = entryTop
		}
		if entryTop != top {
			return "", fmt.Errorf("%w: %q is outside the top directory %s", ErrUnsafeEntry, header.Name, top)
		}
		if err := writeEntry(root, rel, header, reader); err != nil {
			return "", err
		}
	}

	if err := drain(file, hasher); err != nil {
		return "", err
	}
	var sum [sha256.Size]byte
	copy(sum[:], hasher.Sum(nil))
	if sum != want {
		return "", ErrChanged
	}

	return top, nil
}

// entryPath splits a tar entry name into its top directory and the local path below it. It refuses an
// absolute name, a name with "..", and a name with a backslash.
func entryPath(name string) (string, string, error) {
	if name == "" || strings.Contains(name, `\`) || path.IsAbs(name) || filepath.IsAbs(name) {
		return "", "", fmt.Errorf("%w: %q", ErrUnsafeEntry, name)
	}
	for _, part := range strings.Split(strings.TrimSuffix(name, "/"), "/") {
		if part == ".." {
			return "", "", fmt.Errorf("%w: %q", ErrUnsafeEntry, name)
		}
	}

	clean := path.Clean(name)
	top, rest, _ := strings.Cut(clean, "/")
	if top == "." || top == "" {
		return "", "", fmt.Errorf("%w: %q", ErrUnsafeEntry, name)
	}
	if rest == "" {
		return ".", top, nil
	}
	local := filepath.FromSlash(rest)
	if !filepath.IsLocal(local) {
		return "", "", fmt.Errorf("%w: %q", ErrUnsafeEntry, name)
	}
	return local, top, nil
}

func writeEntry(root *os.Root, rel string, header *tar.Header, content io.Reader) error {
	switch header.Typeflag {
	case tar.TypeDir:
		if err := root.MkdirAll(rel, 0o700); err != nil {
			return fmt.Errorf("create %s: %w", rel, err)
		}
		return nil
	case tar.TypeReg:
		if rel == "." {
			return fmt.Errorf("%w: %q", ErrUnsafeEntry, header.Name)
		}
		if dir := filepath.Dir(rel); dir != "." {
			if err := root.MkdirAll(dir, 0o700); err != nil {
				return fmt.Errorf("create %s: %w", dir, err)
			}
		}
		out, err := root.OpenFile(rel, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
		if err != nil {
			return fmt.Errorf("%w: %q: %w", ErrUnsafeEntry, header.Name, err)
		}
		_, err = io.Copy(out, content)
		if closeErr := out.Close(); err == nil {
			err = closeErr
		}
		if err != nil {
			return fmt.Errorf("write %s: %w", rel, err)
		}
		return nil
	default:
		return fmt.Errorf("%w: %q is not a file or directory (type %q)", ErrUnsafeEntry, header.Name, header.Typeflag)
	}
}

// drain hashes the rest of the file after the tar end marker.
func drain(file io.Reader, hasher hash.Hash) error {
	if _, err := io.Copy(hasher, file); err != nil {
		return fmt.Errorf("read the bundle: %w", err)
	}
	return nil
}

// checkContent checks release.json of the extracted bundle and the files that it pins. It returns the signed
// publication time of the release: publishedAt of the entry of the bundle index that pins release.json, else
// now.
func checkContent(dir, version string, keys trust.KeySet, now time.Time) (*Imported, time.Time, error) {
	raw, err := os.ReadFile(filepath.Join(dir, release.ManifestFile))
	if err != nil {
		return nil, time.Time{}, fmt.Errorf("%w: no release.json: %w", ErrBadBundle, err)
	}
	sig, err := os.ReadFile(filepath.Join(dir, release.ManifestSignatureFile))
	if err != nil {
		return nil, time.Time{}, fmt.Errorf("%w: no release.json.sig: %w", ErrBadBundle, err)
	}
	signedAt := indexPublishedAt(dir, version, raw, keys, now)
	m, err := release.VerifyManifest(keys, signedAt, raw, sig)
	if err != nil {
		return nil, time.Time{}, err
	}
	if m.Version != version {
		return nil, time.Time{}, fmt.Errorf("%w: the bundle of %s holds release.json of %s", ErrBadBundle, version, m.Version)
	}

	archive, err := os.ReadFile(filepath.Join(dir, release.ChartArchiveName(version)))
	if err != nil {
		return nil, time.Time{}, fmt.Errorf("%w: no chart archive: %w", ErrBadBundle, err)
	}
	if err := release.CheckChartArchive(m, archive); err != nil {
		return nil, time.Time{}, err
	}

	for _, file := range m.PinnedFiles() {
		if err := checkOptionalFile(dir, file); err != nil {
			return nil, time.Time{}, err
		}
	}
	return &Imported{Version: version, Manifest: m}, signedAt, nil
}

// indexPublishedAt returns the publication time that the verified bundle index gives the release.json raw of
// version, or now when the bundle has no index or the index does not pin raw.
func indexPublishedAt(dir, version string, raw []byte, keys trust.KeySet, now time.Time) time.Time {
	indexRaw, err := os.ReadFile(filepath.Join(dir, release.IndexFile))
	if err != nil {
		return now
	}
	sig, err := os.ReadFile(filepath.Join(dir, release.IndexSignatureFile))
	if err != nil {
		return now
	}
	index, err := release.VerifyIndex(keys, now, indexRaw, sig)
	if err != nil {
		return now
	}
	entry, ok := index.Entry(version)
	if !ok || entry.PublishedAt.IsZero() || entry.ReleaseJSONSHA256 != fmt.Sprintf("%x", sha256.Sum256(raw)) {
		return now
	}
	return entry.PublishedAt
}

// checkOptionalFile checks a pinned file when the bundle has it.
func checkOptionalFile(dir string, file release.File) error {
	data, err := os.ReadFile(filepath.Join(dir, file.File))
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	return file.Check(data)
}

// storeIndex gives the bundle index to the cache. It returns release.ErrIndexReplayed when the cached index
// is newer: an older bundle can be imported after a newer one, so the caller reports it and continues.
func storeIndex(dir string, keys trust.KeySet, at time.Time, cache *release.Cache) (*release.Index, error) {
	raw, err := os.ReadFile(filepath.Join(dir, release.IndexFile))
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	sig, err := os.ReadFile(filepath.Join(dir, release.IndexSignatureFile))
	if err != nil {
		return nil, fmt.Errorf("%w: index.json without index.json.sig: %w", ErrBadBundle, err)
	}
	return cache.StoreIndex(keys, at, raw, sig)
}

// checkNotWithdrawn refuses a release that the index of the bundle, or the newer cached index, withdraws. A
// cached index that does not verify says nothing here: cache.Manifest refuses every release with it.
func checkNotWithdrawn(index *release.Index, cache *release.Cache, keys trust.KeySet, at time.Time, version string) error {
	if index == nil {
		cached, err := cache.Index(keys, at)
		if err != nil {
			return nil //nolint:nilerr // see above
		}
		index = cached
	}
	return index.CheckNotWithdrawn(version)
}

// replaceDir moves the staging directory to the cache directory of version and removes the old copy.
func replaceDir(cache *release.Cache, version, staging string) (string, error) {
	dst, err := cache.Dir(version)
	if err != nil {
		return "", err
	}

	old := ""
	if _, err := os.Stat(dst); err == nil {
		old = dst + oldCopySuffix + filepath.Base(staging)
		if err := os.Rename(dst, old); err != nil {
			return "", fmt.Errorf("move the cached %s aside: %w", version, err)
		}
	}
	if err := os.Rename(staging, dst); err != nil {
		if old != "" {
			_ = os.Rename(old, dst)
		}
		return "", fmt.Errorf("move the bundle into the cache: %w", err)
	}
	if old != "" {
		if err := os.RemoveAll(old); err != nil {
			return "", fmt.Errorf("remove the old copy of %s at %s: %w", version, old, err)
		}
	}
	return dst, nil
}

// removeLeftovers removes the directories that a stopped import left in the cache. An old copy of a version whose
// directory is missing is the only copy, so it goes back to its place. The caller has the import lock.
func removeLeftovers(cache *release.Cache) error {
	entries, err := os.ReadDir(cache.Root())
	if err != nil {
		return fmt.Errorf("read %s: %w", cache.Root(), err)
	}
	for _, entry := range entries {
		leftover := filepath.Join(cache.Root(), entry.Name())
		version, isOldCopy := oldCopyVersion(entry.Name())
		if !entry.IsDir() || !isOldCopy && !strings.HasPrefix(entry.Name(), stagingPrefix) {
			continue
		}
		if isOldCopy {
			dir := filepath.Join(cache.Root(), version)
			if _, err := os.Stat(dir); errors.Is(err, os.ErrNotExist) {
				if err := os.Rename(leftover, dir); err != nil {
					return fmt.Errorf("put the cached %s back: %w", version, err)
				}
				continue
			}
		}
		if err := os.RemoveAll(leftover); err != nil {
			return fmt.Errorf("remove %s of a stopped import: %w", leftover, err)
		}
	}
	return nil
}

// oldCopyVersion returns the version of the directory name of a copy that an import moved aside.
func oldCopyVersion(name string) (string, bool) {
	version, _, found := strings.Cut(name, oldCopySuffix+stagingPrefix)
	return version, found && release.ValidVersion(version)
}
