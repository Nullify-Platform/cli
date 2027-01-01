package release

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/nullify-platform/cli/selfhosted/trust"
)

// Channel finds, downloads and verifies releases through the distribution service and caches them.
type Channel struct {
	Client *Client
	Cache  *Cache
	Keys   trust.KeySet
	// Now returns the time to check key validity. Nil means time.Now.
	Now func() time.Time
	// Registry turns a registry token into a registry. Nil means RegistryFromToken.
	Registry func(RegistryToken) Registry
}

// Releases is the result of an update check.
type Releases struct {
	// Index holds only the releases that the licence may use.
	Index *Index
	// Registry is the registry host that serves them.
	Registry string
}

// Downloaded is a release that is verified and cached.
type Downloaded struct {
	Manifest *Manifest
	// Dir is the cache directory of the release.
	Dir string
}

// Check gets the signed release index, refuses one older than the cached index, caches it and returns the
// releases that the licence may use.
func (c *Channel) Check(ctx context.Context) (Releases, error) {
	signed, err := c.Client.Releases(ctx)
	if err != nil {
		return Releases{}, err
	}
	index, err := c.Cache.StoreIndex(c.Keys, c.now(), signed.Index, signed.Signature)
	if err != nil {
		return Releases{}, err
	}
	return Releases{Index: index.Filter(signed.Entitled), Registry: signed.Registry}, nil
}

// Download gets release.json of version and, for schema 3, its release notes, catalog and migrations bundle.
// It checks release.json against the signed index and its own signature and every file against
// release.json, then caches them.
func (c *Channel) Download(ctx context.Context, version string) (*Downloaded, error) {
	releases, err := c.Check(ctx)
	if err != nil {
		return nil, err
	}
	entry, ok := releases.Index.Entry(version)
	if !ok {
		return nil, fmt.Errorf("%w: %s", ErrNotEntitled, version)
	}

	files, err := c.fetch(ctx, version, []Artifact{ArtifactRelease}, ManifestFile, ManifestSignatureFile)
	if err != nil {
		return nil, err
	}
	raw, sig := files[ManifestFile], files[ManifestSignatureFile]
	if got := sha256Hex(raw); got != entry.ReleaseJSONSHA256 {
		return nil, fmt.Errorf("%w: release.json sha256 %s, the index pins %s", ErrDigestMismatch, got, entry.ReleaseJSONSHA256)
	}
	m, err := VerifyManifest(c.Keys, entry.publishedAt(c.now()), raw, sig)
	if err != nil {
		return nil, err
	}
	if m.Version != version {
		return nil, fmt.Errorf("%w: release.json of %s names version %s", ErrInvalidManifest, version, m.Version)
	}

	extra, err := c.fetchPinned(ctx, m)
	if err != nil {
		return nil, err
	}
	for name, data := range extra {
		if _, err := c.Cache.WriteFile(version, name, data); err != nil {
			return nil, err
		}
	}
	if _, err := c.Cache.WriteFile(version, ManifestSignatureFile, sig); err != nil {
		return nil, err
	}
	if _, err := c.Cache.WriteFile(version, ManifestFile, raw); err != nil {
		return nil, err
	}

	dir, err := c.Cache.Dir(version)
	if err != nil {
		return nil, err
	}
	return &Downloaded{Manifest: m, Dir: dir}, nil
}

// FetchChart pulls the chart of m by digest with a fresh registry token, checks it and caches it. It returns
// the path of the chart archive.
func (c *Channel) FetchChart(ctx context.Context, m *Manifest) (string, error) {
	token, err := c.Client.RegistryToken(ctx)
	if err != nil {
		return "", err
	}
	if err := checkRegistry(m, token.Registry); err != nil {
		return "", err
	}
	toRegistry := c.Registry
	if toRegistry == nil {
		toRegistry = RegistryFromToken
	}

	archive, err := PullChart(ctx, m, toRegistry(token))
	if err != nil {
		return "", err
	}
	return c.Cache.WriteFile(m.Version, ChartArchiveName(m.Version), archive)
}

// checkRegistry refuses a registry host that the signed release.json of m does not name.
func checkRegistry(m *Manifest, host string) error {
	if m.ServesFrom(host) {
		return nil
	}
	return fmt.Errorf("%w: the distribution service names %s, release.json of %s names %s", ErrOtherRegistry, host, m.Version,
		strings.Join(append([]string{m.Registries.Distribution}, m.Registries.Replicas...), ", "))
}

// FetchPinned downloads files, which m pins and artifact holds, checks each against its SHA-256 and caches it.
func (c *Channel) FetchPinned(ctx context.Context, m *Manifest, artifact Artifact, files ...File) (map[string][]byte, error) {
	names := make([]string, 0, len(files))
	for _, file := range files {
		names = append(names, file.File)
	}
	content, err := c.fetch(ctx, m.Version, []Artifact{artifact}, names...)
	if err != nil {
		return nil, err
	}
	for _, file := range files {
		if err := file.Check(content[file.File]); err != nil {
			return nil, err
		}
		if _, err := c.Cache.WriteFile(m.Version, file.File, content[file.File]); err != nil {
			return nil, err
		}
	}
	return content, nil
}

// FetchInfra downloads the Terraform module archive that m pins, checks its SHA-256 and caches it. It returns
// nil when the release has no archive.
func (c *Channel) FetchInfra(ctx context.Context, m *Manifest) ([]byte, error) {
	if m.Infra == nil {
		return nil, nil
	}
	files, err := c.FetchPinned(ctx, m, ArtifactInfra, *m.Infra)
	if err != nil {
		return nil, err
	}
	return files[m.Infra.File], nil
}

// DownloadBundle writes the offline bundle of version for architecture, its SHA-256 file and its signature to dir. It checks the
// signature of the SHA-256 before the download and the SHA-256 of the whole file after it. It writes the two
// small files first, so a bundle never lacks them. A download that stopped continues in the next call, and a
// bundle that is there already is not downloaded again (FetchLargeFile). A release without per-architecture
// bundles falls back to the multi-architecture v1 bundle. Use the bundle package to import the bundle.
func (c *Channel) DownloadBundle(ctx context.Context, version, architecture, dir string) (string, error) {
	if !ValidVersion(version) {
		return "", fmt.Errorf("%w: version %q is not a release version", ErrInvalidManifest, version)
	}
	if architecture != "" {
		if err := CheckArchitecture(architecture); err != nil {
			return "", err
		}
	}
	downloads, err := c.Client.Downloads(ctx, version, ArtifactBundle)
	if err != nil {
		return "", err
	}
	links := byName(downloads)
	v1Name := "nullify-" + version + "-offline.tar"
	name := v1Name
	if architecture != "" {
		archName := "nullify-" + version + "-offline-" + architecture + ".tar"
		if _, ok := links[archName]; ok {
			name = archName
		} else if _, ok := links[v1Name]; !ok {
			name = archName
		}
	} else if _, ok := links[v1Name]; !ok {
		return "", fmt.Errorf("%w: release %s has one bundle for each architecture; use %s, the architecture of the cluster nodes",
			ErrArchitecture, version, strings.Join(Architectures, " or "))
	}
	for _, want := range []string{name, name + ".sha256", name + ".sig"} {
		if _, ok := links[want]; !ok {
			return "", fmt.Errorf("%w: %s", ErrNotPublished, want)
		}
	}

	sumFile, err := c.Client.Fetch(ctx, links[name+".sha256"])
	if err != nil {
		return "", err
	}
	sig, err := c.Client.Fetch(ctx, links[name+".sig"])
	if err != nil {
		return "", err
	}
	want, err := ParseSHA256File(sumFile)
	if err != nil {
		return "", err
	}

	key, err := c.Keys.For(trust.PurposeRelease).Verify(want, sig)
	if err != nil {
		return "", fmt.Errorf("verify %s: %w", name, err)
	}
	if err := key.CheckTime(c.publishedAt(version)); err != nil {
		return "", fmt.Errorf("verify %s: %w", name, err)
	}

	if err := os.MkdirAll(dir, 0o700); err != nil {
		return "", fmt.Errorf("create %s: %w", dir, err)
	}
	path := filepath.Join(dir, name)
	initialLink := links[name]
	usedInitial := false
	link := func(ctx context.Context) (Download, error) {
		if !usedInitial {
			usedInitial = true
			return initialLink, nil
		}
		downloads, err := c.Client.Downloads(ctx, version, ArtifactBundle)
		if err != nil {
			return Download{}, err
		}
		fresh, ok := byName(downloads)[name]
		if !ok {
			return Download{}, fmt.Errorf("%w: %s", ErrNotPublished, name)
		}
		return fresh, nil
	}
	if err := os.WriteFile(path+".sha256", sumFile, 0o600); err != nil {
		return "", err
	}
	if err := os.WriteFile(path+".sig", sig, 0o600); err != nil {
		return "", err
	}
	if err := c.Client.FetchLargeFile(ctx, path, LargeFile{Version: version, SHA256: want, Link: link}); err != nil {
		return "", err
	}
	return path, nil
}

// fetchPinned downloads the schema 3 files that m pins and checks each against its SHA-256.
func (c *Channel) fetchPinned(ctx context.Context, m *Manifest) (map[string][]byte, error) {
	pinned := map[Artifact]*File{ArtifactNotes: m.Notes, ArtifactCatalog: m.Catalog, ArtifactMigrations: m.Migrations}
	var artifacts []Artifact
	var names []string
	for _, artifact := range []Artifact{ArtifactNotes, ArtifactCatalog, ArtifactMigrations} {
		if file := pinned[artifact]; file != nil {
			artifacts = append(artifacts, artifact)
			names = append(names, file.File)
		}
	}
	if len(artifacts) == 0 {
		return nil, nil
	}

	files, err := c.fetch(ctx, m.Version, artifacts, names...)
	if err != nil {
		return nil, err
	}
	for _, artifact := range artifacts {
		file := pinned[artifact]
		if err := file.Check(files[file.File]); err != nil {
			return nil, err
		}
	}
	return files, nil
}

// fetch downloads the files names of artifacts of version into memory.
func (c *Channel) fetch(ctx context.Context, version string, artifacts []Artifact, names ...string) (map[string][]byte, error) {
	downloads, err := c.Client.Downloads(ctx, version, artifacts...)
	if err != nil {
		return nil, err
	}
	links := byName(downloads)

	files := make(map[string][]byte, len(names))
	for _, name := range names {
		link, ok := links[name]
		if !ok {
			return nil, fmt.Errorf("%w: %s of %s", ErrNotPublished, name, version)
		}
		data, err := c.Client.Fetch(ctx, link)
		if err != nil {
			return nil, err
		}
		files[name] = data
	}
	return files, nil
}

// publishedAt returns the signed publication time of version in the cached index, or the current time when
// the cache does not have it.
func (c *Channel) publishedAt(version string) time.Time {
	index, err := c.Cache.Index(c.Keys, c.now())
	if err != nil {
		return c.now()
	}
	entry, ok := index.Entry(version)
	if !ok {
		return c.now()
	}
	return entry.publishedAt(c.now())
}

func (c *Channel) now() time.Time {
	if c.Now == nil {
		return time.Now()
	}
	return c.Now()
}

// ParseSHA256File reads the first digest of a sha256sum file.
func ParseSHA256File(raw []byte) ([sha256.Size]byte, error) {
	var sum [sha256.Size]byte
	fields := strings.Fields(string(raw))
	if len(fields) == 0 {
		return sum, errors.New("the sha256 file is empty")
	}
	decoded, err := hex.DecodeString(fields[0])
	if err != nil || len(decoded) != sha256.Size {
		return sum, fmt.Errorf("the sha256 file does not start with a SHA-256: %q", fields[0])
	}
	copy(sum[:], decoded)
	return sum, nil
}

func byName(downloads []Download) map[string]Download {
	links := make(map[string]Download, len(downloads))
	for _, d := range downloads {
		links[d.Name] = d
	}
	return links
}

func sha256Hex(data []byte) string {
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}
