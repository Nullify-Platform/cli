package release

import (
	"encoding/json"
	"fmt"
	"slices"
	"time"
)

// IndexSchemaV1 is the release index schema that this package reads.
const IndexSchemaV1 = 1

// Index is releases/index.json, the signed list of published releases. Each promotion rewrites it with a
// later GeneratedAt.
type Index struct {
	SchemaVersion int          `json:"schemaVersion"`
	GeneratedAt   time.Time    `json:"generatedAt"`
	Releases      []IndexEntry `json:"releases"`
}

// IndexEntry is one published release.
type IndexEntry struct {
	Version     string    `json:"version"`
	PublishedAt time.Time `json:"publishedAt"`
	// SupportedUntil is the last day of support (YYYY-MM-DD), or empty while the release line is supported.
	SupportedUntil    string `json:"supportedUntil,omitempty"`
	MinUpgradeFrom    string `json:"minUpgradeFrom,omitempty"`
	RollbackSafeTo    string `json:"rollbackSafeTo,omitempty"`
	SecurityFix       bool   `json:"securityFix"`
	ReleaseJSONSHA256 string `json:"releaseJSONSHA256"`
}

// ParseIndex decodes and validates index.json. It does not check the signature: use VerifyIndex.
func ParseIndex(raw []byte) (*Index, error) {
	var index Index
	if err := json.Unmarshal(raw, &index); err != nil {
		return nil, fmt.Errorf("%w: index.json: %w", ErrInvalidManifest, err)
	}
	if index.SchemaVersion != IndexSchemaV1 {
		return nil, fmt.Errorf("%w: index.json schemaVersion %d; update the CLI", ErrUnsupportedSchema, index.SchemaVersion)
	}
	if index.GeneratedAt.IsZero() {
		return nil, fmt.Errorf("%w: index.json has no generatedAt", ErrInvalidManifest)
	}

	seen := make(map[string]bool, len(index.Releases))
	for _, entry := range index.Releases {
		if !semverPattern.MatchString(entry.Version) || seen[entry.Version] || !sha256Pattern.MatchString(entry.ReleaseJSONSHA256) {
			return nil, fmt.Errorf("%w: index.json entry %q", ErrInvalidManifest, entry.Version)
		}
		seen[entry.Version] = true
	}
	slices.SortFunc(index.Releases, func(a, b IndexEntry) int { return Compare(a.Version, b.Version) })
	return &index, nil
}

// VerifyIndex checks the signature of index.json with set at the time at and decodes it.
func VerifyIndex(set KeySet, at time.Time, raw, sig []byte) (*Index, error) {
	if _, err := VerifyBlob(set, at, raw, sig); err != nil {
		return nil, fmt.Errorf("verify index.json: %w", err)
	}
	return ParseIndex(raw)
}

// Latest returns the newest release of the index.
func (i *Index) Latest() (IndexEntry, bool) {
	if len(i.Releases) == 0 {
		return IndexEntry{}, false
	}
	return i.Releases[len(i.Releases)-1], true
}

// Entry returns the release version of the index.
func (i *Index) Entry(version string) (IndexEntry, bool) {
	for _, entry := range i.Releases {
		if entry.Version == version {
			return entry, true
		}
	}
	return IndexEntry{}, false
}

// Filter returns a copy of the index with only the versions in entitled. It never adds a version.
func (i *Index) Filter(entitled []string) *Index {
	out := &Index{SchemaVersion: i.SchemaVersion, GeneratedAt: i.GeneratedAt}
	for _, entry := range i.Releases {
		if slices.Contains(entitled, entry.Version) {
			out.Releases = append(out.Releases, entry)
		}
	}
	return out
}

// Between returns the releases after from, up to and including to, in version order.
func (i *Index) Between(from, to string) []IndexEntry {
	var out []IndexEntry
	for _, entry := range i.Releases {
		if Compare(entry.Version, from) > 0 && Compare(entry.Version, to) <= 0 {
			out = append(out, entry)
		}
	}
	return out
}

// CheckNotOlder refuses fresh when it is older than cached: generated earlier, or with an older latest
// release. A nil cached index passes.
func CheckNotOlder(cached, fresh *Index) error {
	if cached == nil {
		return nil
	}
	if fresh.GeneratedAt.Before(cached.GeneratedAt) {
		return fmt.Errorf("%w: generated %s, the cached index %s", ErrIndexReplayed,
			fresh.GeneratedAt.UTC().Format(time.RFC3339), cached.GeneratedAt.UTC().Format(time.RFC3339))
	}

	cachedLatest, ok := cached.Latest()
	if !ok {
		return nil
	}
	freshLatest, ok := fresh.Latest()
	if !ok || Compare(freshLatest.Version, cachedLatest.Version) < 0 {
		return fmt.Errorf("%w: its latest release is older than %s", ErrIndexReplayed, cachedLatest.Version)
	}
	return nil
}
