package release

import (
	"encoding/json"
	"fmt"
	"slices"
	"time"

	"github.com/nullify-platform/cli/selfhosted/trust"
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
	// SupportedUntil is the last day of support (YYYY-MM-DD), which can be in the future, or empty while the
	// release line has no end of support.
	SupportedUntil    string `json:"supportedUntil,omitempty"`
	MinUpgradeFrom    string `json:"minUpgradeFrom,omitempty"`
	RollbackSafeTo    string `json:"rollbackSafeTo,omitempty"`
	SecurityFix       bool   `json:"securityFix"`
	ReleaseJSONSHA256 string `json:"releaseJSONSHA256"`
	// Withdrawn is why Nullify withdrew the release, or empty. Nothing installs or upgrades to a withdrawn
	// release; an install that runs it continues to work.
	Withdrawn string `json:"withdrawn,omitempty"`
}

// ParseIndex decodes and validates index.json. It does not check the signature: use VerifyIndex.
func ParseIndex(raw []byte) (*Index, error) {
	if err := checkSchema("index.json", raw, IndexSchemaV1); err != nil {
		return nil, err
	}
	var index Index
	if err := json.Unmarshal(raw, &index); err != nil {
		return nil, fmt.Errorf("%w: index.json does not decode (%w); update the CLI to read this release", ErrUnsupportedSchema, err)
	}
	if index.SchemaVersion != IndexSchemaV1 {
		return nil, fmt.Errorf("%w: index.json schemaVersion %d; update the CLI to read this release", ErrUnsupportedSchema, index.SchemaVersion)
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

// MaxClockSkew is how far after the current time a signed index may be generated. A later index is refused,
// because the cache would then refuse every index until that time.
const MaxClockSkew = 7 * 24 * time.Hour

// VerifyIndex decodes index.json and checks its signature with the release keys of set that were valid at its signed
// generatedAt, so a key that retires later keeps the indexes it signed. now is the current time: an index
// generated more than MaxClockSkew after now is refused.
func VerifyIndex(set trust.KeySet, now time.Time, raw, sig []byte) (*Index, error) {
	index, err := ParseIndex(raw)
	if err != nil {
		return nil, err
	}
	if index.GeneratedAt.After(now.Add(MaxClockSkew)) {
		return nil, fmt.Errorf("%w: index.json is generated at %s, after the current time %s; check the clock",
			ErrInvalidManifest, index.GeneratedAt.UTC().Format(time.RFC3339), now.UTC().Format(time.RFC3339))
	}
	if _, err := set.For(trust.PurposeRelease).VerifyBlob(raw, sig, index.GeneratedAt); err != nil {
		return nil, fmt.Errorf("verify index.json: %w", err)
	}
	return index, nil
}

// publishedAt returns the signed publication time of the entry, or fallback when the index gives none.
func (e IndexEntry) publishedAt(fallback time.Time) time.Time {
	if e.PublishedAt.IsZero() {
		return fallback
	}
	return e.PublishedAt
}

// Latest returns the newest release of the index that is not withdrawn.
func (i *Index) Latest() (IndexEntry, bool) {
	for _, entry := range slices.Backward(i.Releases) {
		if entry.Withdrawn == "" {
			return entry, true
		}
	}
	return IndexEntry{}, false
}

// CheckNotWithdrawn returns ErrWithdrawn with the reason when the index withdraws version.
func (i *Index) CheckNotWithdrawn(version string) error {
	entry, ok := i.Entry(version)
	if !ok || entry.Withdrawn == "" {
		return nil
	}
	return fmt.Errorf("%w: %s: %s. nullify selfhosted update check lists the releases that you can use", ErrWithdrawn, version, entry.Withdrawn)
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

// Filter returns a copy of the index with only the versions in entitled and the withdrawn versions, which keep
// their reason. It never adds a version.
func (i *Index) Filter(entitled []string) *Index {
	out := &Index{SchemaVersion: i.SchemaVersion, GeneratedAt: i.GeneratedAt}
	for _, entry := range i.Releases {
		if entry.Withdrawn != "" || slices.Contains(entitled, entry.Version) {
			out.Releases = append(out.Releases, entry)
		}
	}
	return out
}

// Between returns the releases after from, up to and including to, in version order. It leaves out the
// withdrawn releases between them.
func (i *Index) Between(from, to string) []IndexEntry {
	var out []IndexEntry
	for _, entry := range i.Releases {
		if entry.Withdrawn != "" && entry.Version != to {
			continue
		}
		if Compare(entry.Version, from) > 0 && Compare(entry.Version, to) <= 0 {
			out = append(out, entry)
		}
	}
	return out
}

// CheckNotOlder refuses fresh when it is older than cached: generated earlier, or with an older newest
// release, withdrawn or not. A nil cached index passes.
func CheckNotOlder(cached, fresh *Index) error {
	if cached == nil {
		return nil
	}
	if fresh.GeneratedAt.Before(cached.GeneratedAt) {
		return fmt.Errorf("%w: generated %s, the cached index %s", ErrIndexReplayed,
			fresh.GeneratedAt.UTC().Format(time.RFC3339), cached.GeneratedAt.UTC().Format(time.RFC3339))
	}

	if len(cached.Releases) == 0 {
		return nil
	}
	newest := cached.Releases[len(cached.Releases)-1].Version
	if len(fresh.Releases) == 0 || Compare(fresh.Releases[len(fresh.Releases)-1].Version, newest) < 0 {
		return fmt.Errorf("%w: its latest release is older than %s", ErrIndexReplayed, newest)
	}
	return nil
}

// checkSchema reads only the schemaVersion of a release file, before the full
// decode, so that a file of a newer schema asks for a newer CLI and not for a
// field that this CLI does not know.
func checkSchema(name string, raw []byte, newest int) error {
	var head struct {
		SchemaVersion json.RawMessage `json:"schemaVersion"`
	}
	if err := json.Unmarshal(raw, &head); err != nil {
		return fmt.Errorf("%w: %s does not decode (%w); update the CLI to read this release", ErrUnsupportedSchema, name, err)
	}
	var version int
	if err := json.Unmarshal(head.SchemaVersion, &version); err != nil {
		return fmt.Errorf("%w: %s has schemaVersion %s; update the CLI to read this release", ErrUnsupportedSchema, name, head.SchemaVersion)
	}
	if version > newest {
		return fmt.Errorf("%w: %s has schemaVersion %d, and this CLI reads up to %d; update the CLI to read this release", ErrUnsupportedSchema, name, version, newest)
	}
	return nil
}
