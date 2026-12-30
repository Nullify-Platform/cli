package release

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"regexp"
	"slices"
	"strings"
	"time"

	"golang.org/x/mod/semver"

	"github.com/nullify-platform/cli/selfhosted/trust"
)

// Release manifest schema versions that this package reads.
const (
	// SchemaV2 is the release.json that pins the chart, the images, the CLI archives and the signing key.
	SchemaV2 = 2
	// SchemaV3 adds the upgrade rules, the release notes, the CLI requirement, the facts schema and the catalog.
	SchemaV3 = 3
	// SchemaV4 makes each set of upgrade.migrations an object (added, count, latest) in place of a string.
	SchemaV4 = 4
)

var (
	semverPattern = regexp.MustCompile(`^(0|[1-9]\d*)\.(0|[1-9]\d*)\.(0|[1-9]\d*)(-[0-9A-Za-z.-]+)?$`)
	digestPattern = regexp.MustCompile(`^sha256:[0-9a-f]{64}$`)
	sha256Pattern = regexp.MustCompile(`^[0-9a-f]{64}$`)
)

// SigningAlgorithm is the algorithm of the release signing key, as release.json records it.
const SigningAlgorithm = "ecdsa-p256-sha256"

// Manifest is release.json, the signed record of one release. JSON decoding ignores other fields.
type Manifest struct {
	SchemaVersion int             `json:"schemaVersion"`
	Version       string          `json:"version"`
	Source        Source          `json:"source"`
	Registries    Registries      `json:"registries"`
	Chart         Chart           `json:"chart"`
	Images        []Image         `json:"images"`
	ThirdParty    []ThirdParty    `json:"thirdParty"`
	Binaries      []Binary        `json:"binaries"`
	Signing       Signing         `json:"signing"`
	VulnData      VulnData        `json:"vulnData"`
	Upgrade       *Upgrade        `json:"upgrade,omitempty"`
	Notes         *File           `json:"notes,omitempty"`
	CLI           *CLIRequirement `json:"cli,omitempty"`
	FactsSchema   int             `json:"factsSchema,omitempty"`
	Catalog       *File           `json:"catalog,omitempty"`
	Migrations    *File           `json:"migrationsBundle,omitempty"`
	// Infra is the archive of the Terraform modules. Older releases have none.
	Infra *File `json:"infra,omitempty"`
	// SBOM is the archive of the software bills of materials of the images.
	SBOM *File `json:"sbom,omitempty"`
	// Vulnerabilities is the scan report of the images at the release.
	Vulnerabilities *File `json:"vulnerabilities,omitempty"`
	// Notices is the licence notices of the third-party software.
	Notices *File `json:"notices,omitempty"`
	// Docs is the archive of the documentation.
	Docs *File `json:"docs,omitempty"`
	// Sources is the archive of the third-party sources that a licence obliges
	// Nullify to offer. No offline bundle has it.
	Sources *File `json:"sources,omitempty"`
	// CollectorChart is the Helm chart of the Kubernetes collector.
	CollectorChart *CollectorChart `json:"collectorChart,omitempty"`
}

// CollectorChart pins the chart archive of the Kubernetes collector, which has
// its own version.
type CollectorChart struct {
	File
	Version string `json:"version"`
}

// Source is the source tag of a release.
type Source struct {
	Tag string `json:"tag"`
}

// Registries names the registries that serve the release.
type Registries struct {
	Distribution string `json:"distribution"`
	// Replicas are the registry hosts of the other regions. They hold the same
	// digests as Distribution.
	Replicas []string `json:"replicas,omitempty"`
}

// ServesFrom reports whether host is a registry host that serves the release.
func (m *Manifest) ServesFrom(host string) bool {
	return host != "" && (host == m.Registries.Distribution || slices.Contains(m.Registries.Replicas, host))
}

// Chart pins the Helm chart of a release.
type Chart struct {
	// Reference is the OCI repository of the chart, as oci://<registry>/<path>.
	Reference string `json:"reference"`
	Version   string `json:"version"`
	// Digest is the OCI manifest digest of the chart.
	Digest string `json:"digest"`
	// ArchiveSHA256 is the SHA-256 of the chart .tgz, in lowercase hex.
	ArchiveSHA256 string `json:"archiveSHA256"`
}

// Image is one first-party image of a release.
type Image struct {
	Name      string   `json:"name"`
	Digest    string   `json:"digest"`
	Reference string   `json:"reference"`
	Platforms []string `json:"platforms"`
	// OverrideKey is the advanced.images.overrides key that replaces the image. Older releases leave it empty.
	OverrideKey string `json:"overrideKey,omitempty"`
}

// ThirdParty is one third-party image that the chart pins, with the copy that the release registry serves.
type ThirdParty struct {
	// Source is the upstream reference with its digest.
	Source string `json:"source"`
	// Mirror is the repository of the copy in the release registry. Its last path element can carry the
	// upstream tag.
	Mirror string `json:"mirror"`
	// OverrideKey is the advanced.images.overrides key that replaces the image. Older releases leave it empty.
	OverrideKey string `json:"overrideKey,omitempty"`
	// License is the SPDX expression of the software in the image.
	License string `json:"license,omitempty"`
	// SourceURL is where the source of the software is.
	SourceURL string `json:"sourceURL,omitempty"`
}

// Binary is one operator CLI archive of a release.
type Binary struct {
	Archive  string `json:"archive"`
	Platform string `json:"platform"`
	SHA256   string `json:"sha256"`
}

// Signing records the signing keys of the release and of its vulnerability data.
type Signing struct {
	PublicKey      string `json:"publicKey"`
	KeyFingerprint string `json:"keyFingerprint"`
	// VulnDataKeyFingerprint is the key that signs the vulnerability data.
	VulnDataKeyFingerprint string `json:"vulnDataKeyFingerprint,omitempty"`
	Algorithm              string `json:"algorithm"`
}

// VulnData is the vulnerability data bundle of a release.
type VulnData struct {
	ID      string `json:"id"`
	BuiltAt string `json:"builtAt"`
	SHA256  string `json:"sha256"`
}

// Upgrade is the upgrade and rollback rules of a release (schema 3).
type Upgrade struct {
	// MinUpgradeFrom is the oldest installed version that can upgrade to this release in one step.
	MinUpgradeFrom string `json:"minUpgradeFrom"`
	// RollbackSafeTo is the oldest version that can run on the data of this release.
	RollbackSafeTo  string     `json:"rollbackSafeTo"`
	RequiredActions []string   `json:"requiredActions"`
	NewValues       []string   `json:"newValues"`
	RemovedValues   []string   `json:"removedValues"`
	Migrations      Migrations `json:"migrations"`
}

// Migrations names the database migrations that a release applies.
type Migrations struct {
	Tenant       MigrationSet `json:"tenant"`
	VulnDatabase MigrationSet `json:"vulnDatabase"`
}

// MigrationSet is the migrations of one database in a release. Schema 4 gives
// an object; schema 3 gives only the latest migration, as a string.
type MigrationSet struct {
	// Added is the migrations that the release adds since the release before it.
	Added []string `json:"added"`
	// Count is the number of migrations of the database in the release.
	Count int `json:"count"`
	// Latest is the newest migration of the database, or empty when it has none.
	Latest string `json:"latest"`

	// isString is true for the string of schema 3.
	isString bool
}

// UnmarshalJSON reads the object of schema 4 or the string of schema 3.
func (s *MigrationSet) UnmarshalJSON(raw []byte) error {
	if bytes.HasPrefix(bytes.TrimSpace(raw), []byte(`"`)) {
		var latest string
		if err := json.Unmarshal(raw, &latest); err != nil {
			return err
		}
		*s = MigrationSet{Latest: latest, isString: true}
		return nil
	}
	var set struct {
		Added  []string `json:"added"`
		Count  int      `json:"count"`
		Latest *string  `json:"latest"`
	}
	if err := json.Unmarshal(raw, &set); err != nil {
		return err
	}
	*s = MigrationSet{Added: set.Added, Count: set.Count}
	if set.Latest != nil {
		s.Latest = *set.Latest
	}
	return nil
}

// File is a release file with its SHA-256 in lowercase hex.
type File struct {
	File   string `json:"file"`
	SHA256 string `json:"sha256"`
}

// Check refuses data with a SHA-256 other than the one that release.json pins.
func (f File) Check(data []byte) error {
	if got := fmt.Sprintf("%x", sha256.Sum256(data)); got != f.SHA256 {
		return fmt.Errorf("%w: %s sha256 %s, release.json pins %s", ErrDigestMismatch, f.File, got, f.SHA256)
	}
	return nil
}

// PinnedFiles returns every file that release.json pins by name and SHA-256, except the chart archive, which
// CheckChartArchive checks, and Sources, which has a download of its own. A new pinned file goes here: validation, release verify and bundle import read it.
func (m *Manifest) PinnedFiles() []File {
	var files []File
	for _, binary := range m.Binaries {
		files = append(files, File{File: binary.Archive, SHA256: binary.SHA256})
	}
	for _, file := range []*File{m.Notes, m.Catalog, m.Migrations, m.Infra, m.SBOM, m.Vulnerabilities, m.Notices, m.Docs} {
		if file != nil {
			files = append(files, *file)
		}
	}
	if m.CollectorChart != nil {
		files = append(files, m.CollectorChart.File)
	}
	return files
}

// CLIRequirement is the oldest public CLI that can operate a release.
type CLIRequirement struct {
	MinVersion string `json:"minVersion"`
}

// ParseManifest decodes and validates release.json. It does not check the signature: use VerifyManifest.
func ParseManifest(raw []byte) (*Manifest, error) {
	if err := checkSchema("release.json", raw, SchemaV4); err != nil {
		return nil, err
	}
	var m Manifest
	if err := json.Unmarshal(raw, &m); err != nil {
		return nil, fmt.Errorf("%w: release.json does not decode (%w); update the CLI to read this release", ErrUnsupportedSchema, err)
	}
	if err := m.validate(); err != nil {
		return nil, err
	}
	return &m, nil
}

// VerifyManifest decodes release.json, checks its signature with a release key of set that was valid at at, and checks
// that it names the key that verified it. Give at the publishedAt of the signed index entry that pins raw, and
// the current time only when no signed index pins it.
func VerifyManifest(set trust.KeySet, at time.Time, raw, sig []byte) (*Manifest, error) {
	m, err := ParseManifest(raw)
	if err != nil {
		return nil, err
	}
	key, err := set.For(trust.PurposeRelease).VerifyBlob(raw, sig, at)
	if err != nil {
		return nil, fmt.Errorf("verify release.json: %w", err)
	}
	if m.Signing.KeyFingerprint != key.Fingerprint {
		return nil, fmt.Errorf("%w: release.json names %q, verified with %s", ErrKeyMismatch, m.Signing.KeyFingerprint, key.Fingerprint)
	}
	return m, nil
}

func (m *Manifest) validate() error {
	if m.SchemaVersion != SchemaV2 && m.SchemaVersion != SchemaV3 && m.SchemaVersion != SchemaV4 {
		return fmt.Errorf("%w: release.json schemaVersion %d; update the CLI to read this release", ErrUnsupportedSchema, m.SchemaVersion)
	}
	if !semverPattern.MatchString(m.Version) {
		return fmt.Errorf("%w: version %q is not a release version", ErrInvalidManifest, m.Version)
	}
	if m.Chart.Version != m.Version {
		return fmt.Errorf("%w: chart version %q differs from release version %q", ErrInvalidManifest, m.Chart.Version, m.Version)
	}
	if !digestPattern.MatchString(m.Chart.Digest) {
		return fmt.Errorf("%w: chart digest %q", ErrInvalidManifest, m.Chart.Digest)
	}
	if !sha256Pattern.MatchString(m.Chart.ArchiveSHA256) {
		return fmt.Errorf("%w: chart archiveSHA256 %q", ErrInvalidManifest, m.Chart.ArchiveSHA256)
	}
	if !strings.HasPrefix(m.Chart.Reference, "oci://") {
		return fmt.Errorf("%w: chart reference %q is not an OCI reference", ErrInvalidManifest, m.Chart.Reference)
	}
	if m.Signing.Algorithm != SigningAlgorithm {
		return fmt.Errorf("%w: signing algorithm %q, want %s", ErrInvalidManifest, m.Signing.Algorithm, SigningAlgorithm)
	}
	for _, image := range m.Images {
		if image.Name == "" || strings.Contains(image.Name, "..") || !digestPattern.MatchString(image.Digest) {
			return fmt.Errorf("%w: image %q with digest %q", ErrInvalidManifest, image.Name, image.Digest)
		}
	}
	for _, image := range m.ThirdParty {
		if _, digest, ok := strings.Cut(image.Source, "@"); !ok || !digestPattern.MatchString(digest) || image.Mirror == "" {
			return fmt.Errorf("%w: third-party image %q", ErrInvalidManifest, image.Source)
		}
	}
	for _, file := range m.PinnedFiles() {
		if !isFileName(file.File) || !sha256Pattern.MatchString(file.SHA256) {
			return fmt.Errorf("%w: file %q with sha256 %q", ErrInvalidManifest, file.File, file.SHA256)
		}
	}
	if m.CollectorChart != nil && !semverPattern.MatchString(m.CollectorChart.Version) {
		return fmt.Errorf("%w: collector chart version %q", ErrInvalidManifest, m.CollectorChart.Version)
	}
	return m.validateV3()
}

func (m *Manifest) validateV3() error {
	if m.SchemaVersion < SchemaV3 {
		return nil
	}
	if m.Upgrade == nil || m.Notes == nil || m.CLI == nil || m.FactsSchema <= 0 {
		return fmt.Errorf("%w: schema 3 needs upgrade, notes, cli and factsSchema", ErrInvalidManifest)
	}
	for _, version := range []string{m.Upgrade.MinUpgradeFrom, m.Upgrade.RollbackSafeTo, m.CLI.MinVersion} {
		if version != "" && !semverPattern.MatchString(version) {
			return fmt.Errorf("%w: version %q is not a release version", ErrInvalidManifest, version)
		}
	}
	for name, set := range map[string]MigrationSet{"tenant": m.Upgrade.Migrations.Tenant, "vulnDatabase": m.Upgrade.Migrations.VulnDatabase} {
		if m.SchemaVersion >= SchemaV4 && set.isString {
			return fmt.Errorf("%w: upgrade.migrations.%s is a string, and schema %d needs an object", ErrInvalidManifest, name, m.SchemaVersion)
		}
		if set.Count < len(set.Added) {
			return fmt.Errorf("%w: upgrade.migrations.%s adds %d migrations of %d", ErrInvalidManifest, name, len(set.Added), set.Count)
		}
	}
	return nil
}

// CheckCLI refuses a release that needs a newer CLI than cliVersion. A development build ("" or not a
// release version) passes.
func (m *Manifest) CheckCLI(cliVersion string) error {
	if m.CLI == nil || m.CLI.MinVersion == "" || !semverPattern.MatchString(strings.TrimPrefix(cliVersion, "v")) {
		return nil
	}
	if Compare(strings.TrimPrefix(cliVersion, "v"), m.CLI.MinVersion) < 0 {
		return &OutdatedCLIError{Version: m.Version, err: fmt.Errorf("%w: release %s needs CLI %s or later, this is %s; update the CLI", ErrCLITooOld, m.Version, m.CLI.MinVersion, cliVersion)}
	}
	return nil
}

// CheckFactsSchema refuses a release whose facts schema is not in supported. A schema below all of supported is a
// TooNewCLIError, and another one is an OutdatedCLIError.
func (m *Manifest) CheckFactsSchema(supported ...int) error {
	if m.FactsSchema == 0 {
		return nil
	}
	if slices.Contains(supported, m.FactsSchema) {
		return nil
	}

	if len(supported) > 0 && m.FactsSchema < slices.Min(supported) {
		tooNew := &TooNewCLIError{Version: m.Version}
		install := "the CLI version that cli.minVersion in its release.json names"
		if m.CLI != nil && semverPattern.MatchString(m.CLI.MinVersion) {
			tooNew.CLIVersion = m.CLI.MinVersion
			install = "CLI " + m.CLI.MinVersion
		}
		tooNew.err = fmt.Errorf("%w: this CLI is too new for release %s, which has the older facts schema %d; install %s", ErrUnsupportedSchema, m.Version, m.FactsSchema, install)
		return tooNew
	}
	return &OutdatedCLIError{Version: m.Version, err: fmt.Errorf("%w: release %s has facts schema %d; update the CLI to read this release", ErrUnsupportedSchema, m.Version, m.FactsSchema)}
}

// CheckUpgradeFrom refuses an upgrade from installed to this release when installed is older than
// upgrade.minUpgradeFrom, and a downgrade from installed to this release below upgrade.rollbackSafeTo of the
// installed release. installedRules is the Upgrade of the installed release, or nil when it is unknown.
func (m *Manifest) CheckUpgradeFrom(installed string, installedRules *Upgrade) error {
	if !semverPattern.MatchString(installed) {
		return fmt.Errorf("%w: installed version %q is not a release version", ErrUpgradePath, installed)
	}

	switch order := Compare(m.Version, installed); {
	case order > 0:
		if m.Upgrade != nil && m.Upgrade.MinUpgradeFrom != "" && Compare(installed, m.Upgrade.MinUpgradeFrom) < 0 {
			return fmt.Errorf("%w: %s upgrades only from %s or later; upgrade %s to %s first", ErrUpgradePath, m.Version, m.Upgrade.MinUpgradeFrom, installed, m.Upgrade.MinUpgradeFrom)
		}
	case order < 0:
		if installedRules == nil || installedRules.RollbackSafeTo == "" {
			return fmt.Errorf("%w: %s records no safe rollback version; restore the backup taken before the upgrade instead", ErrUpgradePath, installed)
		}
		if Compare(m.Version, installedRules.RollbackSafeTo) < 0 {
			return fmt.Errorf("%w: the data of %s is safe only on %s or later; restore the backup taken before the upgrade instead", ErrUpgradePath, installed, installedRules.RollbackSafeTo)
		}
	}
	return nil
}

// Compare orders two release versions as semantic versions: -1, 0 or +1.
func Compare(a, b string) int {
	return semver.Compare("v"+a, "v"+b)
}

// ValidVersion reports whether version is a release version (x.y.z with an optional pre-release).
func ValidVersion(version string) bool {
	return semverPattern.MatchString(version)
}

func isFileName(name string) bool {
	return name != "" && name != "." && name != ".." && !strings.ContainsAny(name, `/\`)
}
