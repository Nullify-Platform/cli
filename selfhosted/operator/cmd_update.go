package operator

import (
	"archive/tar"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path"
	"strings"
	"time"

	"github.com/spf13/cobra"

	"github.com/nullify-platform/cli/selfhosted/release"
)

// UpdateCheck is the data of nullify selfhosted update check.
type UpdateCheck struct {
	indexOrigin
	Installed string `json:"installed,omitempty"`
	Latest    string `json:"latest,omitempty"`
	// Available are the releases newer than Installed (all releases when
	// Installed is unknown), oldest first.
	Available []release.IndexEntry `json:"available"`
	// SecurityFix is true when a release of Available fixes a security issue.
	SecurityFix bool `json:"securityFix"`
	// SupportedUntil is the last day of support of the installed release (YYYY-MM-DD). It is empty while its
	// release line has no end of support.
	SupportedUntil string `json:"supportedUntil,omitempty"`
	// Unsupported is true when the support window of Installed has ended.
	Unsupported bool `json:"unsupported"`
	// Withdrawn is why Nullify withdrew Installed.
	Withdrawn string `json:"withdrawn,omitempty"`
	Registry  string `json:"registry,omitempty"`
}

// The origins of a release index.
const (
	originDistribution = "distribution"
	originCache        = "cache"
)

// indexOrigin tells where a release index comes from and how old it is.
type indexOrigin struct {
	// Source is "distribution" for a fresh signed index or "cache" for the
	// cached index.
	Source string `json:"source"`
	// IndexGeneratedAt is when Nullify made the index.
	IndexGeneratedAt time.Time `json:"indexGeneratedAt"`
	// IndexStale is true for a cached index that is too old to tell which
	// release is the newest.
	IndexStale bool `json:"indexStale,omitempty"`
}

func newIndexOrigin(source string, index *release.Index, now time.Time) indexOrigin {
	return indexOrigin{Source: source, IndexGeneratedAt: index.GeneratedAt, IndexStale: source == originCache && now.Sub(index.GeneratedAt) > releaseNoticeMaxAge}
}

func (o indexOrigin) describe() string {
	return fmt.Sprintf("index of %s from the %s", o.IndexGeneratedAt.UTC().Format(time.DateOnly), o.Source)
}

// staleIndexNote tells how to get a newer index than a stale one.
const staleIndexNote = "The index is older than 14 days: newer releases can exist, also with a security fix. Import the newest bundle (nullify selfhosted bundle import or vulndata import), " +
	"or run nullify selfhosted update check --license " + LicenseFileName + " on a machine with internet access"

// checkedIndex is the release index that a command reads.
type checkedIndex struct {
	indexOrigin
	index *release.Index
	// registry is the registry host that serves the releases.
	registry string
	// channel is nil for the cached index.
	channel *release.Channel
}

// readIndex reads the release index: from the distribution service with the
// licence, or the cached one with offline and for an air-gapped install. An
// air-gapped licence of --license reads the service, as release download does,
// because it can be on a connected machine.
func (s *settings) readIndex(cmd *cobra.Command, offline bool) (checkedIndex, error) {
	channel, err := s.checkChannel(cmd, offline)
	if err != nil {
		return checkedIndex{}, err
	}
	if channel != nil {
		releases, err := channel.Check(cmd.Context())
		if err != nil {
			return checkedIndex{}, err
		}
		return checkedIndex{indexOrigin: newIndexOrigin(originDistribution, releases.Index, s.now()), index: releases.Index, registry: releases.Registry, channel: channel}, nil
	}

	keys, err := s.releaseKeys()
	if err != nil {
		return checkedIndex{}, err
	}
	cache, err := s.releaseCache()
	if err != nil {
		return checkedIndex{}, err
	}
	index, err := cache.Index(keys, s.now())
	if err != nil {
		return checkedIndex{}, fmt.Errorf("read the cached release index: %w", err)
	}
	return checkedIndex{indexOrigin: newIndexOrigin(originCache, index, s.now()), index: index}, nil
}

// checkChannel returns the release channel of an update command, or nil when it
// must read the cache.
func (s *settings) checkChannel(cmd *cobra.Command, offline bool) (*release.Channel, error) {
	allowed, purpose := s.installProfile().CanCallDistribution(), forOperation
	if s.g.license != "" && !s.g.licenseFromProfile {
		allowed, purpose = s.installProfile().CanDownloadOfflineArtifacts(), forDownload
	}
	if offline || !allowed {
		return nil, nil
	}
	airgapped, err := s.clusterIsAirgapped(cmd.Context(), cmd)
	if err != nil || airgapped {
		return nil, err
	}
	channel, err := s.commandChannel(cmd.Context(), cmd, purpose)
	if errors.Is(err, errAirgapped) {
		return nil, nil
	}
	return channel, err
}

func updateCommand(s *settings) *cobra.Command {
	cmd := &cobra.Command{
		Use:   "update",
		Short: "Check for new releases and read their release notes",
		Long: "update check and update notes read the signed release index of the distribution service with the licence\n" +
			"credential, or the cached index with --offline and on an air-gapped install. With --license, a connected\n" +
			"machine reads the index of the service also for an air-gapped licence, and needs no cluster. nullify\n" +
			"selfhosted upgrade installs a release.",
	}
	cmd.AddCommand(updateCheckCommand(s), updateNotesCommand(s))
	return cmd
}

func updateCheckCommand(s *settings) *cobra.Command {
	var offline bool
	var installed string
	cmd := &cobra.Command{
		Use:   "check",
		Short: "List the releases newer than the installed release that the licence allows",
		Long: "check gets the signed release index from the distribution service, refuses an index older than the cached\n" +
			"one, caches it and lists the releases the licence allows that are newer than the installed release. --offline\n" +
			"reads the cached index only (from an earlier check, nullify selfhosted bundle import or vulndata import).\n" +
			"The output has the date of the index. A cached index that is older than 14 days cannot tell which release is\n" +
			"the newest. Exit code 0: no newer release is known, or the installed release is not known; " + fmt.Sprint(ExitUpdateAvailable) + ": a newer\n" +
			"release is available.",
		Example: "  nullify selfhosted update check\n" +
			"  nullify selfhosted update check --license nullify-license.json",
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			checked, err := s.readIndex(cmd, offline)
			if err != nil {
				return err
			}
			result := UpdateCheck{indexOrigin: checked.indexOrigin, Installed: strings.TrimPrefix(installed, "v"), Registry: checked.registry}

			if result.Installed == "" {
				facts, _, _, err := s.installedVersion(cmd.Context(), cmd)
				if err != nil {
					_, _ = fmt.Fprintf(cmd.ErrOrStderr(), "nullify selfhosted: installed version unknown: %v\n", err)
				}
				result.Installed = facts.Version
			}
			fillUpdateCheck(&result, checked.index, s.now().UTC().Format("2006-01-02"))
			if err := emit(cmd, result, func(w io.Writer) error { return printUpdateCheck(w, result) }); err != nil {
				return err
			}
			if result.Installed == "" || len(result.Available) == 0 {
				return nil
			}
			cmd.SilenceErrors = true
			return &outcomeError{code: ExitUpdateAvailable, err: fmt.Errorf("release %s is available (installed %s)", result.Latest, result.Installed)}
		},
	}
	cmd.Flags().BoolVar(&offline, "offline", false, "read the cached release index only; make no network call")
	cmd.Flags().StringVar(&installed, "installed", "", "installed release version (default read from --host or the cluster)")
	return cmd
}

// bundleIndexPath is the path of the signed release index in a vulnerability data
// bundle, below the folder of the bundle.
const bundleIndexPath = "releases/index.json"

// storeBundleIndex gives the signed release index of a verified vulnerability
// data bundle to the release cache, so that update check on an air-gapped install
// knows the releases of that day. The cache checks the signature and keeps a newer
// index that it already has. A bundle can hold no index.
func (s *settings) storeBundleIndex(bundle string) error {
	keys, err := s.releaseKeys()
	if err != nil {
		return err
	}
	cache, err := s.releaseCache()
	if err != nil {
		return err
	}
	file, err := os.Open(bundle)
	if err != nil {
		return fmt.Errorf("open the bundle: %w", err)
	}
	defer file.Close()

	reader := tar.NewReader(file)
	for {
		header, err := reader.Next()
		if errors.Is(err, io.EOF) {
			return nil
		}
		if err != nil {
			return fmt.Errorf("read %s: %w", bundle, err)
		}
		if header.Typeflag != tar.TypeReg || !strings.HasSuffix("/"+path.Clean(header.Name), "/"+bundleIndexPath) {
			continue
		}
		var signed struct {
			Index     []byte `json:"index"`
			Signature []byte `json:"signature"`
		}
		if err := json.NewDecoder(reader).Decode(&signed); err != nil {
			return fmt.Errorf("decode %s of %s: %w", bundleIndexPath, bundle, err)
		}
		if _, err := cache.StoreIndex(keys, s.now(), signed.Index, signed.Signature); !errors.Is(err, release.ErrIndexReplayed) {
			return err
		}
		return nil
	}
}

// fillUpdateCheck fills the releases newer than the installed release.
func fillUpdateCheck(result *UpdateCheck, index *release.Index, today string) {
	result.Available = []release.IndexEntry{}
	if entry, ok := index.Entry(result.Installed); ok {
		result.Withdrawn = entry.Withdrawn
	}
	for _, entry := range index.Releases {
		if result.Installed != "" && release.ValidVersion(result.Installed) && release.Compare(entry.Version, result.Installed) <= 0 {
			if entry.Version == result.Installed {
				result.SupportedUntil = entry.SupportedUntil
				result.Unsupported = entry.SupportedUntil != "" && entry.SupportedUntil < today
			}
			continue
		}
		if entry.Withdrawn != "" {
			continue
		}
		result.Available = append(result.Available, entry)
		result.SecurityFix = result.SecurityFix || entry.SecurityFix
	}
	if latest, ok := index.Latest(); ok {
		result.Latest = latest.Version
	}
}

func printUpdateCheck(w io.Writer, result UpdateCheck) error {
	installed := firstNonEmpty(result.Installed, "unknown")
	if result.Withdrawn != "" {
		next := ""
		if len(result.Available) > 0 {
			next = result.Latest
		}
		_, _ = fmt.Fprintln(w, withdrawnWarning(installed, result.Withdrawn, next))
	}
	if result.SupportedUntil != "" && !result.Unsupported {
		_, _ = fmt.Fprintf(w, "Nullify supports %s until %s.\n", installed, result.SupportedUntil)
	}
	if len(result.Available) == 0 {
		if result.IndexStale {
			_, _ = fmt.Fprintf(w, "The %s has no release after %s. %s\n", result.describe(), installed, staleIndexNote)
		} else {
			_, _ = fmt.Fprintf(w, "Installed %s is the newest release the licence allows (%s).\n", installed, result.describe())
		}
		if result.Unsupported {
			_, _ = fmt.Fprintf(w, "The support window of %s has ended: ask Nullify for a licence that allows a newer release.\n", installed)
		}
		return nil
	}
	_, _ = fmt.Fprintf(w, "Installed %s; %d newer releases (%s):\n", installed, len(result.Available), result.describe())
	for _, entry := range result.Available {
		flags := ""
		if entry.SecurityFix {
			flags += " [security fix]"
		}
		if entry.MinUpgradeFrom != "" {
			flags += " (upgrades from " + entry.MinUpgradeFrom + " or later)"
		}
		_, _ = fmt.Fprintf(w, "  %s  published %s%s\n", entry.Version, entry.PublishedAt.UTC().Format("2006-01-02"), flags)
	}
	if result.IndexStale {
		_, _ = fmt.Fprintln(w, staleIndexNote)
	}
	if result.Unsupported {
		_, _ = fmt.Fprintf(w, "The support window of %s has ended: upgrade.\n", installed)
	}
	_, err := fmt.Fprintf(w, "Read the notes: nullify selfhosted update notes --to %s\n", result.Latest)
	return err
}

// ReleaseNotes are the notes and upgrade rules of one release.
type ReleaseNotes struct {
	Version         string   `json:"version"`
	SecurityFix     bool     `json:"securityFix"`
	MinUpgradeFrom  string   `json:"minUpgradeFrom,omitempty"`
	RequiredActions []string `json:"requiredActions"`
	NewValues       []string `json:"newValues"`
	RemovedValues   []string `json:"removedValues"`
	// TenantMigrations and VulnDatabaseMigrations are the database migrations
	// that the release adds (release.json schema 4).
	TenantMigrations       []string `json:"tenantMigrations,omitempty"`
	VulnDatabaseMigrations []string `json:"vulnDatabaseMigrations,omitempty"`
	Notes                  string   `json:"notes"`
}

// UpdateNotes is the data of nullify selfhosted update notes.
type UpdateNotes struct {
	indexOrigin
	From     string         `json:"from,omitempty"`
	To       string         `json:"to"`
	Releases []ReleaseNotes `json:"releases"`
}

func updateNotesCommand(s *settings) *cobra.Command {
	var from, to string
	var offline bool
	cmd := &cobra.Command{
		Use:   "notes",
		Short: "Print the release notes and required actions of every release after --from up to --to",
		Long: "notes downloads and checks release.json and the release notes of each release after --from (default the\n" +
			"installed release) up to --to (default the newest release), and prints the notes and the required actions.\n" +
			"--offline and an air-gapped install read the release cache only.",
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			from, to = strings.TrimPrefix(from, "v"), strings.TrimPrefix(to, "v")
			keys, err := s.releaseKeys()
			if err != nil {
				return err
			}
			cache, err := s.releaseCache()
			if err != nil {
				return err
			}

			checked, err := s.readIndex(cmd, offline)
			if err != nil {
				return err
			}
			index := checked.index

			if from == "" {
				facts, _, _, err := s.installedVersion(cmd.Context(), cmd)
				if err != nil {
					_, _ = fmt.Fprintf(cmd.ErrOrStderr(), "nullify selfhosted: installed version unknown, printing every release up to --to: %v\n", err)
				}
				from = facts.Version
			}
			if to == "" {
				latest, ok := index.Latest()
				if !ok {
					return fmt.Errorf("%w: the release index is empty", release.ErrNotEntitled)
				}
				to = latest.Version
			}
			lower := firstNonEmpty(from, "0.0.0")
			entries := index.Between(lower, to)
			if len(entries) == 0 && from != "" && release.Compare(from, to) == 0 {
				return emit(cmd, UpdateNotes{indexOrigin: checked.indexOrigin, From: from, To: to, Releases: []ReleaseNotes{}}, func(w io.Writer) error {
					if checked.IndexStale {
						_, err := fmt.Fprintf(w, "The %s has no release after %s. %s\n", checked.describe(), from, staleIndexNote)
						return err
					}
					_, err := fmt.Fprintf(w, "Release %s is up to date: there is no newer release (%s).\n", from, checked.describe())
					return err
				})
			}
			if len(entries) == 0 {
				return fmt.Errorf("%w: no release after %s up to %s", ErrInvalidOption, lower, to)
			}

			result := UpdateNotes{indexOrigin: checked.indexOrigin, From: from, To: to, Releases: []ReleaseNotes{}}
			var missing []string
			for _, entry := range entries {
				m, err := cache.Manifest(keys, s.now(), entry.Version)
				if errors.Is(err, release.ErrNotCached) && checked.channel != nil {
					var downloaded *release.Downloaded
					if downloaded, err = checked.channel.Download(cmd.Context(), entry.Version); err == nil {
						m = downloaded.Manifest
					}
				}
				if errors.Is(err, release.ErrNotCached) {
					missing = append(missing, entry.Version)
					continue
				}
				if err != nil {
					return fmt.Errorf("read release %s: %w", entry.Version, err)
				}
				notes, err := releaseNotes(cache, m)
				if err != nil {
					return err
				}
				notes.SecurityFix = entry.SecurityFix
				result.Releases = append(result.Releases, notes)
			}
			if len(result.Releases) == 0 && len(missing) > 0 {
				return fmt.Errorf("read release %s: %w", missing[0], release.ErrNotCached)
			}
			if len(missing) > 0 {
				_, _ = fmt.Fprintf(cmd.ErrOrStderr(), "nullify selfhosted: warning: release notes for %s are not in the local cache and were skipped\n", strings.Join(missing, ", "))
			}
			return emit(cmd, result, func(w io.Writer) error { return printNotes(w, result) })
		},
	}
	cmd.Flags().StringVar(&from, "from", "", "the release you upgrade from (default the installed release)")
	cmd.Flags().StringVar(&to, "to", "", "the release you upgrade to (default the newest release)")
	cmd.Flags().BoolVar(&offline, "offline", false, "read the release cache only; make no network call")
	return cmd
}

// releaseNotes reads the cached notes of m, which the download checked
// against release.json.
func releaseNotes(cache *release.Cache, m *release.Manifest) (ReleaseNotes, error) {
	notes := ReleaseNotes{Version: m.Version, RequiredActions: []string{}, NewValues: []string{}, RemovedValues: []string{}}
	if m.Upgrade != nil {
		notes.MinUpgradeFrom = m.Upgrade.MinUpgradeFrom
		notes.RequiredActions = append(notes.RequiredActions, m.Upgrade.RequiredActions...)
		notes.NewValues = append(notes.NewValues, m.Upgrade.NewValues...)
		notes.RemovedValues = append(notes.RemovedValues, m.Upgrade.RemovedValues...)
		notes.TenantMigrations = m.Upgrade.Migrations.Tenant.Added
		notes.VulnDatabaseMigrations = m.Upgrade.Migrations.VulnDatabase.Added
	}
	if m.Notes == nil {
		notes.Notes = "(release " + m.Version + " has no release notes)"
		return notes, nil
	}
	raw, err := cache.ReadFile(m.Version, m.Notes.File)
	if err != nil {
		return ReleaseNotes{}, fmt.Errorf("read the notes of %s: %w", m.Version, err)
	}
	notes.Notes = strings.TrimSpace(string(raw))
	return notes, nil
}

func printNotes(w io.Writer, result UpdateNotes) error {
	for _, notes := range result.Releases {
		header := "## " + notes.Version
		if notes.SecurityFix {
			header += " (security fix)"
		}
		_, _ = fmt.Fprintf(w, "%s\n\n", header)
		if len(notes.RequiredActions) > 0 {
			_, _ = fmt.Fprintln(w, "Required actions:")
			for _, action := range notes.RequiredActions {
				_, _ = fmt.Fprintf(w, "  - %s\n", action)
			}
			_, _ = fmt.Fprintln(w)
		}
		if len(notes.NewValues)+len(notes.RemovedValues) > 0 {
			_, _ = fmt.Fprintf(w, "Values: %d new, %d removed\n\n", len(notes.NewValues), len(notes.RemovedValues))
		}
		if line := migrationLine(notes.TenantMigrations, notes.VulnDatabaseMigrations); line != "" {
			_, _ = fmt.Fprintf(w, "%s\n\n", line)
		}
		_, _ = fmt.Fprintf(w, "%s\n\n", notes.Notes)
	}
	return nil
}

// migrationLine describes the database migrations that a release adds, or
// returns "" when it adds none.
func migrationLine(tenant, vulnDatabase []string) string {
	var parts []string
	for _, db := range []struct {
		name  string
		added []string
	}{{"tenant database", tenant}, {"vulnerability database", vulnDatabase}} {
		if len(db.added) > 0 {
			parts = append(parts, fmt.Sprintf("%d for the %s (%s)", len(db.added), db.name, strings.Join(db.added, ", ")))
		}
	}
	if len(parts) == 0 {
		return ""
	}
	return "Database migrations: " + strings.Join(parts, "; ") + ". Migrations run forward only."
}
