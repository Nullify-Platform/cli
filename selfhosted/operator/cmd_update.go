package operator

import (
	"errors"
	"fmt"
	"io"
	"strings"

	"github.com/spf13/cobra"

	"github.com/nullify-platform/cli/selfhosted/release"
)

// UpdateCheck is the data of nullify selfhosted update check.
type UpdateCheck struct {
	// Source is "distribution" for a fresh signed index or "cache" for the
	// cached index.
	Source    string `json:"source"`
	Installed string `json:"installed,omitempty"`
	Latest    string `json:"latest,omitempty"`
	// Available are the releases newer than Installed (all releases when
	// Installed is unknown), oldest first.
	Available []release.IndexEntry `json:"available"`
	// SecurityFix is true when a release of Available fixes a security issue.
	SecurityFix bool `json:"securityFix"`
	// Unsupported is true when the support window of Installed has ended.
	Unsupported bool `json:"unsupported"`
	// Withdrawn is why Nullify withdrew Installed.
	Withdrawn string `json:"withdrawn,omitempty"`
	Registry  string `json:"registry,omitempty"`
}

func updateCommand(s *settings) *cobra.Command {
	cmd := &cobra.Command{
		Use:   "update",
		Short: "Check for new releases and read their release notes",
		Long: "update check and update notes read the signed release index of the distribution service with the licence\n" +
			"credential, or the cached index with --offline and on an air-gapped install. nullify selfhosted upgrade\n" +
			"installs a release.",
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
			"reads the cached index only (from an earlier check or nullify selfhosted bundle import).",
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			result := UpdateCheck{Installed: strings.TrimPrefix(installed, "v")}
			var index *release.Index
			useCache := offline || !s.installProfile().CanCallDistribution()
			if !useCache && s.clusterIsAirgapped(cmd.Context(), cmd) {
				useCache = true
			}
			var ch *release.Channel
			if !useCache {
				var err error
				ch, err = s.commandChannel(cmd.Context(), cmd, forOperation)
				if errors.Is(err, errAirgapped) {
					useCache = true
				} else if err != nil {
					return err
				}
			}
			if useCache {
				keys, err := s.releaseKeys()
				if err != nil {
					return err
				}
				cache, err := s.releaseCache()
				if err != nil {
					return err
				}
				if index, err = cache.Index(keys, s.now()); err != nil {
					return fmt.Errorf("read the cached release index: %w", err)
				}
				result.Source = "cache"
			} else {
				releases, err := ch.Check(cmd.Context())
				if err != nil {
					return err
				}
				index, result.Source, result.Registry = releases.Index, "distribution", releases.Registry
			}

			if result.Installed == "" {
				facts, _, _, err := s.installedVersion(cmd.Context(), cmd)
				if err != nil {
					_, _ = fmt.Fprintf(cmd.ErrOrStderr(), "nullify selfhosted: installed version unknown: %v\n", err)
				}
				result.Installed = facts.Version
			}
			fillUpdateCheck(&result, index, s.now().UTC().Format("2006-01-02"))
			return emit(cmd, result, func(w io.Writer) error { return printUpdateCheck(w, result) })
		},
	}
	cmd.Flags().BoolVar(&offline, "offline", false, "read the cached release index only; make no network call")
	cmd.Flags().StringVar(&installed, "installed", "", "installed release version (default read from --host or the cluster)")
	return cmd
}

// fillUpdateCheck fills the releases newer than the installed release.
func fillUpdateCheck(result *UpdateCheck, index *release.Index, today string) {
	result.Available = []release.IndexEntry{}
	if entry, ok := index.Entry(result.Installed); ok {
		result.Withdrawn = entry.Withdrawn
	}
	for _, entry := range index.Releases {
		if result.Installed != "" && release.ValidVersion(result.Installed) && release.Compare(entry.Version, result.Installed) <= 0 {
			if entry.Version == result.Installed && entry.SupportedUntil != "" && entry.SupportedUntil < today {
				result.Unsupported = true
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
	if len(result.Available) == 0 {
		_, _ = fmt.Fprintf(w, "Installed %s is the newest release the licence allows (index from the %s).\n", installed, result.Source)
		if result.Unsupported {
			_, _ = fmt.Fprintf(w, "The support window of %s has ended: ask Nullify for a licence that allows a newer release.\n", installed)
		}
		return nil
	}
	_, _ = fmt.Fprintf(w, "Installed %s; %d newer releases (index from the %s):\n", installed, len(result.Available), result.Source)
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
			useCache := offline || !s.installProfile().CanCallDistribution()
			if !useCache && s.clusterIsAirgapped(cmd.Context(), cmd) {
				useCache = true
			}
			keys, err := s.releaseKeys()
			if err != nil {
				return err
			}
			cache, err := s.releaseCache()
			if err != nil {
				return err
			}

			var ch *release.Channel
			var index *release.Index
			if !useCache {
				ch, err = s.commandChannel(cmd.Context(), cmd, forOperation)
				if errors.Is(err, errAirgapped) {
					useCache = true
				} else if err != nil {
					return err
				}
			}
			if useCache {
				if index, err = cache.Index(keys, s.now()); err != nil {
					return fmt.Errorf("read the cached release index: %w", err)
				}
			} else {
				releases, err := ch.Check(cmd.Context())
				if err != nil {
					return err
				}
				index = releases.Index
			}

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
				return emit(cmd, UpdateNotes{From: from, To: to, Releases: []ReleaseNotes{}}, func(w io.Writer) error {
					_, err := fmt.Fprintf(w, "Release %s is up to date: there is no newer release.\n", from)
					return err
				})
			}
			if len(entries) == 0 {
				return fmt.Errorf("%w: no release after %s up to %s", ErrInvalidOption, lower, to)
			}

			result := UpdateNotes{From: from, To: to, Releases: []ReleaseNotes{}}
			for _, entry := range entries {
				m, err := cache.Manifest(keys, s.now(), entry.Version)
				if errors.Is(err, release.ErrNotCached) && ch != nil {
					var downloaded *release.Downloaded
					if downloaded, err = ch.Download(cmd.Context(), entry.Version); err == nil {
						m = downloaded.Manifest
					}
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
