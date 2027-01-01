package operator

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/nullify-platform/cli/selfhosted/release"
)

// ExitUpdateAvailable is the exit code of upgrade --check when a newer
// release is available.
const ExitUpdateAvailable = 10

// ExitValuesRefused is the exit code of upgrade --check when a newer release
// is available and its chart refuses the values of the install.
const ExitValuesRefused = 11

// ExitNeedsAction is the exit code of upgrade --apply and rollback --apply when
// the operation completed and the release serves, but a check needs an action that a
// rollback does not replace.
const ExitNeedsAction = 12

// The results of the render of the next chart with the values of the install.
const (
	valuesAccepted = "accepted"
	valuesRefused  = "refused"
	valuesUnknown  = "notRendered"
)

// outcomeError is a result that is not a failure, but that sets the exit
// code, for example an update that is available. The JSON envelope of such
// a result has ok true.
type outcomeError struct {
	err  error
	code int
}

func (e *outcomeError) Error() string { return e.err.Error() }
func (e *outcomeError) Unwrap() error { return e.err }

// ExitCode returns the exit code of the outcome.
func (e *outcomeError) ExitCode() int { return e.code }

// isOutcome reports an outcome error.
func isOutcome(err error) bool {
	var outcome *outcomeError
	return errors.As(err, &outcome)
}

// UpgradeCheck is the data of upgrade --check and of an upgrade without a
// target.
type UpgradeCheck struct {
	indexOrigin
	Installed string `json:"installed"`
	// Next is the release that upgrade without --to installs.
	Next string `json:"next,omitempty"`
	// Latest is the newest release of the licence.
	Latest   string `json:"latest,omitempty"`
	UpToDate bool   `json:"upToDate"`
	// SecurityFix is true when a release after the installed one fixes a
	// security problem.
	SecurityFix bool `json:"securityFix"`
	// Path lists the releases that take the install to Latest, one upgrade
	// each, when an upgrade cannot go to Latest directly.
	Path []string `json:"path,omitempty"`
	// NoPath is true when Latest is newer than the installed release, but no
	// release of the licence upgrades from the installed release.
	NoPath bool `json:"noPath,omitempty"`
	// MinUpgradeFrom is the minUpgradeFrom of Latest when NoPath is true.
	MinUpgradeFrom string `json:"minUpgradeFrom,omitempty"`
	// RequiredActions are what a person does before the upgrade to Next.
	RequiredActions []RequiredAction `json:"requiredActions,omitempty"`
	// Withdrawn is why Nullify withdrew the installed release.
	Withdrawn string `json:"withdrawn,omitempty"`
	// SupportedUntil is the last day of support of the installed release (YYYY-MM-DD). It is empty while its
	// support window is open.
	SupportedUntil string `json:"supportedUntil,omitempty"`
	// Unsupported is true when the support window of the installed release has ended.
	Unsupported bool `json:"unsupported,omitempty"`
	// Values is the result of upgrade --check when it renders the chart of
	// Next with the values of the install: accepted, refused or notRendered.
	Values string `json:"values,omitempty"`
	// ValuesDetail is why the chart refuses the values, or why the CLI did not
	// render it.
	ValuesDetail string `json:"valuesDetail,omitempty"`
}

// outcome returns the error with the exit code of a check that found an
// upgrade.
func (c UpgradeCheck) outcome() error {
	if c.Values == valuesRefused {
		return &outcomeError{code: ExitValuesRefused, err: fmt.Errorf("release %s is available, and its chart refuses the values of the install", c.Next)}
	}
	return &outcomeError{code: ExitUpdateAvailable, err: fmt.Errorf("release %s is available (installed %s)", c.Next, c.Installed)}
}

// renderNext renders the verified chart of the next release with the values
// of the install, and records in c whether the chart accepts them. It changes
// nothing in the cluster.
func (c *UpgradeCheck) renderNext(ctx context.Context, k *kube, src releaseSource, o upgradeOptions) {
	err := renderUpgrade(ctx, k, src, c.Next, o)
	switch {
	case err == nil:
		c.Values = valuesAccepted
	case chartRefusal(err):
		c.Values, c.ValuesDetail = valuesRefused, err.Error()
	default:
		c.Values, c.ValuesDetail = valuesUnknown, err.Error()
	}
}

func renderUpgrade(ctx context.Context, k *kube, src releaseSource, to string, o upgradeOptions) error {
	if err := requireTools("helm"); err != nil {
		return err
	}
	quiet := *k
	quiet.stdout = io.Discard
	target, err := resolveTarget(ctx, &quiet, src, to, o.cliVersion)
	if err != nil {
		return err
	}
	path, _, remove, err := privateChart(target.chart, target.sha256)
	if err != nil {
		return err
	}
	defer remove()

	o.release.chart = chartSource{ref: path}
	removeLicenseValues, err := addLicenseValues(ctx, k, o.license, &o.release, o.release.values)
	if err != nil {
		return err
	}
	defer removeLicenseValues()
	installed := true
	if record, recErr := k.installRecord(ctx); recErr == nil && record == recordFacts {
		if len(o.release.values) == 0 {
			return errors.New("pass the GitOps values files with -f to check the installed values")
		}
		installed = false
	}
	_, err = plannedRelease(ctx, k, o.release, installed)
	return err
}

// chartRefusal reports whether helm failed because a template or the schema
// of the chart refused the values, and not because helm could not run.
func chartRefusal(err error) bool {
	text := err.Error()
	for _, refusal := range []string{"execution error at", "values don't meet the specifications of the schema", "error calling", "YAML parse error on"} {
		if strings.Contains(text, refusal) {
			return true
		}
	}
	return false
}

// noPathError is the error of a check with no upgrade path.
func (c UpgradeCheck) noPathError() error {
	return fmt.Errorf("%w: no release of the licence upgrades from %s; release %s upgrades only from %s or later. Ask Nullify for a release that upgrades from %s",
		release.ErrUpgradePath, c.Installed, c.Latest, c.MinUpgradeFrom, c.Installed)
}

// upgradePath returns the releases from installed to the newest release of
// the index, one upgrade each: each step is the newest release whose
// minUpgradeFrom allows an upgrade from the step before. No step is a
// withdrawn release.
func upgradePath(index *release.Index, installed string) []string {
	var path []string
	from := installed
	for {
		next := ""
		for _, entry := range index.Releases {
			if entry.Withdrawn != "" {
				continue
			}
			if release.Compare(entry.Version, from) <= 0 {
				continue
			}
			if entry.MinUpgradeFrom != "" && release.Compare(from, entry.MinUpgradeFrom) < 0 {
				continue
			}
			if next == "" || release.Compare(entry.Version, next) > 0 {
				next = entry.Version
			}
		}
		if next == "" {
			return path
		}
		path = append(path, next)
		from = next
	}
}

// checkUpgrade compares the installed release with the release index of the
// licence.
func checkUpgrade(ctx context.Context, k *kube, src releaseSource, now time.Time) (UpgradeCheck, error) {
	installed, err := installedVersion(ctx, k)
	if err != nil {
		return UpgradeCheck{}, err
	}
	index, err := src.Index(ctx)
	if err != nil {
		return UpgradeCheck{}, fmt.Errorf("%w. On an air-gapped install, import the release bundle first: nullify selfhosted bundle import <nullify-<version>-offline-<arch>.tar>", err)
	}
	check := compareIndex(index, installed)
	if check.SupportedUntil != "" {
		check.Unsupported = check.SupportedUntil < now.UTC().Format("2006-01-02")
	}
	check.indexOrigin = newIndexOrigin(src.Origin(), index, now)
	if check.Next != "" {
		check.RequiredActions = requiredActions(ctx, src, index, installed, check.Next)
	}
	return check, nil
}

// RequiredAction is a step that a person does before an upgrade to Version or later.
type RequiredAction struct {
	Version string `json:"version"`
	Action  string `json:"action"`
}

// requiredActions returns the actions of each release after from up to to. A
// release whose release.json the CLI cannot read is an action itself.
func requiredActions(ctx context.Context, src releaseSource, index *release.Index, from, to string) []RequiredAction {
	var actions []RequiredAction
	for _, entry := range index.Between(from, to) {
		m, err := src.Manifest(ctx, entry.Version)
		if err != nil {
			actions = append(actions, RequiredAction{entry.Version, fmt.Sprintf("the actions of this release cannot be read, so read its release notes: %v", err)})
			continue
		}
		if m.Upgrade == nil {
			continue
		}
		for _, action := range m.Upgrade.RequiredActions {
			actions = append(actions, RequiredAction{entry.Version, action})
		}
	}
	return actions
}

func printRequiredActions(w io.Writer, actions []RequiredAction) {
	if len(actions) == 0 {
		return
	}
	_, _ = fmt.Fprintln(w, "Required actions before the upgrade:")
	for _, action := range actions {
		_, _ = fmt.Fprintln(w, "  - "+action.Version+": "+action.Action)
	}
}

const acceptActionsFlag = "accept-required-actions"

// confirmActions asks whether the required actions of the upgrade to release
// to are done. accepted is the release of --accept-required-actions. Nobody can
// answer without a terminal or with --yes.
func confirmActions(ctx context.Context, k *kube, in io.Reader, to, accepted string, yes bool, actions []RequiredAction) error {
	if len(actions) == 0 || accepted == to {
		return nil
	}
	if yes || noTerminal(in) {
		return fmt.Errorf("%w: do the required actions of the upgrade to %s that are listed above, then run the same command with --%s %s. Nothing changed", ErrPersonNeeded, to, acceptActionsFlag, to)
	}
	_, _ = fmt.Fprintf(k.stderr, "Are the required actions above done? Type the target release (%s) to continue: ", to)
	return untilDone(ctx.Done(), func() error { return confirm(in, to) })
}

// noteOldBackups names the backups that earlier upgrades wrote to the default
// folder of this machine, and deletes them with remove. It leaves out the one in
// keep, the backup of this upgrade.
func noteOldBackups(ctx context.Context, k *kube, keep string, remove bool) error {
	id, err := clusterID(ctx, k)
	if err != nil {
		return err
	}
	dir, err := installDir(k, id)
	if err != nil {
		return err
	}
	folder := filepath.Join(dir, "backups")
	if _, err := os.Stat(folder); errors.Is(err, os.ErrNotExist) {
		return nil
	}
	backups, err := listBackups(folder)
	if err != nil {
		return err
	}
	backups = slices.DeleteFunc(backups, func(b listedBackup) bool {
		return b.Manifest.Release != k.release || keep != "" && (keep == b.Path || strings.HasPrefix(keep, b.Path+string(filepath.Separator)))
	})
	if len(backups) == 0 {
		return nil
	}

	var size int64
	var lines []string
	for _, b := range backups {
		bytes, err := folderSize(b.Path)
		if err != nil {
			return err
		}
		size += bytes
		lines = append(lines, fmt.Sprintf("  %s (%d MiB)", b.Path, bytes>>20))
		if remove {
			if err := os.RemoveAll(b.Path); err != nil {
				return fmt.Errorf("delete the old backup %s: %w", b.Path, err)
			}
		}
	}
	what := "backups of earlier upgrades on this machine: %d (%d MiB). The database dumps in them are not encrypted. Delete those that you do not need, or run the next upgrade with --delete-old-backups:\n%s\n"
	if remove {
		what = "deleted backups of earlier upgrades: %d (%d MiB)\n%s\n"
	}
	_, _ = fmt.Fprintf(k.stderr, "nullify selfhosted: "+what, len(backups), size>>20, strings.Join(lines, "\n"))
	return nil
}

func folderSize(dir string) (int64, error) {
	var size int64
	err := filepath.WalkDir(dir, func(_ string, entry os.DirEntry, err error) error {
		if err != nil || entry.IsDir() {
			return err
		}
		info, err := entry.Info()
		if err != nil {
			return err
		}
		size += info.Size()
		return nil
	})
	if err != nil {
		return 0, fmt.Errorf("read the size of %s: %w", dir, err)
	}
	return size, nil
}

// compareIndex compares the installed release with the release index.
func compareIndex(index *release.Index, installed string) UpgradeCheck {
	check := UpgradeCheck{Installed: installed, UpToDate: true}
	if entry, ok := index.Entry(installed); ok {
		check.Withdrawn = entry.Withdrawn
		check.SupportedUntil = entry.SupportedUntil
	}
	latest, ok := index.Latest()
	if ok {
		check.Latest = latest.Version
	}
	check.Path = upgradePath(index, installed)
	if len(check.Path) == 0 && ok && release.Compare(latest.Version, installed) > 0 {
		check.UpToDate, check.NoPath, check.MinUpgradeFrom = false, true, latest.MinUpgradeFrom
	}
	if len(check.Path) > 0 {
		check.Next, check.UpToDate = check.Path[0], false
		for _, entry := range index.Between(installed, check.Path[len(check.Path)-1]) {
			check.SecurityFix = check.SecurityFix || entry.SecurityFix
		}
	}
	return check
}

// withdrawnWarning is the warning of an install that runs a withdrawn release.
// next is a newer release of the licence, or empty.
func withdrawnWarning(installed, reason, next string) string {
	fix := "No newer release is available to this licence: ask Nullify which release to use."
	if next != "" {
		fix = "Release " + next + " is available: nullify selfhosted upgrade shows the upgrade."
	}
	return fmt.Sprintf("WARNING: Nullify withdrew the installed release %s: %s. The install continues to work. %s", installed, reason, fix)
}

func (c UpgradeCheck) print(w io.Writer) {
	if c.Withdrawn != "" {
		_, _ = fmt.Fprintln(w, withdrawnWarning(c.Installed, c.Withdrawn, c.Next))
	}
	if c.SupportedUntil != "" && !c.Unsupported {
		_, _ = fmt.Fprintf(w, "Nullify supports %s until %s.\n", c.Installed, c.SupportedUntil)
	}
	if c.NoPath {
		_, _ = fmt.Fprintf(w, "No upgrade path from release %s: release %s, the newest release of the licence, upgrades only from %s or later, and no release of the licence upgrades from %s. Ask Nullify for a release that upgrades from %s.\n",
			c.Installed, c.Latest, c.MinUpgradeFrom, c.Installed, c.Installed)
		if c.Unsupported {
			_, _ = fmt.Fprintf(w, "The support window of %s has ended.\n", c.Installed)
		}
		return
	}
	if c.UpToDate && c.IndexStale {
		_, _ = fmt.Fprintf(w, "The %s has no release after %s. %s\n", c.describe(), c.Installed, staleIndexNote)
		if c.Unsupported {
			_, _ = fmt.Fprintf(w, "The support window of %s has ended.\n", c.Installed)
		}
		return
	}
	if c.UpToDate {
		_, _ = fmt.Fprintf(w, "Release %s is up to date (the newest release of the licence is %s; %s).\n", c.Installed, firstNonEmpty(c.Latest, c.Installed), c.describe())
		if c.Unsupported {
			_, _ = fmt.Fprintf(w, "The support window of %s has ended: ask Nullify for a licence that allows a newer release.\n", c.Installed)
		}
		return
	}
	security := ""
	if c.SecurityFix {
		security = " It includes security fixes."
	}
	_, _ = fmt.Fprintf(w, "Release %s is installed; release %s is available (%s).%s\n", c.Installed, c.Next, c.describe(), security)
	if c.Unsupported {
		_, _ = fmt.Fprintf(w, "The support window of %s has ended: upgrade to %s.\n", c.Installed, c.Next)
	}
	if c.IndexStale {
		_, _ = fmt.Fprintln(w, staleIndexNote)
	}
	printRequiredActions(w, c.RequiredActions)
	switch c.Values {
	case valuesAccepted:
		_, _ = fmt.Fprintf(w, "The chart of release %s accepts the values of the install.\n", c.Next)
	case valuesRefused:
		_, _ = fmt.Fprintf(w, "The chart of release %s refuses the values of the install, so the upgrade would stop before it changes anything: %s\n"+
			"Change the values in a values file, check them with nullify selfhosted upgrade -f <file>, then run the upgrade with --apply and the same file.\n", c.Next, c.ValuesDetail)
		return
	case valuesUnknown:
		_, _ = fmt.Fprintf(w, "The new chart was not rendered: %s. Run nullify selfhosted upgrade without --apply before the maintenance window.\n", c.ValuesDetail)
	}
	if len(c.Path) > 1 {
		_, _ = fmt.Fprintf(w, "Release %s needs the upgrades %s, one at a time: nullify selfhosted upgrade --apply installs %s.\n",
			c.Path[len(c.Path)-1], strings.Join(c.Path, ", then "), c.Next)
		return
	}
	_, _ = fmt.Fprintln(w, "nullify selfhosted upgrade shows the release notes; nullify selfhosted upgrade --apply installs it.")
}

// defaultBackup sets the backup directory and the recipient of an upgrade
// that names none: a new directory under ~/.nullify/selfhosted/installs and
// the backup certificate that setup keeps in the cluster.
func defaultBackup(ctx context.Context, k *kube, o *upgradeOptions, from, to string) error {
	id, err := clusterID(ctx, k)
	if err != nil {
		return err
	}
	dir, err := installDir(k, id)
	if err != nil {
		return err
	}
	if o.backup.recipient == "" && o.backupRecipientNew != "" {
		_, keyPath, err := newBackupRecipient(o.backupRecipientNew, k.release, time.Now())
		if err != nil {
			return err
		}
		o.backup.recipient = filepath.Join(o.backupRecipientNew, "backup-recipient.pem")
		_, _ = fmt.Fprintf(k.stderr, "nullify selfhosted: wrote the backup private key %s (mode 0600) and its certificate %s. "+
			"Keep the private key, and a copy away from this machine: a restore or rollback of the backup needs it, and nobody can make it again. "+
			"Pass --backup-recipient %s to later upgrades\n", keyPath, o.backup.recipient, o.backup.recipient)
	}
	if o.backup.recipient == "" {
		if o.backup.recipient, err = setupRecipient(ctx, k); err != nil {
			return err
		}
	}
	if o.backup.recipient == "" {
		return fmt.Errorf("%w: upgrade --apply takes a backup first and needs the certificate to encrypt it to, and setup on this cluster saved none. "+
			"Pass --backup-recipient <cert.pem> of a key pair that you keep (the restore needs its private key), "+
			"or --backup-recipient-new <dir> to make one: the CLI writes the private key backup-key.pem (mode 0600) and the certificate backup-recipient.pem there, and you keep the private key. "+
			"With provider snapshots, pass --no-backup instead; the preview prints how to confirm it", ErrInvalidOption)
	}
	if o.release.backupDir == "" {
		o.release.backupDir = filepath.Join(dir, "backups", fmt.Sprintf("%s-to-%s-%s", firstNonEmpty(from, "installed"), firstNonEmpty(to, "chart"), time.Now().UTC().Format("20060102T150405Z")))
		_, _ = fmt.Fprintf(k.stderr, "nullify selfhosted: the backup before the upgrade goes to %s\n", o.release.backupDir)
	}
	return nil
}

// setupRecipient writes the backup certificate that setup keeps in the
// cluster to the directory of the install on this machine and returns its
// path, or "" when setup saved none.
func setupRecipient(ctx context.Context, k *kube) (string, error) {
	state, err := readSetupState(ctx, k)
	if err != nil || state == nil || len(state.recipient) == 0 {
		return "", err
	}
	id, err := clusterID(ctx, k)
	if err != nil {
		return "", err
	}
	dir, err := installDir(k, id)
	if err != nil {
		return "", err
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return "", fmt.Errorf("create %s: %w", dir, err)
	}
	path := filepath.Join(dir, "backup-recipient.pem")
	return path, writePrivate(path, state.recipient)
}
