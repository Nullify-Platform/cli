package operator

import (
	"cmp"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/nullify-platform/cli/selfhosted/release"
	"github.com/nullify-platform/cli/selfhosted/trust"
)

// Upgrade steps, in order. resolve and verify run before the journal starts.
const (
	stepPreflight = "preflight"
	stepQuiesce   = "quiesce"
	stepBackup    = "backup"
	stepMoveStore = "move-object-store"
	stepSecrets   = "secrets"
	stepUpgrade   = "upgrade"
	stepCheck     = "check"
	stepResume    = "resume"
	stepMigrate   = "migrate"
	stepRestore   = "restore"
	stepRollback  = "rollback"
	stepInstall   = "install"
)

// retryDelay is the wait before the one retry of a release download whose
// signature or pin does not match: the index and its signature are two
// objects that a promotion writes one after the other.
var retryDelay = 3 * time.Second

// upgradeOptions are the inputs of nullify selfhosted upgrade.
type upgradeOptions struct {
	release       releaseOptions
	timeoutGiven  bool
	backup        backupOptions
	to            string
	apply         bool
	resume        bool
	noBackup      bool
	noMaintenance bool
	// stopImport accepts that maintenance mode stops the first vulnerability
	// data import.
	stopImport bool
	// stopWork accepts that maintenance mode stops running scans and tasks.
	stopWork bool
	// acceptActions is the release whose required actions are done.
	acceptActions string
	// backupInCluster makes the backup before the upgrade a run of the backup
	// CronJob of the release.
	backupInCluster bool
	// deleteOldBackups deletes the backups of earlier upgrades.
	deleteOldBackups bool
	// found, when set, receives what the run learns for the JSON result.
	found      *upgradeFindings
	skipVerify bool
	// noRollback keeps a failed upgrade in maintenance mode instead of the
	// automatic rollback.
	noRollback bool
	// allowRemovedValues accepts values files that leave out settings of the
	// installed release.
	allowRemovedValues bool
	// allowDataStoreChange lets the values move a data store into or out of
	// the cluster.
	allowDataStoreChange bool
	// moveObjectStore copies the files of the object store in the cluster to the
	// external one of the values.
	moveObjectStore bool
	// postgresChange is set for a configuration change that gives the bundled
	// PostgreSQL new settings.
	postgresChange *postgresChange
	// noteless is true for config set, which prints the change itself.
	noteless       bool
	yes            bool
	confirmRelease string
	testTimeout    string
	cliVersion     string
	// license is the --license file. Without it, the licence comes from the
	// licence Secret of the release.
	license string
	// backupVulnDatabase keeps the vulnerability database in the backup
	// before the upgrade.
	backupVulnDatabase bool
	// backupSkipVulnDatabase leaves the vulnerability database out of the
	// backup before the upgrade, also when the upgrade may migrate it.
	backupSkipVulnDatabase bool
	// backupRecipientNew is the directory of a new backup key pair that the
	// backup before the upgrade is encrypted to.
	backupRecipientNew string
	// repeatFlags are the flags that a resume needs again, as commandLine prints
	// them.
	repeatFlags string
	// sourceGiven tells that the operator gave a flag of releaseSourceFlags, also
	// one that repeatFlags leaves out.
	sourceGiven bool
}

// upgradeFindings is what an upgrade reports beside its steps.
type upgradeFindings struct {
	actions []RequiredAction
	// git is the change for the Git repository of a release that a GitOps
	// controller manages.
	git *GitChange
}

// releaseSource gives releases whose signatures and digests are checked.
type releaseSource interface {
	// Index returns the signed release index, with only the releases that the
	// licence may use.
	Index(ctx context.Context) (*release.Index, error)
	// Origin returns where Index comes from: originDistribution or originCache.
	Origin() string
	// Manifest returns the verified release.json of version.
	Manifest(ctx context.Context, version string) (*release.Manifest, error)
	// Notes returns the release notes of m, checked against release.json.
	Notes(ctx context.Context, m *release.Manifest) ([]byte, error)
	// Chart returns the path of the chart archive of m, checked against
	// release.json.
	Chart(ctx context.Context, m *release.Manifest) (string, error)
}

// channelSource reads releases from the local release cache and, with a
// channel, from the distribution service.
type channelSource struct {
	channel *release.Channel
	cache   *release.Cache
	keys    trust.KeySet
	now     func() time.Time
}

func (c *channelSource) Origin() string {
	if c.channel == nil {
		return originCache
	}
	return originDistribution
}

func (c *channelSource) Index(ctx context.Context) (*release.Index, error) {
	if c.channel == nil {
		index, err := c.cache.Index(c.keys, c.now())
		if errors.Is(err, release.ErrNotCached) {
			return nil, fmt.Errorf("%w: no release index; pass --dist-url, or run nullify selfhosted bundle import first", err)
		}
		return index, err
	}
	return retryOnce(ctx, func() (*release.Index, error) {
		releases, err := c.channel.Check(ctx)
		return releases.Index, err
	})
}

func (c *channelSource) Manifest(ctx context.Context, version string) (*release.Manifest, error) {
	m, err := c.cache.Manifest(c.keys, c.now(), version)
	if !errors.Is(err, release.ErrNotCached) || c.channel == nil {
		return m, err
	}
	return retryOnce(ctx, func() (*release.Manifest, error) {
		downloaded, err := c.channel.Download(ctx, version)
		if err != nil {
			return nil, err
		}
		return downloaded.Manifest, nil
	})
}

func (c *channelSource) Notes(_ context.Context, m *release.Manifest) ([]byte, error) {
	if m.Notes == nil {
		return nil, nil
	}
	notes, err := c.cache.ReadFile(m.Version, m.Notes.File)
	if err != nil {
		return nil, err
	}
	if got := sha256Hex(notes); got != m.Notes.SHA256 {
		return nil, fmt.Errorf("%w: cached %s of %s has sha256 %s, release.json pins %s", release.ErrDigestMismatch, m.Notes.File, m.Version, got, m.Notes.SHA256)
	}
	return notes, nil
}

func (c *channelSource) Chart(ctx context.Context, m *release.Manifest) (string, error) {
	dir, err := c.cache.Dir(m.Version)
	if err != nil {
		return "", err
	}
	path := filepath.Join(dir, release.ChartArchiveName(m.Version))
	archive, err := os.ReadFile(path)
	switch {
	case err == nil:
		if err := release.CheckChartArchive(m, archive); err != nil {
			return "", fmt.Errorf("cached chart %s: %w", path, err)
		}
		return path, nil
	case !errors.Is(err, os.ErrNotExist):
		return "", fmt.Errorf("read the cached chart: %w", err)
	case c.channel == nil:
		return "", fmt.Errorf("%w: chart of %s; pass --dist-url, or run nullify selfhosted bundle import first", release.ErrNotCached, m.Version)
	}
	return c.channel.FetchChart(ctx, m)
}

// retryOnce calls f again after retryDelay when it fails on a signature or a
// pin that does not match, which a promotion that is writing the index can
// cause for a moment.
func retryOnce[T any](ctx context.Context, f func() (T, error)) (T, error) {
	value, err := f()
	if !errors.Is(err, trust.ErrBadSignature) && !errors.Is(err, release.ErrDigestMismatch) {
		return value, err
	}
	if sleepErr := sleep(ctx, retryDelay); sleepErr != nil {
		return value, errors.Join(err, sleepErr)
	}
	return f()
}

func sha256Hex(data []byte) string {
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}

func fileSHA256(path string) (string, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return "", fmt.Errorf("read %s: %w", path, err)
	}
	return sha256Hex(data), nil
}

// installedVersion returns the release version that the facts of the release
// report, else the chart version of its current revision.
func installedVersion(ctx context.Context, k *kube) (string, error) {
	if facts, err := readFacts(ctx, k); err == nil && facts.Version != "" {
		return facts.Version, nil
	}
	metadata, err := readReleaseMetadata(ctx, k)
	if err != nil {
		return "", err
	}
	return metadata.Version, nil
}

// upgradeTarget is a resolved and verified release.
type upgradeTarget struct {
	manifest *release.Manifest
	from     string
	chart    string
	sha256   string
	// vulnMigrations names the releases after from up to the target that add
	// migrations to the vulnerability database.
	vulnMigrations []string
	// actions are what a person does before the upgrade.
	actions []RequiredAction
	// keepsSchema is true when the installed release can run on the data of the
	// target.
	keepsSchema bool
}

// resolveTarget finds release to in the signed index, checks its release.json,
// refuses a withdrawn target and a target that this CLI, the facts schema or the upgrade rules do not
// allow, prints the release notes and required actions of every release from
// the installed one to the target, and returns the verified chart archive.
func resolveTarget(ctx context.Context, k *kube, src releaseSource, to, cliVersion string) (*upgradeTarget, error) {
	if !release.ValidVersion(to) {
		return nil, fmt.Errorf("%w: --to %q is not a release version (x.y.z)", ErrInvalidOption, to)
	}
	index, err := src.Index(ctx)
	if err != nil {
		return nil, err
	}
	if err := index.CheckNotWithdrawn(to); err != nil {
		return nil, err
	}
	return verifyTarget(ctx, k, src, index, to, cliVersion)
}

// resumeTarget is resolveTarget for an operation that already started. It
// only warns about a withdrawn release: the database can have the schema of
// the release, and an install without a backup has no other way to continue.
func resumeTarget(ctx context.Context, k *kube, src releaseSource, to, cliVersion string) (*upgradeTarget, error) {
	index, err := src.Index(ctx)
	if err != nil {
		return nil, err
	}
	if err := index.CheckNotWithdrawn(to); err != nil {
		_, _ = fmt.Fprintf(k.stderr, "nullify selfhosted: WARNING: %v. The resume continues, because the operation already started. "+
			"After it, upgrade to another release; or stop now and revert with nullify selfhosted rollback --backup <dir> --apply (it %s)\n", err, replacesData)
	}
	return verifyTarget(ctx, k, src, index, to, cliVersion)
}

// verifyTarget checks release to of index for resolveTarget and resumeTarget.
func verifyTarget(ctx context.Context, k *kube, src releaseSource, index *release.Index, to, cliVersion string) (*upgradeTarget, error) {
	if _, ok := index.Entry(to); !ok {
		return nil, fmt.Errorf("%w: %s is not in the release index of the licence", release.ErrNotEntitled, to)
	}
	m, err := src.Manifest(ctx, to)
	if err != nil {
		return nil, err
	}
	if err := m.CheckCLI(cliVersion); err != nil {
		return nil, err
	}
	if err := m.CheckFactsSchema(supportedFactsSchemas...); err != nil {
		return nil, err
	}

	from, err := installedVersion(ctx, k)
	if err != nil {
		return nil, err
	}
	var installedRules *release.Upgrade
	if entry, ok := index.Entry(from); ok {
		installedRules = &release.Upgrade{MinUpgradeFrom: entry.MinUpgradeFrom, RollbackSafeTo: entry.RollbackSafeTo}
	}
	if err := m.CheckUpgradeFrom(from, installedRules); err != nil {
		return nil, err
	}
	actions := printReleaseNotes(ctx, k.stdout, src, index, from, m)

	chart, err := src.Chart(ctx, m)
	if err != nil {
		return nil, err
	}
	_, _ = fmt.Fprintf(k.stderr, "nullify selfhosted: release %s verified: release.json signature, chart digest %s, chart archive sha256 %s\n", to, m.Chart.Digest, m.Chart.ArchiveSHA256)
	return &upgradeTarget{manifest: m, from: from, chart: chart, sha256: m.Chart.ArchiveSHA256, vulnMigrations: vulnMigrationReleases(ctx, src, index, from, m), actions: actions,
		keepsSchema: m.Upgrade != nil && m.Upgrade.RollbackSafeTo != "" && release.Compare(from, m.Upgrade.RollbackSafeTo) >= 0}, nil
}

// vulnMigrationReleases returns the releases after from up to the target
// that add migrations to the vulnerability database. A release whose
// manifest the CLI cannot read, or that does not list its migrations, is
// returned too: the CLI cannot show that it adds none.
func vulnMigrationReleases(ctx context.Context, src releaseSource, index *release.Index, from string, target *release.Manifest) []string {
	if release.Compare(target.Version, from) <= 0 {
		return nil
	}
	var versions []string
	for _, entry := range index.Between(from, target.Version) {
		m := target
		if entry.Version != target.Version {
			var err error
			if m, err = src.Manifest(ctx, entry.Version); err != nil {
				versions = append(versions, entry.Version)
				continue
			}
		}
		if m.Upgrade == nil || len(m.Upgrade.Migrations.VulnDatabase.Added) > 0 {
			versions = append(versions, entry.Version)
		}
	}
	return versions
}

// printReleaseNotes prints the notes and required actions of each release
// after from up to the target, and returns the actions.
func printReleaseNotes(ctx context.Context, out io.Writer, src releaseSource, index *release.Index, from string, target *release.Manifest) []RequiredAction {
	if release.Compare(target.Version, from) <= 0 {
		_, _ = fmt.Fprintf(out, "release %s is not newer than %s, the installed release: the data stays on the schema of %s\n", target.Version, from, from)
		return nil
	}
	for _, entry := range index.Between(from, target.Version) {
		m := target
		if entry.Version != target.Version {
			var err error
			if m, err = src.Manifest(ctx, entry.Version); err != nil {
				_, _ = fmt.Fprintf(out, "== release %s: notes not available: %v\n", entry.Version, err)
				continue
			}
		}
		_, _ = fmt.Fprintf(out, "== release %s\n", entry.Version)
		if entry.SecurityFix {
			_, _ = fmt.Fprintln(out, "security fix release")
		}
		if notes, err := src.Notes(ctx, m); err != nil {
			_, _ = fmt.Fprintf(out, "notes not available: %v\n", err)
		} else if len(notes) > 0 {
			_, _ = fmt.Fprintln(out, strings.TrimSpace(string(notes)))
		}
		if m.Upgrade != nil {
			if line := migrationLine(m.Upgrade.Migrations.Tenant.Added, m.Upgrade.Migrations.VulnDatabase.Added); line != "" {
				_, _ = fmt.Fprintln(out, line)
			}
		}
	}
	actions := requiredActions(ctx, src, index, from, target.Version)
	printRequiredActions(out, actions)
	return actions
}

// upgradeRun is one run of the upgrade steps of a release.
type upgradeRun struct {
	k       *kube
	o       upgradeOptions
	in      io.Reader
	values  *chartValues
	journal *journal
	want    string
	now     func() time.Time
	// cleanup is the context of the journal writes and of the work after a
	// failure. A signal does not cancel it.
	cleanup context.Context
	// open names the failed checks that a rollback does not repair.
	open []string
	// servedBefore is true when an earlier run started helm upgrade: the new
	// release can have written data since then, and the backup lacks it.
	servedBefore bool
	// helmRan is true when this run started helm upgrade.
	helmRan bool
}

// runUpgrade upgrades the installed release. Without --apply it prints the
// plan and changes nothing. With --apply it runs the steps preflight,
// quiesce, backup, secrets init, helm upgrade, check and resume, and records
// each step in the maintenance journal under the maintenance Lease, so
// --resume continues after the last step that finished.
func runUpgrade(ctx context.Context, k *kube, in io.Reader, o upgradeOptions, src releaseSource) error {
	record, err := k.installRecord(ctx)
	if err != nil {
		return err
	}
	if record == recordNone {
		return missingRelease(ctx, k, "; use nullify selfhosted install")
	}
	owner, err := detectReleaseOwner(ctx, k)
	if err != nil {
		return err
	}
	if owner.IsGitOps() && o.moveObjectStore {
		return fmt.Errorf("%w: --%s is a step of an upgrade that the CLI runs, and %s upgrades release %s. Stop the workloads with nullify selfhosted maintenance on --apply, copy each bucket with the tools of the object store, "+
			"change objectStore in the Git repository and set advanced.allowDataStoreChange to true for that sync. Nothing changed", ErrInvalidOption, moveStoreFlag, owner, k.release)
	}
	if owner.IsGitOps() {
		return upgradeInGit(ctx, k, o, src, owner, record == recordFacts)
	}
	holder := newHolder()

	var j *journal
	want := ""
	var targetManifest *release.Manifest
	var targetDir string
	var vulnMigrations []string
	var actions []RequiredAction
	keepsSchema := false
	removeChart := func() {}
	defer func() { removeChart() }()
	var pendingLeaseHeld bool
	var pendingConfirmed bool
	var pendingHolder string
	defer func() {
		if pendingLeaseHeld {
			_ = freeLock(context.WithoutCancel(ctx), k, pendingHolder, operationUpgrade)
		}
	}()
	switch {
	case o.resume:
		if j, err = resumableJournal(ctx, k, operationUpgrade); err != nil {
			return err
		}
		if o.backup.skipDatabases && !j.migrationsStarted() && !j.SkipDatabases {
			return fmt.Errorf("%w: --backup-skip-databases with --resume is allowed only after the migrations started. "+
				"Before the migrations start, end the upgrade and start a new one (nullify selfhosted maintenance status prints how)", ErrInvalidOption)
		}
		chart, err := resumeChart(ctx, k, j, src, o.cliVersion, o.release.chart.ref, o.release.allowDowngrade)
		if err != nil {
			return err
		}
		removeChart = chart.remove
		o = o.fromJournal(j)
		o.release.chart = chartSource{ref: chart.ref}
		o.release.allowDowngrade = chart.downgrade
		want = j.To
		pendingRev, pendingRecord, err := checkForResume(ctx, k, j, o.release.timeout, time.Now())
		if err != nil {
			return err
		}
		if pendingRev != nil {
			target := firstNonEmpty(j.ChartVersion, j.To)
			if !o.apply {
				_, _ = fmt.Fprintf(k.stdout, "dry run: %s, because the helm command of the earlier run was killed. With --apply, the CLI marks that revision failed in the record of helm, "+
					"so that helm accepts an upgrade again, and then finishes the upgrade to chart %s. Nothing changed\n", pendingRev.describe(k), target)
				return nil
			}
			if !o.yes {
				if noTerminal(in) {
					return fmt.Errorf("%w: without a terminal, pass --yes with --apply; nothing changed", ErrNotConfirmed)
				}
				_, _ = fmt.Fprintf(k.stderr, "Resume upgrade of release %s in namespace %s: mark %s failed and continue to chart %s. Type the release name (%s) to continue: ",
					k.release, k.namespace, pendingRev.describe(k), firstNonEmpty(target, "unknown"), k.release)
				if err := untilDone(ctx.Done(), func() error { return confirm(in, k.release) }); err != nil {
					return err
				}
				pendingConfirmed = true
			}
			if !o.noMaintenance {
				pendingHolder = holder
				if _, err := acquireLease(ctx, k, holder, operationUpgrade, time.Now(), j.endedHolder()); err != nil {
					return err
				}
				pendingLeaseHeld = true
			}
			if err := pendingRev.markFailed(ctx, k, pendingRecord); err != nil {
				return err
			}
		}
	case o.to != "":
		target, err := resolveTarget(ctx, k, src, o.to, o.cliVersion)
		if err != nil {
			return err
		}
		path, sum, remove, err := privateChart(target.chart, target.sha256)
		if err != nil {
			return err
		}
		removeChart = remove
		targetManifest, targetDir, vulnMigrations = target.manifest, filepath.Dir(target.chart), target.vulnMigrations
		actions, keepsSchema = target.actions, target.keepsSchema
		if o.found != nil {
			o.found.actions = actions
		}
		o.release.chart = chartSource{ref: path}
		o.release.allowDowngrade = release.Compare(o.to, target.from) < 0
		want = o.to
		j = &journal{From: target.from, To: o.to, Chart: target.chart, ChartSHA256: sum, ChartVerified: true}
	case isRegularFile(o.release.chart.ref):
		path, sum, remove, err := privateChart(o.release.chart.ref, "")
		if err != nil {
			return err
		}
		removeChart = remove
		j = &journal{Chart: o.release.chart.ref, ChartSHA256: sum}
		o.release.chart = chartSource{ref: path}
	}

	if o.release.chart, err = resolveInstalledChart(ctx, k, o.release.chart.ref, o.release.chart.version); err != nil {
		return err
	}
	removeLicenseValues, err := addLicenseValues(ctx, k, o.license, &o.release, o.release.values)
	if err != nil {
		return err
	}
	defer removeLicenseValues()
	if j == nil {
		j = &journal{Chart: o.release.chart.ref}
	}
	unverified := !o.resume && o.to == ""
	if (len(vulnMigrations) > 0 || unverified) && o.release.backupDir != "" && !o.noBackup && !o.backup.skipDatabases && !o.backupVulnDatabase && !o.backupSkipVulnDatabase {
		o.backupVulnDatabase = true
		reason := fmt.Sprintf("release %s adds migrations to it", strings.Join(vulnMigrations, ", "))
		if unverified {
			reason = fmt.Sprintf("release %s of --chart has no signed release.json, so the CLI cannot tell whether it adds migrations to it (--backup-skip-vuln-database leaves it out)", j.Chart)
		}
		_, _ = fmt.Fprintf(k.stdout, "backup before the upgrade: includes the vulnerability database, because %s. "+
			"A rollback to the backup returns it to the schema of release %s\n", reason, firstNonEmpty(j.From, "installed now"))
	}
	if o.release.backupDir != "" {
		if o.release.backupDir, err = filepath.Abs(o.release.backupDir); err != nil {
			return fmt.Errorf("find the backup folder: %w", err)
		}
		o.backup.output = o.release.backupDir
		o.backup.chart = o.release.chart
		o.backup.underLease = !o.noMaintenance
		o.backup.skipVulnDatabase = !o.backupVulnDatabase
		o.backup.skipFlag = "--backup-skip-databases"
	}
	var current *chartValues
	if !o.noBackup && !o.resume {
		if current, err = installedRelease(ctx, k); err != nil {
			return err
		}
		if err := checkBackupMode(current, o.backup, "--backup-skip-databases"); err != nil {
			return fmt.Errorf("backup before upgrade: %w", err)
		}
		if o.backupInCluster && !current.Advanced.Backup.Enabled {
			return fmt.Errorf("%w: --backup-in-cluster runs the backup CronJob of the release, so it needs advanced.backup.enabled in the release values", ErrInvalidOption)
		}
		if o.backupInCluster && len(vulnMigrations) > 0 {
			_, _ = fmt.Fprintf(k.stdout, "backup before the upgrade: %s. Release %s adds migrations to it\n", vulnDatabaseNote(current.Advanced.PostgreSQL.Databases.VulnDatabase), strings.Join(vulnMigrations, ", "))
		}
	}
	values, err := plannedRelease(ctx, k, o.release, true)
	if err != nil {
		if len(o.release.values) > 0 && !o.resume && !o.allowRemovedValues {
			if refusal := refuseRemovedValuesOfFiles(ctx, k, o.release); errors.Is(refusal, ErrInvalidOption) {
				return errors.Join(refusal, err)
			}
		}
		return err
	}
	for _, adjust := range []func() (bool, error){
		func() (bool, error) {
			if targetManifest == nil {
				return false, nil
			}
			return selectBundlePlatform(ctx, k, targetManifest, targetDir, &o.release, values)
		},
		func() (bool, error) {
			pinned, err := pinStorageClass(ctx, k, &o.release, values)
			return pinned != "", err
		},
	} {
		changed, err := adjust()
		if err != nil {
			return err
		}
		if !changed {
			continue
		}
		if values, err = plannedRelease(ctx, k, o.release, true); err != nil {
			return err
		}
	}
	if err := checkVolumeSizes(ctx, k, values); err != nil {
		return err
	}
	if err := refuseDataStoreChange(ctx, k, values, o.allowDataStoreChange, o.moveObjectStore); err != nil {
		return err
	}
	if o.moveObjectStore && !j.finished(stepMoveStore) {
		present, err := installedRelease(ctx, k)
		if err != nil {
			return err
		}
		if err := checkObjectStoreMove(present, values); err != nil {
			return err
		}
		_, _ = fmt.Fprintln(k.stderr, "nullify selfhosted: "+describeObjectStoreMove(present, values))
	}
	if o.allowRemovedValues && !o.noteless {
		noteDroppedValues(ctx, k, o.release)
	}
	noteMaskInRelease(k, maskedKeys("", values.config))
	noteUnscheduledPods(ctx, k, values)
	if err := refuseDowngrade(ctx, k, values.chartVersion, o.release.allowDowngrade); err != nil {
		return err
	}
	if o.release.backupDir != "" && !o.resume {
		if err := checkBackupTarget(ctx, o.backup); err != nil {
			return fmt.Errorf("backup before upgrade (--backup-dir %s, --backup-recipient): %w", o.release.backupDir, err)
		}
	}
	if len(o.release.values) > 0 && !o.resume && !o.allowRemovedValues {
		if err := refuseRemovedValues(ctx, k, values); err != nil {
			return err
		}
	}
	var importErr error
	if !o.noMaintenance && !o.stopImport && !j.finished(stepQuiesce) {
		importErr = refuseRunningImport(ctx, k)
	}
	if !o.noMaintenance && !o.stopWork && !j.finished(stepQuiesce) {
		importErr = errors.Join(importErr, refuseRunningWork(ctx, k, cmp.Or(current, values)))
	}
	if !o.apply {
		if err := errors.Join(upgradePlan(ctx, k, o.release, values), importErr); err != nil {
			return err
		}
		_, _ = fmt.Fprintf(k.stderr, "nullify selfhosted: with --apply the upgrade runs the steps %s\n", strings.Join(o.steps(), ", "))
		if len(actions) > 0 {
			_, _ = fmt.Fprintf(k.stderr, "nullify selfhosted: with --yes or without a terminal, --apply needs --%s %s when the required actions above are done\n", acceptActionsFlag, o.to)
		}
		if needed, err := o.confirmsNoBackup(ctx, k, values); err != nil || !needed {
			return err
		}
		return k.printConfirmation(ctx, k.stdout)
	}
	if !o.resume {
		if err := refuseUnfinished(ctx, k); err != nil {
			return err
		}
	}
	if importErr != nil {
		return importErr
	}
	if err := refuseLostKeys(ctx, k, values); err != nil {
		return err
	}
	if !o.resume && o.release.backupDir != "" && !o.noBackup && !o.backup.skipDatabases {
		if err := checkBackupSpace(ctx, k, o.backup); err != nil {
			return fmt.Errorf("backup before upgrade (--backup-dir %s): %w. Nothing changed", o.release.backupDir, err)
		}
	}
	if !o.resume {
		if err := confirmActions(ctx, k, in, o.to, o.acceptActions, o.yes, actions); err != nil {
			return err
		}
	}

	confirmNoBackup, err := o.confirmsNoBackup(ctx, k, values)
	if err != nil {
		return err
	}
	if confirmNoBackup {
		if err := confirmDestructive(ctx, k, in, o.yes, o.confirmRelease, fmt.Sprintf("Upgrade release %s without a backup: when a migration fails, only your provider snapshots can return the data", k.release)); err != nil {
			return err
		}
	} else if !o.yes && !pendingConfirmed {
		if noTerminal(in) {
			return fmt.Errorf("%w: without a terminal, pass --yes with --apply; nothing changed", ErrNotConfirmed)
		}
		_, _ = fmt.Fprintf(k.stderr, "Upgrade release %s in namespace %s to chart %s (%s): %s. Type the release name (%s) to continue: ",
			k.release, k.namespace, firstNonEmpty(values.chartVersion, "unknown"), firstNonEmpty(j.Chart, o.release.chart.ref), strings.Join(o.steps(), ", "), k.release)
		if err := untilDone(ctx.Done(), func() error { return confirm(in, k.release) }); err != nil {
			return err
		}
	}

	u := &upgradeRun{k: k, o: o, in: in, values: values, want: firstNonEmpty(want, values.chartVersion), now: time.Now, cleanup: context.WithoutCancel(ctx)}
	if o.noMaintenance {
		if holdsLease(ctx) {
			return u.run(ctx)
		}
		if err := checkReleaseFree(ctx, k, u.now()); err != nil {
			return err
		}
		ctx, stop := interruptible(ctx)
		defer stop()
		err := u.run(ctx)
		if !u.helmRan && o.noBackup {
			return stoppedRun(ctx, err, fmt.Sprintf("release %s was not upgraded", k.release), "")
		}
		if !u.helmRan {
			return stoppedRun(ctx, err, fmt.Sprintf("release %s was not upgraded. Run the upgrade again with another --backup-dir, and with --backup-recipient for a key pair that this run made", k.release), "status")
		}
		return stoppedRun(ctx, err, fmt.Sprintf("release %s can be partly upgraded", k.release), "status")
	}

	stopped := false
	if o.resume && j.finished(stepUpgrade) {
		if stopped, err = hasStoppedDeployments(ctx, k); err != nil {
			return err
		}
		if !stopped {
			if stopped, err = hasStoppedStatefulSets(ctx, k); err != nil {
				return err
			}
		}
	}
	if stopped {
		if err := j.refuseMasked(k); err != nil {
			return err
		}
	}
	if !pendingLeaseHeld {
		if _, err := acquireLease(ctx, k, holder, operationUpgrade, u.now(), j.endedHolder()); err != nil {
			return err
		}
	} else {
		pendingLeaseHeld = false
	}
	var prior *journal
	if o.resume {
		earlier := *j
		earlier.Steps = slices.Clone(j.Steps)
		prior = &earlier
		if o.sourceGiven {
			j.RepeatFlags = o.repeatFlags
		}
		j.NoRollback = o.noRollback
	} else {
		from := j.From
		if from == "" {
			from, _ = installedVersion(ctx, k)
		}
		valueDigests, err := fileDigests(o.release.values)
		if err != nil {
			return errors.Join(err, freeLock(u.cleanup, k, holder, operationUpgrade))
		}
		revision, deployed, err := deployedRevision(ctx, k)
		if err != nil {
			_, _ = fmt.Fprintf(k.stderr, "nullify selfhosted: warning: %v; a failed upgrade cannot roll helm back without a backup\n", err)
		}
		installedFacts, _ := readFacts(ctx, k)
		*j = journal{Operation: operationUpgrade, From: from, To: j.To, Chart: j.Chart, ChartVersion: values.chartVersion,
			ChartSHA256: j.ChartSHA256, ChartVerified: j.ChartVerified, Values: o.release.values, ValuesSHA256: valueDigests,
			AllowDowngrade: o.release.allowDowngrade, AllowDataStoreChange: o.allowDataStoreChange, MoveObjectStore: o.moveObjectStore, Set: o.release.set, BackupDir: o.release.backupDir, Recipient: fullPath(o.backup.recipient), SkipDatabases: o.backup.skipDatabases,
			IncludeVulnDatabase: o.backupVulnDatabase, NoBackup: o.noBackup, SkipVerify: o.skipVerify, NoRollback: o.noRollback, RepeatFlags: o.repeatFlags, FromRevision: revision, FromDeployed: deployed, MigrationKey: installedFacts.MigrationKey,
			TargetMigrationKey: values.facts.MigrationKey, KeepsSchema: keepsSchema, BackupInCluster: o.backupInCluster, StartedAt: u.now().UTC()}
	}
	if o.resume {
		started, err := helmStarted(ctx, k, j)
		u.servedBefore = started || err != nil
	}
	if o.resume && !u.servedBefore {
		_, _ = fmt.Fprintln(k.stderr, "nullify selfhosted: helm upgrade did not start in the earlier run, so this run stops the workloads again and makes its own backup")
		j.forget(stepQuiesce, stepBackup, stepMoveStore)
	}
	if stopped {
		const again = "the workloads were stopped after helm upgrade, so this run does helm upgrade and the checks again"
		_, _ = fmt.Fprintln(k.stderr, "nullify selfhosted: "+again)
		j.record(stepUpgrade, stepStarted, again, u.now())
		j.forget(stepCheck, stepResume)
	}
	j.Holder, j.State, j.Error, j.Killed = holder, journalRunning, "", false
	u.journal = j
	if err := j.open(ctx, k, prior, u.now()); err != nil {
		return err
	}

	sig := catchSignals(ctx, k.stderr, operationUpgrade)
	defer sig.stop()
	u.cleanup = sig.cleanup
	return u.finish(u.cleanup, holder, runHeld(sig, k, holder, operationUpgrade, u.run))
}

// helmStarted reports whether an earlier run of the upgrade may have started
// migrate up or helm upgrade, or whether somebody else changed the release since
// then. It answers no only when it is certain: the journal is of a run that
// records the step before helm starts and has no such record, and the release
// still is the one that the run found.
func helmStarted(ctx context.Context, k *kube, j *journal) (bool, error) {
	if j.migrationsStarted() || j.FromRevision == 0 || j.FromDeployed == "" {
		return true, nil
	}
	revision, deployed, err := deployedRevision(ctx, k)
	return revision != j.FromRevision || deployed != j.FromDeployed, err
}

// runHeld runs an operation that holds the maintenance Lease: it renews the
// Lease while run runs, and the first signal of sig stops run. The error of
// an interrupted or cancelled run is ErrInterrupted; the error of a run that
// lost the Lease is ErrLeaseLost. The caller cleans up on sig.cleanup.
func runHeld(sig *heldSignals, k *kube, holder, operation string, run func(context.Context) error) error {
	runCtx, stopLease := holdLease(sig.run, k, holder, operation)
	err := run(runCtx)
	err = errors.Join(err, stopLease())
	if err != nil && sig.run.Err() != nil && !errors.Is(err, ErrLeaseLost) {
		err = errors.Join(ErrInterrupted, err)
		if sig.interrupted() {
			_, _ = fmt.Fprintln(k.stderr, "nullify selfhosted: interrupted; the CLI now cleans up, and its last lines tell the state of the release. Press Ctrl-C again to stop at once")
		}
	}
	return err
}

// steps names the steps that an apply runs.
func (o upgradeOptions) steps() []string {
	var steps []string
	if !o.release.skipPreflight {
		steps = append(steps, "preflight")
	}
	if !o.noMaintenance {
		steps = append(steps, "maintenance mode")
	}
	if !o.noBackup {
		steps = append(steps, "backup")
	}
	if o.moveObjectStore {
		steps = append(steps, "object store copy")
	}
	steps = append(steps, "secrets init", "helm upgrade")
	if !o.skipVerify {
		steps = append(steps, "health and smoke checks")
	}
	if !o.noMaintenance {
		steps = append(steps, "resume")
	}
	return steps
}

// fromJournal returns the options of the upgrade that the journal records.
// The chart and the downgrade rule come from resumeChart. After the migrations
// started, a resume can leave the databases out of a backup that fails.
func (o upgradeOptions) fromJournal(j *journal) upgradeOptions {
	o.release.values = j.Values
	o.release.set = j.Set
	o.release.backupDir = j.BackupDir
	o.backup.output = j.BackupDir
	o.backup.recipient = j.Recipient
	o.backup.skipDatabases = j.SkipDatabases || o.backup.skipDatabases && j.migrationsStarted()
	o.backupVulnDatabase = j.IncludeVulnDatabase
	o.backupInCluster = j.BackupInCluster
	o.noBackup = j.NoBackup
	o.skipVerify = j.SkipVerify
	o.noRollback = o.noRollback || j.NoRollback
	o.allowDataStoreChange = o.allowDataStoreChange || j.AllowDataStoreChange
	o.moveObjectStore = j.MoveObjectStore
	o.to = j.To
	return o
}

// resumedChart is the chart of a resumed operation: a private copy of a
// verified archive, or the --chart that the operator gave again.
type resumedChart struct {
	ref       string
	downgrade bool
	remove    func()
}

// resumeChart returns the chart of the unfinished operation of the journal,
// and never trusts the chart that the journal names. For a verified
// release, it resolves and verifies release To again from the release
// source, checks that its archive has the sha256 of the journal, and applies
// the upgrade and downgrade rules again. For a chart that the CLI did not
// verify (--chart), the operator must give the same --chart again, and an
// archive must have the sha256 of the journal. allowDowngrade is the
// --allow-downgrade flag of the resume; the journal has that of the first run.
func resumeChart(ctx context.Context, k *kube, j *journal, src releaseSource, cliVersion, chartFlag string, allowDowngrade bool) (*resumedChart, error) {
	if err := checkJournalValues(j); err != nil {
		return nil, err
	}
	if j.ChartVerified {
		if j.To == "" || j.ChartSHA256 == "" {
			return nil, fmt.Errorf("%w: the journal records a verified chart without its release and sha256", ErrUnverifiedChart)
		}
		if chartFlag != "" {
			return nil, fmt.Errorf("%w: the operation upgrades to the verified release %s; give no --chart with --resume", ErrInvalidOption, j.To)
		}
		if src == nil {
			return nil, fmt.Errorf("%w: no release source to verify release %s again", ErrUnverifiedChart, j.To)
		}
		target, err := resumeTarget(ctx, k, src, j.To, cliVersion)
		if err != nil {
			return nil, fmt.Errorf("verify release %s again for the resume: %w. When you cannot get this release any more, do not continue the upgrade: %s", j.To, err, j.wayOut(k))
		}
		path, _, remove, err := privateChart(target.chart, j.ChartSHA256)
		if err != nil {
			return nil, fmt.Errorf("%w. When you cannot get the chart of the upgrade any more, do not continue it: %s", err, j.wayOut(k))
		}
		return &resumedChart{ref: path, downgrade: release.Compare(j.To, target.from) < 0, remove: remove}, nil
	}

	if chartFlag == "" {
		return nil, fmt.Errorf("%w: the operation uses --chart %s, which the CLI does not verify; resume with --resume --chart %s to confirm it", ErrUnverifiedChart, j.Chart, j.Chart)
	}
	if fullPath(chartFlag) != fullPath(j.Chart) || strings.HasPrefix(chartFlag, "-") {
		return nil, fmt.Errorf("%w: --chart %s is not the chart %s of the operation", ErrUnverifiedChart, chartFlag, j.Chart)
	}
	if j.ChartSHA256 == "" {
		if isRegularFile(chartFlag) {
			return nil, fmt.Errorf("%w: the journal records no sha256 of chart archive %s", ErrUnverifiedChart, chartFlag)
		}
		return &resumedChart{ref: chartFlag, downgrade: allowDowngrade || j.AllowDowngrade, remove: func() {}}, nil
	}
	path, _, remove, err := privateChart(chartFlag, j.ChartSHA256)
	if err != nil {
		return nil, err
	}
	return &resumedChart{ref: path, downgrade: allowDowngrade || j.AllowDowngrade, remove: remove}, nil
}

// checkJournalValues refuses a values file that changed since the operation
// recorded its sha256.
func checkJournalValues(j *journal) error {
	if len(j.ValuesSHA256) == 0 {
		return nil
	}
	got, err := fileDigests(j.Values)
	if err != nil {
		return err
	}
	if !slices.Equal(got, j.ValuesSHA256) {
		return fmt.Errorf("%w: a values file of the operation (%s) changed since it started; put it back", release.ErrDigestMismatch, strings.Join(j.Values, ", "))
	}
	return nil
}

// fileDigests returns the sha256 of each file, in order.
func fileDigests(paths []string) ([]string, error) {
	digests := make([]string, 0, len(paths))
	for _, path := range paths {
		sum, err := fileSHA256(path)
		if err != nil {
			return nil, err
		}
		digests = append(digests, sum)
	}
	return digests, nil
}

func isRegularFile(path string) bool {
	info, err := os.Stat(path)
	return err == nil && info.Mode().IsRegular()
}

// privateChart copies the chart archive at path to a new file that only
// this user can read (mode 0600, in a new 0700 directory). It hashes the
// bytes that it copies, so helm reads exactly the archive that matched want.
// An empty want accepts any archive. It returns the copy, its sha256 and the
// function that removes it.
func privateChart(path, want string) (string, string, func(), error) {
	archive, err := os.ReadFile(path)
	if err != nil {
		return "", "", nil, fmt.Errorf("read chart archive %s: %w", path, err)
	}
	sum := sha256Hex(archive)
	if want != "" && sum != want {
		return "", "", nil, fmt.Errorf("%w: chart %s has sha256 %s, the verified release pins %s", release.ErrDigestMismatch, path, sum, want)
	}
	dir, err := os.MkdirTemp("", "nullify-chart-")
	if err != nil {
		return "", "", nil, fmt.Errorf("create a private chart directory: %w", err)
	}
	remove := func() { _ = os.RemoveAll(dir) }
	copied := filepath.Join(dir, filepath.Base(path))
	file, err := os.OpenFile(copied, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		remove()
		return "", "", nil, fmt.Errorf("create the private chart copy: %w", err)
	}
	_, err = file.Write(archive)
	if closeErr := file.Close(); err == nil {
		err = closeErr
	}
	if err != nil {
		remove()
		return "", "", nil, fmt.Errorf("write the private chart copy: %w", err)
	}
	return copied, sum, remove, nil
}

// resumableJournal returns the journal of an unfinished operation that
// --resume can continue: one whose run failed or was interrupted.
func resumableJournal(ctx context.Context, k *kube, operation string) (*journal, error) {
	j, err := readJournal(ctx, k)
	if err != nil {
		return nil, err
	}
	switch {
	case j == nil || j.State == journalDone:
		return nil, fmt.Errorf("%w: release %s has no unfinished maintenance journal", ErrNoJournal, k.release)
	case j.State == journalAborted:
		return nil, fmt.Errorf("%w: the %s of release %s stopped before it changed the release, so there is nothing to resume. Its workloads can still be stopped: run nullify selfhosted maintenance off --apply, which starts them, then run the %s again without --resume", ErrNoJournal, j.Operation, k.release, j.Operation)
	case j.State == journalForced:
		return nil, fmt.Errorf("%w: nullify selfhosted maintenance off --force ended the %s of release %s, and the workloads run on the current helm revision; run it again without --resume", ErrNoJournal, j.Operation, k.release)
	case j.Operation != operation:
		class := ErrUnfinishedJournal
		if j.State == journalRunning {
			class = ErrMaintenanceLocked
		}
		return nil, fmt.Errorf("%w: the unfinished operation of release %s is %s, not %s; %s", class, k.release, j.Operation, operation, j.nextStep(k))
	case j.State == journalRunning:
		return nil, fmt.Errorf("%w: the %s of release %s is running in %s; wait until it ends. When that run no longer runs, nullify selfhosted maintenance unlock --force marks it failed (its preview prints how to confirm it)",
			ErrMaintenanceLocked, j.Operation, k.release, j.Holder)
	case !j.resumable():
		return nil, fmt.Errorf("%w: the %s of release %s is %s; %s", ErrUnfinishedJournal, j.Operation, k.release, j.State, j.nextStep(k))
	}
	if !j.finished(stepUpgrade) {
		if err := j.refuseMasked(k); err != nil {
			return nil, err
		}
	}
	return j, nil
}

// refuseMasked refuses to continue an operation whose values hold the mask of
// config show: helm upgrade would write it to the release.
func (j *journal) refuseMasked(k *kube) error {
	if err := refuseMaskedInput(j.Values, j.Set); err != nil {
		return fmt.Errorf("%w. Do not continue the unfinished %s: %s. Then run it again with the real values", err, j.Operation, j.wayOut(k))
	}
	return nil
}

// run runs the steps that did not finish in an earlier run.
func (u *upgradeRun) run(ctx context.Context) error {
	o := u.o
	steps := []struct {
		name string
		skip bool
		run  func(context.Context) error
	}{
		{stepPreflight, o.release.skipPreflight, u.preflight},
		{stepQuiesce, o.noMaintenance, func(ctx context.Context) error {
			current, err := installedRelease(ctx, u.k)
			if err != nil {
				return err
			}
			signal := "Before helm upgrade starts, Ctrl-C stops the upgrade and starts them again"
			if u.journal != nil && u.journal.migrationsStarted() {
				signal = "Ctrl-C stops the upgrade, and they stay stopped, because its migrations started"
			}
			_, _ = fmt.Fprintln(u.k.stderr, "nullify selfhosted: stopping the workloads: the application is not available until the upgrade ends. "+signal)
			return quiesce(ctx, u.k, current, o.release.timeout)
		}},
		{stepBackup, o.noBackup, u.backup},
		{stepSecrets, false, func(ctx context.Context) error { return initSecrets(ctx, u.k, u.values) }},
		{stepUpgrade, false, u.helmUpgrade},
		{stepCheck, o.skipVerify, u.check},
		{stepResume, o.noMaintenance, func(ctx context.Context) error { return resumeWorkloads(ctx, u.k, o.release.timeout) }},
	}
	for _, step := range steps {
		if step.name == stepSecrets && o.moveObjectStore {
			if err := u.step(ctx, stepMoveStore, false, u.moveStore); err != nil {
				return err
			}
		}
		if err := u.step(ctx, step.name, step.skip, step.run); err != nil {
			return err
		}
	}
	return nil
}

// backup runs writeBackup. When it fails after the migrations started, the error
// names the resume that goes on without the databases.
func (u *upgradeRun) backup(ctx context.Context) error {
	err := u.writeBackup(ctx)
	if err == nil || ctx.Err() != nil || u.o.backup.skipDatabases || u.journal == nil || !u.journal.migrationsStarted() {
		return err
	}
	return fmt.Errorf("%w. The migrations of this upgrade started already, so a new upgrade cannot replace it. When you cannot correct the cause, take a snapshot of the databases with your provider and run %s --backup-skip-databases%s",
		err, u.journal.resumeCommand("upgrade"), resumeAsks)
}

// writeBackup writes the backup before the upgrade. The release can have run since
// an earlier run made its backup, so a resume before helm upgrade makes its own
// and keeps the earlier one. A resume after an earlier run can have started
// helm upgrade keeps a complete backup of that run, which is the only one from
// before the upgrade, and verifies it again.
func (u *upgradeRun) writeBackup(ctx context.Context) error {
	if u.o.backupInCluster {
		return u.clusterBackup(ctx)
	}
	o := u.o.backup
	if u.o.resume {
		if err := requireTools("bash", "openssl"); err != nil {
			return err
		}
	}
	if u.servedBefore {
		complete, err := resumeBackupDir(u.k, o.output)
		if err != nil {
			return err
		}
		if complete {
			return verifyUpgradeBackup(ctx, u.k, o)
		}
	} else if u.o.resume {
		var err error
		if o.output, err = nextBackupDir(u.k, o.output, u.now()); err != nil {
			return err
		}
	}

	if err := u.markLateBackup(ctx); err != nil {
		return err
	}
	if err := backup(ctx, u.k, o); err != nil {
		return err
	}
	if err := verifyUpgradeBackup(ctx, u.k, o); err != nil {
		return err
	}
	if u.journal != nil {
		u.journal.BackupDir = o.output
	}
	return nil
}

// markLateBackup records that a backup which starts now holds the databases
// after the migrations started.
func (u *upgradeRun) markLateBackup(ctx context.Context) error {
	if u.journal == nil || !u.journal.migrationsStarted() {
		return nil
	}
	_, _ = fmt.Fprintln(u.k.stderr, "nullify selfhosted: this backup holds the databases after the migrations started, so it cannot take this upgrade back")
	u.journal.BackupTooLate = true
	return u.journal.save(ctx, u.k, u.now())
}

// clusterBackup runs the backup CronJob of the release and checks its backup in
// the cluster, as writeBackup does for a backup on this machine.
func (u *upgradeRun) clusterBackup(ctx context.Context) error {
	k, o := u.k, u.o.release
	stamp := ""
	if u.servedBefore {
		stamp = u.journal.BackupStamp
	}
	if stamp == "" {
		if err := u.markLateBackup(ctx); err != nil {
			return err
		}
		installed, err := installedRelease(ctx, k)
		if err != nil {
			return err
		}
		limit, err := time.ParseDuration(o.timeout)
		if err != nil {
			return fmt.Errorf("%w: --timeout %q: %w", ErrInvalidOption, o.timeout, err)
		}
		run, err := runBackupCronJob(ctx, k, installed, limit)
		if err != nil {
			return err
		}
		if stamp = run.Stamp; stamp == "" {
			return fmt.Errorf("%w: the stamp of the backup is not known. The upgrade did not start", ErrBackupUnverified)
		}
	}

	manifest, err := checkStamp(ctx, k, o.chart, stamp, o.timeout)
	if err != nil {
		return fmt.Errorf("%w: %w. The upgrade did not start, because this backup could not take it back", ErrBackupUnverified, err)
	}
	if !manifest.KeySecrets {
		_, _ = fmt.Fprintf(k.stderr, "nullify selfhosted: warning: backup %s does not include the key Secrets. In-place rollback keeps the cluster Secrets intact, but keep an off-cluster copy with nullify selfhosted backup --skip-databases --apply\n", stamp)
	}
	if u.journal != nil {
		u.journal.BackupStamp = stamp
	}
	return nil
}

// verifyUpgradeBackup checks the backup before the upgrade: its checksums
// and, when it has databases, that pg_restore reads every dump. The upgrade
// does not start on a backup that it cannot verify.
func verifyUpgradeBackup(ctx context.Context, k *kube, o backupOptions) error {
	_, _ = fmt.Fprintf(k.stderr, "nullify selfhosted: verifying the backup in %s\n", o.output)
	var err error
	if o.skipDatabases {
		err = verifyChecksums(o.output)
	} else {
		var out strings.Builder
		err = verifyBackup(ctx, k, o.output, "", &out)
		if err != nil {
			_, _ = fmt.Fprint(k.stderr, out.String())
		}
	}
	if err != nil && ctx.Err() != nil {
		return fmt.Errorf("%w: %s: %w. The upgrade did not start. The check was stopped before it ended; run the upgrade again", ErrBackupUnverified, o.output, context.Cause(ctx))
	}
	if errors.Is(err, ErrConnectionLost) {
		return fmt.Errorf("%w: %s: %w. The upgrade did not start. The backup is complete, but the check did not end: make the connection to the cluster stable "+
			"(for example, run the CLI closer to it) and run the upgrade again. Or take a snapshot of the databases with your provider and run the upgrade with --backup-skip-databases: "+
			"a rollback then needs that snapshot", ErrBackupUnverified, o.output, err)
	}
	if err != nil {
		return fmt.Errorf("%w: %s: %w. The upgrade did not start, because this backup could not take it back. Correct what the failed check names (a role, an extension or the storage of the backup directory), move the directory away and run the upgrade again. "+
			"Or take a snapshot of the databases with your provider and run the upgrade with --backup-skip-databases", ErrBackupUnverified, o.output, err)
	}
	return nil
}

// resumedBackupDir is the name of the directory of the backup of a resumed run.
// It is in the directory of the first backup, which the operator chose for its
// storage.
var resumedBackupDir = regexp.MustCompile(`^resume-\d{8}T\d{6}Z(-\d+)?$`)

// nextBackupDir returns the directory for the backup of a resumed run that does
// not use the backup of the earlier run in dir. That is dir when it holds no
// backup, else a new directory in the directory of the first backup.
func nextBackupDir(k *kube, dir string, now time.Time) (string, error) {
	empty, err := emptyBackupDir(k, dir)
	if err != nil || empty {
		return dir, err
	}

	first := filepath.Clean(dir)
	if resumedBackupDir.MatchString(filepath.Base(first)) {
		first = filepath.Dir(first)
	}
	stamp := now.UTC().Format("20060102T150405Z")
	next := filepath.Join(first, "resume-"+stamp)
	for n := 2; ; n++ {
		if _, err := os.Lstat(next); errors.Is(err, os.ErrNotExist) {
			break
		} else if err != nil {
			return "", fmt.Errorf("read backup directory %s: %w", next, err)
		}
		next = filepath.Join(first, fmt.Sprintf("resume-%s-%d", stamp, n))
	}

	made := "an incomplete backup"
	if manifest, err := readBackup(dir, true); err == nil {
		made = "the backup of " + manifest.CreatedAt.UTC().Format(time.RFC3339)
	}
	_, _ = fmt.Fprintf(k.stderr, "nullify selfhosted: %s holds %s from the earlier run. The release can have run since then, so this run does not use it. It stays as it is\n"+
		"nullify selfhosted: the new backup of %s goes to %s\n", dir, made, now.UTC().Format(time.RFC3339), next)
	return next, nil
}

// emptyBackupDir reports a backup directory that is absent or holds no files.
// It removes the staging directory of a backup that stopped.
func emptyBackupDir(k *kube, dir string) (bool, error) {
	entries, err := os.ReadDir(dir)
	if errors.Is(err, os.ErrNotExist) || (err == nil && len(entries) == 0) {
		return true, nil
	}
	if err != nil {
		return false, fmt.Errorf("read backup directory %s: %w", dir, err)
	}
	if len(entries) > 1 || entries[0].Name() != ".nullify-backup" {
		return false, nil
	}
	_, _ = fmt.Fprintf(k.stderr, "nullify selfhosted: removing the staging directory of the backup that stopped in %s\n", dir)
	if err := os.RemoveAll(filepath.Join(dir, ".nullify-backup")); err != nil {
		return false, fmt.Errorf("remove the staging directory of the stopped backup: %w", err)
	}
	return true, nil
}

// resumeBackupDir prepares the backup directory of a resumed backup step. It
// reports a complete backup whose checksums match, removes the staging
// directory of a backup that stopped, and refuses any other content.
func resumeBackupDir(k *kube, dir string) (bool, error) {
	if empty, err := emptyBackupDir(k, dir); err != nil || empty {
		return false, err
	}
	if _, err := os.Stat(filepath.Join(dir, "release.json")); err == nil {
		if err := verifyChecksums(dir); err != nil {
			return false, fmt.Errorf("%w: %s holds a backup that does not match its checksums: %w. Move its content away, then run the resume again", ErrOutputExists, dir, err)
		}
		_, _ = fmt.Fprintf(k.stderr, "nullify selfhosted: %s holds the complete backup of the earlier run; keeping it\n", dir)
		return true, nil
	}
	return false, fmt.Errorf("%w: %s holds files of an incomplete backup. Move them away, then run the resume again", ErrOutputExists, dir)
}

// step runs one step of the upgrade (maintenanceOperation.step).
func (u *upgradeRun) step(ctx context.Context, name string, skip bool, run func(context.Context) error) error {
	return u.operation().step(ctx, name, skip, run)
}

func (u *upgradeRun) operation() maintenanceOperation {
	return maintenanceOperation{k: u.k, journal: u.journal, cleanup: u.cleanup, now: u.now}
}

// preflight checks the target before anything changes: what secrets init
// would do, the doctor preflight against the target chart, that every image
// the target pulls is in its registry, and the pending migrations of the
// target images. A Secret check that fails only because
// secrets init has not added a key yet is a warning: secrets init runs after
// the backup.
func (u *upgradeRun) preflight(ctx context.Context) error {
	if err := u.checkNoMigrationRunning(ctx); err != nil {
		return fmt.Errorf("preflight: %w", err)
	}
	_, created, err := printSecretsPlan(ctx, u.k, u.values, nil, "")
	if err != nil {
		return err
	}

	r := &report{out: io.Discard, table: true}
	preflight(ctx, u.k, u.values, r)
	checkLicense(ctx, u.k, u.values, r)
	checkPlannedPods(ctx, u.k, u.values, true, r)
	if err := interruption(ctx); err != nil {
		return fmt.Errorf("preflight: %w", err)
	}
	checked := &report{out: u.k.stdout, table: true, revise: reviseUpgrade(ctx, u.k)}
	for _, result := range r.results {
		checked.add(result)
	}
	installed, err := installedRelease(ctx, u.k)
	if err != nil {
		checked.warn("backups", "the installed release cannot be read: "+err.Error())
	} else {
		checkBackups(ctx, u.k, installed, u.o.backup.skipDatabases && !u.o.noBackup, time.Now(), checked)
		if installed.facts.MigrationKey != u.values.facts.MigrationKey {
			checkBackfillFinished(ctx, u.k, checked)
		}
	}
	imagesErr := checkReleaseImages(ctx, u.k, u.values, checked)
	checked.flush()
	if imagesErr != nil {
		return fmt.Errorf("preflight: %w", imagesErr)
	}
	if err := checked.result(); err != nil {
		return fmt.Errorf("preflight: %w (resolve the failed checks before retrying)", err)
	}
	if created > 0 {
		_, _ = fmt.Fprintf(u.k.stderr, "nullify selfhosted: secrets init creates %d Secrets after the backup\n", created)
	}

	if err := u.planMigrations(ctx, installed); err != nil {
		return fmt.Errorf("migrate plan: %w", err)
	}
	return nil
}

// checkNoMigrationRunning fails when a migration Job of the release is active.
// A change that repairs the bundled PostgreSQL goes on while that database is
// stopped, when it keeps the migration key: the Job waits for the database, and
// helm does not touch it.
func (u *upgradeRun) checkNoMigrationRunning(ctx context.Context) error {
	running := checkNoMigrationRunning(ctx, u.k)
	if !errors.Is(running, ErrMigrationRunning) || !u.o.postgresChange.stopped() {
		return running
	}
	down, err := bundledPostgresDown(ctx, u.k)
	if err != nil {
		return errors.Join(running, err)
	}
	if !down {
		return running
	}
	installed, err := installedRelease(ctx, u.k)
	if err != nil {
		return errors.Join(running, err)
	}
	if key := u.values.facts.MigrationKey; key == "" || installed.facts.MigrationKey != key {
		return running
	}
	return nil
}

// planMigrations prints the pending migrations of the target. A change of the
// bundled PostgreSQL goes on without them while that database is not ready, when
// it keeps the migrations of the installed release. For another change, the
// error names the command that can repair the database. installed is nil when the
// release cannot be read.
func (u *upgradeRun) planMigrations(ctx context.Context, installed *chartValues) error {
	const skipped = "nullify selfhosted: migrate plan skipped: %s\n"
	set := name(u.k.release, "postgresql")
	withoutPlan := "PostgreSQL is not ready, and this change keeps the migrations of the installed release. Migrations of it that did not finish run when PostgreSQL is ready"
	change := u.o.postgresChange
	keeps := change != nil && sameMigrations(installed, u.values)
	if keeps {
		if err := change.read(ctx, u.k); err != nil {
			return err
		}
		if change.repairs {
			_, _ = fmt.Fprintf(u.k.stderr, skipped, withoutPlan)
			return nil
		}
	}

	planErr := migratePlan(ctx, u.k, u.o.release, u.k.stdout)
	if errors.Is(planErr, ErrMigrationUnsupported) {
		_, _ = fmt.Fprintf(u.k.stderr, skipped, planErr)
		return nil
	}
	if planErr == nil {
		return nil
	}
	down, err := bundledPostgresDown(ctx, u.k)
	if err != nil {
		return errors.Join(planErr, err)
	}
	if !down {
		return planErr
	}
	if keeps {
		change.repairs = true
		_, _ = fmt.Fprintf(u.k.stderr, skipped, withoutPlan)
		return nil
	}
	if change != nil {
		return fmt.Errorf("%w. PostgreSQL (statefulset/%s) is not ready, and the CLI cannot prove that this change keeps the migrations of the installed release. Change only the setting that stopped PostgreSQL", planErr, set)
	}
	return fmt.Errorf("%w. PostgreSQL (statefulset/%s) is not ready, so its migrations cannot be read. nullify selfhosted logs postgresql shows why. "+
		"When a wrong setting stopped it, correct that setting first: nullify selfhosted config set postgresql.internal.<setting>=<value> --apply. That command does not need the database. "+
		"When the settings are correct, its Pod can keep earlier ones: run %s", planErr, set, u.k.kubectlHint("delete pod "+set+"-0"))
}

// helmUpgrade upgrades the release to the chart. The migration hook runs
// before the workloads change. It refuses to start while a migration Job of
// the release runs: helm deletes the hook Job of an earlier run before it
// makes the new one, and that stops a migration that is not complete. Then it starts the Deployments that the
// maintenance stop left at zero replicas and helm did not start, such as an
// autoscaled API, so the checks test the release that serves. In a resume,
// the migrations run again: somebody can have restored the databases since the
// earlier run.
func (u *upgradeRun) helmUpgrade(ctx context.Context) error {
	k, o := u.k, u.o.release
	if err := checkHelmNotPending(ctx, k); err != nil {
		return err
	}
	if err := u.checkNoMigrationRunning(ctx); err != nil {
		return err
	}
	if err := copyPullSecrets(ctx, k, u.values); err != nil {
		return err
	}
	args := append(o.upgradeArgs(k.release), chartDescriptionArgs(o.chart)...)
	if err := u.operation().record(stepUpgrade, stepStarted, ""); err != nil {
		return fmt.Errorf("record the start of helm upgrade, which did not run: %w", err)
	}
	if u.o.resume {
		if err := deleteMigrations(ctx, k, o.timeout); err != nil {
			return err
		}
	}
	_, _ = fmt.Fprintf(k.stderr, "nullify selfhosted: upgrading release %s from %s\n", k.release, o.chart.ref)
	u.helmRan = true
	hooks := followHookLogs(ctx, k)
	err := k.helmWait(ctx, o.timeout, args...)
	hooks.stop()
	if err != nil {
		_ = k.helmStream(ctx, "history", k.release, "--max", "5")
		hooks.print(ctx)
		_, _ = fmt.Fprintf(k.stderr, "nullify selfhosted: the upgrade did not finish. %s\n", releaseFix("failed", k))
		return fmt.Errorf("upgrade release %s: %w", k.release, err)
	}
	if !u.o.noMaintenance {
		if err := startDeployments(ctx, k, o.timeout, nil); err != nil {
			return fmt.Errorf("start the Deployments that helm upgrade did not start: %w", err)
		}
		if err := startStatefulSets(ctx, k, o.timeout); err != nil {
			return fmt.Errorf("start the StatefulSets that helm upgrade did not start: %w", err)
		}
	}
	return status(ctx, k)
}

// healthAttempts is how often an upgrade runs the health checks before it
// judges that the new version cannot serve. One failed read of the cluster or
// one restart of a container must not start a rollback.
const healthAttempts = 3

var healthRetryInterval = 20 * time.Second

// check runs the health checks and the smoke test, and checks that the
// release reports the target version and has completed the migrations of its
// key.
func (u *upgradeRun) check(ctx context.Context) error {
	if err := checkVersion(ctx, u.k, u.want); err != nil {
		return err
	}
	for attempt := 1; ; attempt++ {
		err := u.recordHealth(runHealthChecks(ctx, u.k))
		if err == nil {
			break
		}
		if attempt == healthAttempts {
			return err
		}
		_, _ = fmt.Fprintf(u.k.stderr, "nullify selfhosted: %v; checking again in %s\n", err, healthRetryInterval)
		if err := sleep(ctx, healthRetryInterval); err != nil {
			return err
		}
	}
	err := smokeTest(ctx, u.k, firstNonEmpty(u.o.testTimeout, "10m"))
	if err == nil {
		return nil
	}
	if progress, importing := releaseVulnDataHold(ctx, u.k); importing && errors.Is(err, errHelmTest) {
		_, _ = fmt.Fprintf(u.k.stderr, "nullify selfhosted: %v. The test also asks the vulnerability database, which is ready when its first import ends (%s)\n", err, progress)
		u.open = append(u.open, "helm test")
		return nil
	}
	return fmt.Errorf("release upgraded but the smoke test failed: %w", err)
}

// recordHealth fails when the release cannot serve, and keeps the names of the
// other failed checks for the result of the upgrade.
func (u *upgradeRun) recordHealth(health *report) error {
	u.open = nil
	for _, result := range health.results {
		if result.status != statusFail && !result.needsAction {
			continue
		}
		if result.status == statusFail && slices.Contains(servingChecks, result.check) {
			return fmt.Errorf("release upgraded but health checks failed: %s: %w", result.check, health.result())
		}
		u.open = append(u.open, result.check)
	}
	return nil
}

// checkVersion fails when the release reports another version than want.
// Facts without a version (older charts) compare the chart version of the
// current revision.
func checkVersion(ctx context.Context, k *kube, want string) error {
	if want == "" {
		return nil
	}
	got, err := installedVersion(ctx, k)
	if err != nil {
		return err
	}
	if got != want {
		return fmt.Errorf("%w: release %s reports %s, the upgrade target is %s", ErrVersionMismatch, k.release, got, want)
	}
	return nil
}

// finish records the result of an upgrade that holds the Lease. Before helm
// upgrade, a failure closes the journal as aborted, starts the workloads again
// and frees the Lease: the release runs the chart it ran before. A partial stop
// is undone too. From migrate up or helm upgrade on, the release stays in
// maintenance mode and keeps the Lease for --resume or rollback. A run that
// lost the Lease changes nothing more. A failed step that was not
// interrupted is recorded in the error reports of the release, after the
// rollback: a rollback to a backup replaces the app database, and with it a
// record made before.
func (u *upgradeRun) finish(ctx context.Context, holder string, runErr error) error {
	k, j := u.k, u.journal
	if runErr == nil {
		if err := j.complete(ctx, k, u.now()); err != nil {
			return err
		}
		target := firstNonEmpty(u.want, j.Chart, u.o.release.chart.ref)
		_, _ = fmt.Fprintf(k.stdout, "release %s upgraded to %s\n", k.release, target)
		if len(u.open) > 0 {
			return &outcomeError{code: ExitNeedsAction, err: fmt.Errorf("release %s runs %s and serves, but these checks need your action: %s. nullify selfhosted health shows each one with its fix",
				k.release, target, strings.Join(u.open, ", "))}
		}
		return nil
	}
	if errors.Is(runErr, ErrLeaseLost) {
		return fmt.Errorf("%w; this run stopped and changes nothing more: nullify selfhosted maintenance status shows who holds the lock", runErr)
	}

	interrupted := errors.Is(runErr, ErrInterrupted)
	j.endedWith(runErr)
	failed := j.failedStep()
	report := func() {
		if !interrupted && failed != "" {
			reportUpgradeFailure(ctx, k, j.From, firstNonEmpty(j.To, u.want, j.ChartVersion), failed, runErr)
		}
	}
	switch failed {
	case stepPreflight, stepQuiesce, stepBackup, stepMoveStore, stepSecrets:
		report()
		if j.migrationsStarted() {
			return u.keepLock(ctx, failed, interrupted, runErr)
		}
		if err := u.saveAborted(ctx); err != nil {
			return errors.Join(runErr, err)
		}
		if !u.o.noMaintenance && (failed == stepQuiesce || j.finished(stepQuiesce)) {
			if err := resumeWorkloads(ctx, k, cleanupTimeout(u.o.release.timeout)); err != nil {
				return errors.Join(runErr, fmt.Errorf("start the workloads again: %w. Release %s was not upgraded, but it may be partly stopped, and %w: "+
					"run nullify selfhosted maintenance off --apply to start the workloads and free the lock, then run the upgrade again", err, k.release, ErrMaintenanceKept))
			}
		}
		started := ""
		if !u.o.noMaintenance && j.finished(stepQuiesce) {
			started = " (its workloads started again)"
		}
		return errors.Join(fmt.Errorf("%w; release %s was not upgraded and runs as before%s. The journal is closed: %s", runErr, k.release, started, upgradeAgain(runErr)), freeLock(ctx, k, holder, j.Operation))
	case stepUpgrade, stepCheck:
		if !interrupted && !u.o.noRollback && !u.o.noMaintenance {
			handled, err := u.autoRollback(ctx, holder, runErr)
			if handled {
				if !errors.Is(err, ErrLeaseLost) {
					report()
				}
				return err
			}
			if err != nil {
				runErr = errors.Join(runErr, err)
			}
		}
		report()
		return u.keepLock(ctx, failed, interrupted, runErr)
	default:
		report()
		return u.keepLock(ctx, failed, interrupted, runErr)
	}
}

// upgradeAgain tells what to do after an upgrade that ended with runErr before
// it changed the release.
func upgradeAgain(runErr error) string {
	const again = "run the upgrade again, without --resume"
	if errors.Is(runErr, ErrPodBlocked) {
		return "first remove the cause above, because the same upgrade stops here again until then. Then " + again
	}
	return again
}

// saveAborted closes the journal before the cleanup starts the workloads. A
// journal that stays open after that lets a resume trust a stop and a backup
// that the running release made old. When the write fails, the workloads stay
// as they are.
func (u *upgradeRun) saveAborted(ctx context.Context) error {
	u.journal.State = journalAborted
	err := u.journal.save(ctx, u.k, u.now())
	if errors.Is(err, ErrLeaseLost) {
		return fmt.Errorf("%w; this run stopped and changes nothing more: nullify selfhosted maintenance status shows who holds the lock", err)
	}
	if err != nil {
		return fmt.Errorf("close the journal of the upgrade: %w. So this run did not start the workloads of release %s again, and %w. "+
			"Run nullify selfhosted maintenance off --apply --force to start them and free the lock, then run the upgrade again", err, u.k.release, ErrMaintenanceKept)
	}
	return nil
}

// keepLock records a failed upgrade that keeps the release in maintenance
// mode and the maintenance lock, and tells how to continue.
func (u *upgradeRun) keepLock(ctx context.Context, failed string, interrupted bool, runErr error) error {
	k, j := u.k, u.journal
	if failed == stepUpgrade {
		hint := "fix the cause, run " + j.resumeCommand("migrate up") + " when the migrations failed, then " + j.resumeCommand("upgrade") + resumeAsks
		if interrupted {
			hint = "run " + j.resumeCommand("upgrade") + " to finish it, also when helm reports the release as pending-upgrade" + resumeAsks
		}
		hint += j.revertHint(k)
		return j.fail(ctx, k, u.now(), runErr, "the release stays in maintenance mode", hint, "")
	}
	hint := "fix the cause and run " + j.resumeCommand("upgrade") + resumeAsks
	if interrupted {
		hint = "run " + j.resumeCommand("upgrade") + " to continue" + resumeAsks
	}
	if failed != stepResume {
		hint += j.revertHint(k)
	}
	return j.fail(ctx, k, u.now(), runErr, "the release keeps the maintenance lock", hint, "")
}

// autoRollback undoes an upgrade whose helm upgrade or checks failed, and
// reports whether it handled the failure:
//   - helm made no new revision and migrate up did not run: nothing changed; the
//     workloads start again.
//     A lower revision is of a release that somebody installed again, which no
//     rollback of this upgrade fits.
//   - a backup with databases: rollback restores the databases and rolls
//     helm back to the revision of the backup. A resume does not do this when
//     an earlier run started helm upgrade: the operator decides whether to
//     lose what the release wrote since the backup.
//   - no such backup, and the earlier release can use the databases (no
//     migration ran, or the target keeps the schema): helm rolls back to the
//     revision before the upgrade.
//
// In other cases, it does not handle the failure: the release keeps the
// maintenance lock, because only a backup can return data that a migration
// changed. When it does not handle the failure, the error tells why the
// rollback did not start or did not finish.
func (u *upgradeRun) autoRollback(ctx context.Context, holder string, runErr error) (bool, error) {
	k, j := u.k, u.journal
	revision, err := currentRevision(ctx, k)
	if err != nil {
		return false, fmt.Errorf("no automatic rollback: %w", err)
	}
	if revision < j.FromRevision {
		return false, fmt.Errorf("%w: release %s has revision %d, and it had revision %d before this upgrade, so somebody installed it again", ErrNoAutoRollback, k.release, revision, j.FromRevision)
	}
	if state := j.step(stepMigrate).State; state != "" && revision == j.FromRevision && !j.sameSchema() {
		return false, fmt.Errorf("%w: helm made no new revision, but migrate up is %s, and the earlier release cannot use the new schema", ErrNoAutoRollback, state)
	}
	if j.FromRevision > 0 && revision == j.FromRevision {
		if err := u.saveAborted(ctx); err != nil {
			return true, errors.Join(runErr, err)
		}
		if err := resumeWorkloads(ctx, k, cleanupTimeout(u.o.release.timeout)); err != nil {
			return true, errors.Join(runErr, fmt.Errorf("helm made no new revision, so release %s has its earlier chart, but its workloads did not start again: %w. "+
				"Do not run upgrade --resume: run nullify selfhosted maintenance off --apply to start the workloads and free the lock, then run the upgrade again", k.release, err))
		}
		return true, errors.Join(fmt.Errorf("%w; helm made no new revision, so release %s runs as before. The journal is closed: fix the cause and run the upgrade again", runErr, k.release),
			freeLock(ctx, k, holder, j.Operation))
	}

	switch {
	case j.takesBack() && u.servedBefore:
		return false, fmt.Errorf("%w: an earlier run of this upgrade can have started release %s on the new chart, and a rollback deletes what it wrote since the backup %s", ErrNoAutoRollback, k.release, j.backupName())
	case j.takesBack():
		if err := j.save(ctx, k, u.now()); err != nil {
			return false, fmt.Errorf("no automatic rollback: %w", err)
		}
		_, _ = fmt.Fprintf(k.stderr, "nullify selfhosted: the upgrade failed: %v\nnullify selfhosted: rolling back to the backup %s (databases and chart). "+
			"The workloads of the new release ran after helm upgrade; what they wrote since the backup is lost\n", runErr, j.backupName())
		if err := rollback(ctx, k, u.in, rollbackOptions{backupDir: j.BackupDir, stamp: j.BackupStamp, chart: u.o.release.chart, timeout: u.o.release.timeout, timeoutGiven: u.o.timeoutGiven, apply: true, yes: true, confirmed: true}); err != nil {
			return true, errors.Join(runErr, fmt.Errorf("the automatic rollback also failed: %w. nullify selfhosted maintenance status shows the state; run %s again when the cause is fixed (the preview prints how to confirm it); it %s", err, j.rollbackCommand(), replacesData))
		}
		return true, fmt.Errorf("%w to the backup %s: %w. Release %s runs %s again with the data of the backup. Fix the cause, then run the upgrade again",
			ErrRolledBack, j.backupName(), runErr, k.release, firstNonEmpty(j.From, "the earlier release"))
	case j.FromRevision > 0 && j.sameSchema():
		_, _ = fmt.Fprintf(k.stderr, "nullify selfhosted: the upgrade failed: %v\nnullify selfhosted: the earlier release can use the databases as they are; rolling helm back to revision %d\n", runErr, j.FromRevision)
		if err := joinLicenseSecretFor(ctx, k, j.FromRevision); err != nil {
			return false, fmt.Errorf("helm was not rolled back: %w", err)
		}
		held, stopLease := holdLease(ctx, k, holder, j.Operation)
		handled, err := u.helmBack(held, runErr)
		if lost := stopLease(); lost != nil {
			return true, fmt.Errorf("%w; %w; this run stopped and changes nothing more: nullify selfhosted maintenance status shows who holds the lock", runErr, lost)
		}
		if err != nil {
			return handled, err
		}
		return true, errors.Join(fmt.Errorf("%w to revision %d: %w. Release %s runs %s again. Fix the cause, then run the upgrade again",
			ErrRolledBack, j.FromRevision, runErr, k.release, firstNonEmpty(j.From, "the earlier release")), freeLock(ctx, k, holder, j.Operation))
	}
	return false, nil
}

// helmBack rolls helm back to the revision before the upgrade, closes the
// journal and starts the workloads. It reports whether it handled the failure
// runErr, as autoRollback does.
func (u *upgradeRun) helmBack(ctx context.Context, runErr error) (bool, error) {
	k, j := u.k, u.journal
	if err := helmRollback(ctx, k, u.o.release.timeout, j.FromRevision); err != nil {
		return false, fmt.Errorf("the automatic helm rollback to revision %d failed: %w", j.FromRevision, err)
	}
	j.RolledBack = "helm"
	if err := u.saveAborted(ctx); err != nil {
		return true, errors.Join(runErr, err)
	}
	if err := resumeWorkloads(ctx, k, u.o.release.timeout); err != nil {
		return true, errors.Join(runErr, fmt.Errorf("helm rolled back to revision %d, so release %s has the chart of %s again, but its workloads did not start: %w. "+
			"Do not run upgrade --resume, which continues the failed upgrade: run nullify selfhosted maintenance off --apply to start the workloads and free the lock, then run the upgrade again",
			j.FromRevision, k.release, firstNonEmpty(j.From, "the earlier release"), err))
	}
	return true, nil
}

// confirmsNoBackup reports whether an upgrade without a backup needs the
// release name. An upgrade under the maintenance lock always needs it. With
// --no-maintenance only a change of the chart version needs it, because a new
// chart runs migrations. A chart version that is not known needs it.
func (o upgradeOptions) confirmsNoBackup(ctx context.Context, k *kube, values *chartValues) (bool, error) {
	if !o.noBackup || o.resume {
		return false, nil
	}
	if !o.noMaintenance || values.chartVersion == "" {
		return true, nil
	}
	installed, err := readReleaseMetadata(ctx, k)
	if err != nil {
		return false, fmt.Errorf("read the chart version of release %s: %w", k.release, err)
	}
	return installed.Version != values.chartVersion, nil
}

// refuseDataStoreChange refuses an upgrade that changes the mode of the
// database or the object store: the release would start with an
// empty store, and the data would stay in the old one. move accepts another object
// store, because the upgrade copies its files.
func refuseDataStoreChange(ctx context.Context, k *kube, planned *chartValues, allow, move bool) error {
	if allow {
		return nil
	}
	current, _, err := installedValues(ctx, k)
	if err != nil {
		return err
	}
	for _, store := range []struct{ name, key, from, to, move string }{
		{"database", "postgresql.mode", string(current.PostgresMode()), string(planned.PostgresMode()),
			"ask Nullify support first: nobody has tested a move with backup and restore yet, and what the new release stores before the restore is lost. --allow-data-store-change lets the upgrade continue"},
		{"object store", "objectStore.mode", current.ObjectStore.Mode, planned.ObjectStore.Mode,
			"run nullify selfhosted upgrade with these values and --" + moveStoreFlag + ", which copies the files of each bucket to the external store. Or copy them yourself while the workloads are stopped, and upgrade with --allow-data-store-change"},
	} {
		if store.from == "" || store.to == "" || store.from == store.to || move && store.key == "objectStore.mode" {
			continue
		}
		return fmt.Errorf("%w: the values change %s from %q to %q. The upgrade does not move the data: the release would start with an empty %s, and the data would stay in the old one. "+
			"Nothing changed. To keep the current one, set %s: %s. To move, %s",
			ErrInvalidOption, store.key, store.from, store.to, store.name, store.key, store.from, store.move)
	}
	return nil
}
