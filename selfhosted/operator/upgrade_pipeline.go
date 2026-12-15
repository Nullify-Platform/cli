package operator

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/nullify-platform/cli/selfhosted/release"
)

// Upgrade steps, in order. resolve and verify run before the journal starts.
const (
	stepPreflight = "preflight"
	stepQuiesce   = "quiesce"
	stepBackup    = "backup"
	stepSecrets   = "secrets"
	stepUpgrade   = "upgrade"
	stepCheck     = "check"
	stepResume    = "resume"
	stepMigrate   = "migrate"
	stepRestore   = "restore"
	stepRollback  = "rollback"
)

// supportedFactsSchemas are the facts.json schemas of the operator ConfigMap
// that this CLI reads.
var supportedFactsSchemas = []int{1}

// retryDelay is the wait before the one retry of a release download whose
// signature or pin does not match: the index and its signature are two
// objects that a promotion writes one after the other.
var retryDelay = 3 * time.Second

// upgradeOptions are the inputs of nullify selfhosted upgrade.
type upgradeOptions struct {
	release       releaseOptions
	backup        backupOptions
	to            string
	apply         bool
	resume        bool
	noBackup      bool
	noMaintenance bool
	skipVerify    bool
	yes           bool
	testTimeout   string
	cliVersion    string
}

// releaseSource gives releases whose signatures and digests are checked.
type releaseSource interface {
	// Index returns the signed release index, with only the releases that the
	// licence may use.
	Index(ctx context.Context) (*release.Index, error)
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
	keys    release.KeySet
	now     func() time.Time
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
	if !errors.Is(err, release.ErrBadSignature) && !errors.Is(err, release.ErrDigestMismatch) {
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

// versionFacts are the version fields of facts.json of the operator ConfigMap.
type versionFacts struct {
	Version      string `json:"version"`
	FactsSchema  int    `json:"factsSchema"`
	MigrationKey string `json:"migrationKey"`
}

func readVersionFacts(ctx context.Context, k *kube) (versionFacts, error) {
	var configMap manifestObject
	if err := k.getJSON(ctx, &configMap, "configmap", name(k.release, "operator")); err != nil {
		return versionFacts{}, fmt.Errorf("read the facts of release %s: %w", k.release, err)
	}
	var facts versionFacts
	if err := json.Unmarshal([]byte(configMap.Data["facts.json"]), &facts); err != nil {
		return versionFacts{}, fmt.Errorf("%w: decode facts.json of release %s: %w", ErrCommand, k.release, err)
	}
	return facts, nil
}

// installedVersion returns the release version that the facts of the release
// report, else the chart version of its current revision.
func installedVersion(ctx context.Context, k *kube) (string, error) {
	if facts, err := readVersionFacts(ctx, k); err == nil && facts.Version != "" {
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
}

// resolveTarget finds release to in the signed index, checks its release.json,
// refuses a target that this CLI, the facts schema or the upgrade rules do not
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
	if _, ok := index.Entry(to); !ok {
		return nil, fmt.Errorf("%w: %s is not in the release index of the licence", release.ErrNotEntitled, to)
	}
	m, err := src.Manifest(ctx, to)
	if err != nil {
		return nil, err
	}
	if err := m.CheckCLI(cliVersion); err != nil {
		return nil, fmt.Errorf("%w. Run nullify update, then run the upgrade again", err)
	}
	if err := m.CheckFactsSchema(supportedFactsSchemas...); err != nil {
		return nil, fmt.Errorf("%w. Run nullify update, then run the upgrade again", err)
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
	printReleaseNotes(ctx, k.stdout, src, index, from, m)

	chart, err := src.Chart(ctx, m)
	if err != nil {
		return nil, err
	}
	_, _ = fmt.Fprintf(k.stderr, "nullify selfhosted: release %s verified: release.json signature, chart digest %s, chart archive sha256 %s\n", to, m.Chart.Digest, m.Chart.ArchiveSHA256)
	return &upgradeTarget{manifest: m, from: from, chart: chart, sha256: m.Chart.ArchiveSHA256}, nil
}

// printReleaseNotes prints the notes and required actions of each release
// after from up to the target.
func printReleaseNotes(ctx context.Context, out io.Writer, src releaseSource, index *release.Index, from string, target *release.Manifest) {
	if release.Compare(target.Version, from) <= 0 {
		_, _ = fmt.Fprintf(out, "release %s is not newer than %s, the installed release: the data stays on the schema of %s\n", target.Version, from, from)
		return
	}
	var actions []string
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
			for _, action := range m.Upgrade.RequiredActions {
				actions = append(actions, entry.Version+": "+action)
			}
		}
	}
	if len(actions) > 0 {
		_, _ = fmt.Fprintln(out, "Required actions before the upgrade:")
		for _, action := range actions {
			_, _ = fmt.Fprintln(out, "  - "+action)
		}
	}
}

// upgradeRun is one run of the upgrade steps of a release.
type upgradeRun struct {
	k       *kube
	o       upgradeOptions
	values  *chartValues
	journal *journal
	want    string
	now     func() time.Time
}

// runUpgrade upgrades the installed release. Without --apply it prints the
// plan and changes nothing. With --apply it runs the steps preflight,
// quiesce, backup, secrets init, helm upgrade, check and resume, and records
// each step in the maintenance journal under the maintenance Lease, so
// --resume continues after the last step that finished.
func runUpgrade(ctx context.Context, k *kube, in io.Reader, o upgradeOptions, src releaseSource) error {
	installed, err := k.releaseInstalled(ctx)
	if err != nil {
		return err
	}
	if !installed {
		return fmt.Errorf("%w: %s in namespace %s; use nullify selfhosted install", ErrReleaseMissing, k.release, k.namespace)
	}
	holder := holderIdentity()

	var j *journal
	want := ""
	switch {
	case o.resume:
		if j, err = resumableJournal(ctx, k, operationUpgrade); err != nil {
			return err
		}
		o = o.fromJournal(j)
		want = j.To
		if err := checkChartArchive(j); err != nil {
			return err
		}
	case o.to != "":
		target, err := resolveTarget(ctx, k, src, o.to, o.cliVersion)
		if err != nil {
			return err
		}
		o.release.chart = chartSource{ref: target.chart}
		o.release.allowDowngrade = release.Compare(o.to, target.from) < 0
		want = o.to
		j = &journal{From: target.from, To: o.to, ChartSHA256: target.sha256}
	}

	if o.release.chart, err = resolveInstalledChart(ctx, k, o.release.chart.ref, o.release.chart.version); err != nil {
		return err
	}
	if o.release.backupDir != "" && !o.resume {
		o.backup.output = o.release.backupDir
		o.backup.chart = o.release.chart
		current, err := installedRelease(ctx, k)
		if err != nil {
			return err
		}
		if err := checkBackupMode(current, o.backup, "--backup-skip-databases"); err != nil {
			return fmt.Errorf("backup before upgrade: %w", err)
		}
	}
	values, err := plannedRelease(ctx, k, o.release, true)
	if err != nil {
		return err
	}
	if err := refuseDowngrade(ctx, k, values.chartVersion, o.release.allowDowngrade); err != nil {
		return err
	}
	if o.release.backupDir != "" && !o.resume {
		if err := checkBackupTarget(ctx, o.backup); err != nil {
			return fmt.Errorf("backup before upgrade (--backup-dir %s, --backup-recipient): %w", o.release.backupDir, err)
		}
	}
	if !o.apply {
		if err := upgradePlan(ctx, k, o.release, values); err != nil {
			return err
		}
		_, _ = fmt.Fprintf(k.stderr, "nullify selfhosted: with --apply the upgrade runs the steps %s\n", strings.Join(o.steps(), ", "))
		return nil
	}

	if !o.yes {
		_, _ = fmt.Fprintf(k.stdout, "Upgrade release %s in namespace %s to chart %s (%s): %s. Type the release name (%s) to continue: ",
			k.release, k.namespace, firstNonEmpty(values.chartVersion, "unknown"), o.release.chart.ref, strings.Join(o.steps(), ", "), k.release)
		if err := confirm(in, k.release); err != nil {
			return err
		}
	}

	u := &upgradeRun{k: k, o: o, values: values, want: firstNonEmpty(want, values.chartVersion), now: time.Now}
	if o.noMaintenance {
		if err := checkLeaseFree(ctx, k, holder, u.now()); err != nil {
			return err
		}
		return u.run(ctx)
	}

	lease, err := acquireLease(ctx, k, holder, operationUpgrade, u.now())
	if err != nil {
		return err
	}
	if j == nil {
		j = &journal{}
	}
	if !o.resume {
		from := j.From
		if from == "" {
			from, _ = installedVersion(ctx, k)
		}
		*j = journal{Operation: operationUpgrade, From: from, To: j.To, Chart: o.release.chart.ref, ChartVersion: values.chartVersion,
			ChartSHA256: j.ChartSHA256, Values: o.release.values, Set: o.release.set, BackupDir: o.release.backupDir, Recipient: o.backup.recipient,
			NoBackup: o.noBackup, SkipVerify: o.skipVerify, StartedAt: u.now().UTC()}
	}
	j.Holder, j.State, j.Error, j.lease = holder, journalRunning, "", lease
	u.journal = j
	if err := j.save(ctx, k, u.now()); err != nil {
		return err
	}
	return u.finish(ctx, holder, u.run(ctx))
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
func (o upgradeOptions) fromJournal(j *journal) upgradeOptions {
	o.release.chart = chartSource{ref: j.Chart}
	o.release.values = j.Values
	o.release.set = j.Set
	o.release.backupDir = j.BackupDir
	o.release.allowDowngrade = true
	o.backup.output = j.BackupDir
	o.backup.recipient = j.Recipient
	o.noBackup = j.NoBackup
	o.skipVerify = j.SkipVerify
	o.to = j.To
	return o
}

// checkChartArchive refuses to resume with a chart archive that changed since
// the upgrade verified it.
func checkChartArchive(j *journal) error {
	if j.ChartSHA256 == "" {
		return nil
	}
	got, err := fileSHA256(j.Chart)
	if err != nil {
		return err
	}
	if got != j.ChartSHA256 {
		return fmt.Errorf("%w: chart %s has sha256 %s, the upgrade verified %s; run the upgrade again without --resume", release.ErrDigestMismatch, j.Chart, got, j.ChartSHA256)
	}
	return nil
}

// resumableJournal returns the journal of an unfinished operation.
func resumableJournal(ctx context.Context, k *kube, operation string) (*journal, error) {
	j, err := readJournal(ctx, k)
	if err != nil {
		return nil, err
	}
	if j == nil || j.State == journalDone {
		return nil, fmt.Errorf("%w: release %s has no unfinished maintenance journal", ErrNoJournal, k.release)
	}
	if j.Operation != operation {
		return nil, fmt.Errorf("%w: the unfinished operation of release %s is %s, not %s", ErrNoJournal, k.release, j.Operation, operation)
	}
	return j, nil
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
			return quiesce(ctx, u.k, current, o.release.timeout)
		}},
		{stepBackup, o.noBackup, func(ctx context.Context) error { return backup(ctx, u.k, o.backup) }},
		{stepSecrets, false, func(ctx context.Context) error { return initSecrets(ctx, u.k, u.values) }},
		{stepUpgrade, false, u.helmUpgrade},
		{stepCheck, o.skipVerify, u.check},
		{stepResume, o.noMaintenance, func(ctx context.Context) error { return resumeWorkloads(ctx, u.k, o.release.timeout) }},
	}
	for _, step := range steps {
		if err := u.step(ctx, step.name, step.skip, step.run); err != nil {
			return err
		}
	}
	return nil
}

// step runs one step and records it in the journal.
func (u *upgradeRun) step(ctx context.Context, name string, skip bool, run func(context.Context) error) error {
	if u.journal != nil && u.journal.finished(name) {
		_, _ = fmt.Fprintf(u.k.stderr, "nullify selfhosted: step %s finished in an earlier run\n", name)
		return nil
	}
	if skip {
		return u.record(ctx, name, stepSkipped, "")
	}
	_, _ = fmt.Fprintf(u.k.stderr, "nullify selfhosted: step %s\n", name)
	if err := run(ctx); err != nil {
		return errors.Join(fmt.Errorf("step %s: %w", name, err), u.record(ctx, name, stepFailed, err.Error()))
	}
	return u.record(ctx, name, stepDone, "")
}

func (u *upgradeRun) record(ctx context.Context, name, state, detail string) error {
	if u.journal == nil {
		return nil
	}
	u.journal.record(name, state, detail, u.now())
	return u.journal.save(ctx, u.k, u.now())
}

// preflight checks the target before anything changes: what secrets init
// would do, the doctor preflight against the target chart, and the pending
// migrations of the target images. A Secret check that fails only because
// secrets init has not added a key yet is a warning: secrets init runs after
// the backup.
func (u *upgradeRun) preflight(ctx context.Context) error {
	created, err := printSecretsPlan(ctx, u.k, u.values)
	if err != nil {
		return err
	}

	r := &report{out: u.k.stdout, table: true}
	preflight(ctx, u.k, u.values, r)
	checked := &report{out: u.k.stdout, table: true}
	for _, result := range r.results {
		if result.status == statusFail && result.fix == "nullify selfhosted secrets init" {
			result.status = statusWarn
			result.detail += " (secrets init adds it after the backup)"
		}
		checked.add(result)
	}
	checked.flush()
	if err := checked.result(); err != nil {
		return fmt.Errorf("preflight: %w (resolve the failed checks before retrying)", err)
	}
	if created > 0 {
		_, _ = fmt.Fprintf(u.k.stderr, "nullify selfhosted: secrets init creates %d Secrets after the backup\n", created)
	}

	err = migratePlan(ctx, u.k, u.o.release, u.k.stdout)
	if errors.Is(err, ErrMigrationUnsupported) {
		_, _ = fmt.Fprintf(u.k.stderr, "nullify selfhosted: migrate plan skipped: %v\n", err)
		return nil
	}
	if err != nil {
		return fmt.Errorf("migrate plan: %w", err)
	}
	return nil
}

// helmUpgrade upgrades the release to the chart. The migration hook runs
// before the workloads change.
func (u *upgradeRun) helmUpgrade(ctx context.Context) error {
	k, o := u.k, u.o.release
	args := append(o.upgradeArgs(k.release), chartDescriptionArgs(o.chart)...)
	args = append(args, "--wait", "--wait-for-jobs", "--timeout", o.timeout)
	_, _ = fmt.Fprintf(k.stderr, "nullify selfhosted: upgrading release %s from %s\n", k.release, o.chart.ref)
	if err := k.helmStream(ctx, args...); err != nil {
		_ = k.helmStream(ctx, "history", k.release, "--max", "5")
		printMigrationLogs(ctx, k)
		_, _ = fmt.Fprintf(k.stderr, "nullify selfhosted: the upgrade did not finish. %s\n", releaseFix("failed", k))
		return fmt.Errorf("upgrade release %s: %w", k.release, err)
	}
	return status(ctx, k)
}

// check runs the health checks and the smoke test, and checks that the
// release reports the target version and has completed the migrations of its
// key.
func (u *upgradeRun) check(ctx context.Context) error {
	if err := checkVersion(ctx, u.k, u.want); err != nil {
		return err
	}
	if err := healthCheck(ctx, u.k); err != nil {
		return fmt.Errorf("release upgraded but health checks failed: %w", err)
	}
	if err := smokeTest(ctx, u.k, firstNonEmpty(u.o.testTimeout, "10m")); err != nil {
		return fmt.Errorf("release upgraded but the smoke test failed: %w", err)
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
// upgrade, a failure starts the workloads again and frees the Lease: the
// release runs the chart it ran before. From helm upgrade on, the release
// stays in maintenance mode and keeps the Lease for --resume or rollback.
func (u *upgradeRun) finish(ctx context.Context, holder string, runErr error) error {
	k, j := u.k, u.journal
	if runErr == nil {
		j.State = journalDone
		if err := j.save(ctx, k, u.now()); err != nil {
			return err
		}
		if err := releaseLease(ctx, k, holder); err != nil {
			return err
		}
		_, _ = fmt.Fprintf(k.stdout, "release %s upgraded to %s\n", k.release, firstNonEmpty(u.want, u.o.release.chart.ref))
		return nil
	}

	j.State, j.Error = journalFailed, runErr.Error()
	switch failed := j.failedStep(); failed {
	case stepPreflight, stepQuiesce, stepBackup, stepSecrets:
		var resumeErr error
		if j.finished(stepQuiesce) && !u.o.noMaintenance {
			resumeErr = resumeWorkloads(ctx, k, u.o.release.timeout)
		}
		saveErr := j.save(ctx, k, u.now())
		if resumeErr != nil {
			return errors.Join(runErr, fmt.Errorf("start the workloads again: %w; run nullify selfhosted maintenance off --apply", resumeErr), saveErr)
		}
		return errors.Join(fmt.Errorf("%w; release %s was not upgraded and runs as before", runErr, k.release), saveErr, releaseLease(ctx, k, holder))
	case stepUpgrade:
		hint := "fix the cause, run nullify selfhosted migrate up --resume --apply when the migrations failed, then nullify selfhosted upgrade --resume --apply"
		if j.BackupDir != "" {
			hint += fmt.Sprintf(", or revert data and chart with nullify selfhosted rollback --backup %s --apply", j.BackupDir)
		}
		return errors.Join(fmt.Errorf("%w; the release stays in maintenance mode: %s", runErr, hint), j.save(ctx, k, u.now()))
	default:
		hint := "fix the cause and run nullify selfhosted upgrade --resume --apply"
		if j.BackupDir != "" && failed == stepCheck {
			hint += fmt.Sprintf(", or revert data and chart with nullify selfhosted rollback --backup %s --apply", j.BackupDir)
		}
		return errors.Join(fmt.Errorf("%w; the release keeps the maintenance lock: %s", runErr, hint), j.save(ctx, k, u.now()))
	}
}
