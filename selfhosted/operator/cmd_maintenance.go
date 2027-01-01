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

	"github.com/spf13/cobra"
	"github.com/spf13/pflag"

	"github.com/nullify-platform/cli/selfhosted/release"
)

// maintenanceCommands are the commands that upgrade, migrate, roll back and
// hold a release in maintenance mode, besides upgrade and backup.
func maintenanceCommands(s *settings) []*cobra.Command {
	return []*cobra.Command{migrateCommand(s), rollbackCommand(s), maintenanceCommand(s)}
}

// sourceFlags select where verified releases come from. The distribution
// service address and the licence file come from the global --dist-url and
// --license flags.
type sourceFlags struct {
	cacheDir string
	// given tells that the operator gave one of releaseSourceFlags.
	given bool
}

// releaseSourceFlags are the flags that tell where a verified release comes from
// and how to check it. A resume of an upgrade needs them again.
var releaseSourceFlags = []string{"dist-url", "license", "release-cache", "release-key-file"}

// repeatFlags returns the releaseSourceFlags that the operator gave, as
// commandLine prints them. The folder of the cache can be made later, so its path
// is always a full one. A licence that is not a regular file, such as a pipe,
// cannot be read again: a resume then takes the licence of the cluster.
func (f *sourceFlags) repeatFlags(flags *pflag.FlagSet, license string) (string, error) {
	if f.cacheDir != "" {
		full, err := filepath.Abs(f.cacheDir)
		if err != nil {
			return "", fmt.Errorf("find the folder of --release-cache: %w", err)
		}
		f.cacheDir = full
	}
	f.given = slices.ContainsFunc(releaseSourceFlags, flags.Changed)
	names := slices.Clone(releaseSourceFlags)
	if info, err := os.Stat(license); err != nil || !info.Mode().IsRegular() {
		names = slices.DeleteFunc(names, func(name string) bool { return name == "license" })
	}
	return repeatFlags(flags, names...), nil
}

func (f *sourceFlags) add(flags *pflag.FlagSet) {
	flags.StringVar(&f.cacheDir, "release-cache", "", "local release cache (default ~/.nullify/selfhosted/releases)")
}

// explicitSource reports whether --license or --dist-url, and not only the
// install profile, tells where releases come from.
func (s *settings) explicitSource() bool {
	return (s.g.license != "" && !s.g.licenseFromProfile) || (s.g.distURL != "" && !s.g.distURLFromProfile)
}

// clusterIsAirgapped reports whether the installed release in the cluster is
// air-gapped when neither --license nor --dist-url was explicitly passed. A
// licence of the install profile answers for a cluster that cannot be read.
func (s *settings) clusterIsAirgapped(ctx context.Context, cmd *cobra.Command) (bool, error) {
	if s.explicitSource() {
		return false, nil
	}
	k, err := s.kube(cmd)
	if err != nil {
		return false, nil //nolint:nilerr // the licence decides, and a licence in the cluster fails with the same error
	}
	airgapped, err := releaseIsAirgapped(ctx, k)
	if s.hasLocalLicense() {
		return airgapped, nil
	}
	return airgapped, err
}

// releaseIsAirgapped reports whether the installed release never calls Nullify.
// A cluster without the release has no air-gapped release.
func releaseIsAirgapped(ctx context.Context, k *kube) (bool, error) {
	values, raw, err := installedValues(ctx, k)
	if helmKnowsNoRelease(err) {
		return false, nil
	}
	if err != nil {
		return false, fmt.Errorf("find out whether the release is air-gapped: %w", err)
	}
	if values.Advanced.AirGapped {
		return true, nil
	}
	mode, _ := lookupValue(raw, []string{"billing", "mode"})
	return mode == string(BillingModeOffline), nil
}

// source returns the verified release source. It reads the local release
// cache and, on a connected install, the distribution service of --dist-url
// or of the licence region. The licence file comes from --license, else from
// the licence Secret of the release. Only an air-gapped profile, release or
// licence uses the cache alone: a licence that cannot be read is an error,
// because the cache can miss the newest releases.
func (f *sourceFlags) source(ctx context.Context, s *settings, k *kube) (releaseSource, error) {
	keys, err := s.releaseKeys()
	if err != nil {
		return nil, err
	}
	cache := release.NewCache(f.cacheDir)
	if f.cacheDir == "" {
		if cache, err = s.releaseCache(); err != nil {
			return nil, err
		}
	}
	src := &channelSource{cache: cache, keys: keys, now: s.now}
	if !s.installProfile().CanCallDistribution() {
		return src, nil
	}
	if k != nil && !s.explicitSource() {
		airgapped, err := releaseIsAirgapped(ctx, k)
		if err != nil {
			return nil, err
		}
		if airgapped {
			return src, nil
		}
	}

	lic, err := s.installedLicense(ctx, k)
	if err != nil {
		return nil, s.licenseNeeded(err)
	}
	if !s.installProfileFor(lic.claims).CanCallDistribution() {
		return src, nil
	}
	if src.channel, err = s.channel(ctx, lic, forOperation); err != nil {
		return nil, err
	}
	src.channel.Cache = cache
	return src, nil
}

// licenseFile returns the licence file at path, else the licence file of the
// licence Secret of the release.
func licenseFile(ctx context.Context, path string, k *kube) ([]byte, error) {
	if path != "" {
		raw, err := os.ReadFile(path)
		if err != nil {
			return nil, fmt.Errorf("read the licence file: %w", err)
		}
		return raw, nil
	}
	values, _, err := installedValues(ctx, k)
	if err != nil {
		return nil, err
	}
	secret := firstNonEmpty(values.License.ExistingSecret, name(k.release, "license"))
	_, data, found, err := readSecret(ctx, k, secret)
	if err != nil {
		return nil, err
	}
	if !found || len(data[licenseSecretKey]) == 0 {
		return nil, fmt.Errorf("%w: Secret %s has no %s; pass --license %s", ErrInvalidOption, secret, licenseSecretKey, LicenseFileName)
	}
	return joinedLicense(data)
}

// jsonMode reports a command that runs with --output json.
func jsonMode(cmd *cobra.Command) bool {
	_, ok := jsonOutput(cmd)
	return ok
}

// withResult runs the body of a command. With --output json the result of
// the body is the data of the JSON envelope. The command still fails on an
// error.
func withResult(cmd *cobra.Command, _ *kube, run func() (any, error)) error {
	result, err := run()
	if result != nil && jsonMode(cmd) {
		_ = emit(cmd, result, nil)
	}
	return err
}

// journalResult is the result of a write that records a journal.
type journalResult struct {
	Apply   bool     `json:"apply"`
	To      string   `json:"to,omitempty"`
	Steps   []string `json:"steps,omitempty"`
	Journal *journal `json:"journal,omitempty"`
	// RequiredActions are what a person does before the upgrade.
	RequiredActions []RequiredAction `json:"requiredActions,omitempty"`
	// GitChange is the upgrade of a release that a GitOps controller manages.
	GitChange *GitChange `json:"gitChange,omitempty"`
	// Context is the cluster that a preview read.
	Context string `json:"context,omitempty"`
	// ConfirmRelease is the value of --confirm-release that confirms the
	// change that a preview shows.
	ConfirmRelease string `json:"confirmRelease,omitempty"`
}

// withJournal returns the journal of the release after a write with apply.
func withJournal(ctx context.Context, k *kube, result journalResult) journalResult {
	if result.Apply {
		result.Journal, _ = readJournal(ctx, k)
	}
	return result
}

// previewOf adds what a preview says about the install. A run with apply that
// was refused does not give the value that confirms it.
func (r journalResult) previewOf(k *kube, apply bool) journalResult {
	if !apply {
		r.Context, r.ConfirmRelease = k.context, k.confirmValue
	}
	return r
}

func upgradeCommand(s *settings) *cobra.Command {
	o := upgradeOptions{}
	var source sourceFlags
	var check bool
	cmd := &cobra.Command{
		Use:   "upgrade",
		Short: "Upgrade the release to the next release of the licence, with a backup, checks and an automatic rollback",
		Long: "upgrade without --to picks the newest release that the licence and the upgrade rules allow from the\n" +
			"installed one (minUpgradeFrom of each release), and prints the path when the newest release needs more\n" +
			"than one upgrade. --to X picks release X. upgrade finds the release in the signed release index, checks\n" +
			"the signature of its release.json, the chart digest and the chart archive sha256, refuses a release that\n" +
			"needs a newer CLI, an unknown facts schema, an upgrade from a release older than its minUpgradeFrom or a\n" +
			"downgrade below the rollbackSafeTo of the installed release, and prints the release notes and required\n" +
			"actions of every release in between. Without --apply it then prints the changes of secrets init and the\n" +
			"preflight verdict; it changes nothing of the release. The preview starts a short-lived Pod that runs the\n" +
			"preflight of the new chart with the planned values, for example against an external database, and deletes\n" +
			"it after the checks and when you interrupt the command. It lists each check that did not run as NOT\n" +
			"CHECKED, with the reason and what you can do, such as when your account may not create Pods.\n" +
			"--skip-preflight leaves all checks and the Pod out. --check compares the installed release with the index and renders\n" +
			"the verified chart of the next release with the values of the install, for CI and cron. It changes nothing.\n" +
			"Exit code 0: no newer release is known (a cached index that is older than 14 days says so); " + fmt.Sprint(ExitUpdateAvailable) + ": an upgrade is available; " + fmt.Sprint(ExitValuesRefused) + ": an upgrade is available, but its chart refuses the\n" +
			"values; 1: no release of the licence upgrades from the installed release, or the check failed.\n" +
			"With --apply it takes the maintenance lock (Lease <release>-maintenance), records each step in the journal\n" +
			"(ConfigMap <release>-maintenance) and runs: preflight (secrets init plan, doctor, migrate plan), maintenance\n" +
			"mode (stop the workloads, suspend the CronJobs), backup, backup verification, secrets init, helm upgrade of\n" +
			"the verified chart archive (the migration hook runs first), health checks, smoke test and version check, and\n" +
			"resume. The backup goes to --backup-dir, else to a new directory under ~/.nullify/selfhosted/installs,\n" +
			"encrypted to --backup-recipient, else to the backup certificate that setup made. The upgrade does not start\n" +
			"when the backup cannot be verified.\n" +
			"While the first vulnerability data import runs, upgrade refuses, because maintenance mode stops the import and\n" +
			"its unfinished sources start again, except redhat, which continues: wait for it, or accept that with --stop-vulnerability-import.\n" +
			"A failure before helm upgrade starts the workloads again. When helm upgrade or the checks fail, upgrade rolls\n" +
			"back by itself: with a backup of the databases it restores the databases and rolls helm back to the revision\n" +
			"before the upgrade (nullify selfhosted rollback); without one it rolls helm back only when the target chart\n" +
			"has the migration key of the installed chart, so no migration ran. The rollback to\n" +
			"the backup also deletes the objects without data that only the failed upgrade made, and lists them.\n" +
			"In other cases, and with --no-rollback,\n" +
			"the release stays in maintenance mode: fix the cause and run upgrade --resume --apply, or rollback --backup\n" +
			"<dir> --apply. --resume keeps the --no-rollback of the first run, and does not restore the databases by itself\n" +
			"when an earlier run already started the new release: it prints the rollback command. --chart instead of --to upgrades to a chart that the CLI does not verify.",
		Example: "  nullify selfhosted upgrade --check\n" +
			"  nullify selfhosted upgrade\n" +
			"  nullify selfhosted upgrade --apply\n" +
			"  nullify selfhosted upgrade --to 1.4.0 --apply --backup-dir ./backup-1.3.2 --backup-recipient ./cert.pem\n" +
			"  nullify selfhosted upgrade --resume --apply",
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			if s.version != "" && !strings.HasPrefix(s.chart, "oci://") {
				advice := "To choose the release, give --to " + strings.TrimPrefix(s.version, "v")
				if check || o.resume || s.chart != "" {
					advice = "Leave it out"
				}
				return fmt.Errorf("%w: upgrade uses --version only as the version of an OCI chart (--chart oci://...). %s. Nothing changed", ErrInvalidOption, advice)
			}
			if check {
				return s.upgradeCheck(cmd, &source, o)
			}
			if err := o.validate(s); err != nil {
				return err
			}
			if err := fullPaths(cmd.Flags(), append(releaseSourceFlags, "chart", "values")...); err != nil {
				return err
			}
			k, err := s.kube(cmd)
			if err != nil {
				return err
			}
			if o.repeatFlags, err = source.repeatFlags(cmd.Flags(), s.g.license); err != nil {
				return err
			}
			o.sourceGiven = source.given
			if s.g.license != "" && !strings.Contains(o.repeatFlags, " --license ") {
				_, _ = fmt.Fprintln(k.stderr, "nullify selfhosted: warning: --license is not a regular file, so a resume command that this upgrade prints leaves it out: give --license again on a resume, or the licence in the cluster is used")
			}
			o.release.chart = chartSource{ref: s.chart, version: s.version}
			o.release.values = s.values
			o.release.timeout, o.timeoutGiven = s.timeoutValue(), s.timeoutGiven()
			o.backup.timeout = o.release.timeout
			o.cliVersion = cmd.Root().Version
			o.yes = s.g.yes
			o.license = s.g.license
			return withResult(cmd, k, func() (any, error) {
				ctx := cmd.Context()
				var src releaseSource
				if o.to != "" || s.chart == "" {
					if src, err = source.source(ctx, s, k); err != nil {
						return nil, err
					}
				}
				if o.to == "" && s.chart == "" && !o.resume {
					next, err := checkUpgrade(ctx, k, src, s.now())
					if err != nil {
						return nil, err
					}
					if !jsonMode(cmd) {
						next.print(k.stdout)
					}
					if next.NoPath {
						return next, next.noPathError()
					}
					if next.UpToDate {
						return next, nil
					}
					o.to = next.Next
				}
				if o.apply && !o.resume && !o.noBackup && !o.backupInCluster && (o.release.backupDir == "" || o.backup.recipient == "") {
					owner, err := detectReleaseOwner(ctx, k)
					if err != nil {
						return nil, err
					}
					if !owner.IsGitOps() {
						from, _ := installedVersion(ctx, k)
						if err := defaultBackup(ctx, k, &o, from, o.to); err != nil {
							return nil, err
						}
					}
				}
				o.found = &upgradeFindings{}
				err := runUpgrade(ctx, k, cmd.InOrStdin(), o, src)
				if err == nil && o.apply {
					keep := o.release.backupDir
					if j, journalErr := readJournal(ctx, k); journalErr == nil && j != nil && j.BackupDir != "" {
						keep = j.BackupDir
					}
					if noteErr := noteOldBackups(ctx, k, keep, o.deleteOldBackups); noteErr != nil {
						_, _ = fmt.Fprintf(k.stderr, "nullify selfhosted: the backups of earlier upgrades were not read: %v\n", noteErr)
					}
				}
				switch {
				case errors.Is(err, ErrRolledBack):
					err = errors.Join(err, s.licenseAfterRollback(cmd, k))
				case o.apply && (err == nil || needsAction(err)):
					err = errors.Join(err, recordReleaseValues(ctx, k))
				}
				return withJournal(ctx, k, journalResult{Apply: o.apply && !o.noMaintenance, To: o.to, Steps: o.steps(), RequiredActions: o.found.actions, GitChange: o.found.git}).previewOf(k, o.apply), err
			})
		},
	}
	releaseFlags(cmd, &o.release)
	f := cmd.Flags()
	f.StringVar(&o.to, "to", "", "release version to upgrade to (default the newest release that the upgrade rules allow)")
	f.BoolVar(&check, "check", false, "only report whether an upgrade is available (exit code "+fmt.Sprint(ExitUpdateAvailable)+") and whether its chart accepts the values of the install (exit code "+fmt.Sprint(ExitValuesRefused)+" when it refuses them)")
	f.BoolVar(&o.apply, "apply", false, "upgrade the release (default: preview only)")
	f.BoolVar(&o.resume, "resume", false, "with --apply, continue the unfinished upgrade of the maintenance journal (it verifies the release again; an upgrade from --chart needs the same --chart again)")
	f.BoolVar(&o.noBackup, "no-backup", false, "with --apply, upgrade without a backup (take provider snapshots first; needs --confirm-release with --yes)")
	f.BoolVar(&o.noRollback, "no-rollback", false, "with --apply, keep a failed upgrade in maintenance mode instead of the automatic rollback")
	f.BoolVar(&o.noMaintenance, "no-maintenance", false, "with --apply, upgrade while the workloads run, without the maintenance lock, journal and automatic rollback")
	f.BoolVar(&o.stopImport, stopImportFlag, false, stopImportUsage)
	f.BoolVar(&o.stopWork, stopWorkFlag, false, stopWorkUsage)
	f.StringVar(&o.acceptActions, acceptActionsFlag, "", "with --apply, the target release whose required actions are done (needed with --yes or without a terminal)")
	f.BoolVar(&o.backupInCluster, "backup-in-cluster", false, "make the backup before the upgrade with the backup CronJob of the release, so that no database dump reaches this machine (needs advanced.backup.enabled)")
	f.BoolVar(&o.deleteOldBackups, "delete-old-backups", false, "after the upgrade, delete the backups that earlier upgrades wrote to the default folder of this machine")
	f.BoolVar(&o.skipVerify, "skip-verify", false, "with --apply, do not run the health checks, the smoke test and the version check after the upgrade")
	f.StringVar(&o.release.backupDir, "backup-dir", "", "empty backup directory on encrypted storage (default a new directory under ~/.nullify/selfhosted/installs)")
	f.BoolVar(&o.release.allowDowngrade, "allow-downgrade", false, "with --chart, upgrade to a chart older than the installed one (migrations are forward only)")
	f.BoolVar(&o.allowRemovedValues, "allow-removed-values", false, "with -f, remove the settings of the release that the values files leave out (default: refuse, and list them)")
	f.BoolVar(&o.allowDataStoreChange, "allow-data-store-change", false, "upgrade although the values change postgresql.mode or objectStore.mode: the upgrade does not move the data")
	f.BoolVar(&o.moveObjectStore, moveStoreFlag, false, "with -f, when the values change objectStore.mode from internal to external: copy the files of each bucket to the external store while the workloads are stopped, and check that none is missing")
	f.BoolVar(&o.backup.skipDatabases, "backup-skip-databases", false, "save Secrets and values only in the backup before the upgrade; with --resume, only after the migrations started")
	f.BoolVar(&o.backupVulnDatabase, "backup-include-vuln-database", false, "also dump the vulnerability database in the backup before the upgrade (default: left out, because the vulnerability data snapshot or import makes it again, "+
		"unless the target release adds migrations to it or comes from --chart)")
	f.BoolVar(&o.backupSkipVulnDatabase, "backup-skip-vuln-database", false, "leave the vulnerability database out of the backup before the upgrade, also when the upgrade may add migrations to it: a rollback then leaves it on the new schema")
	f.StringVar(&o.backup.recipient, "backup-recipient", "", "the certificate (PEM) the key Secrets of the backup are encrypted to (default the certificate that setup made)")
	f.StringVar(&o.backupRecipientNew, "backup-recipient-new", "", "with --apply, make a new backup key pair in this directory and encrypt the backup to it: keep the private key backup-key.pem, which a restore needs")
	f.StringVar(&o.testTimeout, "test-timeout", "10m", "helm test timeout of the smoke test")
	confirmReleaseFlag(f, &o.confirmRelease)
	source.add(f)
	return cmd
}

// upgradeCheck reports whether a newer release of the licence is available.
// It returns an outcome error with exit code ExitUpdateAvailable when one is,
// or ExitValuesRefused when its chart refuses the values of the install.
func (s *settings) upgradeCheck(cmd *cobra.Command, source *sourceFlags, o upgradeOptions) error {
	k, err := s.kube(cmd)
	if err != nil {
		return err
	}
	src, err := source.source(cmd.Context(), s, k)
	if err != nil {
		return err
	}
	check, err := checkUpgrade(cmd.Context(), k, src, s.now())
	if err != nil {
		return err
	}
	if check.Next != "" {
		o.release.values = s.values
		o.release.timeout = s.timeoutValue()
		o.cliVersion = cmd.Root().Version
		o.license = s.g.license
		check.renderNext(cmd.Context(), k, src, o)
	}
	if err := emit(cmd, check, func(w io.Writer) error { check.print(w); return nil }); err != nil {
		return err
	}
	if check.NoPath {
		return check.noPathError()
	}
	if check.UpToDate {
		return nil
	}
	cmd.SilenceErrors = true
	return check.outcome()
}

// validate refuses flag combinations that upgrade does not accept.
func (o *upgradeOptions) validate(s *settings) error {
	switch {
	case o.resume && !o.apply:
		return fmt.Errorf("%w: --resume needs --apply", ErrInvalidOption)
	case o.resume && (o.to != "" || len(s.values) > 0 || len(o.release.set) > 0 || o.release.backupDir != ""):
		return fmt.Errorf("%w: --resume takes the target, values and backup of the journal; give none of --to, -f, --set and --backup-dir (--chart only to confirm the unverified chart of the journal)", ErrInvalidOption)
	case o.resume && (o.noBackup || o.backupVulnDatabase || o.backupSkipVulnDatabase || o.backup.recipient != "" || o.skipVerify):
		return fmt.Errorf("%w: --resume keeps the backup and the checks of the journal; give none of --no-backup, --backup-include-vuln-database, --backup-skip-vuln-database, --backup-recipient and --skip-verify. "+
			"To change them, end the upgrade and start a new one (nullify selfhosted maintenance status prints how)", ErrInvalidOption)
	case o.moveObjectStore && (o.resume || o.noMaintenance):
		return fmt.Errorf("%w: --%s copies the files while the workloads are stopped, and a resume continues the copy by itself; do not give it with --resume or --no-maintenance", ErrInvalidOption, moveStoreFlag)
	case o.resume && o.noMaintenance:
		return fmt.Errorf("%w: --resume needs the journal that --no-maintenance does not write", ErrInvalidOption)
	case o.to != "" && s.chart != "":
		return fmt.Errorf("%w: give one of --to and --chart", ErrInvalidOption)
	case o.backupVulnDatabase && o.backupSkipVulnDatabase:
		return fmt.Errorf("%w: give one of --backup-include-vuln-database and --backup-skip-vuln-database", ErrInvalidOption)
	case o.noBackup && o.release.backupDir != "":
		return fmt.Errorf("%w: give one of --backup-dir and --no-backup", ErrInvalidOption)
	case o.backupInCluster && (o.noBackup || o.release.backupDir != "" || o.backup.recipient != "" || o.backupRecipientNew != "" || o.backup.skipDatabases || o.backupVulnDatabase || o.backupSkipVulnDatabase):
		return fmt.Errorf("%w: --backup-in-cluster takes the settings of advanced.backup in the values; do not give it with the other backup flags", ErrInvalidOption)
	case o.resume && o.backupInCluster:
		return fmt.Errorf("%w: --resume keeps the backup of the journal; do not give --backup-in-cluster", ErrInvalidOption)
	case o.backupRecipientNew != "" && (!o.apply || o.resume || o.noBackup || o.backup.recipient != ""):
		return fmt.Errorf("%w: --backup-recipient-new makes the backup key of upgrade --apply; do not give it with --backup-recipient, --no-backup or --resume", ErrInvalidOption)
	}
	o.release.dryRun = !o.apply
	return nil
}

// migrateResult is the result of a migrate command.
type migrateResult struct {
	Command string `json:"command"`
	Apply   bool   `json:"apply"`
	Chart   string `json:"chart"`
	Job     string `json:"job,omitempty"`
	Key     string `json:"key,omitempty"`
	Output  string `json:"output,omitempty"`
}

func migrateCommand(s *settings) *cobra.Command {
	cmd := &cobra.Command{
		Use:   "migrate",
		Short: "Show and run the database migrations of a chart with its schema-runner image",
		Long: "migrate renders the migration Job of a chart with advanced.migrations.command (status or up) and runs it in\n" +
			"the release namespace with the images of that chart. plan shows the migrations that the target chart applies,\n" +
			"status those of the installed chart, and up --apply runs them, as the upgrade hook does. schema-runner holds\n" +
			"an instance lock on each database, and migrate refuses to start while a migration Job of the release runs.",
	}
	statusRun := func(cmd *cobra.Command, to string, source *sourceFlags) error {
		k, o, remove, err := migrateTarget(cmd, s, to, source, false)
		if err != nil {
			return err
		}
		defer remove()
		return withResult(cmd, k, func() (any, error) {
			var out strings.Builder
			err := migratePlan(cmd.Context(), k, o, &out)
			if !jsonMode(cmd) {
				_, _ = fmt.Fprint(k.stdout, out.String())
			}
			return migrateResult{Command: migrateStatus, Chart: o.chart.ref, Output: out.String()}, err
		})
	}

	var planTo string
	var planSource sourceFlags
	planCmd := &cobra.Command{
		Use:   "plan",
		Short: "Show the migrations that the target chart (--to or --chart) applies to the databases of the release",
		Args:  cobra.NoArgs,
		RunE:  func(cmd *cobra.Command, _ []string) error { return statusRun(cmd, planTo, &planSource) },
	}
	planCmd.Flags().StringVar(&planTo, "to", "", "release version of the target chart, from the signed release index")
	planSource.add(planCmd.Flags())

	statusCmd := &cobra.Command{
		Use:   "status",
		Short: "Show the migration status of the databases against the installed chart",
		Args:  cobra.NoArgs,
		RunE:  func(cmd *cobra.Command, _ []string) error { return statusRun(cmd, "", nil) },
	}

	var upTo string
	var upSource sourceFlags
	var apply, resume bool
	upCmd := &cobra.Command{
		Use:   "up",
		Short: "Run the migrations of a chart; --resume runs those of the unfinished upgrade",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			if resume && (upTo != "" || len(s.values) > 0) {
				return fmt.Errorf("%w: --resume takes the chart and values of the journal; give none of --to and -f (--chart only to confirm the unverified chart of the journal)", ErrInvalidOption)
			}
			if apply && !resume {
				k, err := s.kube(cmd)
				if err != nil {
					return err
				}
				owner, err := detectReleaseOwner(cmd.Context(), k)
				if err != nil {
					return err
				}
				if owner.IsGitOps() {
					return withResult(cmd, k, func() (any, error) {
						return migrateResult{Command: migrateUp, Apply: true}, migrateUpBySync(cmd.Context(), k, owner)
					})
				}
			}
			k, o, remove, err := migrateTarget(cmd, s, upTo, &upSource, resume)
			if err != nil {
				return err
			}
			defer remove()
			return withResult(cmd, k, func() (any, error) {
				result := migrateResult{Command: migrateUp, Apply: apply, Chart: o.chart.ref}
				if !apply {
					j, err := renderMigrationJob(cmd.Context(), k, o, migrateUp)
					if err != nil {
						return result, err
					}
					result.Job, result.Key = j.name, j.key
					_, _ = fmt.Fprintf(k.stdout, "dry run: would run migration Job %s of key %s from chart %s. Add --apply to run it\n", j.name, firstNonEmpty(j.key, "unknown"), o.chart.ref)
					return result, nil
				}
				return result, migrateUpApply(cmd.Context(), k, o, resume)
			})
		},
	}
	upCmd.Flags().StringVar(&upTo, "to", "", "release version of the chart, from the signed release index (default the installed chart)")
	upCmd.Flags().BoolVar(&apply, "apply", false, "run the migrations (default: preview only)")
	upCmd.Flags().BoolVar(&resume, "resume", false, "run the migrations of the unfinished upgrade of the maintenance journal")
	upSource.add(upCmd.Flags())

	var start bool
	backfillCmd := &cobra.Command{
		Use:   "backfill",
		Short: "Start a run of the data backfill of the installed release now",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			k, err := s.kube(cmd)
			if err != nil {
				return err
			}
			return withResult(cmd, k, func() (any, error) {
				job, err := startBackfill(cmd.Context(), k, start)
				return migrateResult{Command: backfillComponent, Apply: start, Job: job}, err
			})
		},
	}
	backfillCmd.Flags().BoolVar(&start, "apply", false, "start the run (default: preview only)")

	var reset bool
	resetCmd := &cobra.Command{
		Use:   migrateResetRuntime,
		Short: "Empty the runtime state of databases that the tools of your provider restored",
		Long: "reset-runtime empties the runtime locks, the response cache and the pending sign-ins that a snapshot or\n" +
			"point-in-time restore of your provider brought back. Without it, scans can wait up to 25 hours for a lock of\n" +
			"that time. Run it in a maintenance window, or after a failed upgrade, whose workloads it stops. nullify\n" +
			"selfhosted restore and rollback do this step themselves.",
		Example: "  nullify selfhosted maintenance on --apply\n" +
			"  nullify selfhosted migrate reset-runtime --apply\n" +
			"  nullify selfhosted maintenance off --apply",
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			k, o, remove, err := migrateTarget(cmd, s, "", nil, false)
			if err != nil {
				return err
			}
			defer remove()
			return withResult(cmd, k, func() (any, error) {
				job, err := resetRuntimeAfterProviderRestore(cmd.Context(), k, o, reset)
				return migrateResult{Command: migrateResetRuntime, Apply: reset, Chart: o.chart.ref, Job: job}, err
			})
		},
	}
	resetCmd.Flags().BoolVar(&reset, "apply", false, "empty the runtime state (default: preview only)")

	cmd.AddCommand(planCmd, statusCmd, upCmd, backfillCmd, resetCmd)
	return cmd
}

// migrateTarget returns the cluster and the chart and values of a migrate
// command (migrateChart), with the settings that the licence of the release
// decides. The returned function removes the private copy of a verified
// chart and the licence values file.
func migrateTarget(cmd *cobra.Command, s *settings, to string, source *sourceFlags, resume bool) (*kube, releaseOptions, func(), error) {
	k, o, removeChart, err := migrateChart(cmd, s, to, source, resume)
	if err != nil {
		return k, o, removeChart, err
	}
	removeLicenseValues, err := addLicenseValues(cmd.Context(), k, s.g.license, &o, o.values)
	if err != nil {
		removeChart()
		return nil, o, func() {}, err
	}
	return k, o, func() { removeLicenseValues(); removeChart() }, nil
}

// migrateChart returns the cluster and the chart and values of a migrate
// command: the journal of the unfinished upgrade with resume, release to with
// --to, --chart with -f, else the installed chart with the release values.
// The returned function removes the private copy of a verified chart.
func migrateChart(cmd *cobra.Command, s *settings, to string, source *sourceFlags, resume bool) (*kube, releaseOptions, func(), error) {
	ctx := cmd.Context()
	none := func() {}
	k, err := s.kube(cmd)
	if err != nil {
		return nil, releaseOptions{}, none, err
	}
	o := releaseOptions{values: s.values, timeout: s.timeoutValue()}
	switch {
	case resume:
		j, err := resumableJournal(ctx, k, operationUpgrade)
		if err != nil {
			return nil, o, none, err
		}
		var src releaseSource
		if j.ChartVerified {
			if src, err = source.source(ctx, s, k); err != nil {
				return nil, o, none, err
			}
		}
		chart, err := resumeChart(ctx, k, j, src, cmd.Root().Version, s.chart, false)
		if err != nil {
			return nil, o, none, err
		}
		o.chart, o.values, o.set = chartSource{ref: chart.ref}, j.Values, j.Set
		return k, o, chart.remove, nil
	case to != "" && s.chart != "":
		return nil, o, none, fmt.Errorf("%w: give one of --to and --chart", ErrInvalidOption)
	case to != "":
		src, err := source.source(ctx, s, k)
		if err != nil {
			return nil, o, none, err
		}
		target, err := resolveTarget(ctx, k, src, to, cmd.Root().Version)
		if err != nil {
			return nil, o, none, err
		}
		path, _, remove, err := privateChart(target.chart, target.sha256)
		if err != nil {
			return nil, o, none, err
		}
		o.chart = chartSource{ref: path}
		return k, o, remove, nil
	}
	chart, cleanup, err := s.installedChart(cmd, k)
	if err != nil {
		return nil, o, none, err
	}
	o.chart = chart
	return k, o, cleanup, nil
}

// migrateUpApply runs the migrations under the maintenance Lease. Without
// resume, it takes a free Lease and frees it after, or runs in an open
// maintenance window and leaves its Lease as it is; it refuses any other
// Lease. With resume, it takes over the Lease of the unfinished upgrade and
// records the step in its journal.
func migrateUpApply(ctx context.Context, k *kube, o releaseOptions, resume bool) error {
	holder := newHolder()
	if !resume {
		held, err := checkNoActiveRun(ctx, k, time.Now())
		if err != nil {
			return err
		}
		if held != nil {
			j, err := readJournal(ctx, k)
			if err != nil {
				return err
			}
			if j == nil {
				return fmt.Errorf("%w: %s holds it", ErrMaintenanceLocked, held.Spec.HolderIdentity)
			}
			if !j.unfinished() {
				return lockedError(ctx, k, held)
			}
			if j.Operation == operationUpgrade && j.State != journalHeld {
				return fmt.Errorf("%w: the maintenance lock belongs to the unfinished %s; run nullify selfhosted migrate up --resume --apply to migrate for it", ErrMaintenanceLocked, j.Operation)
			}
			if j.Operation != operationMaintenance || j.State != journalHeld {
				return fmt.Errorf("%w: the maintenance lock belongs to the unfinished %s: %s", ErrMaintenanceLocked, j.Operation, j.nextStep(k))
			}
			_, _ = fmt.Fprintf(k.stderr, "nullify selfhosted: running the migrations in the open maintenance window; the lock stays\n")
			return migrateApply(ctx, k, o, k.stdout)
		}
		if err := refuseUnfinished(ctx, k); err != nil {
			return err
		}
		if _, err := acquireLease(ctx, k, holder, operationMigrate, time.Now(), ""); err != nil {
			return err
		}
		sig := catchSignals(ctx, k.stderr, operationMigrate)
		defer sig.stop()
		runErr := runHeld(sig, k, holder, operationMigrate, func(ctx context.Context) error { return migrateApply(ctx, k, o, k.stdout) })
		if errors.Is(runErr, ErrLeaseLost) {
			return runErr
		}
		return errors.Join(runErr, freeLock(sig.cleanup, k, holder, operationMigrate))
	}

	j, err := resumableJournal(ctx, k, operationUpgrade)
	if err != nil {
		return err
	}
	started, err := helmStarted(ctx, k, j)
	if err != nil {
		return fmt.Errorf("%w. Nothing changed", err)
	}
	if !started {
		return fmt.Errorf("%w: the upgrade stopped before helm upgrade, and a backup that its resume makes after the migrations could not take the upgrade back. Nothing changed. "+
			"When an earlier migrate up of this upgrade stopped while it ran, the databases can have the new schema already. Then add --no-rollback to the command below. To go back after helm upgrade started, use rollback --backup only with a backup "+
			"of the databases that was made before that migrate up; without one, use a snapshot of your database provider from before it. The upgrade runs the migrations itself: continue it with %s", ErrUnfinishedJournal, j.resumeCommand("upgrade")+resumeAsks)
	}
	prior := *j
	prior.Steps = slices.Clone(j.Steps)
	j.Holder, j.State = holder, journalRunning
	j.startMigrateUp(time.Now())
	if err := beginOperation(ctx, k, j, &prior, prior.endedHolder()); err != nil {
		return err
	}
	sig := catchSignals(ctx, k.stderr, operationUpgrade)
	defer sig.stop()
	cleanup := sig.cleanup
	runErr := runHeld(sig, k, holder, operationUpgrade, func(ctx context.Context) error { return migrateApply(ctx, k, o, k.stdout) })
	if errors.Is(runErr, ErrLeaseLost) {
		return runErr
	}
	j.State = prior.State
	state, detail := stepDone, ""
	if runErr != nil {
		state, detail = stepFailed, runErr.Error()
		if errors.Is(runErr, ErrInterrupted) {
			j.State = journalInterrupted
		}
	}
	j.record(stepMigrate, state, detail, time.Now())
	next := "continue the upgrade with " + j.resumeCommand("upgrade") + resumeAsks
	if err := j.save(cleanup, k, time.Now()); err != nil {
		return errors.Join(runErr, j.unrecorded(err, next))
	}
	if runErr != nil {
		return runErr
	}
	_, _ = fmt.Fprintln(k.stdout, next)
	return nil
}

func rollbackCommand(s *settings) *cobra.Command {
	o := rollbackOptions{}
	cmd := &cobra.Command{
		Use:   "rollback",
		Short: "Revert the data and the chart of the release to the backup that an upgrade took",
		Long: "rollback --backup <dir> or --stamp <stamp> takes the maintenance lock, stops what writes to the databases, restores the database\n" +
			"dumps of the backup, rolls helm back to the revision of the backup and starts the workloads again. It is the\n" +
			"one way back to an older chart, because the data goes back too: the data written since the backup is lost.\n" +
			"Restore the object store buckets of buckets.json with the store's own tooling if they changed.\n" +
			"A rollback that failed continues when you run it again: it never restores the databases twice without --restore-again.",
		Example: "  nullify selfhosted rollback --backup ./backup-1.3.2\n" +
			"  nullify selfhosted rollback --backup ./backup-1.3.2 --confirm-release nullify/nullify@3f2a9c1b --apply",
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			if (o.backupDir == "") == (o.stamp == "") {
				return fmt.Errorf("%w: give one of --backup and --stamp", ErrInvalidOption)
			}
			if o.stamp != "" && !backupStamp.MatchString(o.stamp) {
				return fmt.Errorf("%w: --stamp %s is not a stamp such as 20261130T023000Z: nullify selfhosted backup list --in-cluster shows the stamps", ErrInvalidOption, o.stamp)
			}
			k, err := s.destructiveKube(cmd)
			if err != nil {
				return err
			}
			o.timeout, o.timeoutGiven = s.timeoutValue(), s.timeoutGiven()
			o.yes = s.g.yes
			if o.stamp != "" {
				chart, cleanup, err := s.installedChart(cmd, k)
				if err != nil {
					return err
				}
				defer cleanup()
				o.chart = chart
			}
			return withResult(cmd, k, func() (any, error) {
				err := rollback(cmd.Context(), k, cmd.InOrStdin(), o)
				if err == nil && o.apply {
					if reapplyErr := s.licenseAfterRollback(cmd, k); reapplyErr != nil {
						err = &outcomeError{code: ExitNeedsAction, err: reapplyErr}
					}
				}
				return withJournal(cmd.Context(), k, journalResult{Apply: o.apply}).previewOf(k, o.apply), err
			})
		},
	}
	cmd.Flags().StringVar(&o.backupDir, "backup", "", "backup directory that nullify selfhosted upgrade or backup wrote")
	cmd.Flags().StringVar(&o.stamp, "stamp", "", "roll back to the scheduled backup of this CronJob run, for example the one of upgrade --backup-in-cluster")
	cmd.Flags().BoolVar(&o.apply, "apply", false, "roll back (default: preview only)")
	cmd.Flags().BoolVar(&o.restoreAgain, "restore-again", false, "restore the databases although a rollback already restored them: the data written since then is lost")
	confirmReleaseFlag(cmd.Flags(), &o.confirmRelease)
	return cmd
}

func maintenanceCommand(s *settings) *cobra.Command {
	cmd := &cobra.Command{
		Use:   "maintenance",
		Short: "Stop and start the workloads of the release, and show or remove its maintenance lock",
		Long: "maintenance on --apply takes the maintenance lock (Lease <release>-maintenance), stops the Deployments, suspends\n" +
			"the CronJobs and deletes the unfinished Jobs; off --apply starts them again and frees the lock. Before you restore\n" +
			"a snapshot of the databases with the tools of your provider, use on --stop-temporal --apply. After a failed\n" +
			"upgrade, on --apply stops everything, Temporal included, and the upgrade stays open. status shows the\n" +
			"lock and the journal of the last upgrade, rollback or maintenance window. unlock --force removes the lock of an\n" +
			"operation that no longer runs.",
	}
	switchCommand := func(use, short, preview string, check func(context.Context, *kube) error, run func(context.Context, *kube, string) error) *cobra.Command {
		var apply bool
		c := &cobra.Command{
			Use:   use,
			Short: short,
			Args:  cobra.NoArgs,
			RunE: func(cmd *cobra.Command, _ []string) error {
				k, err := s.kube(cmd)
				if err != nil {
					return err
				}
				return withResult(cmd, k, func() (any, error) {
					if !apply {
						if err := check(cmd.Context(), k); err != nil {
							return nil, err
						}
						_, _ = fmt.Fprintf(k.stdout, "dry run: would %s of release %s. Add --apply\n", preview, k.release)
					} else if err := run(cmd.Context(), k, s.timeoutValue()); err != nil {
						if !isOutcome(err) {
							return nil, err
						}
						state, stateErr := readMaintenanceState(cmd.Context(), k)
						if stateErr != nil {
							return nil, err
						}
						return map[string]any{"apply": apply, "maintenance": state}, err
					}
					state, err := readMaintenanceState(cmd.Context(), k)
					return map[string]any{"apply": apply, "maintenance": state}, err
				})
			},
		}
		c.Flags().BoolVar(&apply, "apply", false, "make the change (default: preview only)")
		return c
	}
	var window windowOptions
	on := switchCommand("on", "Stop the workloads of the release and take the maintenance lock",
		"take the maintenance lock, stop the Deployments, suspend the CronJobs and delete the unfinished Jobs",
		func(ctx context.Context, k *kube) error {
			if err := refuseGitOpsRecovery(ctx, k, recoverMaintenance, window.syncOff); err != nil {
				return err
			}
			values, err := installedRelease(ctx, k)
			if err != nil {
				return err
			}
			failed, err := readJournal(ctx, k)
			if err != nil {
				return err
			}
			stopInWindow := window.temporal && failed != nil && failed.Operation == operationMaintenance && failed.State == journalHeld
			resumingUpgrade := failed.continues(operationUpgrade)
			if !resumingUpgrade && !stopInWindow {
				if !window.stopImport {
					if err := refuseRunningImport(ctx, k); err != nil {
						return err
					}
				}
				if !window.stopWork {
					if err := refuseRunningWork(ctx, k, values); err != nil {
						return err
					}
				}
			}
			switch {
			case !values.temporalBundled():
				printMaintenanceTemporalNote(k.stdout, values, false)
			case window.temporal || resumingUpgrade:
				_, _ = fmt.Fprintln(k.stdout, "dry run: would stop bundled Temporal too")
			default:
				_, _ = fmt.Fprintln(k.stdout, "dry run: would leave bundled Temporal unchanged. To stop it too, use --stop-temporal --apply")
			}
			return nil
		},
		func(ctx context.Context, k *kube, timeout string) error {
			return maintenanceOn(ctx, k, timeout, window)
		})
	on.Flags().BoolVar(&window.temporal, "stop-temporal", false, "also stop the Temporal server of the release: needed before you restore a snapshot of its databases")
	on.Flags().BoolVar(&window.stopImport, stopImportFlag, false, stopImportUsage)
	on.Flags().BoolVar(&window.stopWork, stopWorkFlag, false, stopWorkUsage)
	on.Flags().BoolVar(&window.syncOff, syncOffFlag, false, syncOffUsage)
	var offForce bool
	off := switchCommand("off", "Start the workloads of the release and free the maintenance lock",
		"start the stopped Deployments, resume the CronJobs and free the maintenance lock",
		func(ctx context.Context, k *kube) error {
			_, err := checkMaintenanceOff(ctx, k, offForce)
			return err
		},
		func(ctx context.Context, k *kube, timeout string) error {
			return maintenanceOff(ctx, k, timeout, offForce)
		})
	off.Flags().BoolVar(&offForce, "force", false, "also end an unfinished upgrade, rollback or restore, or a run that no longer runs, and take its lock")

	statusCmd := &cobra.Command{
		Use:   "status",
		Short: "Show the maintenance lock and the journal of the release",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			k, err := s.kube(cmd)
			if err != nil {
				return err
			}
			return withResult(cmd, k, func() (any, error) {
				state, err := readMaintenanceState(cmd.Context(), k)
				if err == nil && !jsonMode(cmd) {
					state.print(k.stdout)
					if result := state.judge(cmd.Context(), k); result.status != statusPass {
						_, _ = fmt.Fprintf(k.stdout, "next: %s\n", result.fix)
					}
				}
				return state, err
			})
		},
	}

	var unlockForce, unlockApply bool
	var unlockConfirm string
	unlock := &cobra.Command{
		Use:   "unlock",
		Short: "Remove the maintenance lock of an operation that no longer runs",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			if !unlockForce {
				return fmt.Errorf("%w: unlock needs --force; check with nullify selfhosted maintenance status that the holder no longer runs", ErrInvalidOption)
			}
			k, err := s.destructiveKube(cmd)
			if err != nil {
				return err
			}
			return withResult(cmd, k, func() (any, error) {
				err := maintenanceUnlock(cmd.Context(), k, cmd.InOrStdin(), unlockApply, s.g.yes, unlockConfirm)
				return withJournal(cmd.Context(), k, journalResult{Apply: unlockApply}).previewOf(k, unlockApply), err
			})
		},
	}
	unlock.Flags().BoolVar(&unlockForce, "force", false, "remove the lock whoever holds it")
	unlock.Flags().BoolVar(&unlockApply, "apply", false, "remove the lock (default: preview only)")
	confirmReleaseFlag(unlock.Flags(), &unlockConfirm)
	cmd.AddCommand(on, off, statusCmd, unlock)
	return cmd
}

// backupResult is the result of backup create.
type backupResult struct {
	Apply    bool            `json:"apply"`
	Dir      string          `json:"dir"`
	Manifest *backupManifest `json:"manifest,omitempty"`
	clusterBackup
}

func backupCommand(s *settings) *cobra.Command {
	o := backupOptions{}
	var apply bool
	flags := func(f *pflag.FlagSet) {
		f.StringVar(&o.output, "dir", "", "backup directory (must be empty or absent)")
		f.StringVar(&o.recipient, "recipient", "", "certificate (PEM) the key Secrets are encrypted to (default the certificate that setup made)")
		f.BoolVar(&o.skipDatabases, "skip-databases", false, "save values and Secrets only")
		f.BoolVar(&o.skipVulnDatabase, "skip-vuln-database", false, "leave the vulnerability database out: the vulnerability data snapshot or import makes it again")
		f.BoolVar(&o.inCluster, "in-cluster", false, "run the scheduled backups of the release once and wait for them: the chart's backup CronJob and the CloudNativePG base backup")
		f.BoolVar(&o.stopImport, stopImportFlag, false, "with --quiesce, "+stopImportUsage)
		f.BoolVar(&o.stopWork, stopWorkFlag, false, "with --quiesce, "+stopWorkUsage)
		f.BoolVar(&o.syncOff, syncOffFlag, false, "with --quiesce, "+syncOffUsage)
		f.BoolVar(&o.quiesce, "quiesce", false, "stop the workloads under the maintenance lock for the time of the backup, so that the database dumps agree with each other (the service is down meanwhile)")
	}
	run := func(cmd *cobra.Command, preview bool) error {
		k, err := s.kube(cmd)
		if err != nil {
			return err
		}
		o.timeout, o.values = s.timeoutValue(), s.values
		if o.skipVulnDatabase && (o.inCluster || o.skipDatabases) {
			return fmt.Errorf("%w: --skip-vuln-database is for the database dumps of a local backup; it does not go with --in-cluster or --skip-databases", ErrInvalidOption)
		}
		if o.quiesce && (o.inCluster || o.skipDatabases) {
			return fmt.Errorf("%w: --quiesce makes the database dumps of a local backup agree; it does not go with --in-cluster or --skip-databases", ErrInvalidOption)
		}
		if !o.inCluster && o.recipient == "" {
			if o.recipient, err = setupRecipient(cmd.Context(), k); err != nil {
				return err
			}
		}
		if !preview && !o.inCluster {
			chart, cleanup, err := s.scriptChart(cmd, k)
			if err != nil {
				return err
			}
			defer cleanup()
			o.chart = chart
		}
		return withResult(cmd, k, func() (any, error) {
			result := backupResult{Apply: !preview, Dir: o.output}
			if preview {
				values, err := installedRelease(cmd.Context(), k)
				if err != nil {
					return result, err
				}
				if err := checkBackupMode(values, o, o.skipDatabasesFlag()); err != nil {
					return result, err
				}
				if !o.inCluster {
					if err := checkBackupTarget(cmd.Context(), o); err != nil {
						return result, err
					}
				}
				if !o.inCluster {
					if _, err := savedValues(cmd.Context(), k, o.values); err != nil {
						return result, err
					}
				}
				_, _ = fmt.Fprintf(k.stdout, "dry run: would back up release %s to %s. Add --apply\n", k.release, firstNonEmpty(o.output, "its scheduled backup store"))
				return result, nil
			}
			backupRun := backup
			switch {
			case o.quiesce:
				backupRun = quiescedBackup
			case o.inCluster:
				backupRun = func(ctx context.Context, k *kube, o backupOptions) (err error) {
					result.clusterBackup, err = scheduledBackup(ctx, k, o)
					return err
				}
			}
			ctx := cmd.Context()
			if !o.quiesce {
				stoppable, stop := interruptible(ctx)
				defer stop()
				ctx = stoppable
			}
			if err := backupRun(ctx, k, o); err != nil {
				if o.inCluster {
					return result, stoppedRun(ctx, err, fmt.Sprintf("The backup of this run can still run and complete in the cluster. See its Job with kubectl --context %s --namespace %s get jobs, and the base backup of CloudNativePG with get backups.postgresql.cnpg.io", k.context, k.namespace), "status")
				}
				return result, stoppedRun(ctx, err, "No backup was written", "")
			}
			if !o.inCluster {
				if manifest, err := readBackup(o.output, true); err == nil {
					result.Manifest = &manifest
				}
			}
			return result, nil
		})
	}
	long := "backup writes release.json, values.yaml, the key Secrets encrypted to --recipient (the chart's\n" +
		"export-secrets.sh), buckets.json, a pg_dump of every database and checksums.sha256 to --dir. For a release that\n" +
		"another tool rendered, give the values files of your Git repository with -f.\n" +
		"--in-cluster runs the scheduled backups of the release once instead: the chart's backup CronJob, and the base\n" +
		"backup of postgresql.mode cloudnativepg.\n" +
		"backup does not stop the release by default. While the release runs, it dumps the databases one after the other,\n" +
		"so the dumps of the app and Temporal databases are not consistent with each other: a restore can leave workflows\n" +
		"and app records out of step. --quiesce stops the workloads under the maintenance lock for the time of the backup\n" +
		"and starts them again after it; the service is down meanwhile."
	cmd := &cobra.Command{
		Use:   "backup",
		Short: "Save the release values, Secrets and database dumps to a local directory (with --apply)",
		Long: long + "\nWithout --apply, backup and backup create only read the values of the installed release,\n" +
			"check the options and the target, and print what they would save.",
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error { return run(cmd, !apply) },
	}
	flags(cmd.Flags())
	cmd.Flags().BoolVar(&apply, "apply", false, "write the backup (default: preview only)")

	create := &cobra.Command{
		Use:   "create",
		Short: "Save the release values, Secrets and database dumps to a local directory (with --apply)",
		Long:  long,
		Args:  cobra.NoArgs,
		RunE:  func(cmd *cobra.Command, _ []string) error { return run(cmd, !apply) },
	}
	flags(create.Flags())
	create.Flags().BoolVar(&apply, "apply", false, "write the backup (default: preview only)")

	// clusterChart returns the chart whose restore Job reads the backups of the cluster.
	clusterChart := func(cmd *cobra.Command, stamp string) (*kube, chartSource, func(), error) {
		k, err := s.kube(cmd)
		if err != nil {
			return nil, chartSource{}, nil, err
		}
		installed, err := k.releaseInstalled(cmd.Context())
		if err != nil {
			return nil, chartSource{}, nil, err
		}
		if !installed {
			return nil, chartSource{}, nil, stampNeedsHelm(cmd.Context(), k, stamp)
		}
		chart, cleanup, err := s.installedChart(cmd, k)
		return k, chart, cleanup, err
	}

	var listInCluster bool
	list := &cobra.Command{
		Use:   "list [<dir>]",
		Short: "List the backups in a directory or, with --in-cluster, in the backup bucket of the release, newest first",
		Args:  cobra.MaximumNArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			if listInCluster == (len(args) == 1) {
				return fmt.Errorf("%w: give one of a directory and --in-cluster", ErrInvalidOption)
			}
			if listInCluster {
				k, chart, cleanup, err := clusterChart(cmd, "<stamp>")
				if err != nil {
					return err
				}
				defer cleanup()
				ctx, stop := interruptible(cmd.Context())
				defer stop()
				stamps, err := listStamps(ctx, k, chart, s.timeoutValue())
				if err != nil {
					return err
				}
				return emit(cmd, map[string]any{"stamps": stamps}, func(w io.Writer) error {
					if len(stamps) == 0 {
						_, err := fmt.Fprintln(w, "the backup bucket has no complete backup")
						return err
					}
					_, err := fmt.Fprintln(w, strings.Join(stamps, "\n"))
					return err
				})
			}
			backups, err := listBackups(args[0])
			if err != nil {
				return err
			}
			return emit(cmd, backups, func(w io.Writer) error { return printBackups(backups, args[0], w) })
		},
	}

	var offline bool
	var secretsKey, stamp string
	verify := &cobra.Command{
		Use:   "verify [<dir>]",
		Short: "Check the files, the checksums and each dump of a backup in a directory or, with --stamp, in the backup bucket of the release",
		Args:  cobra.MaximumNArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			if (stamp == "") != (len(args) == 1) || stamp != "" && (offline || secretsKey != "") {
				return fmt.Errorf("%w: give one of a directory and --stamp. --offline and --secrets-key go with a directory", ErrInvalidOption)
			}
			if stamp != "" {
				if !backupStamp.MatchString(stamp) {
					return fmt.Errorf("%w: --stamp %s is not a stamp such as 20261130T023000Z: nullify selfhosted backup list --in-cluster shows the stamps", ErrInvalidOption, stamp)
				}
				k, chart, cleanup, err := clusterChart(cmd, stamp)
				if err != nil {
					return err
				}
				defer cleanup()
				ctx, stop := interruptible(cmd.Context())
				defer stop()
				manifest, err := checkStamp(ctx, k, chart, stamp, s.timeoutValue())
				if err != nil {
					return err
				}
				return emit(cmd, manifest, func(w io.Writer) error {
					keys := "it holds the key Secrets"
					if !manifest.KeySecrets {
						keys = "it does not hold the key Secrets, so it cannot restore a lost cluster"
					}
					_, err := fmt.Fprintf(w, "backup %s is complete: release %s, chart %s, %s, databases %s; %s\n", stamp, manifest.Release, manifest.ChartVersion,
						manifest.CreatedAt.Format(time.RFC3339), strings.Join(manifest.Databases, ", "), keys)
					return err
				})
			}
			k := &kube{release: firstNonEmpty(s.release, "nullify"), stdout: cmd.OutOrStdout(), stderr: cmd.ErrOrStderr()}
			if !offline {
				var err error
				if k, err = s.kube(cmd); err != nil {
					return err
				}
			}
			return withResult(cmd, k, func() (any, error) {
				var out strings.Builder
				cluster := k
				if offline {
					cluster = nil
				}
				ctx, stop := interruptible(cmd.Context())
				defer stop()
				checks, err := verifyBackupReport(ctx, cluster, args[0], secretsKey, &out, false)
				if sink, ok := jsonOutput(cmd); ok {
					for _, result := range checks {
						sink.addCheck(result)
					}
				} else {
					_, _ = fmt.Fprint(k.stdout, out.String())
				}
				return map[string]any{"dir": args[0], "report": out.String()}, err
			})
		},
	}
	list.Flags().BoolVar(&listInCluster, "in-cluster", false, "list the scheduled backups in the backup bucket of the release (a short-lived Job reads it)")
	verify.Flags().StringVar(&stamp, "stamp", "", "check the scheduled backup of this CronJob run (a folder of <backup.bucket>/snapshots/) in a Job of the cluster; it changes nothing")
	verify.Flags().BoolVar(&offline, "offline", false, "check the files and checksums only, without a cluster")
	verify.Flags().StringVar(&secretsKey, "secrets-key", "", "private key of the backup's --recipient: check that it decrypts "+secretsFile+" (default: the key that setup saved on this machine)")

	cmd.AddCommand(create, list, verify)
	return cmd
}
