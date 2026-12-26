package operator

import "errors"

// ErrNoChart is returned when a command cannot determine which chart to use.
var ErrNoChart = errors.New("no chart: pass --chart with the chart directory, archive or OCI source of the release")

// ErrToolMissing is returned when helm or kubectl is not on PATH.
var ErrToolMissing = errors.New("required tool is not installed")

// ErrCommand is returned when a helm or kubectl call fails.
var ErrCommand = errors.New("command failed")

// ErrReleaseExists is returned by install when the release is already
// installed; upgrade changes an installed release.
var ErrReleaseExists = errors.New("release is already installed; use nullify selfhosted upgrade")

// ErrClusterUnreachable is returned when helm or kubectl cannot reach the
// cluster of the selected context.
var ErrClusterUnreachable = errors.New("cluster is unreachable: kubectl config get-contexts lists the contexts; pass --kube-context or --kubeconfig, and check the VPN and the credentials")

// ErrContextNotFound is returned when the kubeconfig has no context of the
// selected name.
var ErrContextNotFound = errors.New("the kubeconfig has no context of that name: kubectl config get-contexts lists the contexts; pass --kube-context with one of them, or --kubeconfig with the file that has it")

// ErrDowngrade is returned by upgrade when the chart is older than the
// installed chart.
var ErrDowngrade = errors.New("chart is older than the installed chart")

// ErrReleaseMissing is returned when a command needs an installed release.
var ErrReleaseMissing = errors.New("release is not installed")

// ErrLicenseSecretChanged is returned when the licence Secret changes
// between the first read of a run and the licence step. The run then writes
// no licence.
var ErrLicenseSecretChanged = errors.New("the licence Secret changed during the run")

// ErrChecksFailed is returned when doctor, bootstrap or test finds a failed
// check. The checks themselves are printed.
var ErrChecksFailed = errors.New("checks failed")

// errHelmTest marks a failure of the helm tests of the chart.
var errHelmTest = errors.New("helm test")

// ErrNotConfirmed is returned when the operator does not confirm a
// destructive command.
var ErrNotConfirmed = errors.New("not confirmed")

// ErrOutputExists is returned when a command would overwrite an existing file
// or directory.
var ErrOutputExists = errors.New("output already exists")

// ErrDatabaseMissing is returned by restore for a database that does not exist
// and that the roles of the release cannot make.
var ErrDatabaseMissing = errors.New("a database of the release does not exist")

// ErrSecretConflict is returned by restore when a Secret in the cluster has
// other data than the saved one.
var ErrSecretConflict = errors.New("secret in the cluster differs from the backup")

// ErrInvalidBackup is returned by restore when the backup directory is not
// complete.
var ErrInvalidBackup = errors.New("the directory is not a backup of nullify selfhosted")

// ErrInvalidOption is returned for a flag value the command does not accept.
var ErrInvalidOption = errors.New("invalid option")

// ErrDatabaseNotKept is returned by uninstall when the uninstall would delete
// a CloudNativePG database, or when that is not known, and --delete-database
// is not given.
var ErrDatabaseNotKept = errors.New("the uninstall deletes the database")

// ErrWritersRunning is returned by restore when something that writes to the
// databases does not stop.
var ErrWritersRunning = errors.New("the databases are in use")

// ErrTimeout is returned when a wait ends before its condition is true.
var ErrTimeout = errors.New("timed out")

// ErrGitHubAppPending is returned by github create when a new GitHub App exists
// and its keys are saved, but the command or the release needs one more step.
var ErrGitHubAppPending = errors.New("the GitHub App needs one more step")

// ErrRestoreNeeds is returned by restore when the values of the backup name a
// Secret or ConfigMap that the person must make first.
var ErrRestoreNeeds = errors.New("the restore needs objects that do not exist")

// ErrSecretIncomplete is returned when a Secret that the release reads lacks
// keys that nullify selfhosted secrets init cannot add without a change to a key
// that exists, or when a Secret that the values name lacks a key.
var ErrSecretIncomplete = errors.New("secret is incomplete")

// ErrNamespaceMissing is returned when a change that cannot be undone names a
// release namespace that the cluster does not have.
var ErrNamespaceMissing = errors.New("the release namespace does not exist")

// ErrKeysLost is returned when the installed release uses encryption keys
// that its Secret no longer has.
var ErrKeysLost = errors.New("the encryption keys of the release are missing")

// ErrTestInstall is returned by bootstrap and test on a test-profile release
// when the build has no TestInstallRunner.
var ErrTestInstall = errors.New("this release is a test install (install.testInstall): use the developer tooling that installed it")

// ErrMaintenanceLocked is returned when another operator holds the
// maintenance Lease of the release.
var ErrMaintenanceLocked = errors.New("another operation holds the maintenance lock of the release")

// ErrNoJournal is returned by a --resume when the release has no maintenance
// journal of an unfinished operation.
var ErrNoJournal = errors.New("no unfinished operation to resume")

// ErrMigrationUnsupported is returned when the chart cannot render its
// migration Job with another schema-runner command.
var ErrMigrationUnsupported = errors.New("the chart has no advanced.migrations.command value")

// ErrBackupNotFit is returned when a database server cannot take a dump of the
// backup, for example because it does not have the role that owns the tables.
var ErrBackupNotFit = errors.New("the database server cannot take the backup")

// ErrMigrationRunning is returned when a migration Job of the release is
// active.
var ErrMigrationRunning = errors.New("a migration Job of the release is running")

// ErrVersionMismatch is returned when the release reports another version
// than the upgrade target after the upgrade.
var ErrVersionMismatch = errors.New("the release reports another version than the target")

// ErrNoChecksums is returned for a backup directory without checksums, which
// a CLI before checksums wrote.
var ErrNoChecksums = errors.New("the backup has no checksums file")

// ErrOtherInstallation is returned when a restore would write to a database
// or a bucket that another installation uses.
var ErrOtherInstallation = errors.New("another installation uses the target of the restore")

// ErrLeaseLost is returned when the maintenance Lease of a run goes to
// another holder while the run is in progress.
var ErrLeaseLost = errors.New("the run lost the maintenance lock of the release")

// ErrUnfinishedJournal is returned when a new operation would replace the
// journal of an operation that did not finish.
var ErrUnfinishedJournal = errors.New("the release has an unfinished maintenance operation")

// ErrUnfinishedUpgrade is returned when a change of the release would continue a
// helm upgrade to another chart that stopped.
var ErrUnfinishedUpgrade = errors.New("the last upgrade of the release did not finish")

// ErrInterrupted is returned when a signal stops an operation.
var ErrInterrupted = errors.New("interrupted by a signal")

// errStoppedEarly marks an interrupted run that did not change the release.
var errStoppedEarly = errors.New("stopped before the first change")

// ErrReleaseChanged is returned when somebody else changed the release after
// the command read it.
var ErrReleaseChanged = errors.New("the release changed")

// ErrHelmPending is returned when helm reports the release in a pending
// state, which an interrupted helm command leaves.
var ErrHelmPending = errors.New("helm reports the release in a pending state")

// errHookJobRuns is returned with ErrHelmPending when a hook Job of the
// interrupted helm command still works, so the same command can continue later.
var errHookJobRuns = errors.New("a hook Job of helm did not finish")

// ErrUnverifiedChart is returned when a resume cannot show that the chart
// of the journal is the chart that the operation started with.
var ErrUnverifiedChart = errors.New("the chart of the journal is not verified")

// ErrNoKubeContext is returned when a command that changes the cluster runs
// without an explicit kubeconfig context.
var ErrNoKubeContext = errors.New("a command that changes the cluster needs an explicit kubeconfig context")

// ErrVulnDataUnconfirmed is returned when the import request Job does not
// confirm that the object store holds the content of the verified
// vulnerability data bundle.
var ErrVulnDataUnconfirmed = errors.New("the cluster did not confirm the content of the vulnerability data bundle")

// ErrPersonNeeded is returned when a step that only a person can do did not
// happen in time. The same command continues it.
var ErrPersonNeeded = errors.New("a person must finish this step")

// ErrChartRefuses is returned when the values break a rule that the chart
// refuses. The message is the message of the chart.
var ErrChartRefuses = errors.New("the chart refuses these values")

// ErrClusterMismatch is returned when the kubeconfig context points to
// another cluster than the one that the install profile or the setup state
// records.
var ErrClusterMismatch = errors.New("the context points to another cluster than the install")

// ErrRolledBack is returned when an upgrade or a configuration change failed
// and the CLI put the release back to the state from before it.
var ErrRolledBack = errors.New("the change failed and the release was rolled back")

// ErrNoAutoRollback is returned when a failed upgrade keeps the data of the
// release, because a rollback would delete data that the backup does not have.
var ErrNoAutoRollback = errors.New("no automatic rollback")

// ErrFirstImportRuns is returned when an operation would stop the first
// vulnerability data import, which loses the work of its unfinished sources.
var ErrFirstImportRuns = errors.New("the first vulnerability data import is running")

// ErrWorkRuns is returned when an operation would stop running scans or tasks.
var ErrWorkRuns = errors.New("scans or tasks are running")

// ErrConnectionLost is returned when the connection to a Pod stops before the
// result of a command is known.
var ErrConnectionLost = errors.New("the connection to the cluster was lost")

// ErrBackupUnverified is returned when the backup before an upgrade cannot
// be verified. The upgrade does not start.
var ErrBackupUnverified = errors.New("the backup could not be verified")

// ErrSetupIncomplete is returned when setup stops at a step. Running setup
// again continues from that step.
var ErrSetupIncomplete = errors.New("setup did not finish")

// ErrNotConfirmable is returned when a destructive command runs without a
// terminal and without --confirm-release: --yes does not confirm it.
var ErrNotConfirmable = errors.New("this change needs a confirmation that names the install")

// ErrDiagnosisIncomplete reports that diagnose could not read the pods or the
// events of the release.
var ErrDiagnosisIncomplete = errors.New("the diagnosis is not complete")

// ErrSignInExpired is returned when the cluster or its cloud refuses the
// sign-in of the kubeconfig.
var ErrSignInExpired = errors.New("the sign-in to the cluster expired or is refused: sign in again, then run the same command")

// ErrMaintenanceKept is returned when a command fails and keeps the maintenance
// lock of the release. The same command does not run again before the operation
// ends.
var ErrMaintenanceKept = errors.New("the release keeps the maintenance lock")

// lockKept makes an error an ErrMaintenanceKept without a change of its text,
// which says already that the lock stays.
type lockKept struct{ error }

func (e lockKept) Unwrap() []error { return []error{e.error, ErrMaintenanceKept} }

// ErrUnknownCommand is returned for a subcommand that does not exist.
var ErrUnknownCommand = errors.New("unknown command")
