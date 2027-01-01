package operator

import (
	"bytes"
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/spf13/cobra"
	"github.com/stretchr/testify/require"

	"github.com/nullify-platform/cli/selfhosted/release"
)

// writeCalls are the kubectl and helm calls that change the cluster.
const writeCalls = ` (patch|delete|create|apply|replace|upgrade|rollback|uninstall) `

func requireNoWrites(t *testing.T, calls string) {
	t.Helper()
	for _, call := range loggedCalls(t, calls) {
		if !strings.Contains(call, "--dry-run=client") {
			require.NotRegexp(t, writeCalls, call)
		}
	}
}

func TestJournalSaveChecksTheHolder(t *testing.T) {
	calls := fakeToolsWithInput(t, []response{{match: "kubectl*get lease*", out: leaseJSON(t, "me@host/run-2", time.Now())}})
	j := &journal{Operation: operationUpgrade, Holder: "me@host/run-1", State: journalRunning}

	err := j.save(t.Context(), testKube(), time.Now())

	require.ErrorIs(t, err, ErrLeaseLost)
	require.Equal(t, []string{getLease}, loggedCalls(t, calls))
}

func TestMaintenanceOffActsOnlyOnARunThatEnded(t *testing.T) {
	const other = "other@laptop/run-0"
	me := runHolder(t, "me@host/run-1")
	tests := []struct {
		name      string
		journal   journal
		force     bool
		wantErr   error
		wantState string
	}{
		{name: "a run in progress is refused",
			journal: journal{Operation: operationUpgrade, Holder: other, State: journalRunning}, wantErr: ErrMaintenanceLocked},
		{name: "an upgrade that waits for a resume is refused without --force",
			journal: journal{Operation: operationUpgrade, Holder: other, State: journalFailed}, wantErr: ErrUnfinishedJournal},
		{name: "an upgrade that waits for a resume is ended with --force",
			journal: journal{Operation: operationUpgrade, Holder: other, State: journalFailed}, force: true, wantState: journalForced},
		{name: "a run in progress is ended with --force",
			journal: journal{Operation: operationUpgrade, Holder: other, State: journalRunning}, force: true, wantState: journalForced},
		{name: "an aborted upgrade stays aborted with --force",
			journal: journal{Operation: operationUpgrade, Holder: other, State: journalAborted}, force: true, wantState: journalAborted},
		{name: "an aborted upgrade stays aborted",
			journal: journal{Operation: operationUpgrade, Holder: other, State: journalAborted}, wantState: journalAborted},
		{name: "an open maintenance window of another run is ended",
			journal: journal{Operation: operationMaintenance, Holder: other, State: journalHeld}, wantState: journalDone},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			calls := fakeToolsWithInput(t, []response{
				{match: "kubectl*get configmap nullify-maintenance*", out: journalConfigMap(t, tt.journal)},
				{match: "kubectl*get lease*", out: leaseJSON(t, other, time.Now()), next: leaseJSON(t, me, time.Now())},
				{match: "kubectl*get deployments*", out: `{"items":[]}`},
				{match: "kubectl*get cronjobs*", out: `{"items":[]}`},
			})

			err := maintenanceOff(t.Context(), testKube(), "45m", tt.force)

			require.ErrorIs(t, err, tt.wantErr)
			if tt.wantErr != nil {
				requireNoWrites(t, calls)
				return
			}
			got := loggedCalls(t, calls)
			require.Contains(t, got, kubectlProd+"replace "+maintenanceFieldManager+" --filename -")
			require.Equal(t, kubectlProd+"delete lease nullify-maintenance --ignore-not-found", got[len(got)-1])
			j, _ := lastJournal(t, calls)
			require.Equal(t, tt.wantState, j.State)
			require.Equal(t, me, j.Holder)
		})
	}
}

func TestMigrateUpWithoutResumeNeverRemovesAnotherLease(t *testing.T) {
	const other = "other@laptop/run-0"
	runHolder(t, "me@host/run-1")
	tests := []struct {
		name    string
		journal journal
		wantErr error
		want    string
	}{
		{name: "a rollback that failed names its own command",
			journal: journal{Operation: operationRollback, Holder: other, State: journalFailed, BackupDir: "/b"}, wantErr: ErrMaintenanceLocked, want: "nullify selfhosted rollback --backup /b"},
		{name: "an open maintenance window keeps its lock",
			journal: journal{Operation: operationMaintenance, Holder: other, State: journalHeld}},
		{name: "an upgrade that waits for a resume is refused",
			journal: journal{Operation: operationUpgrade, Holder: other, State: journalFailed}, wantErr: ErrMaintenanceLocked, want: "migrate up --resume --apply"},
		{name: "an upgrade that is done and kept its lock",
			journal: journal{Operation: operationUpgrade, Holder: other, State: journalDone}, wantErr: ErrMaintenanceLocked, want: "free the lock with nullify selfhosted maintenance"},
		{name: "a run in progress is refused",
			journal: journal{Operation: operationUpgrade, Holder: other, State: journalRunning}, wantErr: ErrMaintenanceLocked},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			calls := fakeToolsWithInput(t, []response{
				{match: "kubectl*get configmap nullify-maintenance*", out: journalConfigMap(t, tt.journal)},
				{match: "kubectl*get lease*", out: leaseJSON(t, other, time.Now())},
				{match: "helm*--set advanced.migrations.command=up --dry-run=client*", out: strings.Replace(migrationManifest, "COMMAND", "up", 1)},
				{match: "kubectl*get job nullify-migrate -o json", out: `{"status":{"conditions":[{"type":"Complete","status":"True"}]}}`},
				{match: "kubectl*get jobs*", out: `{"items":[]}`},
			})

			err := migrateUpApply(t.Context(), testKube(), releaseOptions{chart: chartSource{ref: "/chart"}, timeout: "45m"}, false)

			require.ErrorIs(t, err, tt.wantErr)
			require.Contains(t, fmt.Sprint(err), tt.want)
			got := strings.Join(loggedCalls(t, calls), "\n")
			require.NotContains(t, got, "lease nullify-maintenance --ignore-not-found\n"+kubectlProd+"delete")
			require.NotContains(t, got, "delete lease")
			require.NotContains(t, got, maintenanceFieldManager)
			if tt.wantErr == nil {
				require.Contains(t, got, "create -f -")
			} else {
				requireNoWrites(t, calls)
			}
		})
	}
}

func TestNewOperationsRefuseAnUnfinishedJournal(t *testing.T) {
	runHolder(t, "me@host/run-1")
	failedUpgrade := journalConfigMap(t, journal{Operation: operationUpgrade, Holder: "other@laptop/run-0", State: journalFailed})
	window := journalConfigMap(t, journal{Operation: operationMaintenance, Holder: "other@laptop/run-0", State: journalHeld})

	t.Run("upgrade", func(t *testing.T) {
		calls := fakeToolsWithInput(t, upgradeResponses(t, "me@host/run-1", response{match: "kubectl*get configmap nullify-maintenance*", out: failedUpgrade}))
		o := upgradeOptions{release: releaseOptions{chart: chartSource{ref: chartArchive(t, nil)}, timeout: "45m", skipPreflight: true}, apply: true, yes: true, noBackup: true, confirmRelease: testConfirmation, cliVersion: "0.44.0"}

		err := runUpgrade(t.Context(), testKube(), strings.NewReader(""), o, nil)

		require.ErrorIs(t, err, ErrUnfinishedJournal)
		require.ErrorContains(t, err, "upgrade --resume --apply")
		requireNoWrites(t, calls)
	})
	t.Run("maintenance on", func(t *testing.T) {
		calls := fakeToolsWithInput(t, []response{
			{match: "helm*get values*", out: "{}"},
			{match: "kubectl*get configmap nullify-operator*", out: operator},
			{match: "kubectl*get configmap nullify-maintenance*", out: window},
		})

		err := maintenanceOn(t.Context(), testKube(), "45m", windowOptions{})

		require.ErrorIs(t, err, ErrUnfinishedJournal)
		require.ErrorContains(t, err, "maintenance off --apply")
		requireNoWrites(t, calls)
	})
	t.Run("rollback in a maintenance window", func(t *testing.T) {
		dir := rollbackBackup(t)
		calls := fakeToolsWithInput(t, []response{
			{match: "helm*list*", out: installed},
			{match: "helm*status nullify*", out: helmDeployed},
			{match: "helm*history*", out: `[{"revision":3,"status":"superseded","chart":"nullify-1.2.0"},{"revision":4,"status":"deployed","chart":"nullify-1.3.0"}]`},
			{match: "helm*get values*", out: `{"postgresql":{"mode":"external"}}`},
			{match: "kubectl*get configmap nullify-operator*", out: `{"data":{"facts.json":"{\"version\":\"1.3.0\",\"databases\":[\"nullify\"]}"}}`},
			{match: "kubectl*get configmap nullify-maintenance*", out: window},
		})

		err := rollback(t.Context(), testKube(), strings.NewReader(""), rollbackOptions{backupDir: dir, timeout: "45m", apply: true, yes: true, confirmRelease: testConfirmation})

		require.ErrorIs(t, err, ErrUnfinishedJournal)
		requireNoWrites(t, calls)
	})
}

func TestUpgradePartialStopRestoresTheWorkloads(t *testing.T) {
	holder := runHolder(t, "me@host/run-1")
	const stopped = `{"items":[{"metadata":{"name":"nullify-api","annotations":{"nullify.io/replicas-before-restore":"2"}},"spec":{"replicas":0,"template":{"metadata":{"labels":{"nullify.io/workload":"true"}}}}}]}`
	calls := fakeToolsWithInput(t, upgradeResponses(t, holder,
		response{match: "kubectl*get deployments*", out: `{"items":[{"metadata":{"name":"nullify-api"},"spec":{"replicas":2,"template":{"metadata":{"labels":{"nullify.io/workload":"true"}}}}}]}`, next: stopped},
		response{match: "kubectl*get pods*", out: `{"items":[{"metadata":{"name":"nullify-api-7d9"}}]}`},
	))
	o := upgradeOptions{release: releaseOptions{chart: chartSource{ref: chartArchive(t, nil)}, timeout: "1ms", skipPreflight: true}, apply: true, yes: true, noBackup: true, confirmRelease: testConfirmation, cliVersion: "0.44.0"}

	err := runUpgrade(t.Context(), testKube(), strings.NewReader(""), o, nil)

	require.ErrorIs(t, err, ErrWritersRunning)
	require.ErrorContains(t, err, "runs as before")
	got := loggedCalls(t, calls)
	var patches []string
	for i, call := range got {
		if strings.Contains(call, "patch deployment/nullify-api") {
			patches = append(patches, call)
			require.Less(t, i, len(got)-1)
		}
	}
	require.Len(t, patches, 2, "stop, then start again")
	require.Contains(t, patches[1], `"replicas":2`)
	require.Contains(t, got, kubectlProd+"rollout status deployment/nullify-api --timeout=1ms")
	require.Equal(t, kubectlProd+"delete lease nullify-maintenance --ignore-not-found", got[len(got)-1])
	j, _ := lastJournal(t, calls)
	require.Equal(t, journalAborted, j.State)
	require.Equal(t, stepQuiesce, j.failedStep())
}

// TestRollbackThatCannotStopTheWorkloads checks that a rollback that fails to
// stop the workloads starts them again and frees the lock only when nothing
// changed the release before: no failed upgrade and no step of an earlier run.
func TestRollbackThatCannotStopTheWorkloads(t *testing.T) {
	holder := runHolder(t, "me@host/run-1")
	dir := rollbackBackup(t)
	const running = `{"items":[{"metadata":{"name":"nullify-api"},"spec":{"replicas":2,"template":{"metadata":{"labels":{"nullify.io/workload":"true"}}}}}]}`
	const stopped = `{"items":[{"metadata":{"name":"nullify-api","annotations":{"nullify.io/replicas-before-restore":"2"}},"spec":{"replicas":0,"template":{"metadata":{"labels":{"nullify.io/workload":"true"}}}}}]}`
	failedUpgrade := journal{Operation: operationUpgrade, Holder: holder, State: journalFailed,
		Steps: []journalStep{{Name: stepQuiesce, State: stepDone}, {Name: stepBackup, State: stepDone}, {Name: stepSecrets, State: stepDone}, {Name: stepUpgrade, State: stepFailed}}}
	failedRollback := journal{Operation: operationRollback, Holder: holder, BackupDir: dir, State: journalFailed, AfterUpgrade: true,
		Steps: []journalStep{{Name: stepQuiesce, State: stepFailed}}}
	killedRollback := journal{Operation: operationRollback, Holder: holder, BackupDir: dir, State: journalFailed, Killed: true, LoadStarted: true,
		Steps: []journalStep{{Name: stepQuiesce, State: stepDone}}}
	restoredRollback := journal{Operation: operationRollback, Holder: holder, BackupDir: dir, State: journalFailed,
		Steps: []journalStep{{Name: stepQuiesce, State: stepDone}, {Name: stepRestore, State: stepDone, At: time.Date(2026, 12, 2, 0, 0, 0, 0, time.UTC)}, {Name: stepRollback, State: stepFailed}}}
	tests := []struct {
		name             string
		prior            string
		restoreAgain     bool
		wantState        string
		wantAfterUpgrade bool
		wantSteps        []string
		wantPatches      int
		wantLeaseFreed   bool
		wantMessage      string
	}{
		{name: "a rollback with no failed upgrade before it starts the workloads again and frees the lock",
			wantState: journalAborted, wantSteps: []string{"quiesce=failed"}, wantPatches: 2, wantLeaseFreed: true,
			wantMessage: "nothing was restored and release nullify runs as before"},
		{name: "the rollback of a failed upgrade keeps the workloads stopped and the lock",
			prior: journalConfigMap(t, failedUpgrade), wantState: journalFailed, wantAfterUpgrade: true, wantSteps: []string{"quiesce=failed"}, wantPatches: 1,
			wantMessage: "did not finish: the failed upgrade before it changed the release or its databases"},
		{name: "a rollback that continues the failed rollback of a failed upgrade keeps the workloads stopped and the lock",
			prior: journalConfigMap(t, failedRollback), wantState: journalFailed, wantAfterUpgrade: true, wantSteps: []string{"quiesce=failed"}, wantPatches: 1,
			wantMessage: "did not finish: the failed upgrade before it changed the release or its databases"},
		{name: "a rollback that continues a rollback that restored the databases keeps the workloads stopped and the lock",
			prior: journalConfigMap(t, restoredRollback), wantState: journalFailed, wantSteps: []string{"restore=done", "quiesce=failed"}, wantPatches: 1,
			wantMessage: "did not finish: an earlier run restored the databases at 2026-12-02T00:00:00Z"},
		{name: "a rollback after one that was killed while it loaded the databases keeps the workloads stopped and the lock",
			prior: journalConfigMap(t, killedRollback), wantState: journalFailed, wantSteps: []string{"quiesce=failed"}, wantPatches: 1,
			wantMessage: "did not finish: an earlier run stopped while it loaded the databases"},
		{name: "a rollback with --restore-again after a rollback that restored the databases keeps the workloads stopped and the lock",
			prior: journalConfigMap(t, restoredRollback), restoreAgain: true, wantState: journalFailed, wantSteps: []string{"quiesce=failed"}, wantPatches: 1,
			wantMessage: "did not finish: an earlier run restored the databases at 2026-12-02T00:00:00Z"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			calls := fakeToolsWithInput(t, []response{
				{match: "helm*list*", out: installed},
				{match: "helm*status nullify*", out: helmDeployed},
				{match: "helm*history*", out: `[{"revision":3,"status":"superseded","chart":"nullify-1.2.0"},{"revision":4,"status":"deployed","chart":"nullify-1.3.0"}]`},
				{match: "helm*get values*", out: `{"postgresql":{"mode":"external"}}`},
				{match: "kubectl*get configmap nullify-operator*", out: `{"data":{"facts.json":"{\"version\":\"1.3.0\",\"databases\":[\"nullify\"]}"}}`},
				{match: "kubectl*get configmap nullify-maintenance*", out: tt.prior},
				{match: "kubectl*get lease*", out: "", next: leaseJSON(t, holder, time.Now())},
				{match: "kubectl*get cronjobs*", out: `{"items":[]}`},
				{match: "kubectl*get deployments*", out: running, next: stopped},
				{match: "kubectl*get pods*", out: `{"items":[{"metadata":{"name":"nullify-api-7d9"}}]}`},
				{match: "kubectl*get jobs*", out: `{"items":[]}`},
			})

			err := rollback(t.Context(), testKube(), strings.NewReader(""), rollbackOptions{backupDir: dir, timeout: "1ms", apply: true, yes: true, restoreAgain: tt.restoreAgain, confirmRelease: testConfirmation})

			require.ErrorIs(t, err, ErrWritersRunning)
			require.ErrorContains(t, err, tt.wantMessage)
			got := strings.Join(loggedCalls(t, calls), "\n")
			require.Equal(t, tt.wantPatches, strings.Count(got, "patch deployment/nullify-api"))
			require.Equal(t, tt.wantLeaseFreed, strings.Contains(got, "delete lease nullify-maintenance"))
			j, _ := lastJournal(t, calls)
			require.Equal(t, tt.wantState, j.State)
			require.Equal(t, tt.wantAfterUpgrade, j.AfterUpgrade)
			require.Equal(t, tt.wantSteps, stepStates(j))
		})
	}
}

func TestResumeBackupDir(t *testing.T) {
	tests := []struct {
		name         string
		dir          func(t *testing.T) string
		wantComplete bool
		wantErr      error
	}{
		{name: "an absent directory", dir: func(t *testing.T) string { return filepath.Join(t.TempDir(), "backup") }},
		{name: "the staging directory of a backup that stopped is removed", dir: func(t *testing.T) string {
			dir := t.TempDir()
			require.NoError(t, os.MkdirAll(filepath.Join(dir, ".nullify-backup", "databases"), 0o700))
			require.NoError(t, os.WriteFile(filepath.Join(dir, ".nullify-backup", "values.yaml"), []byte("{}"), 0o600))
			return dir
		}},
		{name: "a complete backup of the earlier run is kept", dir: rollbackBackup, wantComplete: true},
		{name: "a backup that does not match its checksums is refused", dir: func(t *testing.T) string {
			dir := rollbackBackup(t)
			require.NoError(t, os.WriteFile(filepath.Join(dir, "values.yaml"), []byte("changed"), 0o600))
			return dir
		}, wantErr: ErrOutputExists},
		{name: "files of a backup that stopped while it published are refused", dir: func(t *testing.T) string {
			dir := t.TempDir()
			require.NoError(t, os.WriteFile(filepath.Join(dir, "values.yaml"), []byte("{}"), 0o600))
			return dir
		}, wantErr: ErrOutputExists},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			dir := tt.dir(t)

			complete, err := resumeBackupDir(testKube(), dir)

			require.ErrorIs(t, err, tt.wantErr)
			require.Equal(t, tt.wantComplete, complete)
			if tt.wantErr == nil && !tt.wantComplete {
				require.NoDirExists(t, filepath.Join(dir, ".nullify-backup"))
			}
		})
	}
}

// TestUpgradeResumeVerifiesTheKeptBackup proves that a resumed upgrade checks
// a complete backup of the earlier run again before it keeps it.
func TestUpgradeResumeVerifiesTheKeptBackup(t *testing.T) {
	tests := []struct {
		name         string
		servedBefore bool
		wantErr      error
	}{
		{name: "a resume keeps the backup only after the check", servedBefore: true, wantErr: ErrBackupUnverified},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			fakeTools(t, []response{{match: "helm*list*", exit: 1, stderr: "cluster unreachable"}})
			u := &upgradeRun{k: testKube(), servedBefore: tt.servedBefore, o: upgradeOptions{resume: true, backup: backupOptions{output: rollbackBackup(t)}}}

			err := u.backup(t.Context())

			require.ErrorIs(t, err, tt.wantErr)
		})
	}
}

func TestHoldLease(t *testing.T) {
	saved := leaseHeartbeat
	leaseHeartbeat = 20 * time.Millisecond
	t.Cleanup(func() { leaseHeartbeat = saved })
	const me = "me@host/run-1"

	t.Run("renews the Lease while the step runs", func(t *testing.T) {
		calls := fakeToolsWithInput(t, []response{{match: "kubectl*get lease*", out: leaseJSON(t, me, time.Now())}})
		ctx, stop := holdLease(t.Context(), testKube(), me, operationUpgrade)

		require.Eventually(t, func() bool {
			return strings.Contains(strings.Join(loggedCalls(t, calls), "\n"), "replace "+maintenanceFieldManager)
		}, 5*time.Second, 10*time.Millisecond)
		require.NoError(t, ctx.Err())
		require.NoError(t, stop())
	})
	t.Run("stops the step when another holder takes the Lease", func(t *testing.T) {
		fakeToolsWithInput(t, []response{{match: "kubectl*get lease*", out: leaseJSON(t, "other@laptop/run-0", time.Now())}})
		ctx, stop := holdLease(t.Context(), testKube(), me, operationUpgrade)

		select {
		case <-ctx.Done():
		case <-time.After(5 * time.Second):
			t.Fatal("the step was not stopped")
		}
		require.ErrorIs(t, context.Cause(ctx), ErrLeaseLost)
		require.ErrorIs(t, stop(), ErrLeaseLost)
	})
	t.Run("stops the step when the cluster accepts no renewal", func(t *testing.T) {
		limit := renewalLimit
		renewalLimit = 200 * time.Millisecond
		t.Cleanup(func() { renewalLimit = limit })
		fakeToolsWithInput(t, []response{
			{match: "kubectl*get lease*", out: leaseJSON(t, me, time.Now().Add(-time.Minute))},
			{match: "kubectl*replace*", exit: 1, stderr: "error: leases.coordination.k8s.io is forbidden"},
		})
		ctx, stop := holdLease(t.Context(), testKube(), me, operationUpgrade)

		require.Eventually(t, func() bool { return ctx.Err() != nil }, 20*time.Second, 10*time.Millisecond)

		err := stop()
		require.ErrorIs(t, err, ErrLeaseLost)
		require.ErrorContains(t, err, "is forbidden")
	})
}

// TestARepeatedWriteLeavesTheNextRunAlone loses the answer of a write to the lock
// or the journal. The cluster did the write, and another run took the lock before
// the next try.
func TestARepeatedWriteLeavesTheNextRunAlone(t *testing.T) {
	const me = "me@host/run-1"
	delay := reconnectDelay
	reconnectDelay = time.Millisecond
	t.Cleanup(func() { reconnectDelay = delay })
	mine, others := leaseJSON(t, me, time.Now()), leaseJSON(t, "other@laptop/run-0", time.Now())
	free := func(ctx context.Context) error { return releaseLease(ctx, testKube(), me) }
	save := func(ctx context.Context) error {
		return (&journal{Operation: operationUpgrade, Holder: me, State: journalDone}).save(ctx, testKube(), time.Now())
	}
	tests := []struct {
		name    string
		run     func(context.Context) error
		first   string
		then    string
		writes  int
		wantErr error
	}{
		{name: "the lock is free", run: free, first: mine, writes: 1},
		{name: "another run has the lock", run: free, first: mine, then: others, writes: 1},
		{name: "another run had the lock before", run: free, first: others, then: others, wantErr: ErrMaintenanceLocked},
		{name: "a journal after another run took the lock", run: save, first: mine, then: others, writes: 1, wantErr: ErrLeaseLost},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			next := firstNonEmpty(tt.then, "\n")
			calls := fakeToolsWithInput(t, []response{
				{match: "kubectl*get lease*", out: tt.first, next: next},
				{match: "kubectl*delete lease*", exit: 1, stderr: noConnection},
				{match: "kubectl*apply*", exit: 1, stderr: noConnection},
			})

			err := tt.run(context.WithValue(t.Context(), reconnectKey{}, true))

			require.ErrorIs(t, err, tt.wantErr)
			got := strings.Join(loggedCalls(t, calls), "\n")
			require.Equal(t, tt.writes, strings.Count(got, "delete lease")+strings.Count(got, journalWrite), got)
		})
	}
}

// TestARunThatCannotRecordItsStartChangesNothing rejects the first journal of
// each command that goes on with the journal of an earlier run.
func TestARunThatCannotRecordItsStartChangesNothing(t *testing.T) {
	const other = "other@laptop/run-0"
	chart := chartArchive(t, nil)
	tests := []struct {
		name    string
		command string
		journal journal
	}{
		{name: "maintenance off", command: endWindow, journal: journal{Operation: operationMaintenance, Holder: other, State: journalHeld}},
		{name: "maintenance off --force", command: startAgain, journal: journal{Operation: operationRestore, Holder: other, State: journalFailed}},
		{name: "maintenance on after a failed upgrade", command: "selfhosted maintenance on --apply", journal: journal{Operation: operationUpgrade, Holder: other, State: journalFailed}},
		{name: "migrate up --resume", command: "selfhosted migrate up --resume --apply --chart " + chart,
			journal: journal{Operation: operationUpgrade, Holder: other, State: journalFailed, Chart: chart, ChartSHA256: sha256Hex(mustRead(t, chart))}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			testHome(t)
			t.Setenv("K8S_CONTEXT", "prod")
			c := newUpgradeCluster(t, chart, "")
			c.set(t, "journal", journalConfigMap(t, tt.journal))
			c.set(t, "lease", leaseJSON(t, other, time.Now()))
			c.set(t, "rejected", "me@host/run-")

			_, err := runCommand(t, tt.command)

			require.ErrorIs(t, err, ErrCommand)
			require.ErrorContains(t, err, "This run changed nothing")
			require.Equal(t, tt.journal.State, c.journal(t).State)
			require.Equal(t, other, c.journal(t).Holder)
			_, locked := c.state(t)
			require.False(t, locked)
			require.NotContains(t, c.events(t), "stop")
			require.NotContains(t, c.events(t), "start")
		})
	}
}

// interruptNow makes every operation of the test see a signal at once.
func interruptNow(t *testing.T) {
	t.Helper()
	signals := make(chan os.Signal, 1)
	signals <- os.Interrupt
	replaceSignals(t, signals)
}

// replaceSignals makes the operations of the test receive the signals of
// the channel.
func replaceSignals(t *testing.T, signals chan os.Signal) {
	t.Helper()
	saved := notifySignals
	notifySignals = func() (<-chan os.Signal, func()) { return signals, func() {} }
	t.Cleanup(func() { notifySignals = saved })
}

func TestUpgradeInterrupted(t *testing.T) {
	chart := chartArchive(t, nil)

	t.Run("before helm upgrade the release runs as before and the lock is free", func(t *testing.T) {
		holder := runHolder(t, "me@host/run-1")
		interruptNow(t)
		calls := fakeToolsWithInput(t, upgradeResponses(t, holder))
		o := upgradeOptions{release: releaseOptions{chart: chartSource{ref: chart}, timeout: "45m", skipPreflight: true}, apply: true, yes: true, noBackup: true, confirmRelease: testConfirmation, cliVersion: "0.44.0"}

		err := runUpgrade(t.Context(), testKube(), strings.NewReader(""), o, nil)

		require.ErrorIs(t, err, ErrInterrupted)
		require.ErrorContains(t, err, "runs as before")
		got := loggedCalls(t, calls)
		require.NotContains(t, strings.Join(got, "\n"), " --timeout 45m")
		require.Equal(t, kubectlProd+"delete lease nullify-maintenance --ignore-not-found", got[len(got)-1])
		j, _ := lastJournal(t, calls)
		require.Equal(t, journalAborted, j.State)
	})
	t.Run("from helm upgrade on the journal is interrupted and keeps the lock", func(t *testing.T) {
		holder := runHolder(t, "me@host/run-2")
		interruptNow(t)
		resumable := journal{Operation: operationUpgrade, Holder: "me@host/run-1", State: journalFailed, Chart: chart, ChartSHA256: sha256Hex(mustRead(t, chart)),
			NoBackup: true, Steps: []journalStep{{Name: stepPreflight, State: stepSkipped}, {Name: stepQuiesce, State: stepDone}, {Name: stepBackup, State: stepSkipped}, {Name: stepSecrets, State: stepDone}}}
		calls := fakeToolsWithInput(t, upgradeResponses(t, holder,
			response{match: "kubectl*get configmap nullify-maintenance*", out: journalConfigMap(t, resumable)},
			response{match: "kubectl*get lease*", out: leaseJSON(t, "me@host/run-1", time.Now()), next: leaseJSON(t, holder, time.Now())},
		))
		o := upgradeOptions{release: releaseOptions{chart: chartSource{ref: chart}, timeout: "45m"}, apply: true, resume: true, yes: true, cliVersion: "0.44.0"}

		err := runUpgrade(t.Context(), testKube(), strings.NewReader(""), o, nil)

		require.ErrorIs(t, err, ErrInterrupted)
		require.ErrorContains(t, err, "pending-upgrade")
		got := strings.Join(loggedCalls(t, calls), "\n")
		require.NotContains(t, got, "delete lease")
		require.NotContains(t, got, " --timeout 45m")
		j, _ := lastJournal(t, calls)
		require.Equal(t, journalInterrupted, j.State)
		require.Equal(t, stepUpgrade, j.failedStep())
		require.True(t, j.resumable())
	})
}

func TestHelmPendingStopsTheUpgrade(t *testing.T) {
	fakeToolsWithInput(t, []response{{match: "helm*status nullify --output json", out: `{"version":5,"info":{"status":"pending-upgrade"}}`}})

	err := checkHelmNotPending(t.Context(), testKube())

	require.ErrorIs(t, err, ErrHelmPending)
	require.ErrorContains(t, err, "revision 5")
	require.ErrorContains(t, err, "nullify selfhosted doctor --fix --apply")
	require.NotContains(t, err.Error(), "helm rollback")
}

func TestRollbackRequiresChecksums(t *testing.T) {
	dir := rollbackBackup(t)
	require.NoError(t, os.Remove(filepath.Join(dir, checksumsFile)))
	calls := fakeToolsWithInput(t, nil)

	err := rollback(t.Context(), testKube(), strings.NewReader(""), rollbackOptions{backupDir: dir, timeout: "45m", apply: true, yes: true, confirmRelease: testConfirmation})

	require.ErrorIs(t, err, ErrNoChecksums)
	require.Empty(t, loggedCalls(t, calls))
}

func TestPrivateChart(t *testing.T) {
	source := filepath.Join(t.TempDir(), "nullify-1.3.0.tgz")
	require.NoError(t, os.WriteFile(source, []byte("verified chart"), 0o644))
	sum := sha256Hex([]byte("verified chart"))

	copied, got, remove, err := privateChart(source, sum)
	require.NoError(t, err)
	require.Equal(t, sum, got)
	require.NotEqual(t, source, copied)
	info, err := os.Stat(copied)
	require.NoError(t, err)
	require.Equal(t, os.FileMode(0o600), info.Mode().Perm())
	dirInfo, err := os.Stat(filepath.Dir(copied))
	require.NoError(t, err)
	require.Equal(t, os.FileMode(0o700), dirInfo.Mode().Perm())

	require.NoError(t, os.WriteFile(source, []byte("swapped chart"), 0o644))
	require.Equal(t, []byte("verified chart"), mustRead(t, copied), "a later write to the cache does not change the chart that helm reads")
	remove()
	require.NoDirExists(t, filepath.Dir(copied))

	_, _, _, err = privateChart(source, sum)
	require.ErrorIs(t, err, release.ErrDigestMismatch)
}

// commandRoot returns the command tree with the selfhosted group, and its
// output.
func commandRoot(t *testing.T, args ...string) (*cobra.Command, *bytes.Buffer) {
	t.Helper()
	var out bytes.Buffer
	root := &cobra.Command{Use: "nullify", SilenceUsage: true, SilenceErrors: true}
	root.AddCommand(New(Options{}))
	root.SetOut(&out)
	root.SetErr(new(bytes.Buffer))
	root.SetIn(strings.NewReader(""))
	root.SetArgs(append([]string{"selfhosted"}, args...))
	return root, &out
}

func TestCommandsRespectTheMaintenanceLock(t *testing.T) {
	testHome(t)
	t.Setenv("TEST_SECRET", "made-up-value")
	runHolder(t, "me@host/run-1")
	running := journalConfigMap(t, journal{Operation: operationUpgrade, Holder: "other@laptop/run-0", State: journalRunning})
	lock := []response{
		{match: "kubectl*get configmap nullify-maintenance*", out: running},
		{match: "kubectl*get lease*", out: leaseJSON(t, "other@laptop/run-0", time.Now())},
	}
	tests := []struct {
		name      string
		args      []string
		responses []response
	}{
		{name: "install", args: []string{"install", "--apply", "--chart", "/chart", "-f", "/tmp/values.yaml", "--skip-preflight"},
			responses: []response{{match: "helm*list*", out: "[]"}, {match: "helm*--dry-run=client*", out: plannedExternal}}},
		{name: "secrets init", args: []string{"secrets", "init", "--apply", "--chart", "/chart", "-f", "/tmp/values.yaml"},
			responses: []response{{match: "helm*list*", out: "[]"}, {match: "helm*--dry-run=client*", out: plannedExternal}}},
		{name: "uninstall", args: []string{"uninstall", "--apply", "--confirm-release", testConfirmation},
			responses: []response{{match: "helm*list*", out: installed}, {match: "helm*get values*", out: "{}"}}},
		{name: "integrations create", args: []string{"integrations", "create", "slack", "--apply", "--yes", "--client-id", "1.2", "--client-secret", "env:TEST_SECRET", "--signing-secret", "env:TEST_SECRET"},
			responses: []response{{match: "helm*list*", out: installed}, {match: "helm*get values*", out: `{"domain":"a.example","exposure":{"webhooks":{"host":"hooks.a.example"}},"advanced":{"integrations":{"slack":{"existingSecret":"nullify-slack"}}}}`}, {match: "helm*get metadata*", out: deployed}}},
		{name: "a restore of the key Secrets", args: []string{"restore", "--apply", "--yes", "--secrets-only", "--from", "{backup}", "--secrets-key", "{backup-key}"}},
		{name: "a restore of the data", args: []string{"restore", "--apply", "--yes", "--confirm-release", testConfirmation, "--from", "{backup}", "--secrets-key", "{backup-key}", "--chart", "/chart"},
			responses: []response{{match: "helm*list*", out: "[]"}, {match: "helm*show chart*", out: "version: 1.2.0\n"}, {match: "helm*--dry-run=client*", out: plannedRestore}}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			calls := fakeToolsWithInput(t, append(lock, tt.responses...))
			backup, backupKey := backupFixture(t)
			fill := strings.NewReplacer("{backup-key}", backupKey, "{backup}", backup)
			args := []string{"--kube-context", "prod"}
			for _, arg := range tt.args {
				args = append(args, fill.Replace(arg))
			}
			root, _ := commandRoot(t, args...)

			err := root.Execute()

			require.Error(t, err)
			require.True(t, strings.Contains(err.Error(), ErrMaintenanceLocked.Error()) || strings.Contains(err.Error(), ErrUnfinishedJournal.Error()), err.Error())
			requireNoWrites(t, calls)
		})
	}

	t.Run("backup", func(t *testing.T) {
		calls := fakeToolsWithInput(t, append(lock, response{match: "helm*get values*", out: "{}"}, response{match: "kubectl*get configmap nullify-operator*", out: operator}))
		fixture, _ := backupFixture(t)

		err := backup(t.Context(), testKube(), backupOptions{output: filepath.Join(t.TempDir(), "b"), recipient: filepath.Join(fixture, "cert.pem"), skipDatabases: true, timeout: "45m"})

		require.ErrorIs(t, err, ErrMaintenanceLocked)
		requireNoWrites(t, calls)
	})
	t.Run("backup in an open maintenance window", func(t *testing.T) {
		window := journalConfigMap(t, journal{Operation: operationMaintenance, Holder: "other@laptop/run-0", State: journalHeld})
		fakeToolsWithInput(t, []response{
			{match: "kubectl*get configmap nullify-maintenance*", out: window},
			{match: "kubectl*get lease*", out: leaseJSON(t, "other@laptop/run-0", time.Now())},
		})

		_, err := checkNoActiveRun(t.Context(), testKube(), time.Now())

		require.NoError(t, err)
	})
}

func TestWritesNeedAnExplicitKubeContext(t *testing.T) {
	testHome(t)
	const facts = `{"metadata":{"name":"nullify-operator"},"data":{"facts.json":"{\"publicURL\":{\"api\":\"https://nullify.example.com/api\"}}"}}`
	tests := []struct {
		name    string
		args    []string
		env     string
		wantErr error
	}{
		{name: "a write on the current context is refused", args: []string{"maintenance", "on", "--apply"}, wantErr: ErrNoKubeContext},
		{name: "secrets init --apply on the current context is refused", args: []string{"secrets", "init", "--apply"}, wantErr: ErrNoKubeContext},
		{name: "install --apply on the current context is refused", args: []string{"install", "--apply", "-f", "/tmp/values.yaml"}, wantErr: ErrNoKubeContext},
		{name: "license pull-secret --apply on the current context is refused", args: []string{"license", "pull-secret", "--apply"}, wantErr: ErrNoKubeContext},
		{name: "a read on the current context runs", args: []string{"maintenance", "status"}},
		{name: "a preview on the current context runs", args: []string{"maintenance", "on"}},
		{name: "a write with $K8S_CONTEXT runs", args: []string{"maintenance", "on", "--apply"}, env: "prod", wantErr: ErrUnfinishedJournal},
		{name: "a write to a release that serves another --host is refused",
			args: []string{"maintenance", "on", "--apply", "--kube-context", "prod", "--host", "https://other.example.com/api"}, wantErr: ErrInvalidOption},
		{name: "a write to the release of --host runs",
			args: []string{"maintenance", "on", "--apply", "--kube-context", "prod", "--host", "https://nullify.example.com/api"}, wantErr: ErrUnfinishedJournal},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Setenv("K8S_CONTEXT", tt.env)
			calls := fakeToolsWithInput(t, []response{
				{match: "kubectl*config current-context*", out: "prod\n"},
				{match: "kubectl*get configmap nullify-operator*", out: facts},
				{match: "helm*get values*", out: "{}"},
				{match: "kubectl*get pods*", out: `{"items":[]}`},
				{match: "kubectl*get configmap nullify-maintenance*", out: journalConfigMap(t, journal{Operation: operationMaintenance, State: journalHeld})},
			})
			root, _ := commandRoot(t, tt.args...)

			err := root.Execute()

			require.ErrorIs(t, err, tt.wantErr)
			if tt.wantErr == ErrNoKubeContext || tt.wantErr == ErrInvalidOption {
				requireNoWrites(t, calls)
				require.ErrorContains(t, err, map[error]string{ErrNoKubeContext: "--kube-context", ErrInvalidOption: "serves https://nullify.example.com/api"}[tt.wantErr])
			}
		})
	}
}

func TestUpgradeResumeFinishesAStoppedBackup(t *testing.T) {
	holder := runHolder(t, "me@host/run-2")
	chart := chartArchive(t, map[string]string{"export-secrets.sh": exportScript})
	fixture, _ := backupFixture(t)
	output := filepath.Join(t.TempDir(), "backup")
	require.NoError(t, os.MkdirAll(filepath.Join(output, ".nullify-backup", "databases"), 0o700))
	stopped := journal{Operation: operationUpgrade, Holder: "me@host/run-1", State: journalInterrupted, Chart: chart, ChartSHA256: sha256Hex(mustRead(t, chart)),
		BackupDir: output, Recipient: filepath.Join(fixture, "cert.pem"), SkipDatabases: true, SkipVerify: true,
		Steps: []journalStep{{Name: stepPreflight, State: stepSkipped}, {Name: stepQuiesce, State: stepDone}, {Name: stepBackup, State: stepFailed}}}
	calls := fakeToolsWithInput(t, upgradeResponses(t, holder,
		response{match: "kubectl*get configmap nullify-maintenance*", out: journalConfigMap(t, stopped)},
		response{match: "kubectl*get lease*", out: leaseJSON(t, "me@host/run-1", time.Now()), next: leaseJSON(t, holder, time.Now())},
	))
	o := upgradeOptions{release: releaseOptions{chart: chartSource{ref: chart}, timeout: "45m"}, backup: backupOptions{timeout: "45m"}, apply: true, resume: true, yes: true, cliVersion: "0.44.0"}
	k := testKube()

	err := runUpgrade(t.Context(), k, strings.NewReader(""), o, nil)

	require.NoError(t, err, "%s", k.stderr.(*bytes.Buffer).String())
	got := loggedCalls(t, calls)
	require.Contains(t, k.stderr.(*bytes.Buffer).String(), "step quiesce finished in an earlier run")
	require.Contains(t, k.stderr.(*bytes.Buffer).String(), "removing the staging directory of the backup that stopped")
	require.Positive(t, indexOf(t, got[indexOf(t, got, "export-secrets.sh"):], "get secret nullify-generated"), "the secrets step runs after the backup")
	require.NoError(t, verifyChecksums(output))
	manifest, err := readBackup(output, true)
	require.NoError(t, err)
	require.Empty(t, manifest.Databases, "the resume keeps --backup-skip-databases")
	j, _ := lastJournal(t, calls)
	require.Equal(t, journalDone, j.State)
	require.Equal(t, []string{"preflight=skipped", "quiesce=done", "backup=done", "secrets=done", "upgrade=done", "check=skipped", "resume=done"}, stepStates(j))
}

// TestResumeAfterHelmUpgradeNeverRestoresTheDatabases resumes an upgrade
// whose new release already ran. The check fails again, and the backup is
// older than what the release wrote since then.
func TestResumeAfterHelmUpgradeNeverRestoresTheDatabases(t *testing.T) {
	const (
		backupDir  = "/backups/upgrade-1.2.0"
		before     = `{"version":2,"info":{"status":"deployed","last_deployed":"2026-12-01T00:00:00Z"}}`
		upgraded   = `{"version":3,"info":{"status":"deployed","last_deployed":"2026-12-02T00:00:00Z"}}`
		keepsLock  = "keeps the maintenance lock"
		deployedAt = "2026-12-01T00:00:00Z"
	)
	chart := chartArchive(t, nil)
	tests := []struct {
		name         string
		steps        []journalStep
		fromDeployed string
		noRollback   bool
		// status and next are the first and the later answers of helm status.
		status, next string
		wantRefuse   bool
		want         string
	}{
		{name: "the first run was interrupted after helm upgrade", steps: []journalStep{{Name: stepUpgrade, State: stepDone}, {Name: stepCheck, State: stepFailed}},
			fromDeployed: deployedAt, status: upgraded, wantRefuse: true, want: keepsLock},
		{name: "the first run was killed while helm ran", steps: []journalStep{{Name: stepUpgrade, State: stepStarted}},
			fromDeployed: deployedAt, status: before, next: upgraded, wantRefuse: true, want: keepsLock},
		{name: "the first run stopped before the journal had the helm upgrade", fromDeployed: deployedAt, status: upgraded, wantRefuse: true, want: keepsLock},
		{name: "a journal that does not record the start of helm", status: before, next: upgraded, wantRefuse: true, want: keepsLock},
		{name: "a release that was installed again up to the same revision", fromDeployed: deployedAt,
			status: `{"version":2,"info":{"status":"deployed","last_deployed":"2026-12-09T00:00:00Z"}}`, next: upgraded, wantRefuse: true, want: keepsLock},
		{name: "a release that was installed again and has a lower revision", fromDeployed: deployedAt,
			status: `{"version":1,"info":{"status":"deployed","last_deployed":"2026-12-09T00:00:00Z"}}`, wantRefuse: true, want: keepsLock},
		{name: "the first run gave --no-rollback", steps: []journalStep{{Name: stepUpgrade, State: stepDone}, {Name: stepCheck, State: stepFailed}},
			fromDeployed: deployedAt, noRollback: true, status: upgraded, want: keepsLock},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			holder := runHolder(t, "me@host/run-2")
			earlier := journal{Operation: operationUpgrade, Holder: "me@host/run-1", State: journalInterrupted, Chart: chart, ChartSHA256: sha256Hex(mustRead(t, chart)),
				BackupDir: backupDir, FromRevision: 2, FromDeployed: tt.fromDeployed, NoRollback: tt.noRollback,
				Steps: append([]journalStep{{Name: stepPreflight, State: stepDone}, {Name: stepQuiesce, State: stepDone}, {Name: stepBackup, State: stepDone},
					{Name: stepSecrets, State: stepDone}}, tt.steps...)}
			calls := fakeToolsWithInput(t, upgradeResponses(t, holder,
				response{match: "helm*status nullify*", out: tt.status, next: tt.next},
				response{match: "kubectl*get configmap nullify-maintenance*", out: journalConfigMap(t, earlier)},
				response{match: "kubectl*get lease*", out: leaseJSON(t, "me@host/run-1", time.Now()), next: leaseJSON(t, holder, time.Now())},
			))
			o := upgradeOptions{release: releaseOptions{chart: chartSource{ref: chart}, timeout: "45m"}, apply: true, resume: true, yes: true, cliVersion: "0.44.0"}

			err := runUpgrade(t.Context(), testKube(), strings.NewReader(""), o, nil)

			require.Error(t, err)
			require.Equal(t, tt.wantRefuse, errors.Is(err, ErrNoAutoRollback), "%v", err)
			require.ErrorContains(t, err, "nullify selfhosted rollback --backup "+backupDir)
			require.ErrorContains(t, err, tt.want)
			got := strings.Join(loggedCalls(t, calls), "\n")
			require.NotContains(t, got, "delete lease")
			require.NotContains(t, got, "pg_restore")
			require.NotRegexp(t, `helm .* rollback `, got)
			j, _ := lastJournal(t, calls)
			require.Equal(t, operationUpgrade, j.Operation)
			require.Equal(t, tt.noRollback, j.NoRollback)
		})
	}
}

// TestUpgradeRecordsHelmBeforeItStarts proves that a run that is killed while
// helm runs leaves a journal that says so.
func TestUpgradeRecordsHelmBeforeItStarts(t *testing.T) {
	holder := runHolder(t, "me@host/run-1")
	calls := fakeToolsWithInput(t, upgradeResponses(t, holder,
		response{match: "helm*upgrade nullify *--timeout*", exit: 1, stderr: "hooks failed"},
		response{match: "helm*status nullify*", out: `{"version":3,"info":{"status":"deployed","last_deployed":"2026-12-01T00:00:00Z"}}`}))
	o := upgradeOptions{release: releaseOptions{chart: chartSource{ref: chartArchive(t, nil)}, timeout: "45m", skipPreflight: true}, apply: true, yes: true, noBackup: true, confirmRelease: testConfirmation, cliVersion: "0.44.0"}

	require.ErrorIs(t, runUpgrade(t.Context(), testKube(), strings.NewReader(""), o, nil), ErrCommand)

	got := loggedCalls(t, calls)
	helm := slices.IndexFunc(got, func(call string) bool {
		return strings.Contains(call, "upgrade nullify ") && !strings.Contains(call, "--dry-run")
	})
	require.Positive(t, helm)
	before := 0
	for i, call := range got[:helm] {
		if strings.Contains(call, journalWrite) {
			before = i + 1
		}
	}
	require.Contains(t, string(callInput(t, calls, before)), `\"name\":\"upgrade\",\"state\":\"started\"`)
	j, _ := lastJournal(t, calls)
	require.Equal(t, "2026-12-01T00:00:00Z", j.FromDeployed)
}

func TestHelmStarted(t *testing.T) {
	const deployedAt = "2026-12-01T00:00:00Z"
	found := response{match: "helm*status nullify*", out: `{"version":3,"info":{"last_deployed":"` + deployedAt + `"}}`}
	tests := []struct {
		name    string
		journal journal
		status  response
		want    bool
		wantErr error
	}{
		{name: "the journal has the end of the step", journal: journal{FromRevision: 3, FromDeployed: deployedAt, Steps: []journalStep{{Name: stepUpgrade, State: stepFailed}}}, status: found, want: true},
		{name: "the journal has the start of the step", journal: journal{FromRevision: 3, FromDeployed: deployedAt, Steps: []journalStep{{Name: stepUpgrade, State: stepStarted}}}, status: found, want: true},
		{name: "migrate up ran", journal: journal{FromRevision: 3, FromDeployed: deployedAt, Steps: []journalStep{{Name: stepMigrate, State: stepFailed}}}, status: found, want: true},
		{name: "a newer revision", journal: journal{FromRevision: 2, FromDeployed: deployedAt}, status: found, want: true},
		{name: "a lower revision", journal: journal{FromRevision: 4, FromDeployed: deployedAt}, status: found, want: true},
		{name: "the same revision of another installation", journal: journal{FromRevision: 3, FromDeployed: "2026-11-01T00:00:00Z"}, status: found, want: true},
		{name: "the release that the run found", journal: journal{FromRevision: 3, FromDeployed: deployedAt}, status: found},
		{name: "a journal that does not record the start of helm", journal: journal{FromRevision: 3}, status: found, want: true},
		{name: "a journal without the revision", journal: journal{FromDeployed: deployedAt}, status: found, want: true},
		{name: "a revision that cannot be read", journal: journal{FromRevision: 3, FromDeployed: deployedAt}, status: response{match: "helm*status nullify*", exit: 1, stderr: "i/o timeout"}, want: true, wantErr: ErrClusterUnreachable},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			fakeTools(t, []response{tt.status})

			started, err := helmStarted(t.Context(), testKube(), &tt.journal)

			require.ErrorIs(t, err, tt.wantErr)
			require.Equal(t, tt.want, started)
		})
	}
}

// TestLostKeysStopNoPod proves that no command stops the Pods that hold the
// last copy of the encryption keys.
func TestLostKeysStopNoPod(t *testing.T) {
	fixture, _ := backupFixture(t)
	chart := chartArchive(t, nil)
	tests := []struct {
		name string
		run  func(context.Context, *kube) error
	}{
		{name: "upgrade --skip-preflight", run: func(ctx context.Context, k *kube) error {
			return runUpgrade(ctx, k, strings.NewReader(""), upgradeOptions{release: releaseOptions{chart: chartSource{ref: chart}, timeout: "45m", skipPreflight: true},
				apply: true, yes: true, noBackup: true, confirmRelease: testConfirmation, cliVersion: "0.44.0"}, nil)
		}},
		{name: "maintenance on", run: func(ctx context.Context, k *kube) error { return maintenanceOn(ctx, k, "45m", windowOptions{}) }},
		{name: "backup --quiesce", run: func(ctx context.Context, k *kube) error {
			return quiescedBackup(ctx, k, backupOptions{output: filepath.Join(t.TempDir(), "backup"), recipient: filepath.Join(fixture, "cert.pem"), skipDatabases: true, timeout: "45m"})
		}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			calls := fakeToolsWithInput(t, upgradeResponses(t, runHolder(t, "me@host/run-1"),
				response{match: "kubectl*get secret nullify-generated*"},
				response{match: "helm*get manifest*", out: "kind: Deployment\nspec:\n  template:\n    spec:\n      containers:\n        - env:\n            - name: WRAP\n              valueFrom:\n                secretKeyRef:\n                  name: nullify-generated\n                  key: wrapping-key-k1\n"}))

			err := tt.run(t.Context(), testKube())

			require.ErrorIs(t, err, ErrKeysLost)
			require.ErrorContains(t, err, "No Pod was stopped")
			requireNoWrites(t, calls)
		})
	}
}

func TestInstallAndSecretsInitPreviewWriteNothing(t *testing.T) {
	testHome(t)
	tests := []struct {
		name string
		args []string
		want []string
	}{
		{name: "install", args: []string{"install", "--chart", "/chart", "-f", "/tmp/values.yaml", "--skip-preflight"},
			want: []string{`"installed":false`, `"createNamespace":true`, `"nullify-generated"`, `"preflight":"skipped"`, "Run the same command with --apply to install"}},
		{name: "secrets init", args: []string{"secrets", "init", "--chart", "/chart", "-f", "/tmp/values.yaml"},
			want: []string{`"createNamespace":true`, `"nullify-generated"`, "Run the same command with --apply to make the Secrets"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Setenv("K8S_CONTEXT", "")
			calls := fakeToolsWithInput(t, []response{
				{match: "kubectl*config current-context*", out: "prod\n"},
				{match: "helm*list*", out: "[]"},
				{match: "helm*--dry-run=client*", out: plannedExternal},
			})

			out, _, err := runSelfhosted(t, Options{}, append(tt.args, "--output", "json")...)

			require.NoError(t, err, out)
			e := decodeEnvelope(t, out)
			require.True(t, e.OK)
			raw, err := json.Marshal(e)
			require.NoError(t, err)
			for _, want := range tt.want {
				require.Contains(t, string(raw), want)
			}
			requireNoWrites(t, calls)
		})
	}
}

func TestMaintenanceCheckNamesTheNextStep(t *testing.T) {
	const me = "me@host/run-1"
	lease := func(holder string) *maintenanceLease {
		l := &maintenanceLease{}
		l.Spec.HolderIdentity = holder
		return l
	}
	tests := []struct {
		name  string
		state maintenanceState
		want  string
		fix   string
	}{
		{name: "nothing is open", state: maintenanceState{Lock: "free"}, want: statusPass},
		{name: "a finished upgrade", state: maintenanceState{Lock: "free", Journal: &journal{Operation: operationUpgrade, Holder: me, State: journalDone}}, want: statusPass},
		{name: "a run in progress", state: maintenanceState{Lock: "held", Lease: lease(me), Journal: &journal{Operation: operationUpgrade, Holder: me, State: journalRunning}}, want: statusWarn, fix: "wait for it if it still runs"},
		{name: "an open window", state: maintenanceState{Lock: "held", Lease: lease(me), Journal: &journal{Operation: operationMaintenance, Holder: me, State: journalHeld}}, want: statusWarn, fix: "maintenance off --apply"},
		{name: "a failed rollback that keeps the lock", state: maintenanceState{Lock: "held", Lease: lease(me), Journal: &journal{Operation: operationRollback, Holder: me, BackupDir: "/my backup", State: journalFailed}}, want: statusFail, fix: "run nullify selfhosted rollback --backup '/my backup' (the preview prints how to confirm it;"},
		{name: "a failed upgrade whose lock expired", state: maintenanceState{Lock: "expired", Lease: lease(me), Journal: &journal{Operation: operationUpgrade, Holder: me, State: journalFailed}}, want: statusFail, fix: "upgrade --resume --apply"},
		{name: "a run that died", state: maintenanceState{Lock: "expired", Lease: lease(me), Journal: &journal{Operation: operationUpgrade, Holder: me, State: journalRunning}}, want: statusFail, fix: "maintenance unlock --force (the preview prints how to confirm it), then continue it with nullify selfhosted upgrade --resume --apply"},
		{name: "a lock without a run", state: maintenanceState{Lock: "expired", Lease: lease(me)}, want: statusWarn, fix: "maintenance unlock --force"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := tt.state.result(testKube())

			require.Equal(t, tt.want, got.status, got.detail)
			require.Contains(t, got.fix, tt.fix)
		})
	}
}

func TestGetReleaseReadsTheJobNamespace(t *testing.T) {
	fakeTools(t, []response{
		{match: "kubectl*--namespace nullify get deployment*", out: `{"items":[{"kind":"Deployment","metadata":{"name":"nullify-api"}}]}`},
		{match: "kubectl*--namespace nullify-jobs get deployment*", out: `{"items":[{"kind":"Deployment","metadata":{"name":"nullify-sandbox-dns"}}]}`},
	})
	k := testKube()
	k.jobsNamespace = "nullify-jobs"

	var list rolloutList
	require.NoError(t, k.getRelease(t.Context(), &list, "deployment"))

	require.Len(t, list.Items, 2)
	require.Equal(t, "nullify-sandbox-dns", list.Items[1].Metadata.Name)
}

// TestMaintenanceOnStopsAFailedUpgrade checks the step before the provider
// snapshot goes back: nothing may write to the restored databases, and the
// upgrade stays open for its revert.
func TestMaintenanceOnStopsAFailedUpgrade(t *testing.T) {
	holder := runHolder(t, "me@host/run-2")
	prior := journal{Operation: operationUpgrade, Holder: "me@host/run-1", State: journalFailed, NoBackup: true, FromRevision: 3,
		Steps: []journalStep{{Name: stepUpgrade, State: stepFailed}}}
	calls := fakeToolsWithInput(t, []response{
		{match: "helm*get values*", out: "{}"},
		{match: "kubectl*get configmap nullify-operator*", out: operator},
		{match: "kubectl*get configmap nullify-maintenance*", out: journalConfigMap(t, prior)},
		{match: "kubectl*get lease*", out: leaseJSON(t, "me@host/run-1", time.Now()), next: leaseJSON(t, holder, time.Now())},
		{match: "kubectl*get cronjobs*", out: `{"items":[]}`},
		{match: "kubectl*get deployments*", out: `{"items":[{"metadata":{"name":"nullify-api"},"spec":{"replicas":2,"template":{"metadata":{"labels":{"nullify.io/workload":"true"}}}}}]}`},
		{match: "kubectl*get pods*", out: `{"items":[]}`},
		{match: "kubectl*get jobs*", out: `{"items":[]}`},
	})
	k := testKube()
	var out strings.Builder
	k.stdout = &out

	require.NoError(t, maintenanceOn(t.Context(), k, "45m", windowOptions{}))

	require.Contains(t, strings.Join(loggedCalls(t, calls), "\n"), replicasAnnotation)
	j, _ := lastJournal(t, calls)
	require.Equal(t, operationUpgrade, j.Operation)
	require.Equal(t, journalFailed, j.State)
	require.Equal(t, holder, j.Holder)
	require.Contains(t, out.String(), "restore the provider snapshot")
	require.Contains(t, out.String(), "helm rollback nullify 3")
}

func TestAutoRollbackKeepsEveryError(t *testing.T) {
	holder := runHolder(t, "me@host/run-1")
	setForTest(t, &leaseHeartbeat, time.Millisecond)
	upgradeFailed := errors.New("helm upgrade failed")
	deployments := `{"items":[{"metadata":{"name":"nullify-api","annotations":{"` + replicasAnnotation + `":"2"}},"spec":{"replicas":0}}]}`
	tests := []struct {
		name           string
		responses      []response
		backup         string
		servedBefore   bool
		targetKey      string
		keepsSchema    bool
		wantHandled    bool
		wantErr        error
		wantText       string
		wantRolledBack string
	}{
		{name: "a resume after the new release started keeps the data it wrote", backup: "/backup-1.0.0", servedBefore: true,
			wantErr: ErrNoAutoRollback, wantText: "a rollback deletes what it wrote since the backup /backup-1.0.0"},
		{name: "a failed helm rollback is in the error",
			responses: []response{{match: "helm*rollback nullify 3*", exit: 1, stderr: "rollback refused"}},
			wantErr:   ErrCommand, wantText: "the automatic helm rollback to revision 3 failed"},
		{name: "workloads that do not start after the helm rollback",
			responses:   []response{{match: "kubectl*patch deployment/nullify-api*", exit: 1, stderr: "quota exceeded"}},
			wantHandled: true, wantErr: upgradeFailed, wantText: "Do not run upgrade --resume", wantRolledBack: "helm"},
		{name: "another run takes the lock during the helm rollback",
			responses:   []response{{match: "kubectl*get lease*", out: leaseJSON(t, "other@laptop/run-0", time.Now())}},
			wantHandled: true, wantErr: ErrLeaseLost, wantText: "this run stopped and changes nothing more"},
		{name: "a rollback that finishes",
			wantHandled: true, wantErr: ErrRolledBack, wantText: "Release nullify runs 1.0.0 again", wantRolledBack: "helm"},
		{name: "new migrations that the earlier release can use", targetKey: "m2", keepsSchema: true,
			wantHandled: true, wantErr: ErrRolledBack, wantText: "Release nullify runs 1.0.0 again", wantRolledBack: "helm"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			fakeToolsWithInput(t, append(tt.responses,
				response{match: "helm*status nullify*", out: `{"version":4}`},
				response{match: "helm*get values*", out: `{}`},
				response{match: "kubectl*get lease*", out: leaseJSON(t, holder, time.Now())},
				response{match: "kubectl*get deployments*", out: deployments},
				response{match: "kubectl*get cronjobs*", out: `{"items":[]}`},
				response{match: "kubectl*get deployment/nullify-api*", out: `{"metadata":{"generation":1},"spec":{"replicas":2},"status":{"observedGeneration":1,"replicas":2,"updatedReplicas":2,"readyReplicas":2,"availableReplicas":2}}`},
			))
			j := &journal{Operation: operationUpgrade, State: journalRunning, Holder: holder, From: "1.0.0", FromRevision: 3, MigrationKey: "m1", TargetMigrationKey: cmp.Or(tt.targetKey, "m1"), KeepsSchema: tt.keepsSchema, BackupDir: tt.backup}
			u := &upgradeRun{k: testKube(), journal: j, servedBefore: tt.servedBefore, now: time.Now, o: upgradeOptions{release: releaseOptions{timeout: "1m"}}}

			handled, err := u.autoRollback(t.Context(), holder, upgradeFailed)

			require.Equal(t, tt.wantHandled, handled)
			require.ErrorIs(t, err, tt.wantErr)
			require.ErrorContains(t, err, tt.wantText)
			require.Equal(t, tt.wantRolledBack, j.RolledBack)
		})
	}
}

func TestResumedUpgradeKeepsNoRollback(t *testing.T) {
	tests := []struct {
		name    string
		options upgradeOptions
		journal journal
		want    bool
	}{
		{name: "the first run gave --no-rollback", journal: journal{NoRollback: true}, want: true},
		{name: "the resume gives --no-rollback", options: upgradeOptions{noRollback: true}, want: true},
		{name: "no run gave it", want: false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			require.Equal(t, tt.want, tt.options.fromJournal(&tt.journal).noRollback)
		})
	}
}

func TestUpgradeRecordsNoRollbackInTheJournal(t *testing.T) {
	runHolder(t, "me@host/run-1")
	calls := fakeToolsWithInput(t, upgradeResponses(t, "me@host/run-1", response{match: "helm*upgrade nullify *--timeout*", exit: 1, stderr: "hooks failed"}))
	o := upgradeOptions{release: releaseOptions{chart: chartSource{ref: chartArchive(t, nil)}, timeout: "45m", skipPreflight: true}, apply: true, yes: true, noBackup: true, noRollback: true, confirmRelease: testConfirmation, cliVersion: "0.44.0"}

	require.ErrorIs(t, runUpgrade(t.Context(), testKube(), strings.NewReader(""), o, nil), ErrCommand)

	j, _ := lastJournal(t, calls)
	require.True(t, j.NoRollback)
}
