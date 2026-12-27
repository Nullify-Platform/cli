package operator

import (
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

const noObjects = `{"items":[]}`

func TestARestoredReleaseStartsOrStaysARehearsal(t *testing.T) {
	const upgrade = "helm --kube-context prod --namespace nullify upgrade nullify /chart --reset-then-reuse-values"
	for _, tt := range []struct {
		name      string
		mode      string
		rehearsal bool
		want      string
	}{
		{name: "a release that ran", want: upgrade + " --timeout 45m"},
		{name: "a new release", mode: maintenanceStopped, want: upgrade + " --set-string advanced.maintenance.mode= --timeout 45m"},
		{name: "a rehearsal", mode: maintenanceStopped, rehearsal: true, want: upgrade + " --set-string advanced.maintenance.mode=rehearsal --timeout 45m"},
		{name: "a rehearsal copy that is restored again", mode: maintenanceRehearsal, want: upgrade + " --timeout 45m"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			calls := fakeTools(t, []response{{match: "kubectl*get *", out: noObjects}})
			values := &chartValues{}
			values.Advanced.Maintenance.Mode = tt.mode

			require.NoError(t, migrateRestored(t.Context(), testKube(), values, restoreOptions{chart: chartSource{ref: "/chart"}, timeout: "45m", rehearsal: tt.rehearsal}))

			require.Equal(t, []string{tt.want}, callsWith(t, calls, " upgrade nullify "))
		})
	}
}

// TestResumeKeepsCronJobsThatAnUpgradeStarted covers a release that was installed
// stopped: its CronJobs were suspended before the restore stopped them.
func TestResumeKeepsCronJobsThatAnUpgradeStarted(t *testing.T) {
	const cronJob = `{"items":[{"metadata":{"name":"nullify-backup","annotations":{"nullify.io/suspend-before-restore":"SAVED"}},"spec":{"suspend":LIVE}}]}`
	for _, tt := range []struct {
		name, saved, live, want string
	}{
		{name: "the upgrade resumed it", saved: "true", live: "false", want: `"suspend":false`},
		{name: "the values keep it suspended", saved: "true", live: "true", want: `"suspend":true`},
		{name: "only the restore suspended it", saved: "false", live: "true", want: `"suspend":false`},
	} {
		t.Run(tt.name, func(t *testing.T) {
			calls := fakeTools(t, []response{{match: "kubectl*get cronjobs*", out: strings.NewReplacer("SAVED", tt.saved, "LIVE", tt.live).Replace(cronJob)}})

			require.NoError(t, resumeCronJobs(t.Context(), testKube()))

			patches := callsWith(t, calls, "patch cronjob/nullify-backup")
			require.Len(t, patches, 1)
			require.Contains(t, patches[0], tt.want)
		})
	}
}

func TestRestoreRefusesAFirstInstallThatDidNotFinish(t *testing.T) {
	for _, tt := range []struct {
		name string
		args []string
	}{
		{name: "the preview"},
		{name: "the restore", args: []string{"--confirm-release", testConfirmation, "--apply"}},
		{name: "a rehearsal", args: []string{"--rehearsal", "-f", "copy.yaml", "--confirm-release", testConfirmation, "--apply"}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			testHome(t)
			dir, key := backupFixture(t)
			calls := fakeToolsWithInput(t, []response{
				{match: "helm*list*", out: installed},
				{match: "helm*status nullify*", out: `{"version":1,"info":{"status":"pending-install","last_deployed":"2026-12-02T00:00:00Z"}}`},
			})

			_, _, err := runSelfhosted(t, Options{}, append([]string{"restore", "--from", dir, "--secrets-key", key, "--kube-context", "prod", "--chart", "/chart"}, tt.args...)...)

			require.ErrorIs(t, err, ErrHelmPending)
			require.ErrorContains(t, err, "uninstall nullify")
			requireNoWrites(t, calls)
		})
	}
}

func TestARepeatedRestoreFindsTheJobOfTheEarlierRun(t *testing.T) {
	const (
		stamp    = "20261130T023000Z"
		record   = "nullify-restore-20261130t023000z/u1"
		running  = `{"metadata":{"name":"nullify-restore-20261130t023000z","uid":"u1"},"spec":{"activeDeadlineSeconds":14400},"status":{"active":1}}`
		complete = `{"metadata":{"name":"nullify-restore-20261130t023000z","uid":"u1"},"status":{"conditions":[{"type":"Complete","status":"True"}]}}`
		failed   = `{"metadata":{"name":"nullify-restore-20261130t023000z","uid":"u1"},"status":{"conditions":[{"type":"Failed","status":"True"}]}}`
		other    = `{"metadata":{"name":"nullify-restore-20261130t023000z","uid":"u2"},"status":{"active":1}}`
	)
	unfinished := &journal{Operation: operationRestore, State: journalFailed, BackupDir: stamp, RestoreJob: record}
	for _, tt := range []struct {
		name       string
		prior      *journal
		options    restoreOptions
		job        response
		wantLoaded bool
		wantErr    error
	}{
		{name: "it runs and then completes", prior: unfinished, options: restoreOptions{stamp: stamp}, job: response{out: running, next: complete}, wantLoaded: true},
		{name: "it completed", prior: unfinished, options: restoreOptions{stamp: stamp}, job: response{out: complete}, wantLoaded: true},
		{name: "it runs and then fails", prior: unfinished, options: restoreOptions{stamp: stamp}, job: response{out: running, next: failed}, wantErr: ErrCommand},
		{name: "it failed", prior: unfinished, options: restoreOptions{stamp: stamp}, job: response{out: failed}},
		{name: "another Job has its name", prior: unfinished, options: restoreOptions{stamp: stamp}, job: response{out: other}},
		{name: "it is gone", prior: unfinished, options: restoreOptions{stamp: stamp}, job: response{exit: 1, out: `{"kind":"Status","reason":"NotFound","details":{"name":"nullify-restore-20261130t023000z","kind":"jobs"}}`, stderr: "Error from server (NotFound): jobs.batch not found"}},
		{name: "the operator restores again", prior: unfinished, options: restoreOptions{stamp: stamp, restoreAgain: true}, job: response{out: complete}},
		{name: "another backup", prior: unfinished, options: restoreOptions{stamp: "20261201T023000Z"}, job: response{out: complete}},
		{name: "no earlier run", options: restoreOptions{stamp: stamp}, job: response{out: complete}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			tt.job.match = "kubectl*get job nullify-restore-20261130t023000z -o json"
			calls := fakeTools(t, []response{tt.job})

			loaded, err := waitRestoreJob(t.Context(), testKube(), tt.options.earlierJob(tt.prior))

			require.ErrorIs(t, err, tt.wantErr)
			require.Equal(t, tt.wantLoaded, loaded)
			requireNoWrites(t, calls)
		})
	}
}

func TestMaintenanceOffWaitsForARestoreJob(t *testing.T) {
	const job = `{"items":[{"metadata":{"name":"nullify-restore-20261130t023000z"},"status":STATUS}]}`
	for _, tt := range []struct {
		name    string
		status  string
		wantErr error
	}{
		{name: "it still loads the databases", status: `{"active":1}`, wantErr: ErrUnfinishedJournal},
		{name: "it ended", status: `{"conditions":[{"type":"Failed","status":"True"}]}`},
	} {
		t.Run(tt.name, func(t *testing.T) {
			fakeTools(t, []response{
				{match: "kubectl*get configmap nullify-maintenance*", out: journalConfigMap(t, journal{Operation: operationRestore, State: journalFailed, BackupDir: "20261130T023000Z", LoadStarted: true})},
				{match: "kubectl*get jobs*component=restore -o json", out: strings.Replace(job, "STATUS", tt.status, 1)},
			})

			_, err := checkMaintenanceOff(t.Context(), testKube(), true)

			require.ErrorIs(t, err, tt.wantErr)
		})
	}
}

func TestMaintenanceOffNamesTheModeThatStopsTheWorkloads(t *testing.T) {
	for _, tt := range []struct {
		name, mode string
		wantExit   int
	}{
		{name: "a release that serves"},
		{name: "a release that the values stop", mode: maintenanceStopped, wantExit: ExitNeedsAction},
	} {
		t.Run(tt.name, func(t *testing.T) {
			fakeTools(t, []response{{match: "helm*get values*", out: `{"advanced":{"maintenance":{"mode":"` + tt.mode + `"}}}`}})

			require.Equal(t, tt.wantExit, exitCode(stoppedByMode(t.Context(), testKube())))
		})
	}
}
