package operator

import (
	"encoding/json"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

// TestAKilledHelmUpgradeCanBeRepaired kills an upgrade while helm upgrade runs
// and then the command that repairs it after each change that it makes. The
// same command finishes the repair after the lock of the killed run is removed.
func TestAKilledHelmUpgradeCanBeRepaired(t *testing.T) {
	setForTest(t, &dumpRetryDelay, 0)
	chart := chartArchive(t, map[string]string{"export-secrets.sh": exportScript})
	fixture, _ := backupFixture(t)
	resume := func(t *testing.T, c *upgradeCluster) error {
		_, err := c.upgrade(t, helmWorks, "", true)
		return err
	}
	back := func(t *testing.T, c *upgradeCluster) error {
		_, err := runCommand(t, "selfhosted rollback --backup "+c.backups+" --apply --yes --confirm-release "+testConfirmation)
		return err
	}
	tests := []struct {
		name      string
		killAfter string
		repair    func(*testing.T, *upgradeCluster) error
		// order is what the repair changes in helm and the databases, as a whole.
		order []string
	}{
		{name: "resume, killed in the hooks of helm", killAfter: "helm", repair: resume, order: []string{"revision failed", "helm", "start"}},
		{name: "resume, killed when the workloads started", killAfter: "start", repair: resume, order: []string{"revision failed", "helm", "start"}},
		{name: "rollback, killed in the hooks of helm", killAfter: "helm", repair: back, order: []string{"restore", "helm rollback", "start"}},
		{name: "rollback, killed when the workloads started", killAfter: "start", repair: back, order: []string{"restore", "helm rollback", "start"}},
	}
	changes := func(events []string) []string {
		var got []string
		for _, event := range events {
			name, _, _ := strings.Cut(event, " ")
			if event == "revision failed" || event == "helm rollback" {
				name = event
			}
			if slices.Contains([]string{"revision failed", "helm", "restore", "helm rollback", "start"}, name) {
				got = append(got, name)
			}
		}
		return got
	}
	for _, tt := range tests {
		stopped := func(t *testing.T) (*upgradeCluster, int) {
			testHome(t)
			t.Setenv("K8S_CONTEXT", "prod")
			whole := newUpgradeCluster(t, chart, filepath.Join(fixture, "cert.pem"))
			_, err := whole.upgrade(t, helmWorks, "", false)
			require.NoError(t, err)
			c := newUpgradeCluster(t, chart, filepath.Join(fixture, "cert.pem"))
			c.set(t, "kill", strconv.Itoa(slices.Index(whole.events(t), tt.killAfter)+1))
			_, err = c.upgrade(t, helmWorks, "", false)
			require.Error(t, err)
			c.revive(t)
			require.Equal(t, pendingUpgrade, strings.TrimSpace(string(mustRead(t, filepath.Join(c.dir, "pending")))))
			c.unlock(t)
			return c, len(c.events(t))
		}
		c, before := stopped(t)
		require.NoError(t, tt.repair(t, c), tt.name)
		repaired := c.events(t)[before:]
		require.Equal(t, tt.order, changes(repaired), tt.name)

		for i, event := range repaired {
			t.Run(tt.name+", the repair killed after "+strconv.Itoa(i+1)+" "+event, func(t *testing.T) {
				c, before := stopped(t)
				c.set(t, "kill", strconv.Itoa(before+i+1))
				_ = tt.repair(t, c)
				c.revive(t)
				finished := c.journal(t).State == journalDone
				c.unlock(t)

				err := tt.repair(t, c)

				require.True(t, err == nil || finished, "%v", err)
				workloads, locked := c.state(t)
				require.Equal(t, "running", workloads)
				require.False(t, locked)
				require.Empty(t, mustRead(t, filepath.Join(c.dir, "pending")), "the revision is not pending")
				made := changes(c.events(t)[before:])
				untilStart := made[:slices.Index(made, "start")+1]
				require.Equal(t, tt.order[0], untilStart[0], "%v", made)
				require.Equal(t, tt.order[1:], untilStart[len(untilStart)-2:], "%v", made)
			})
		}
	}
}

func TestPendingRevisionIsStale(t *testing.T) {
	made := time.Date(2026, 12, 23, 12, 0, 0, 0, time.UTC)
	tests := []struct {
		name    string
		journal *journal
		age     time.Duration
		wantErr error
	}{
		{name: "no journal, in the helm wait", age: 49 * time.Minute, wantErr: ErrHelmPending},
		{name: "no journal, after the helm wait", age: 51 * time.Minute},
		{name: "the run of an upgrade runs", journal: &journal{Operation: operationUpgrade, State: journalRunning, UpdatedAt: made.Add(time.Minute)}, age: 2 * time.Minute, wantErr: ErrHelmPending},
		{name: "the operator removed the lock of the upgrade", journal: &journal{Operation: operationUpgrade, State: journalFailed, Killed: true, UpdatedAt: made.Add(time.Minute)}, age: 2 * time.Minute},
		{name: "the rollback recorded its end", journal: &journal{Operation: operationRollback, State: journalInterrupted, UpdatedAt: made.Add(time.Minute)}, age: 2 * time.Minute},
		{name: "another helm command after the upgrade ended", journal: &journal{Operation: operationUpgrade, State: journalFailed, UpdatedAt: made.Add(-time.Minute)}, age: 2 * time.Minute, wantErr: ErrHelmPending},
		{name: "a helm command after the upgrade finished", journal: &journal{Operation: operationUpgrade, State: journalDone, UpdatedAt: made.Add(time.Minute)}, age: 2 * time.Minute, wantErr: ErrHelmPending},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			p := &pendingRevision{Version: 4}
			p.Info.Status, p.Info.LastDeployed = pendingUpgrade, made

			require.ErrorIs(t, p.checkStale(testKube(), tt.journal, "45m", made.Add(tt.age)), tt.wantErr)
		})
	}
}

// TestFreeForResume checks when a resume takes a pending revision for its own.
func TestFreeForResume(t *testing.T) {
	now := time.Date(2026, 12, 23, 12, 0, 0, 0, time.UTC)
	const own = `{"version":4,"info":{"status":"pending-upgrade","last_deployed":"2026-12-23T11:50:00Z"}}`
	const hook = `{"items":[{"metadata":{"name":"nullify-migrate","annotations":{"helm.sh/hook":"pre-upgrade"}},"status":{"active":1}}]}`
	started := []journalStep{{Name: stepBackup, State: stepDone}, {Name: stepUpgrade, State: stepStarted}}
	tests := []struct {
		name    string
		status  string
		secret  string
		steps   []journalStep
		jobs    string
		dryRun  bool
		pending bool
		wantErr error
		want    string
		marks   int
	}{
		{name: "the revision of the upgrade", status: own, secret: helmSecret(t, "1.3.0"), steps: started, pending: true, marks: 1},
		{name: "a preview", status: own, secret: helmSecret(t, "1.3.0"), steps: started, dryRun: true, pending: true},
		{name: "helm finished", status: `{"version":4,"info":{"status":"deployed","last_deployed":"2026-12-23T11:50:00Z"}}`, secret: helmSecret(t, "1.3.0"), steps: started},
		{name: "another chart", status: own, secret: helmSecret(t, "1.4.0"), steps: started, pending: true, wantErr: ErrHelmPending, want: "nullify selfhosted rollback --backup /b"},
		{name: "a rollback", status: strings.Replace(own, "pending-upgrade", "pending-rollback", 1), secret: helmSecret(t, "1.3.0"), steps: started, pending: true, wantErr: ErrHelmPending, want: "nullify selfhosted rollback --backup /b"},
		{name: "a revision from before the upgrade", status: strings.Replace(own, "11:50", "10:50", 1), secret: helmSecret(t, "1.3.0"), steps: started, pending: true, wantErr: ErrHelmPending, want: "nullify selfhosted rollback --backup /b"},
		{name: "a journal without helm upgrade", status: own, secret: helmSecret(t, "1.3.0"), steps: append([]journalStep{{Name: stepMigrate, State: stepDone}}, started[:1]...), pending: true, wantErr: ErrHelmPending, want: "nullify selfhosted rollback --backup /b"},
		{name: "a record that cannot be read", status: own, secret: `{"data":{"release":"eA=="}}`, steps: started, pending: true, wantErr: ErrHelmPending, want: "nullify selfhosted rollback --backup /b"},
		{name: "a hook Job that works", status: own, secret: helmSecret(t, "1.3.0"), steps: started, jobs: hook, pending: true, wantErr: ErrHelmPending, want: "hook Job nullify-migrate still works"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			home := testHome(t)
			j := &journal{Operation: operationUpgrade, State: journalFailed, Killed: true, ChartVersion: "1.3.0", BackupDir: "/b", FromRevision: 3, FromDeployed: "x",
				StartedAt: now.Add(-30 * time.Minute), UpdatedAt: now, Steps: tt.steps}
			calls := fakeToolsWithInput(t, []response{
				{match: "helm*status nullify*", out: tt.status},
				{match: "kubectl*get secret sh.helm.release.v1.nullify.v4*", out: tt.secret},
				{match: "kubectl*get lease*"},
				{match: "kubectl*get configmap nullify-maintenance*", out: journalConfigMap(t, *j)},
				{match: "kubectl*get jobs*", out: firstNonEmpty(tt.jobs, `{"items":[]}`)},
				{match: "kubectl*get namespace kube-system*", out: "3f2a9c1b-0000"},
				{match: "kubectl*replace -f -*"},
			})

			pending, err := freeForResume(t.Context(), testKube(), j, "45m", !tt.dryRun, now)

			require.ErrorIs(t, err, tt.wantErr)
			require.Equal(t, tt.pending, pending)
			if tt.want != "" {
				require.ErrorContains(t, err, tt.want)
			}
			require.Equal(t, tt.marks, strings.Count(strings.Join(loggedCalls(t, calls), "\n"), "replace -f -"))
			saved, err := filepath.Glob(filepath.Join(home, ".nullify", "selfhosted", "installs", "*", "sh.helm.release.v1.nullify.v4.json"))
			require.NoError(t, err)
			require.Len(t, saved, tt.marks)
		})
	}
}

// TestMarkFailedChangesOnlyTheStatus compares the record of helm before and
// after the write.
func TestMarkFailedChangesOnlyTheStatus(t *testing.T) {
	calls := fakeToolsWithInput(t, []response{
		{match: "kubectl*get secret sh.helm.release.v1.nullify.v4*", out: helmSecret(t, "1.3.0")},
		{match: "kubectl*replace -f -*"},
	})
	record, err := readHelmRecord(t.Context(), testKube(), 4)
	require.NoError(t, err)

	require.NoError(t, record.markFailed(t.Context(), testKube(), 4))

	inputs, err := filepath.Glob(filepath.Join(filepath.Dir(calls), "stdin.all.*"))
	require.NoError(t, err)
	require.Len(t, inputs, 1)
	decode := func(text string) (secret map[string]any, release map[string]any) {
		require.NoError(t, json.NewDecoder(strings.NewReader(text)).Decode(&secret))
		raw, err := decodeHelmRelease(secret["data"].(map[string]any)["release"].(string))
		require.NoError(t, err)
		require.NoError(t, json.Unmarshal(raw, &release))
		return secret, release
	}
	wantSecret, wantRelease := decode(helmSecret(t, "1.3.0"))
	gotSecret, gotRelease := decode(string(mustRead(t, inputs[0])))
	info := wantRelease["info"].(map[string]any)
	info["status"], info["description"] = "failed", "The helm command was killed; marked failed by the nullify CLI"
	require.Equal(t, wantRelease, gotRelease)
	wantSecret["metadata"].(map[string]any)["labels"].(map[string]any)["status"] = "failed"
	delete(wantSecret, "data")
	delete(gotSecret, "data")
	require.Equal(t, wantSecret, gotSecret, "the write keeps the resource version")
}

// TestDoctorFixOfAPendingRelease names the command that repairs a pending
// release and never helm rollback.
func TestDoctorFixOfAPendingRelease(t *testing.T) {
	upgrade := journal{Operation: operationUpgrade, Holder: "me@host/run-1", State: journalFailed, Killed: true, Chart: "", BackupDir: "/b", Steps: []journalStep{{Name: stepBackup, State: stepDone}, {Name: stepUpgrade, State: stepStarted}}}
	rolled := upgrade
	rolled.Operation = operationRollback
	tests := []struct {
		name    string
		status  string
		journal string
		want    DoctorFix
	}{
		{name: "a killed upgrade", status: pendingUpgrade, journal: journalConfigMap(t, upgrade), want: DoctorFix{Command: "nullify selfhosted upgrade --resume --apply"}},
		{name: "a killed rollback", status: "pending-rollback", journal: journalConfigMap(t, rolled), want: DoctorFix{Command: "nullify selfhosted rollback --backup /b"}},
		{name: "no open operation", status: pendingUpgrade, want: DoctorFix{Command: "nullify selfhosted doctor --fix --apply", Safe: true, Applied: true}},
		{name: "a first install", status: pendingInstall, want: DoctorFix{Command: "helm uninstall nullify --namespace nullify --kube-context prod"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			testHome(t)
			fakeToolsWithInput(t, []response{
				{match: "helm*status nullify*", out: `{"version":4,"info":{"status":"` + tt.status + `","last_deployed":"2026-12-02T00:00:00Z"}}`},
				{match: "kubectl*get secret sh.helm.release.v1.nullify.v4*", out: helmSecret(t, "1.3.0")},
				{match: "kubectl*get configmap nullify-maintenance*", out: tt.journal},
				{match: "kubectl*get lease*"},
				{match: "kubectl*get jobs*", out: `{"items":[]}`},
				{match: "kubectl*get cronjob*", out: `{"items":[]}`},
				{match: "kubectl*get namespace kube-system*", out: "3f2a9c1b-0000"},
				{match: "kubectl*replace -f -*"},
			})

			fixes, err := (&settings{}).doctorFixes(t.Context(), testKube(), nil, &report{}, true)

			require.NoError(t, err)
			require.NotEmpty(t, fixes)
			require.Equal(t, "helm-pending", fixes[0].Name)
			require.NotContains(t, fixes[0].Detail, "helm rollback")
			tt.want.Name, tt.want.Detail = fixes[0].Name, fixes[0].Detail
			require.Equal(t, tt.want, fixes[0])
		})
	}
}
