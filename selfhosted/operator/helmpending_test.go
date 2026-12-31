package operator

import (
	"bytes"
	"encoding/json"
	"fmt"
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
		{name: "rollback, killed in the hooks of helm", killAfter: "helm", repair: back, order: []string{"revision failed", "restore", "helm rollback", "start"}},
		{name: "rollback, killed when the workloads started", killAfter: "start", repair: back, order: []string{"revision failed", "restore", "helm rollback", "start"}},
	}
	changes := func(events []string) []string {
		var got []string
		for _, event := range events {
			name, _, _ := strings.Cut(event, " ")
			if event == "revision failed" || event == "helm rollback" {
				name = event
			}
			if event != "helm rollback refused" && slices.Contains([]string{"revision failed", "helm", "restore", "helm rollback", "start"}, name) {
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
		require.NotContains(t, repaired, "delete objects", tt.name)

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
				require.Equal(t, tt.order[len(tt.order)-2:], untilStart[len(untilStart)-2:], "%v", made)
				if slices.Contains(tt.order, "restore") {
					require.Contains(t, untilStart, "restore", "%v", made)
				}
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
		{name: "no journal, in the helm wait", age: 139 * time.Minute, wantErr: ErrHelmPending},
		{name: "no journal, after the helm wait", age: 141 * time.Minute},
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
	const hook = `{"items":[{"metadata":{"name":"nullify-migrate","annotations":{"helm.sh/hook":"pre-upgrade"}},"status":{}}]}`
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
		{name: "a hook Job that works", status: own, secret: helmSecret(t, "1.3.0"), steps: started, jobs: hook, pending: true, wantErr: ErrHelmPending, want: "a hook Job of helm did not finish: Job nullify-migrate. Run this command again when that Job ended"},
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
				{match: "helm*list*", out: installed},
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

// TestHelmRollbackOverOldObjects checks when helm rollback runs a second time.
func TestHelmRollbackOverOldObjects(t *testing.T) {
	state := func(version int, status, description string) string {
		return fmt.Sprintf(`{"version":%d,"info":{"status":%q,"description":%q,"last_deployed":"2026-12-02T00:00:00Z"}}`, version, status, description)
	}
	objects := map[string]string{"worker-2": `{"apiVersion":"apps/v1","kind":"Deployment","metadata":{"name":"worker-2","namespace":"nullify",
"labels":{"app.kubernetes.io/managed-by":"Helm"},"annotations":{"meta.helm.sh/release-name":"nullify","meta.helm.sh/release-namespace":"nullify"}}}`}
	const missed = `Rollback "nullify" failed: no CronJob with the name "backfill-1" found`
	tests := []struct {
		name          string
		before, after string
		exit          int
		made          string
		unread        int
		wantRollbacks int
		wantErr       error
	}{
		{name: "helm 3 refuses the old object", before: state(4, pendingUpgrade, ""), after: state(5, "failed", missed), exit: 1, wantRollbacks: 2, wantErr: ErrCommand},
		{name: "helm 4 refuses the old object", before: state(4, "failed", ""), after: state(5, "failed", `Rollback "nullify" failed: original object Role with the name "vulndb-first-import" not found`), exit: 1, wantRollbacks: 2, wantErr: ErrCommand},
		{name: "objects of the new chart would stay", before: state(4, "failed", ""), after: state(5, "failed", missed), exit: 1, made: "worker-2", wantRollbacks: 1, wantErr: ErrCommand},
		{name: "the objects cannot be read", before: state(4, "failed", ""), after: state(5, "failed", missed), exit: 1, unread: 1, wantRollbacks: 1, wantErr: ErrCommand},
		{name: "another failure", before: state(4, pendingUpgrade, ""), after: state(5, "failed", `Rollback "nullify" failed: timed out`), exit: 1, wantRollbacks: 1, wantErr: ErrCommand},
		{name: "helm made no revision", before: state(4, "failed", missed), after: state(4, "failed", missed), exit: 1, wantRollbacks: 1, wantErr: ErrCommand},
		{name: "helm accepts", before: state(4, pendingUpgrade, ""), after: state(5, "deployed", ""), wantRollbacks: 1},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			calls := fakeTools(t, []response{
				{match: "helm*status nullify*", out: tt.before, next: tt.after},
				{match: "helm*rollback nullify 3*", exit: tt.exit},
				{match: "helm*get manifest nullify --revision 3", out: "apiVersion: apps/v1\nkind: Deployment\nmetadata:\n  name: worker-1\n"},
				{match: "helm*get manifest nullify --revision 4", out: "apiVersion: apps/v1\nkind: Deployment\nmetadata:\n  name: worker-2\n"},
				{match: "kubectl*get -f -*", out: objects[tt.made], exit: tt.unread},
				{match: "kubectl*get *", out: `{"items":[]}`},
			})

			err := helmRollback(t.Context(), testKube(), "1m", 3)

			require.ErrorIs(t, err, tt.wantErr)
			require.Equal(t, tt.made != "", strings.Contains(fmt.Sprint(err), "does not delete them in a second rollback: Deployment nullify/"+tt.made))
			require.NotContains(t, strings.Join(loggedCalls(t, calls), "\n"), " delete ")
			require.Equal(t, tt.wantRollbacks, strings.Count(strings.Join(loggedCalls(t, calls), "\n"), " rollback nullify 3"))
		})
	}
}

// TestNewObjects checks which objects of an interrupted upgrade a rollback
// deletes.
func TestNewObjects(t *testing.T) {
	const old = "apiVersion: batch/v1\nkind: CronJob\nmetadata:\n  name: backfill-1\n---\napiVersion: apps/v1\nkind: Deployment\nmetadata:\n  name: api\n  namespace: nullify\n"
	const own = `"labels":{"app.kubernetes.io/managed-by":"Helm"},"annotations":{"meta.helm.sh/release-name":"nullify","meta.helm.sh/release-namespace":"nullify"}`
	kind := func(apiVersion, kind, metadata string) (made, live string) {
		return "---\napiVersion: " + apiVersion + "\nkind: " + kind + "\nmetadata:\n  name: added\n",
			`{"apiVersion":"` + apiVersion + `","kind":"` + kind + `","metadata":{"name":"added",` + metadata + `}}`
	}
	tests := []struct {
		name       string
		status     string
		apiVersion string
		kind       string
		metadata   string
		absent     bool
		wantRemove []string
		wantLeft   string
		wantHelm   string
	}{
		{name: "a CronJob", apiVersion: "batch/v1", kind: "CronJob", metadata: `"namespace":"nullify",` + own, wantRemove: []string{"CronJob nullify/added"}},
		{name: "a ClusterRole", apiVersion: "rbac.authorization.k8s.io/v1", kind: "ClusterRole", metadata: own, wantRemove: []string{"ClusterRole added"}},
		{name: "a Deployment that helm did not make yet", apiVersion: "apps/v1", kind: "Deployment", metadata: own, absent: true},
		{name: "an admission policy", apiVersion: "admissionregistration.k8s.io/v1", kind: "ValidatingAdmissionPolicy", metadata: own, wantRemove: []string{"ValidatingAdmissionPolicy added"}},
		{name: "a PersistentVolumeClaim", apiVersion: "v1", kind: "PersistentVolumeClaim", metadata: own, wantLeft: "never deletes this kind", wantHelm: "PersistentVolumeClaim added. WARNING: it holds data"},
		{name: "a Secret", apiVersion: "v1", kind: "Secret", metadata: own, wantLeft: "never deletes this kind", wantHelm: "Secret added. WARNING: it holds data"},
		{name: "a Namespace", apiVersion: "v1", kind: "Namespace", metadata: own, wantLeft: "never deletes this kind", wantHelm: "Namespace added\n"},
		{name: "a CustomResourceDefinition", apiVersion: "apiextensions.k8s.io/v1", kind: "CustomResourceDefinition", metadata: own, wantLeft: "never deletes this kind", wantHelm: "CustomResourceDefinition added\n"},
		{name: "a StatefulSet", apiVersion: "apps/v1", kind: "StatefulSet", metadata: own, wantLeft: "never deletes this kind", wantHelm: "StatefulSet added\n"},
		{name: "a database of an operator", apiVersion: "postgresql.cnpg.io/v1", kind: "Cluster", metadata: own, wantLeft: "never deletes this kind", wantHelm: "Cluster added. WARNING: it holds data"},
		{name: "a kind of another API group", apiVersion: "example.com/v1", kind: "Deployment", metadata: own, wantLeft: "never deletes this kind", wantHelm: "Deployment added\n"},
		{name: "an object that the chart keeps", apiVersion: "v1", kind: "ConfigMap", metadata: strings.Replace(own, `"annotations":{`, `"annotations":{"helm.sh/resource-policy":"keep",`, 1), wantLeft: "the chart keeps it"},
		{name: "an object of nobody", apiVersion: "v1", kind: "ConfigMap", metadata: `"labels":{}`, wantLeft: "not marked as an object of this helm release", wantHelm: "ConfigMap added\n"},
		{name: "an object of another release", apiVersion: "v1", kind: "ConfigMap", metadata: strings.Replace(own, `release-name":"nullify"`, `release-name":"other"`, 1), wantLeft: "not marked as an object of this helm release", wantHelm: "ConfigMap added\n"},
		{name: "an object of another namespace", apiVersion: "v1", kind: "ConfigMap", metadata: strings.Replace(own, `release-namespace":"nullify"`, `release-namespace":"other"`, 1), wantLeft: "not marked as an object of this helm release", wantHelm: "ConfigMap added\n"},
		{name: "an upgrade that finished", status: "deployed", apiVersion: "batch/v1", kind: "CronJob", metadata: own, wantHelm: "CronJob added\n"},
		{name: "a Secret after an upgrade that finished", status: "deployed", apiVersion: "v1", kind: "Secret", metadata: own, wantHelm: "Secret added. WARNING: it holds data"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			made, live := kind(tt.apiVersion, tt.kind, tt.metadata)
			answers := map[bool]string{true: "", false: live}
			calls := fakeToolsWithInput(t, []response{
				{match: "helm*status nullify*", out: `{"version":4,"info":{"status":"` + firstNonEmpty(tt.status, pendingUpgrade) + `"}}`},
				{match: "helm*get manifest nullify --revision 3", out: old},
				{match: "helm*get manifest nullify --revision 4", out: "apiVersion: apps/v1\nkind: Deployment\nmetadata:\n  name: api\n" + made},
				{match: "kubectl*get -f -*", out: answers[tt.absent]},
				{match: "kubectl*delete -f -*"},
			})
			var preview bytes.Buffer

			last, _, err := readHelmState(t.Context(), testKube())
			require.NoError(t, err)
			found, err := readNewObjects(t.Context(), testKube(), last, 3)
			require.NoError(t, err)
			found.print(&preview)
			require.NoError(t, found.delete(t.Context(), testKube(), "1m"))

			require.Equal(t, tt.wantRemove, found.removed())
			require.Equal(t, len(tt.wantRemove), strings.Count(strings.Join(loggedCalls(t, calls), "\n"), "delete -f -"))
			for _, name := range tt.wantRemove {
				require.Contains(t, preview.String(), "delete, because only the interrupted upgrade has it: "+name+"\n")
			}
			require.Contains(t, preview.String(), tt.wantLeft)
			require.Equal(t, tt.wantLeft != "", len(found.left) == 1)
			require.Contains(t, preview.String(), tt.wantHelm)
			require.Equal(t, tt.wantHelm != "", strings.Contains(preview.String(), "helm itself can delete"))
		})
	}
}

func TestRuntimeResetFreesAKilledUpgrade(t *testing.T) {
	failed := journal{Operation: operationUpgrade, Holder: "me@host/run-1", State: journalFailed, Killed: true, UpdatedAt: time.Now()}
	window := journal{Operation: operationMaintenance, Holder: "me@host/run-1", State: journalHeld, UpdatedAt: time.Now()}
	tests := []struct {
		name     string
		journal  journal
		apply    bool
		wantStop bool
		marks    int
	}{
		{name: "a killed upgrade", journal: failed, apply: true, marks: 1},
		{name: "the preview", journal: failed, wantStop: true},
		{name: "a maintenance window", journal: window, apply: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			testHome(t)
			calls := fakeToolsWithInput(t, []response{
				{match: "helm*status nullify*", out: `{"version":4,"info":{"status":"pending-upgrade","last_deployed":"2026-12-02T00:00:00Z"}}`},
				{match: "kubectl*get secret sh.helm.release.v1.nullify.v4*", out: helmSecret(t, "1.3.0")},
				{match: "kubectl*get configmap nullify-maintenance*", out: journalConfigMap(t, tt.journal)},
				{match: "kubectl*get lease*"},
				{match: "kubectl*get jobs*", out: `{"items":[]}`},
				{match: "kubectl*get namespace kube-system*", out: "3f2a9c1b-0000"},
				{match: "kubectl*replace -f -*"},
			})

			stop, err := freeForRuntimeReset(t.Context(), testKube(), "45m", tt.apply)

			require.NoError(t, err)
			require.Equal(t, tt.wantStop, stop)
			require.Equal(t, tt.marks, strings.Count(strings.Join(loggedCalls(t, calls), "\n"), "replace -f -"))
		})
	}
}

func TestRollbackRefusesPendingRevisionWithRunningHookJob(t *testing.T) {
	testHome(t)
	dir := rollbackBackup(t)
	failed := journal{Operation: operationUpgrade, Holder: "me@host/run-1", State: journalFailed, Killed: true, UpdatedAt: time.Now()}
	calls := fakeToolsWithInput(t, []response{
		{match: "helm*list*", out: `[{"name":"nullify","status":"pending-upgrade"}]`},
		{match: "helm*status nullify*", out: `{"version":4,"info":{"status":"pending-upgrade","last_deployed":"2026-12-02T00:00:00Z"}}`},
		{match: "helm*history*", out: `[{"revision":3,"status":"superseded","chart":"nullify-1.2.0"},{"revision":4,"status":"pending-upgrade","chart":"nullify-1.3.0"}]`},
		{match: "helm*get values*", out: `{"postgresql":{"mode":"external"}}`},
		{match: "kubectl*get configmap nullify-operator*", out: `{"data":{"facts.json":"{\"version\":\"1.3.0\",\"factsSchema\":3,\"databases\":[\"nullify\"]}"}}`},
		{match: "kubectl*get configmap nullify-maintenance*", out: journalConfigMap(t, failed)},
		{match: "kubectl*get lease*"},
		{match: "kubectl*get jobs*", out: `{"items":[{"metadata":{"name":"nullify-migrate-4","annotations":{"helm.sh/hook":"pre-upgrade"}},"status":{"active":1}}]}`},
	})

	err := rollback(t.Context(), testKube(), strings.NewReader(""), rollbackOptions{backupDir: dir, timeout: "45m", apply: true, yes: true, confirmRelease: testConfirmation})

	require.ErrorIs(t, err, ErrHelmPending)
	require.ErrorIs(t, err, errHookJobRuns)
	requireNoWrites(t, calls)
}

func TestRollbackStampFreesPendingUpgradeBeforeCheckStampAndPlanLoad(t *testing.T) {
	const stamp = "20261223T023000Z"
	failed := journal{
		Operation:    operationUpgrade,
		Holder:       "me@host/run-1",
		FromRevision: 3,
		BackupStamp:  stamp,
		State:        journalFailed,
		Killed:       true,
		UpdatedAt:    time.Now(),
	}

	t.Run("apply frees stale pending-upgrade before dry-run checkStamp and planLoad", func(t *testing.T) {
		testHome(t)
		c := newUpgradeCluster(t, "/chart", "",
			response{match: "helm*checkOnly=true*--dry-run=client*", out: restoreJobPlan(t, "restore-20261223t023000z-check")},
			response{match: "helm*--dry-run=client*", out: restoreJobPlan(t, "restore-20261223t023000z")},
			response{match: "kubectl*logs job/nullify-restore-20261223t023000z-check*", out: `[pod/x/restore] NULLIFY-BACKUP {"release":"nullify","namespace":"nullify","chartVersion":"1.2.0","databases":["nullify"],"createdAt":"2026-12-23T02:30:00Z"}` + "\n"},
			response{match: "kubectl*get job nullify-restore-20261223t023000z --output jsonpath={.metadata.uid}", out: "uid-1"},
			response{match: "kubectl*get jobs *", out: `{"items":[]}`},
			response{match: "kubectl*get namespace nullify*", out: testClusterUID},
		)
		c.set(t, "revision", "4")
		c.set(t, "pending", pendingUpgrade)
		c.set(t, "made", "2026-12-02T00:00:00Z")
		c.set(t, "journal", journalConfigMap(t, failed))

		err := rollback(t.Context(), testKube(), strings.NewReader(""), rollbackOptions{
			stamp:          stamp,
			chart:          chartSource{ref: "/chart"},
			timeout:        "45m",
			apply:          true,
			yes:            true,
			confirmRelease: testConfirmation,
		})
		require.NoError(t, err)
		require.Contains(t, c.events(t), "revision failed")
		require.Contains(t, c.events(t), "helm rollback")
	})

	t.Run("preview with pending-upgrade prints confirmation without mutating the cluster", func(t *testing.T) {
		testHome(t)
		calls := fakeToolsWithInput(t, []response{
			{match: "helm*list*", out: `[{"name":"nullify","status":"pending-upgrade"}]`},
			{match: "helm*status nullify*", out: `{"version":4,"info":{"status":"pending-upgrade","last_deployed":"2026-12-02T00:00:00Z"}}`},
			{match: "kubectl*get configmap nullify-maintenance*", out: journalConfigMap(t, failed)},
			{match: "kubectl*get lease*"},
			{match: "kubectl*get jobs*", out: `{"items":[]}`},
			{match: "kubectl*get namespace nullify*", out: testClusterUID},
		})
		k := testKube()
		var out strings.Builder
		k.stdout = &out

		err := rollback(t.Context(), k, strings.NewReader(""), rollbackOptions{
			stamp:   stamp,
			chart:   chartSource{ref: "/chart"},
			timeout: "45m",
		})
		require.NoError(t, err)
		require.Contains(t, out.String(), "dry run:")
		require.Contains(t, out.String(), "--confirm-release "+testConfirmation)
		requireNoWrites(t, calls)
	})
}
