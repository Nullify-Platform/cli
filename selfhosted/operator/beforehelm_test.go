package operator

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

// chartObjects returns the objects of testdata/before-helm-<name>.yaml by
// kind/name, and a helm dry run that has them, with the hooks apart as helm
// prints them. The files hold renders of two releases of the chart: old names
// its PriorityClasses nullify-..., and new nullify.nullify..., with a CA bundle
// that old does not have.
func chartObjects(t *testing.T, name string) (map[string]map[string]any, string) {
	t.Helper()
	data, err := os.ReadFile(filepath.Join("testdata", "before-helm-"+name+".yaml"))
	require.NoError(t, err)
	objects, err := renderedObjects(string(data))
	require.NoError(t, err)

	var plan helmPlan
	for _, document := range strings.Split(string(data), "\n---\n") {
		target := &plan.Manifest
		if strings.Contains(document, "helm.sh/hook:") {
			plan.Hooks = append(plan.Hooks, struct {
				Manifest string `json:"manifest"`
			}{})
			target = &plan.Hooks[len(plan.Hooks)-1].Manifest
		}
		*target += "---\n" + document + "\n"
	}
	encoded, err := json.Marshal(plan)
	require.NoError(t, err)
	return objects, string(encoded)
}

// TestJobsBeforeHelmNeedNoObjectOfTheNewChart renders each Job that the CLI
// starts from the target chart before helm, and compares what its Pod needs with
// the objects of the installed chart.
func TestJobsBeforeHelmNeedNoObjectOfTheNewChart(t *testing.T) {
	migration := func(command string) func(*testing.T) (*chartJob, error) {
		return func(t *testing.T) (*chartJob, error) {
			return renderMigrationJob(t.Context(), testKube(), releaseOptions{chart: chartSource{ref: "/chart"}}, command)
		}
	}
	for _, tt := range []struct {
		name     string
		mode     string
		render   func(*testing.T) (*chartJob, error)
		wantName string
	}{
		{name: "status, with the migrations in the release", mode: "job", render: migration(migrateStatus), wantName: "^nullify-migrate-status-[0-9a-f]{6}$"},
		{name: "status, with the migrations in a hook", mode: "hook", render: migration(migrateStatus), wantName: "^nullify-migrate-status-[0-9a-f]{6}$"},
		{name: "up, with the migrations in the release", mode: "job", render: migration(migrateUp), wantName: "^nullify-migrate-up-[0-9a-f]{16}$"},
		{name: "up, with the migrations in a hook", mode: "hook", render: migration(migrateUp), wantName: "^nullify-migrate$"},
		{name: "reset-runtime", mode: "hook", render: migration(migrateResetRuntime), wantName: "^nullify-migrate-reset-runtime-[0-9a-f]{6}$"},
		{name: "restore", mode: "job", wantName: "^nullify-restore-20261223t023000z$", render: func(t *testing.T) (*chartJob, error) {
			return planStamp(t.Context(), testKube(), chartSource{ref: "/chart"}, "20261223T023000Z", false)
		}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			installed, _ := chartObjects(t, tt.mode+"-old")
			target, plan := chartObjects(t, tt.mode+"-new")
			fakeToolsWithInput(t, []response{{match: "helm*--dry-run=client*", out: plan}})

			j, err := tt.render(t)

			require.NoError(t, err)
			require.Regexp(t, tt.wantName, j.name)
			var job map[string]any
			require.NoError(t, json.Unmarshal(j.manifest, &job))
			pod := jobPodSpec(job)
			refs := podReferences(pod)
			require.NotEmpty(t, refs)
			made := map[string]bool{}
			for _, object := range j.objects {
				made[strings.ToLower(stringAt(object, "kind"))+"/"+stringAt(object, "metadata", "name")] = true
				require.Equal(t, j.run, stringAt(object, "metadata", "labels", beforeHelmLabel))
			}
			require.Empty(t, slices.DeleteFunc(refs, func(ref string) bool {
				return installed[ref] != nil || made[ref] || strings.HasPrefix(ref, "secret/") && target[ref] == nil
			}), "objects that only the new chart makes")
			require.NotContains(t, pod, "priorityClassName")
		})
	}
}

// TestJobBeforeHelmKeepsAPriorityClassOfTheCluster covers a restore with the
// installed chart, whose Pod keeps its priority.
func TestJobBeforeHelmKeepsAPriorityClassOfTheCluster(t *testing.T) {
	_, plan := chartObjects(t, "job-new")
	fakeToolsWithInput(t, []response{{match: "helm*--dry-run=client*", out: plan}, {match: "kubectl*get priorityclass nullify.nullify.platform *", out: "priorityclass.scheduling.k8s.io/nullify.nullify.platform\n"}})

	j, err := planStamp(t.Context(), testKube(), chartSource{ref: "/chart"}, "20261223T023000Z", false)

	require.NoError(t, err)
	require.Contains(t, string(j.manifest), `"priorityClassName":"nullify.nullify.platform"`)
}

// TestMigrationJobMakesTheServiceAccountThatHelmDidNotMakeYet covers an upgrade
// that turns on the sign-in to the database with a cloud identity.
func TestMigrationJobMakesTheServiceAccountThatHelmDidNotMakeYet(t *testing.T) {
	_, plan := chartObjects(t, "hook-new")
	for _, tt := range []struct {
		name, installed string
		want            []string
	}{
		{name: "the installed release has no such account", want: []string{"ConfigMap", "ConfigMap", "Job", "ServiceAccount"}},
		{name: "the installed release has the account", installed: "serviceaccount/nullify-migrate\n", want: []string{"ConfigMap", "ConfigMap", "Job"}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			calls := fakeToolsWithInput(t, []response{
				{match: "helm*--dry-run=client*", out: plan},
				{match: "kubectl*get jobs *", out: `{"items":[]}`},
				{match: "kubectl*get serviceaccount nullify-migrate *", out: tt.installed},
				{match: "kubectl*get job *", out: `{"status":{"conditions":[{"type":"Complete","status":"True"}]}}`},
			})

			require.NoError(t, migratePlan(t.Context(), testKube(), releaseOptions{chart: chartSource{ref: "/chart"}}, new(bytes.Buffer)))

			logged := loggedCalls(t, calls)
			var got []string
			for i, call := range logged {
				if call == kubectlProd+"create -f -" {
					var object map[string]any
					require.NoError(t, json.Unmarshal(callInput(t, calls, i+1), &object))
					got = append(got, stringAt(object, "kind"))
				}
			}
			slices.Sort(got)
			require.Equal(t, tt.want, got)
			require.Regexp(t, `delete serviceaccount,configmap --selector nullify.io/before-helm=\w+ --ignore-not-found --wait=false$`, logged[len(logged)-1])
		})
	}
}

func TestUpgradeAgainAfterARefusedPod(t *testing.T) {
	require.Contains(t, upgradeAgain(fmt.Errorf("preflight: %w", ErrPodRefused)), "first remove the cause above")
	require.NotContains(t, upgradeAgain(ErrCommand), "first remove the cause above")
}

// TestDoctorNamesTheUpgradeThatStoppedEarly reads the journal of an upgrade that
// changed nothing: all other checks pass then.
func TestDoctorNamesTheUpgradeThatStoppedEarly(t *testing.T) {
	const cause = "no PriorityClass with name nullify.nullify.platform was found"
	stopped := journal{Operation: operationUpgrade, Holder: "me@host/run-1", State: journalAborted, FromRevision: 3, To: "1.3.0", Error: cause, UpdatedAt: time.Now(),
		Steps: []journalStep{{Name: stepPreflight, State: stepFailed}}}
	done := stopped
	done.State, done.Error = journalDone, ""
	older := stopped
	older.FromRevision = 2
	interrupted := stopped
	interrupted.Error = "step preflight: " + ErrInterrupted.Error()
	for _, tt := range []struct {
		name    string
		journal journal
		check   func(context.Context, *kube, *report)
		want    []string
	}{
		{name: "doctor", journal: stopped, check: checkLastUpgrade, want: []string{"maintenance " + statusPass, "last upgrade " + statusWarn + " " + cause}},
		{name: "helm changed the release since then", journal: older, check: checkLastUpgrade, want: []string{"maintenance " + statusPass}},
		{name: "an interrupted upgrade", journal: interrupted, check: checkLastUpgrade, want: []string{"maintenance " + statusPass}},
		{name: "health", journal: stopped, check: checkMaintenance, want: []string{"maintenance " + statusPass}},
		{name: "a later upgrade finished", journal: done, check: checkLastUpgrade, want: []string{"maintenance " + statusPass}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			fakeTools(t, []response{{match: "kubectl*get configmap nullify-maintenance*", out: journalConfigMap(t, tt.journal)},
				{match: "kubectl*get deployment*", out: `{"items":[]}`}, {match: "kubectl*get cronjob*", out: `{"items":[]}`},
				{match: "helm*status nullify*", out: `{"version":3,"info":{"status":"deployed"}}`}})
			r := &report{out: io.Discard}

			tt.check(t.Context(), testKube(), r)

			var got []string
			for _, result := range r.results {
				line := result.check + " " + result.status
				if _, _, found := strings.Cut(result.detail, cause); found {
					line += " " + cause
				}
				got = append(got, line)
			}
			require.Equal(t, tt.want, got)
		})
	}
}

// TestDoctorPassesAMigrationThatRanAgain has the Job of the release that failed
// and the Job of migrate up that then completed.
func TestDoctorPassesAMigrationThatRanAgain(t *testing.T) {
	const failed, complete = `{"metadata":{"name":"nullify-migrate-1"},"status":{"failed":4}}`, `{"metadata":{"name":"nullify-migrate-up-1"},"status":{"succeeded":1}}`
	for _, tt := range []struct{ name, jobs, want string }{
		{name: "migrate up completed", jobs: failed + "," + complete, want: statusPass},
		{name: "no Job completed", jobs: failed, want: statusFail},
	} {
		t.Run(tt.name, func(t *testing.T) {
			fakeTools(t, []response{{match: "kubectl*get jobs *", out: `{"items":[` + tt.jobs + `]}`}})
			r := &report{out: io.Discard}

			checkMigrations(t.Context(), testKube(), "1", r)

			require.Len(t, r.results, 1)
			require.Equal(t, tt.want, r.results[0].status)
		})
	}
}

// restoreJobPlan is a dry run of helm with the restore Job of component.
func restoreJobPlan(t *testing.T, component string) string {
	t.Helper()
	plan, err := json.Marshal(helmPlan{Manifest: "kind: Job\nmetadata:\n  name: nullify-" + component + "\nspec:\n  template:\n    spec:\n      containers: [{name: restore}]\n"})
	require.NoError(t, err)
	return string(plan)
}

func TestCheckStampReadsTheBackupInTheCluster(t *testing.T) {
	const stamp = "20261223T023000Z"
	const complete = `{"status":{"conditions":[{"type":"Complete","status":"True"}]}}`
	for _, tt := range []struct {
		name    string
		job     string
		log     string
		want    backupManifest
		wantErr error
	}{
		{name: "a complete backup", job: complete, log: "[pod/x/download] ok\n[pod/x/restore] NULLIFY-BACKUP {\"release\":\"nullify\",\"databases\":[\"nullify\"],\"keySecrets\":true}\n",
			want: backupManifest{Release: "nullify", Databases: []string{"nullify"}, KeySecrets: true}},
		{name: "a damaged backup", job: `{"status":{"conditions":[{"type":"Failed","status":"True"}]}}`, log: "[pod/x/restore] cannot read the dump\n", wantErr: ErrCommand},
		{name: "a log without the result", job: complete, wantErr: ErrCommand},
	} {
		t.Run(tt.name, func(t *testing.T) {
			calls := fakeTools(t, []response{
				{match: "helm*--dry-run=client*", out: restoreJobPlan(t, "restore-20261223t023000z-check")},
				{match: "kubectl*get job *", out: tt.job},
				{match: "kubectl*logs job/*", out: tt.log},
			})

			got, err := checkStamp(t.Context(), testKube(), chartSource{ref: "/chart"}, stamp, "5m")

			require.ErrorIs(t, err, tt.wantErr)
			require.Equal(t, tt.want, got)
			require.Contains(t, strings.Join(loggedCalls(t, calls), "\n"), "--set advanced.backup.restore.stamp="+stamp+" --set advanced.backup.restore.checkOnly=true")
		})
	}
}
