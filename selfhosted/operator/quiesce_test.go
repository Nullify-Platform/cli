package operator

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

const (
	kctl        = "kubectl --namespace nullify "
	jobsKctl    = "kubectl --namespace scan-jobs "
	cronJobs    = `{"items":[{"metadata":{"name":"nullify-backup"},"spec":{"suspend":true}},{"metadata":{"name":"nullify-vulndb-osv"},"spec":{}},{"metadata":{"name":"nullify-pull-credentials","labels":{"app.kubernetes.io/component":"pull-credentials"}},"spec":{}}]}`
	stoppedCron = `{"items":[{"metadata":{"name":"nullify-backup","annotations":{"nullify.io/suspend-before-restore":"true"}},"spec":{"suspend":true}},{"metadata":{"name":"nullify-vulndb-osv","annotations":{"nullify.io/suspend-before-restore":"false"}},"spec":{"suspend":true}}]}`
	apiDeploy   = `{"items":[{"metadata":{"name":"nullify-api"},"spec":{"replicas":2,"template":{"metadata":{"labels":{"nullify.io/workload":"true"}}}}},{"metadata":{"name":"nullify-grafana"},"spec":{"replicas":1}}]}`
	stoppedAPI  = `{"items":[{"metadata":{"name":"nullify-api","annotations":{"nullify.io/replicas-before-restore":"2"}},"spec":{"replicas":0,"template":{"metadata":{"labels":{"nullify.io/workload":"true"}}}}}]}`
	someJobs    = `{"items":[{"metadata":{"name":"nullify-vulndb-osv-1","ownerReferences":[{"kind":"CronJob","name":"nullify-vulndb-osv"}]},"status":{"active":1}},{"metadata":{"name":"other-1","ownerReferences":[{"kind":"CronJob","name":"nullify-2-backup"}]},"status":{"active":1}},{"metadata":{"name":"nullify-migrate","labels":{"app.kubernetes.io/instance":"nullify","app.kubernetes.io/name":"nullify"}},"status":{"succeeded":1,"conditions":[{"type":"Complete","status":"True"}]}},{"metadata":{"name":"redis-seed","labels":{"app.kubernetes.io/instance":"nullify","app.kubernetes.io/name":"redis"}},"status":{"active":1}}]}`
	taskJobs    = `{"items":[{"metadata":{"name":"sast-1","labels":{"nullify.io/job-class":"task","nullify.io/job-owner":"nullify"}},"status":{"active":0}},{"metadata":{"name":"other-sast-1","labels":{"nullify.io/job-class":"task","nullify.io/job-owner":"nullify-2"}},"status":{"active":1}}]}`
	noItems     = `{"items":[]}`
	shards      = `{"items":[{"metadata":{"name":"nullify-gitmirror-shard"},"spec":{"replicas":3,"template":{"metadata":{"labels":{"app.kubernetes.io/component":"gitmirror-shard"}}}}},{"metadata":{"name":"nullify-postgresql"},"spec":{"replicas":1,"template":{"metadata":{"labels":{"app.kubernetes.io/component":"postgresql"}}}}}]}`
	stoppedSets = `{"items":[{"metadata":{"name":"nullify-gitmirror-shard","annotations":{"nullify.io/replicas-before-restore":"3"}},"spec":{"replicas":0,"template":{"metadata":{"labels":{"app.kubernetes.io/component":"gitmirror-shard"}}}}},{"metadata":{"name":"nullify-postgresql"},"spec":{"replicas":1,"template":{"metadata":{"labels":{"app.kubernetes.io/component":"postgresql"}}}}}]}`
	runningPods = `{"items":[{"metadata":{"name":"nullify-api-0"}}]}`

	owned           = selector + ",app.kubernetes.io/name=nullify"
	listCronJobs    = kctl + "get cronjobs " + owned + " -o json"
	listBackfill    = kctl + "get cronjobs " + selector + ",app.kubernetes.io/component=backfill -o json"
	listDeployments = kctl + "get deployments " + owned + " -o json"
	listSets        = kctl + "get statefulset " + owned + " -o json"
	podFilter       = " --field-selector status.phase!=Succeeded,status.phase!=Failed -o json"
	listDeployPods  = kctl + "get pods " + owned + ",nullify.io/workload=true,app.kubernetes.io/component!=toolbox,!cnpg.io/cluster,!batch.kubernetes.io/job-name" + podFilter
	listShardPods   = kctl + "get pods " + owned + ",app.kubernetes.io/component in (gitmirror-shard)" + podFilter
	listCronJobPods = kctl + "get pods --selector batch.kubernetes.io/job-name in (nullify-vulndb-osv-1)" + podFilter
	listPods        = kctl + "get pods " + owned + ",nullify.io/workload=true,app.kubernetes.io/component!=toolbox,!cnpg.io/cluster" + podFilter
)

var errLoad = errors.New("load failed")

var stopCalls = []string{
	listCronJobs,
	kctl + `patch cronjob/nullify-backup --type=merge --patch {"metadata":{"annotations":{"nullify.io/suspend-before-restore":"true"}},"spec":{"suspend":true}}`,
	kctl + `patch cronjob/nullify-vulndb-osv --type=merge --patch {"metadata":{"annotations":{"nullify.io/suspend-before-restore":"false"}},"spec":{"suspend":true}}`,
	listDeployments,
	kctl + `patch deployment/nullify-api --type=merge --patch {"metadata":{"annotations":{"nullify.io/replicas-before-restore":"2"}},"spec":{"replicas":0}}`,
	listSets,
	kctl + `patch statefulset/nullify-gitmirror-shard --type=merge --patch {"metadata":{"annotations":{"nullify.io/replicas-before-restore":"3"}},"spec":{"replicas":0}}`,
	listDeployPods,
}

var jobCalls = []string{
	listShardPods,
	kctl + "get jobs -o json",
	kctl + "delete job nullify-vulndb-osv-1 --ignore-not-found --wait=false",
	jobsKctl + "get jobs -o json",
	jobsKctl + "delete job sast-1 --ignore-not-found --wait=false",
	listPods,
	listCronJobPods,
	jobsKctl + "get pods --selector nullify.io/job-owner=nullify" + podFilter,
	kctl + "get jobs -o json",
	jobsKctl + "get jobs -o json",
}

func calls(groups ...[]string) []string {
	var all []string
	for _, group := range groups {
		all = append(all, group...)
	}
	return all
}

func TestReplaceData(t *testing.T) {
	stopped := []response{
		{match: jobsKctl + "get jobs*", out: taskJobs, next: noItems},
		{match: kctl + "get jobs*", out: someJobs, next: noItems},
	}
	restarted := []response{{match: "kubectl*get pods*", out: noItems}, {match: jobsKctl + "get jobs*", out: taskJobs}, {match: kctl + "get jobs*", out: someJobs, next: noItems}}
	original := append([]response{{match: kctl + "get cronjobs*", out: cronJobs}, {match: kctl + "get deployments*", out: apiDeploy}, {match: kctl + "get statefulset*", out: shards}}, stopped...)
	retried := append([]response{{match: kctl + "get cronjobs*", out: stoppedCron}, {match: kctl + "get deployments*", out: stoppedAPI}, {match: kctl + "get statefulset*", out: stoppedSets}}, stopped...)
	tests := []struct {
		name      string
		responses []response
		timeout   string
		load      error
		wantCalls []string
		wantErr   error
	}{
		{name: "a writer that does not stop fails before the data changes", timeout: "0s",
			responses: append([]response{{match: kctl + "get pods*", out: runningPods}}, original...),
			wantCalls: stopCalls, wantErr: ErrWritersRunning},
		{name: "a failed load leaves the writers stopped", timeout: "0s", load: errLoad,
			responses: append([]response{{match: "kubectl*get pods*", out: noItems}}, original...),
			wantCalls: calls(stopCalls, jobCalls), wantErr: errLoad},
		{name: "a Job that starts during the stop fails before the data changes", timeout: "0s",
			responses: append(restarted, original...), wantCalls: calls(stopCalls, jobCalls), wantErr: ErrWritersRunning},
		{name: "a second run keeps the first state, migrates again and puts the state back", timeout: "10m",
			responses: append([]response{{match: "kubectl*get pods*", out: noItems}}, retried...),
			wantCalls: calls([]string{
				listCronJobs,
				kctl + `patch cronjob/nullify-backup --type=merge --patch {"metadata":{"annotations":{}},"spec":{"suspend":true}}`,
				kctl + `patch cronjob/nullify-vulndb-osv --type=merge --patch {"metadata":{"annotations":{}},"spec":{"suspend":true}}`,
				listDeployments,
				kctl + `patch deployment/nullify-api --type=merge --patch {"metadata":{"annotations":{}},"spec":{"replicas":0}}`,
				listSets,
				kctl + `patch statefulset/nullify-gitmirror-shard --type=merge --patch {"metadata":{"annotations":{}},"spec":{"replicas":0}}`,
				listDeployPods,
			}, jobCalls, []string{
				kctl + "delete jobs " + selector + ",nullify.io/migration-key --cascade=foreground --timeout=10m",
				listBackfill,
				"helm version --short",
				kctl + "get jobs " + selector + ",app.kubernetes.io/component in (migrate,temporal-schema,temporal-namespace) -o json",
				"helm --namespace nullify upgrade nullify /chart --reset-then-reuse-values --timeout 10m",
				"helm --namespace nullify get manifest nullify",
				listDeployments,
				kctl + `patch deployment/nullify-api --type=merge --patch {"metadata":{"annotations":{"nullify.io/replicas-before-restore":null}},"spec":{"replicas":2}}`,
				kctl + "rollout status deployment/nullify-api --timeout=10m",
				listSets,
				kctl + `patch statefulset/nullify-gitmirror-shard --type=merge --patch {"metadata":{"annotations":{"nullify.io/replicas-before-restore":null}},"spec":{"replicas":3}}`,
				kctl + "rollout status statefulset/nullify-gitmirror-shard --timeout=10m",
				listCronJobs,
				kctl + `patch cronjob/nullify-backup --type=merge --patch {"metadata":{"annotations":{"nullify.io/suspend-before-restore":null}},"spec":{"suspend":true}}`,
				kctl + `patch cronjob/nullify-vulndb-osv --type=merge --patch {"metadata":{"annotations":{"nullify.io/resumed-at":"<RFC3339>","nullify.io/suspend-before-restore":null}},"spec":{"suspend":false}}`,
			})},
	}
	resumedAtStamp := regexp.MustCompile(`"nullify\.io/resumed-at":"[^"]+"`)
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			log := fakeTools(t, append([]response{{match: listBackfill, out: noItems}}, tt.responses...))
			k := &kube{namespace: "nullify", release: "nullify", stdout: &bytes.Buffer{}, stderr: &bytes.Buffer{}}
			values := &chartValues{facts: chartFacts{Databases: []string{"nullify"}}}
			values.Advanced.Jobs.Namespace = "scan-jobs"

			err := replaceData(t.Context(), k, values, restoreOptions{chart: chartSource{ref: "/chart"}, timeout: tt.timeout}, func(context.Context) error { return tt.load },
				func(_ string, run func() error) error { return run() })
			require.ErrorIs(t, err, tt.wantErr)
			got := loggedCalls(t, log)
			for i, call := range got {
				got[i] = resumedAtStamp.ReplaceAllString(call, `"nullify.io/resumed-at":"<RFC3339>"`)
			}
			require.Equal(t, tt.wantCalls, got)
		})
	}
}

var toolboxPod = regexp.MustCompile("nullify-toolbox-[0-9a-f]{6}")

func TestCheckTemporalStopped(t *testing.T) {
	const apiTemplate = `{"spec":{"template":{"metadata":{"labels":{"app.kubernetes.io/instance":"nullify"}},"spec":{"initContainers":[{"name":"wait-for-schema","image":"schema-runner"}]}}}}`
	toolboxCalls := []string{
		kctl + "get deployment nullify-api -o json",
		kctl + "apply -f -",
		kctl + "wait --for=condition=Ready pod/nullify-toolbox --timeout=15s",
		kctl + "exec -i nullify-toolbox -c toolbox -- psql -XAtq -v ON_ERROR_STOP=1 -v database=temporal --dbname=temporal",
		kctl + "delete pod nullify-toolbox --ignore-not-found --wait=false",
	}
	tests := []struct {
		name      string
		mode      string
		databases []string
		sessions  string
		wantCalls []string
		wantText  string
		wantErr   error
	}{
		{name: "an open session refuses and names its client", mode: "external", databases: []string{"nullify", "temporal"},
			sessions: "temporal-history (pid 812, user temporal)\npostgres_exporter (pid 90, user exporter)\n", wantCalls: toolboxCalls,
			wantText: "database temporal has open sessions: temporal-history (pid 812, user temporal), postgres_exporter (pid 90, user exporter). The restore does not stop the Temporal server at temporal-frontend.temporal.svc:7233", wantErr: ErrWritersRunning},
		{name: "a Temporal that is stopped passes", mode: "external", databases: []string{"nullify", "temporal"}, wantCalls: toolboxCalls},
		{name: "a Temporal with its own databases is not checked", mode: "external", databases: []string{"nullify"}},
		{name: "the bundled Temporal keeps its data in PostgreSQL too", mode: "bundled", databases: []string{"nullify", "temporal"}, wantCalls: toolboxCalls},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			log := fakeTools(t, []response{{match: kctl + "get deployment *", out: apiTemplate}, {match: kctl + "exec *", out: tt.sessions}})
			k := &kube{namespace: "nullify", release: "nullify", stdout: &bytes.Buffer{}, stderr: &bytes.Buffer{}}
			values := &chartValues{facts: chartFacts{TemporalAddress: "temporal-frontend.temporal.svc:7233", Databases: tt.databases}}
			values.Advanced.Temporal.Mode = tt.mode
			values.Advanced.PostgreSQL.Databases.Temporal = "temporal"

			err := checkTemporalStopped(t.Context(), k, values)
			require.ErrorIs(t, err, tt.wantErr)
			require.Contains(t, fmt.Sprint(err), tt.wantText)

			calls := slices.Clone(loggedCalls(t, log))
			for i := range calls {
				calls[i] = toolboxPod.ReplaceAllString(calls[i], "nullify-toolbox")
			}
			require.Equal(t, tt.wantCalls, calls)
		})
	}
}

func TestBundledTemporal(t *testing.T) {
	tests := []struct {
		mode string
		want []string
	}{
		{mode: "bundled", want: []string{"acme-temporal-frontend", "acme-temporal-history", "acme-temporal-matching", "acme-temporal-worker"}},
		{mode: "external"},
	}
	for _, tt := range tests {
		t.Run(tt.mode, func(t *testing.T) {
			values := &chartValues{}
			values.Advanced.Temporal.Mode = tt.mode

			require.Equal(t, tt.want, bundledTemporal(values, "acme"))
		})
	}
}

func TestReadBackup(t *testing.T) {
	complete := []string{"values.yaml", secretsFile, "databases/nullify.dump"}
	tests := []struct {
		name        string
		manifest    string
		files       []string
		secretsOnly bool
		wantErr     error
	}{
		{name: "a complete backup", manifest: `{"databases":["nullify"]}`, files: complete},
		{name: "secrets-only accepts metadata without dumps", manifest: `{"databases":[]}`, files: []string{"values.yaml", secretsFile}, secretsOnly: true},
		{name: "no databases", manifest: `{"databases":[]}`, files: complete, wantErr: ErrInvalidBackup},
		{name: "duplicate database", manifest: `{"databases":["nullify","nullify"]}`, files: complete, wantErr: ErrInvalidBackup},
		{name: "database path", manifest: `{"databases":["../databases/nullify"]}`, files: complete, wantErr: ErrInvalidBackup},
		{name: "a database with no dump", manifest: `{"databases":["nullify","billing"]}`, files: complete, wantErr: ErrInvalidBackup},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			dir := t.TempDir()
			require.NoError(t, os.Mkdir(filepath.Join(dir, "databases"), 0o700))
			require.NoError(t, os.WriteFile(filepath.Join(dir, "release.json"), []byte(tt.manifest), 0o600))
			for _, file := range tt.files {
				require.NoError(t, os.WriteFile(filepath.Join(dir, file), []byte("data"), 0o600))
			}
			_, err := readBackup(dir, tt.secretsOnly)
			require.ErrorIs(t, err, tt.wantErr)
		})
	}
}

func TestPlanRestore(t *testing.T) {
	getSecret := []string{kctl + "get secret nullify-generated --ignore-not-found --output=json"}
	tests := []struct {
		name      string
		options   restoreOptions
		databases []string
		responses []response
		wantCalls []string
		wantErr   error
		tokenAuth bool
	}{
		{name: "a database that the release does not have", databases: []string{"nullify", "billing"}, wantErr: ErrInvalidBackup},
		{name: "cloud token auth needs a provider restore", databases: []string{"nullify"}, tokenAuth: true, wantErr: ErrInvalidOption},
		{name: "stamped restore with cloud token auth needs a provider restore", options: restoreOptions{stamp: "20261130T023000Z"}, tokenAuth: true, wantErr: ErrInvalidOption},
		{name: "a Secret with other data", databases: []string{"nullify"}, responses: []response{{match: "kubectl*get secret*", out: `{"data":{"k":"b3RoZXI="}}`}}, wantCalls: getSecret, wantErr: ErrSecretConflict},
		{name: "a backup from before the worker keys", databases: []string{"nullify"},
			responses: []response{{match: "kubectl*get secret*", out: `{"data":{"k":"dg==","sandbox-guest-key":"Zw==","task-token-key":"dA=="}}`}}, wantCalls: getSecret},
		{name: "a chart that renders no restore Job", options: restoreOptions{stamp: "20261130T023000Z", chart: chartSource{ref: "/chart"}}, responses: []response{{match: "helm*", out: `{"manifest":""}`}},
			wantCalls: []string{"helm --namespace nullify upgrade nullify /chart --reset-then-reuse-values --set advanced.backup.restore.stamp=20261130T023000Z --dry-run=client --output json"}, wantErr: ErrInvalidOption},
		{name: "a backup of this release", databases: []string{"nullify"}, wantCalls: getSecret},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			log := fakeTools(t, tt.responses)
			k := &kube{namespace: "nullify", release: "nullify", stdout: &bytes.Buffer{}, stderr: &bytes.Buffer{}}
			values := &chartValues{facts: chartFacts{Databases: []string{"nullify"}}}
			values.facts.ReadonlyPostgres.TokenAuth = tt.tokenAuth
			saved := savedSecret{Data: map[string]string{"k": "dg=="}}
			saved.Metadata.Name = "nullify-generated"

			_, _, err := planRestore(t.Context(), k, values, tt.options, tt.databases, []savedSecret{saved})
			require.ErrorIs(t, err, tt.wantErr)
			require.Equal(t, tt.wantCalls, loggedCalls(t, log))
		})
	}
}

func TestWaitJob(t *testing.T) {
	tests := []struct {
		name    string
		job     string
		wantErr error
	}{
		{name: "complete", job: `{"status":{"conditions":[{"type":"Complete","status":"True"}]}}`},
		{name: "failed", job: `{"status":{"conditions":[{"type":"Failed","status":"True"}]}}`, wantErr: ErrCommand},
		{name: "a Pod that cannot start", job: `{"status":{"active":1}}`, wantErr: ErrTimeout},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			fakeTools(t, []response{{match: kctl + "get job *", out: tt.job}})
			k := &kube{namespace: "nullify", release: "nullify", stdout: &bytes.Buffer{}, stderr: &bytes.Buffer{}}
			require.ErrorIs(t, waitJob(t.Context(), k, "nullify-migrate", 0), tt.wantErr)
		})
	}
}

func TestJobBlocks(t *testing.T) {
	for _, tt := range []struct{ name, pods, events, want string }{
		{name: "a running Pod", pods: `{"items":[{"metadata":{"name":"migrate-1"},"status":{"containerStatuses":[{"name":"record","state":{"running":{}}}]}}]}`},
		{name: "an image that cannot be pulled", pods: `{"items":[{"metadata":{"name":"migrate-1"},"status":{"initContainerStatuses":[{"name":"schema","state":{"waiting":{"reason":"ImagePullBackOff","message":"401 Unauthorized"}}}]}}]}`,
			want: "migrate-1: init container schema (image ) ImagePullBackOff: 401 Unauthorized ("},
		{name: "no node", pods: `{"items":[{"metadata":{"name":"migrate-1"},"status":{"conditions":[{"type":"PodScheduled","status":"False","reason":"Unschedulable","message":"0/1 nodes are available"}]}}]}`,
			want: "migrate-1: Pod Unschedulable: 0/1 nodes are available ("},
		{name: "a quota", pods: `{"items":[]}`, events: `{"items":[{"message":"pods is forbidden: exceeded quota"}]}`,
			want: "of Job migrate: the cluster refuses it: pods is forbidden: exceeded quota"},
		{name: "a key that a Secret does not have yet", pods: `{"items":[{"metadata":{"name":"migrate-1"},"status":{"phase":"Pending"}}]}`,
			events: `{"items":[{"reason":"FailedMount","message":"references non-existent secret key: api.access-key-id"}]}`,
			want:   "migrate-1: references non-existent secret key: api.access-key-id ("},
		{name: "a mount that worked later", pods: `{"items":[{"metadata":{"name":"migrate-1"},"status":{"phase":"Pending"}}]}`,
			events: `{"items":[{"reason":"FailedMount","message":"secret not found"},{"reason":"Pulling","message":"Pulling image"}]}`},
	} {
		t.Run(tt.name, func(t *testing.T) {
			fakeTools(t, []response{{match: "kubectl * get pods *", out: tt.pods}, {match: "kubectl * get events *", out: tt.events}})

			got := blockText(jobBlocks(t.Context(), testKube(), "migrate", "uid-1"))

			require.Truef(t, strings.HasPrefix(got, tt.want) && (got == "") == (tt.want == ""), "got %q", got)
		})
	}
}

// TestWaitPodsGoneNamesThePodsOnLostNodes gives the force delete only of the
// Pods in Terminating whose node is not Ready or is gone.
func TestWaitPodsGoneNamesThePodsOnLostNodes(t *testing.T) {
	const (
		nodes      = `{"items":[{"metadata":{"name":"ready-1"},"status":{"conditions":[{"type":"Ready","status":"True"}]}},{"metadata":{"name":"lost-1"},"status":{"conditions":[{"type":"Ready","status":"Unknown"}]}}]}`
		forceHint  = "delete pod "
		deleting   = `"deletionTimestamp":"2026-12-21T01:00:00Z"`
		terminated = `{"items":[{"metadata":{"name":"api-on-lost",` + deleting + `},"spec":{"nodeName":"lost-1"}},{"metadata":{"name":"api-on-gone",` + deleting + `},"spec":{"nodeName":"gone-1"}},{"metadata":{"name":"api-on-ready",` + deleting + `},"spec":{"nodeName":"ready-1"}},{"metadata":{"name":"api-running"},"spec":{"nodeName":"lost-1"}}]}`
	)
	tests := []struct {
		name        string
		pods        string
		want        string
		wantMissing string
	}{
		{name: "a running Pod", pods: runningPods, want: "Pods of namespace nullify still run: nullify-api-0", wantMissing: forceHint},
		{name: "Pods in Terminating", pods: terminated,
			want:        "delete them by force: kubectl --context prod --namespace nullify delete pod api-on-lost api-on-gone --grace-period=0 --force",
			wantMissing: "api-on-ready --grace-period"},
		{name: "a Pod in Terminating in its grace period", pods: `{"items":[{"metadata":{"name":"api-on-ready",` + deleting + `},"spec":{"nodeName":"ready-1"}}]}`,
			want: "Pods of namespace nullify still run: api-on-ready", wantMissing: forceHint},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			fakeTools(t, []response{{match: "kubectl*get pods*", out: tt.pods}, {match: "kubectl*get nodes*", out: nodes}})

			err := waitPodsGone(t.Context(), testKube(), owned, 0)

			require.ErrorIs(t, err, ErrTimeout)
			require.ErrorContains(t, err, tt.want)
			require.NotContains(t, err.Error(), tt.wantMissing)
		})
	}
}

func TestRefuseRunningWork(t *testing.T) {
	const task = `{"metadata":{"name":"%s","labels":{"nullify.io/job-owner":"nullify"},"annotations":{"nullify.io/runs":"%s"}},"status":%s}`
	const running, complete = `{"active":1}`, `{"conditions":[{"type":"Complete","status":"True"}]}`
	jobs := func(items ...string) string { return `{"items":[` + strings.Join(items, ",") + `]}` }
	for _, tt := range []struct {
		name     string
		response response
		wantErr  error
		wantText string
		wantNote string
	}{
		{name: "running scans", response: response{out: jobs(fmt.Sprintf(task, "a", "dast-pentest", running), fmt.Sprintf(task, "b", "sast-review", running), fmt.Sprintf(task, "c", "sast-review", running))},
			wantErr: ErrWorkRuns, wantText: "3 of scans and tasks in namespace nullify-jobs (2 sast-review, 1 dast-pentest)"},
		{name: "scans that ended", response: response{out: jobs(fmt.Sprintf(task, "a", "sast-review", complete))}, wantText: "<nil>"},
		{name: "a Job of another release", response: response{out: jobs(`{"metadata":{"name":"a","labels":{"nullify.io/job-owner":"other"}},"status":{"active":1}}`)}, wantText: "<nil>"},
		{name: "Jobs that cannot be read", response: response{exit: 1, stderr: "forbidden"}, wantText: "<nil>", wantNote: "cannot tell whether this stops running scans"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			tt.response.match = "kubectl*--namespace nullify-jobs get jobs -o json"
			fakeTools(t, []response{tt.response})
			k := testKube()

			err := refuseRunningWork(t.Context(), k, &chartValues{})

			require.ErrorIs(t, err, tt.wantErr)
			require.Contains(t, fmt.Sprint(err), tt.wantText)
			require.Contains(t, k.stderr.(*bytes.Buffer).String(), tt.wantNote)
		})
	}
}

func TestAMaintenanceStopKeepsTheDeploymentsThatServe(t *testing.T) {
	const deployments = `{"items":[{"metadata":{"name":"nullify-api"},"spec":{"replicas":2,"template":{"metadata":{"labels":{"nullify.io/workload":"true"}}}}},` +
		`{"metadata":{"name":"nullify-pkgfirewall"},"spec":{"replicas":2,"template":{"metadata":{"labels":{"nullify.io/workload":"true","nullify.io/serves-in-maintenance":"true"}}}}}]}`
	for _, tt := range []struct {
		name         string
		stop         func(context.Context, *kube) error
		wantPatched  []string
		wantSelector bool
	}{
		{name: "a maintenance window", wantPatched: []string{"nullify-api"}, wantSelector: true,
			stop: func(ctx context.Context, k *kube) error { return quiesce(ctx, k, &chartValues{}, "1m") }},
		{name: "a restore", wantPatched: []string{"nullify-api", "nullify-pkgfirewall"},
			stop: func(ctx context.Context, k *kube) error { return stopWriters(ctx, k, &chartValues{}, "1m") }},
	} {
		t.Run(tt.name, func(t *testing.T) {
			log := fakeTools(t, []response{
				{match: "kubectl*get cronjobs*", out: noItems},
				{match: "kubectl*get deployments*", out: deployments},
				{match: "kubectl*get pods*", out: noItems},
				{match: "kubectl*get jobs*", out: noItems},
			})

			require.NoError(t, tt.stop(t.Context(), testKube()))

			var patched []string
			selected := false
			for _, call := range loggedCalls(t, log) {
				if _, patch, ok := strings.Cut(call, "patch deployment/"); ok {
					patched = append(patched, strings.Fields(patch)[0])
				}
				selected = selected || strings.Contains(call, ",nullify.io/serves-in-maintenance!=true")
			}
			require.Equal(t, tt.wantPatched, patched)
			require.Equal(t, tt.wantSelector, selected)
		})
	}
}

// TestAStopIncludesTheRelays checks that a stop scales the Deployments that use the
// database without the label of the workloads, and waits for their Pods.
func TestAStopIncludesTheRelays(t *testing.T) {
	deployment := func(component string) string {
		return `{"items":[{"metadata":{"name":"nullify-` + component + `"},"spec":{"replicas":1,"template":{"metadata":{"labels":{"app.kubernetes.io/component":"` + component + `"}}}}}]}`
	}
	tests := []struct {
		component string
		want      bool
	}{
		{component: "github-delivery-poller", want: true},
		{component: "scm-relay", want: true},
		{component: "dex", want: true},
		{component: "gitmirror-router"},
	}
	for _, tt := range tests {
		t.Run(tt.component, func(t *testing.T) {
			calls := fakeTools(t, []response{
				{match: "kubectl*get deployments*", out: deployment(tt.component)},
				{match: "kubectl*get cronjobs*", out: `{"items":[]}`},
				{match: "kubectl*get jobs*", out: `{"items":[]}`},
				{match: "kubectl*get pods*", out: `{"items":[]}`},
			})

			require.NoError(t, quiesce(t.Context(), testKube(), &chartValues{}, "1m"))

			logged := strings.Join(loggedCalls(t, calls), "\n")
			require.Equal(t, tt.want, strings.Contains(logged, "patch deployment/nullify-"+tt.component))
			require.Equal(t, tt.want, strings.Contains(logged, "get pods "+owned+",app.kubernetes.io/component in ("+tt.component+")"))
		})
	}
}
