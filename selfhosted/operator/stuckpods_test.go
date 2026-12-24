package operator

import (
	"bytes"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

const (
	stuckManifest = `---
apiVersion: apps/v1
kind: StatefulSet
metadata:
  name: %s
`
	podDelete = "kubectl --context prod delete --raw /api/v1/namespaces/nullify/pods/"

	neverStarted = `"phase":"Pending","startTime":"2026-12-01T10:00:00Z","conditions":[{"type":"Ready","status":"False","lastTransitionTime":"2026-12-01T10:00:00Z"}],"containerStatuses":[{"name":"app","state":{"waiting":{"reason":"ImagePullBackOff"}}}]`
	neverReady   = `"phase":"Running","startTime":"2026-12-01T10:00:00Z","conditions":[{"type":"Ready","status":"False","lastTransitionTime":"2026-12-01T10:00:00Z"}],"containerStatuses":[{"name":"app","restartCount":3,"state":{"waiting":{"reason":"CrashLoopBackOff"}}}]`
	initRan      = `"phase":"Pending","startTime":"2026-12-01T10:00:00Z","conditions":[{"type":"Ready","status":"False","lastTransitionTime":"2026-12-01T10:00:00Z"}],"initContainerStatuses":[{"name":"init","state":{"terminated":{"exitCode":0}}}],"containerStatuses":[{"name":"app","state":{"waiting":{"reason":"ImagePullBackOff"}}}]`
	wasReady     = `"phase":"Running","startTime":"2026-12-01T10:00:00Z","conditions":[{"type":"Ready","status":"False","lastTransitionTime":"2026-12-02T10:00:00Z"}],"containerStatuses":[{"name":"app","state":{"running":{"startedAt":"2026-12-02T10:00:00Z"}}}]`
	isReady      = `"phase":"Running","startTime":"2026-12-01T10:00:00Z","conditions":[{"type":"Ready","status":"True","lastTransitionTime":"2026-12-01T10:01:00Z"}]`
	unscheduled  = `"phase":"Pending","conditions":[{"type":"PodScheduled","status":"False","reason":"Unschedulable"}]`
	noStatus     = `"phase":"Running"`
	startsNow    = `"phase":"Running","startTime":"2026-12-01T10:00:00Z","conditions":[{"type":"Ready","status":"False","lastTransitionTime":"2026-12-01T10:00:00Z"}],"containerStatuses":[{"name":"app","state":{"running":{"startedAt":"2026-12-01T10:00:05Z"}}}]`
	stoppedOnce  = `"phase":"Running","startTime":"2026-12-01T10:00:00Z","conditions":[{"type":"Ready","status":"False","lastTransitionTime":"2026-12-01T10:00:00Z"}],"containerStatuses":[{"name":"app","state":{"waiting":{"reason":"CrashLoopBackOff"}},"lastState":{"terminated":{"exitCode":1}}}]`
)

// stuckSet is a StatefulSet of the release at revision new. The edits are pairs
// of a text and its replacement.
func stuckSet(name string, edits ...string) string {
	return strings.NewReplacer(edits...).Replace(fmt.Sprintf(`{"items":[{"metadata":{"name":%q,"uid":"set-1","generation":2,"labels":{"app.kubernetes.io/managed-by":"Helm"},"annotations":{"meta.helm.sh/release-name":"nullify","meta.helm.sh/release-namespace":"nullify"}},`+
		`"spec":{"podManagementPolicy":"OrderedReady","updateStrategy":{"type":"RollingUpdate"}},"status":{"observedGeneration":2,"updateRevision":"new"}}]}`, name))
}

// oldPod is Pod 0 of stuckSet at revision old.
func oldPod(set, status string, edits ...string) string {
	return strings.NewReplacer(edits...).Replace(podsJSON(fmt.Sprintf(`{"metadata":{"name":"%s-0","uid":"pod-1","resourceVersion":"7","labels":{"controller-revision-hash":"old"},"ownerReferences":[{"kind":"StatefulSet","uid":"set-1","controller":true}]},"status":{%s}}`, set, status)))
}

// TestHelmWaitReplacesStuckPods checks which Pods with the settings from before
// the change helmWait deletes, for which it prints the command, and which it does
// not name because Kubernetes replaces them or they have the new settings.
func TestHelmWaitReplacesStuckPods(t *testing.T) {
	const (
		minio, postgresql = "nullify-minio", "nullify-postgresql"
		deleted           = "deleted Pod nullify-minio-0 of StatefulSet nullify-minio: it was never ready"
		command           = "run kubectl --context prod --namespace nullify delete pod "
	)
	for _, tt := range []struct {
		name string
		set  string
		sets string
		pods string
		// refused is the answer of Kubernetes to the delete.
		refused    string
		wantDelete bool
		want       []string
	}{
		{name: "its image could not be pulled", set: minio, sets: stuckSet(minio), pods: oldPod(minio, neverStarted), wantDelete: true, want: []string{deleted}},
		{name: "its container crashed and it was never ready", set: minio, sets: stuckSet(minio), pods: oldPod(minio, neverReady), wantDelete: true, want: []string{deleted}},
		{name: "no node took it", set: minio, sets: stuckSet(minio), pods: oldPod(minio, unscheduled), wantDelete: true, want: []string{deleted}},
		{name: "PostgreSQL in which no container started", set: postgresql, sets: stuckSet(postgresql), pods: oldPod(postgresql, neverStarted), wantDelete: true,
			want: []string{"deleted Pod nullify-postgresql-0 of StatefulSet nullify-postgresql"}},
		{name: "somebody deleted it first", set: minio, sets: stuckSet(minio), pods: oldPod(minio, neverStarted), refused: "Error from server (NotFound): pods \"nullify-minio-0\" not found", wantDelete: true},

		{name: "PostgreSQL whose container started", set: postgresql, sets: stuckSet(postgresql), pods: oldPod(postgresql, neverReady),
			want: []string{"a container of PostgreSQL has started in it", command + "nullify-postgresql-0"}},
		{name: "PostgreSQL whose init container ran", set: postgresql, sets: stuckSet(postgresql), pods: oldPod(postgresql, initRan),
			want: []string{"a container of PostgreSQL has started in it", command + "nullify-postgresql-0"}},
		{name: "PostgreSQL that runs and is not ready yet", set: postgresql, sets: stuckSet(postgresql), pods: oldPod(postgresql, startsNow),
			want: []string{"a container of PostgreSQL has started in it", command + "nullify-postgresql-0"}},
		{name: "PostgreSQL whose container stopped once", set: postgresql, sets: stuckSet(postgresql), pods: oldPod(postgresql, stoppedOnce),
			want: []string{"a container of PostgreSQL has started in it", command + "nullify-postgresql-0"}},
		{name: "PostgreSQL with another name", set: "nullify-db", sets: stuckSet("nullify-db", `"labels":{`, `"labels":{"app.kubernetes.io/component":"postgresql",`), pods: oldPod("nullify-db", neverReady),
			want: []string{"a container of PostgreSQL has started in it", command + "nullify-db-0"}},
		{name: "it was ready before", set: minio, sets: stuckSet(minio), pods: oldPod(minio, wasReady),
			want: []string{"it was ready before, or that cannot be told", command + "nullify-minio-0"}},
		{name: "it does not report whether it was ready", set: minio, sets: stuckSet(minio), pods: oldPod(minio, noStatus),
			want: []string{"it was ready before, or that cannot be told", command + "nullify-minio-0"}},
		{name: "a StatefulSet of another release", set: minio, sets: stuckSet(minio, `release-name":"nullify"`, `release-name":"other"`), pods: oldPod(minio, neverStarted),
			want: []string{notOfRelease, command + "nullify-minio-0"}},
		{name: "a StatefulSet that helm did not make", set: minio, sets: stuckSet(minio, `"Helm"`, `"other"`), pods: oldPod(minio, neverStarted),
			want: []string{notOfRelease, command + "nullify-minio-0"}},
		{name: "a StatefulSet with a partition", set: minio, sets: stuckSet(minio, `"type":"RollingUpdate"`, `"type":"RollingUpdate","rollingUpdate":{"partition":1}`), pods: oldPod(minio, neverStarted),
			want: []string{"holds back its updates with a partition", command + "nullify-minio-0"}},
		{name: "a Pod without a revision", set: minio, sets: stuckSet(minio), pods: oldPod(minio, neverStarted, `"controller-revision-hash":"old"`, ""),
			want: []string{"its revision cannot be told", command + "nullify-minio-0"}},
		{name: "a Pod without a resource version", set: minio, sets: stuckSet(minio), pods: oldPod(minio, neverStarted, `"resourceVersion":"7",`, ""),
			want: []string{"its revision cannot be told", command + "nullify-minio-0"}},
		{name: "a Pod without a UID", set: minio, sets: stuckSet(minio), pods: oldPod(minio, neverStarted, `"uid":"pod-1",`, ""),
			want: []string{"its revision cannot be told", command + "nullify-minio-0"}},
		{name: "Kubernetes refuses the delete", set: minio, sets: stuckSet(minio), pods: oldPod(minio, neverStarted), refused: "Error from server (Forbidden): pods is forbidden", wantDelete: true,
			want: []string{"pods is forbidden", command + "nullify-minio-0"}},

		{name: "it has the new settings", set: minio, sets: stuckSet(minio), pods: oldPod(minio, neverStarted, `hash":"old"`, `hash":"new"`)},
		{name: "it is ready", set: minio, sets: stuckSet(minio), pods: oldPod(minio, isReady)},
		{name: "Kubernetes deletes it already", set: minio, sets: stuckSet(minio), pods: oldPod(minio, neverStarted, `"uid":"pod-1"`, `"uid":"pod-1","deletionTimestamp":"2026-12-01T11:00:00Z"`)},
		{name: "a Pod of another owner", set: minio, sets: stuckSet(minio), pods: oldPod(minio, neverStarted, `"uid":"set-1"`, `"uid":"set-2"`)},
		{name: "a StatefulSet that replaces all its Pods", set: minio, sets: stuckSet(minio, "OrderedReady", "Parallel"), pods: oldPod(minio, neverStarted)},
		{name: "a StatefulSet that a person updates", set: minio, sets: stuckSet(minio, `"type":"RollingUpdate"`, `"type":"OnDelete"`), pods: oldPod(minio, neverStarted)},
	} {
		t.Run(tt.name, func(t *testing.T) {
			calls := fakeToolsWithInput(t, []response{
				{match: "helm * get manifest nullify", out: fmt.Sprintf(stuckManifest, tt.set)},
				{match: "helm *"},
				{match: "kubectl * get statefulset *", out: tt.sets},
				{match: "kubectl * get pods *", out: tt.pods},
				{match: podDelete + "*", exit: len(tt.refused), stderr: tt.refused},
			})
			k, stderr := testKube(), &bytes.Buffer{}
			k.stdout, k.stderr = &bytes.Buffer{}, stderr

			require.NoError(t, k.helmWait(t.Context(), "45m", "upgrade", "nullify", "chart.tgz"))

			logged := strings.Join(loggedCalls(t, calls), "\n")
			require.Equal(t, tt.wantDelete, strings.Contains(logged, podDelete+tt.set+"-0 --filename -"), logged)
			require.NotContains(t, logged, "persistentvolumeclaims")
			require.Equal(t, len(tt.want) > 0, strings.Contains(stderr.String(), "Pod "+tt.set+"-0 of StatefulSet"), stderr)
			for _, want := range tt.want {
				require.Contains(t, stderr.String(), want)
			}
		})
	}
}

// TestAStuckPodThatChangesIsReadAgain checks that the delete names the exact Pod
// that was judged, and that a Pod that changed is judged again.
func TestAStuckPodThatChangesIsReadAgain(t *testing.T) {
	const set = "nullify-minio"
	conflict := response{match: podDelete + "*", exit: 1, stderr: "Error from server (Conflict): the ResourceVersion in the precondition (7) does not match"}
	for _, tt := range []struct {
		name string
		sets response
		pods response
		want string
		// deletes counts the delete calls.
		deletes int
		// remaining is the time until the deadline.
		remaining time.Duration
	}{
		{name: "it became ready", remaining: time.Minute, sets: response{out: stuckSet(set)}, pods: response{out: oldPod(set, neverStarted), next: oldPod(set, isReady)}, deletes: 1},
		{name: "it was ready between the two reads", remaining: time.Minute, sets: response{out: stuckSet(set)}, pods: response{out: oldPod(set, neverStarted), next: oldPod(set, wasReady)}, deletes: 1,
			want: "it was ready before, or that cannot be told"},
		{name: "Kubernetes did not see the change yet", remaining: time.Minute, sets: response{out: stuckSet(set, `"observedGeneration":2`, `"observedGeneration":1`), next: stuckSet(set)}, pods: response{out: oldPod(set, wasReady)},
			want: "it was ready before, or that cannot be told"},
		{name: "Kubernetes does not see the change in time", sets: response{out: stuckSet(set, `"observedGeneration":2`, `"observedGeneration":1`)}, pods: response{out: oldPod(set, neverStarted)},
			want: "Kubernetes did not report the change of the StatefulSet in time. If it does not become ready, run kubectl --context prod --namespace nullify delete pod nullify-minio-0"},
		{name: "the first read fails", remaining: time.Minute, sets: response{out: "not JSON", next: stuckSet(set)}, pods: response{out: oldPod(set, wasReady)},
			want: "it was ready before, or that cannot be told"},
		{name: "no read works", remaining: time.Minute, sets: response{exit: 1, stderr: "Unable to connect to the server"},
			want: "cannot tell whether a Pod keeps the settings from before this change"},
		{name: "it changes before each delete", remaining: time.Minute, sets: response{out: stuckSet(set)}, pods: response{out: oldPod(set, neverStarted)}, deletes: stuckPodTries + 1,
			want: "the ResourceVersion in the precondition (7) does not match. If it does not become ready, run"},
		{name: "no read works in time", sets: response{exit: 1, stderr: "Unable to connect to the server"},
			want: "cannot tell whether a Pod keeps the settings from before this change"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			tt.sets.match, tt.pods.match = "kubectl * get statefulset *", "kubectl * get pods *"
			calls := fakeToolsWithInput(t, []response{tt.sets, tt.pods, conflict})
			k, stderr := testKube(), &bytes.Buffer{}
			k.stderr = stderr

			replaceStuckPods(t.Context(), k, time.Now().Add(tt.remaining))

			logged := loggedCalls(t, calls)
			require.Equal(t, tt.deletes, strings.Count(strings.Join(logged, "\n"), podDelete))
			require.Contains(t, stderr.String(), tt.want)
			require.NotContains(t, stderr.String(), "deleted Pod")
		})
	}
}

// TestAStuckPodIsReplacedWhileAnotherStatefulSetIsNotReported checks that a
// StatefulSet that Kubernetes does not report holds back no other one.
func TestAStuckPodIsReplacedWhileAnotherStatefulSetIsNotReported(t *testing.T) {
	late := strings.TrimSuffix(strings.TrimPrefix(stuckSet("nullify-late", `"observedGeneration":2`, `"observedGeneration":1`, "set-1", "set-2"), `{"items":[`), `]}`)
	calls := fakeToolsWithInput(t, []response{
		{match: "kubectl * get statefulset *", out: strings.Replace(stuckSet("nullify-minio"), `{"items":[`, `{"items":[`+late+`,`, 1)},
		{match: "kubectl * get pods *", out: oldPod("nullify-minio", neverStarted)},
		{match: podDelete + "*"},
	})
	k := testKube()

	replaceStuckPods(t.Context(), k, time.Now().Add(2*pollInterval))

	require.Equal(t, 1, strings.Count(strings.Join(loggedCalls(t, calls), "\n"), podDelete+"nullify-minio-0"))
}

// TestTheDeleteOfAStuckPodHasPreconditions checks the body of the delete.
func TestTheDeleteOfAStuckPodHasPreconditions(t *testing.T) {
	calls := fakeToolsWithInput(t, []response{{match: podDelete + "*"}})
	p := decodeJSON[podList](t, oldPod("nullify-minio", neverStarted)).Items[0]

	require.NoError(t, deletePod(t.Context(), testKube(), p))

	require.JSONEq(t, `{"apiVersion":"v1","kind":"DeleteOptions","preconditions":{"uid":"pod-1","resourceVersion":"7"}}`, string(callInput(t, calls, 1)))
}

// TestPreviewNamesThePodsThatItCanDelete checks the line of the preview.
func TestPreviewNamesThePodsThatItCanDelete(t *testing.T) {
	const set = "nullify-minio"
	for _, tt := range []struct {
		name string
		pods string
		want string
	}{
		{name: "never ready", pods: oldPod(set, neverStarted), want: "Pod nullify-minio-0 was never ready. If the change gives StatefulSet nullify-minio new settings, the CLI deletes this Pod, so that it is made again with them. Its volume claims stay.\n"},
		{name: "ready before", pods: oldPod(set, wasReady)},
		{name: "ready", pods: oldPod(set, isReady)},
	} {
		t.Run(tt.name, func(t *testing.T) {
			calls := fakeTools(t, []response{{match: "kubectl * get statefulset *", out: stuckSet(set)}, {match: "kubectl * get pods *", out: tt.pods}})
			var out bytes.Buffer

			previewStuckPods(t.Context(), testKube(), &out)

			require.Equal(t, tt.want, out.String())
			require.NotContains(t, strings.Join(loggedCalls(t, calls), "\n"), " delete ")
		})
	}
}

// TestACommandNamesTheStuckPodInItsPreview checks that each preview of a change
// has the line, also in JSON.
func TestACommandNamesTheStuckPodInItsPreview(t *testing.T) {
	const set = "nullify-minio"
	for _, tt := range []struct {
		name string
		args []string
	}{
		{name: "config set", args: []string{"config", "set", "domain=b.example", "--chart", "/chart"}},
		{name: "config set as JSON", args: []string{"config", "set", "domain=b.example", "--chart", "/chart", "--output", "json"}},
		{name: "upgrade", args: []string{"upgrade", "--chart", "/chart", "--skip-preflight"}},
		{name: "rollback", args: []string{"rollback", "--backup", rollbackBackup(t)}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			calls := fakeToolsWithInput(t, []response{
				{match: "kubectl*get statefulset *", out: stuckSet(set)},
				{match: "kubectl*get cronjobs *", out: `{"items":[]}`},
				{match: "kubectl*get jobs *", out: `{"items":[]}`},
				{match: "kubectl*get pods *", out: oldPod(set, neverStarted)},
				{match: "helm*list*", out: installed},
				{match: "helm*status nullify*", out: helmDeployed},
				{match: "helm*history*", out: `[{"revision":3,"status":"superseded","chart":"nullify-1.2.0"},{"revision":4,"status":"deployed","chart":"nullify-1.3.0"}]`},
				{match: "helm*get values*", out: `{"platform":"eks","domain":"a.example","admin":{"email":"admin@example.com"}}`},
				{match: "helm*get metadata*", out: deployed},
				{match: "helm*--dry-run=client*", out: strings.Replace(plannedExternal, `"chart":{`, `"chart":{"metadata":{"version":"1.2.0"},`, 1)},
				{match: "helm*get manifest*", out: "kind: ConfigMap\nmetadata: {name: nullify-operator}\ndata: {facts.json: '{}'}\n"},
				{match: "kubectl*get configmap nullify-operator*", out: `{"data":{"facts.json":"{\"version\":\"1.3.0\",\"databases\":[\"nullify\"]}"}}`},
				{match: "kubectl*get secret nullify-generated*", out: generatedSecret(t, secretLabels("nullify"))},
				{match: "kubectl*get secret nullify-license*", out: licenseSecretJSON(t, euGatewayLicense)},
			})
			root, out := commandRoot(t, append([]string{"--kube-context", "prod"}, tt.args...)...)

			require.NoError(t, root.Execute())

			require.Contains(t, out.String(), "Pod nullify-minio-0 was never ready")
			require.NotContains(t, strings.Join(loggedCalls(t, calls), "\n"), "kubectl --context prod delete")
		})
	}
}
