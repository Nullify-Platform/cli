package operator

import (
	"bytes"
	"encoding/json"
	"testing"

	"github.com/stretchr/testify/require"
)

const crashingGatewayPod = `{"metadata":{"name":"nullify-ai-gateway-6c9f-x2x4z","namespace":"nullify","labels":{"app.kubernetes.io/component":"ai-gateway"}},"status":{"phase":"Running","containerStatuses":[{"name":"gateway","state":{"waiting":{"reason":"CrashLoopBackOff"}},"lastState":{"terminated":{"exitCode":1,"reason":"Error"}}}]}}`

func TestAFailedRolloutKeepsItsPods(t *testing.T) {
	const otherPod = `{"metadata":{"name":"nullify-ai-gateway-cache-6c9f-x2x4z","namespace":"nullify"},"status":{"phase":"Pending"}}`
	crash := PodProblem{Namespace: "nullify", Pod: "nullify-ai-gateway-6c9f-x2x4z", Component: "ai-gateway",
		Reasons: []string{"gateway: CrashLoopBackOff", "gateway: the run ended with exit code 1 Error"}, Log: []string{"reading the models", "model has no price"}}
	for _, tt := range []struct {
		name     string
		pods     response
		want     []PodProblem
		wantText string
		wantLog  string
	}{
		{name: "a Pod that crashes", pods: response{out: podsJSON(crashingGatewayPod, otherPod)}, want: []PodProblem{crash},
			wantText: "Pod nullify-ai-gateway-6c9f-x2x4z: gateway: CrashLoopBackOff; gateway: the run ended with exit code 1 Error", wantLog: "    | model has no price\n"},
		{name: "no Pod of the workload", pods: response{out: podsJSON(otherPod)}, wantText: "deadline"},
		{name: "the Pods cannot be read", pods: response{exit: 1, stderr: "forbidden"}, wantText: "deadline", wantLog: "could not read why the Pods are not ready"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			tt.pods.match = "kubectl*get pods*"
			fakeTools(t, []response{
				{match: "kubectl*rollout status*", exit: 1, stderr: "exceeded its progress deadline"},
				tt.pods,
				{match: "kubectl*logs nullify-ai-gateway-6c9f-x2x4z -c gateway --tail=10 --limit-bytes=65536 --previous", out: "reading the models\nmodel has no price\n"},
			})
			var stderr bytes.Buffer
			k := &kube{namespace: "nullify", release: "nullify", stdout: &bytes.Buffer{}, stderr: &stderr}

			err := waitRollouts(t.Context(), k, []waitTarget{{ref: "deployment/nullify-ai-gateway"}}, "1m")

			require.ErrorIs(t, err, ErrCommand)
			require.ErrorContains(t, err, tt.wantText)
			require.NotContains(t, err.Error(), "model has no price", "the error goes into the error reports of the release")
			require.Contains(t, stderr.String(), tt.wantLog)
			require.Equal(t, tt.want, (&jsonSink{}).envelope("selfhosted config set", err).Pods)
		})
	}
}

func TestFailingContainer(t *testing.T) {
	const crashed = `"lastState":{"terminated":{"exitCode":1}}`
	for _, tt := range []struct {
		name, status string
		want         string
		wantPrevious bool
	}{
		{name: "a container that waits for its next start", status: `{"containerStatuses":[{"name":"api","state":{"waiting":{}},` + crashed + `}]}`, want: "api", wantPrevious: true},
		{name: "a container that runs again after a crash", status: `{"containerStatuses":[{"name":"api","state":{"running":{}},` + crashed + `}]}`, want: "api", wantPrevious: true},
		{name: "a container whose first run failed", status: `{"containerStatuses":[{"name":"api","state":{"terminated":{"exitCode":1}}}]}`, want: "api"},
		{name: "an init container that waits", status: `{"initContainerStatuses":[{"name":"done","state":{"terminated":{"exitCode":0}}},{"name":"wait","state":{"running":{}}}],"containerStatuses":[{"name":"api","state":{"waiting":{}}}]}`, want: "wait"},
		{name: "a sidecar beside a container that is ready", status: `{"containerStatuses":[{"name":"api","ready":true,"state":{"running":{}}},{"name":"proxy","state":{"running":{}}}]}`, want: "proxy"},
		{name: "an image that is not pulled", status: `{"containerStatuses":[{"name":"api","state":{"waiting":{"reason":"ImagePullBackOff"}}}]}`},
	} {
		t.Run(tt.name, func(t *testing.T) {
			var p pod
			require.NoError(t, json.Unmarshal([]byte(`{"status":`+tt.status+`}`), &p))

			got, previous := failingContainer(p)

			require.Equal(t, tt.want, got)
			require.Equal(t, tt.wantPrevious, previous)
		})
	}
}
