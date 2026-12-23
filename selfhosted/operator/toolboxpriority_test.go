package operator

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

// admissionKubectl refuses a Pod with a priority class, as the cluster does
// before the chart made the class.
const admissionKubectl = `#!/usr/bin/env bash
printf 'x\n' >>"$FAKE_DIR/calls"
if [[ "$*" == *" apply "* ]] && grep -q priorityClassName; then
  echo 'Error from server (Forbidden): pods "box" is forbidden: no PriorityClass with name nullify-platform was found' >&2
  exit 1
fi
`

// TestStartPodBeforeTheChartMadeThePriorityClass checks that the checks before
// the first install run: the chart makes the class only with the install.
func TestStartPodBeforeTheChartMadeThePriorityClass(t *testing.T) {
	dir := t.TempDir()
	require.NoError(t, os.WriteFile(filepath.Join(dir, "kubectl"), []byte(admissionKubectl), 0o700))
	t.Setenv("FAKE_DIR", dir)
	t.Setenv("PATH", dir+string(os.PathListSeparator)+os.Getenv("PATH"))
	manifest := map[string]any{"metadata": map[string]any{"name": "box"}, "spec": map[string]any{"priorityClassName": "nullify-platform"}}

	box, err := startPod(t.Context(), testKube(), manifest)

	require.NoError(t, err)
	require.Equal(t, "box", box.pod)
	require.Equal(t, "x\nx\nx\n", string(mustRead(t, filepath.Join(dir, "calls"))), "two creates and one wait")
}

// pullMessage is the start of a pull error of containerd for the image
// reference of a chart, in JSON.
const pullMessage = `failed to pull and unpack image \"registry.example.com/nullify/schema-runner:1.2.3@sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef\": failed to resolve reference \"registry.example.com/nullify/schema-runner:1.2.3@sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef\": failed to do request: Head \"https://registry.example.com/v2/nullify/schema-runner/manifests/sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef\": `

func TestStartPodNamesWhatBlocksThePod(t *testing.T) {
	const timedOut = "error: timed out waiting for the condition on pods/box"
	const waiting = `{"items":[{"metadata":{"name":"box"},"status":{"phase":"Pending","containerStatuses":[{"name":"toolbox","image":"schema-runner","state":{"waiting":{"reason":"ContainerCreating"}}}]}}]}`
	tests := []struct {
		name      string
		responses []response
		limit     time.Duration
		pullLimit time.Duration
		want      string
		waits     int
	}{
		{name: "a Secret that the Pod mounts does not exist", limit: time.Hour, waits: 2, want: `secret "github-app" not found`, responses: []response{
			{match: "kubectl *get pods *", out: waiting},
			{match: "kubectl *get events *", out: `{"items":[{"reason":"FailedMount","message":"MountVolume.SetUp failed for volume \"github-app\" : secret \"github-app\" not found"}]}`},
		}},
		{name: "a Secret key of the environment does not exist", limit: time.Hour, waits: 2, want: "CreateContainerConfigError: couldn't find key url", responses: []response{
			{match: "kubectl *get pods *", out: strings.Replace(waiting, `"reason":"ContainerCreating"`, `"reason":"CreateContainerConfigError","message":"couldn't find key url"`, 1)},
		}},
		{name: "an old mount event and an image pull that still runs", waits: 1, want: "a node still pulls the image", responses: []response{
			{match: "kubectl *get pods *", out: waiting},
			{match: "kubectl *get events *", out: `{"items":[{"reason":"FailedMount","message":"configmap \"kube-root-ca.crt\" not found"},{"reason":"Pulling","message":"Pulling image"}]}`},
		}},
		{name: "an image pull that fails does not stop the wait", limit: time.Hour, waits: 3, want: "CreateContainerConfigError: couldn't find key url", responses: []response{
			{match: "kubectl *get pods *", out: strings.Replace(waiting, `"reason":"ContainerCreating"`, `"reason":"ImagePullBackOff","message":"503"`, 1),
				next: strings.Replace(waiting, `"reason":"ContainerCreating"`, `"reason":"CreateContainerConfigError","message":"couldn't find key url"`, 1)},
		}},
		{name: "a slow image pull gets more time", pullLimit: time.Hour, waits: 2, want: "timed out waiting for the condition", responses: []response{
			{match: "kubectl *get pods *", out: waiting},
			{match: "kubectl *get events *", out: `{"items":[{"reason":"Pulling","message":"Pulling image"}]}`, next: `{"items":[{"reason":"Pulling","message":"Pulling image"},{"reason":"Pulled","message":"Pulled image"}]}`},
		}},
		{name: "the DNS does not know the registry", limit: time.Hour, waits: 1, want: "the nodes cannot pull the image: container toolbox (image schema-runner) ErrImagePull: ...", responses: []response{
			{match: "kubectl *get pods *", out: strings.Replace(waiting, `"reason":"ContainerCreating"`, `"reason":"ErrImagePull","message":"`+pullMessage+`dial tcp: lookup registry.example.com on 10.0.0.10:53: no such host"`, 1)},
		}},
		{name: "only the events have the refusal of the registry", limit: time.Hour, waits: 1, want: "401 Unauthorized. Check the login in the image pull Secrets", responses: []response{
			{match: "kubectl *get pods *", out: strings.Replace(waiting, `"reason":"ContainerCreating"`, `"reason":"ImagePullBackOff","message":"Back-off pulling image"`, 1)},
			{match: "kubectl *get events *", out: `{"items":[{"reason":"Failed","message":"Failed to pull image: ` + pullMessage + `401 Unauthorized","lastTimestamp":"2026-12-23T03:00:09Z"},{"reason":"Failed","message":"Failed to pull image: i/o timeout","lastTimestamp":"2026-12-23T03:00:01Z"},{"reason":"Failed","message":"Error: ErrImagePull","lastTimestamp":"2026-12-23T03:00:09Z"}]}`},
		}},
		{name: "a node pulls the image again after a refusal", pullLimit: time.Hour, waits: 2, want: "no such host", responses: []response{
			{match: "kubectl *get pods *", out: strings.Replace(waiting, `"reason":"ContainerCreating"`, `"reason":"ErrImagePull","message":"no such host"`, 1)},
			{match: "kubectl *get events *", out: `{"items":[{"reason":"Failed","message":"Failed to pull image: no such host","lastTimestamp":"2026-12-23T03:00:01Z"},{"reason":"Pulling","message":"Pulling image","lastTimestamp":"2026-12-23T03:00:12Z"}]}`,
				next: `{"items":[{"reason":"Pulling","message":"Pulling image","lastTimestamp":"2026-12-23T03:00:12Z"},{"reason":"Failed","message":"Failed to pull image: no such host","lastTimestamp":"2026-12-23T03:00:12Z"}]}`},
		}},
		{name: "the event of a failed pull is missing", waits: 1, want: "ErrImagePull: 503", responses: []response{
			{match: "kubectl *get pods *", out: strings.Replace(waiting, `"reason":"ContainerCreating"`, `"reason":"ErrImagePull","message":"503"`, 1)},
			{match: "kubectl *get events *", out: `{"items":[{"reason":"Pulling","message":"Pulling image","lastTimestamp":"2026-12-23T03:00:12Z"},{"reason":"BackOff","message":"Back-off pulling image","lastTimestamp":"2026-12-23T03:00:25Z"}]}`},
		}},
		{name: "a pull that fails at the end of the time gets another attempt", pullLimit: time.Hour, waits: 2, want: "CreateContainerConfigError: couldn't find key url", responses: []response{
			{match: "kubectl *get pods *", out: strings.Replace(waiting, `"reason":"ContainerCreating"`, `"reason":"ErrImagePull","message":"connection reset by peer"`, 1),
				next: strings.Replace(waiting, `"reason":"ContainerCreating"`, `"reason":"CreateContainerConfigError","message":"couldn't find key url"`, 1)},
		}},
		{name: "an image pull that still fails at the end of the time", waits: 1, want: "ImagePullBackOff: 503", responses: []response{
			{match: "kubectl *get pods *", out: strings.Replace(waiting, `"reason":"ContainerCreating"`, `"reason":"ImagePullBackOff","message":"503"`, 1)},
		}},
		{name: "no known reason at the end of the time", waits: 1, want: "timed out waiting for the condition", responses: []response{
			{match: "kubectl *get pods *", out: waiting},
			{match: "kubectl *get events *", out: `{"items":[]}`},
		}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			setForTest(t, &toolboxStartLimit, tt.limit)
			setForTest(t, &toolboxPullLimit, tt.pullLimit)
			setForTest(t, &pullRefusedLimit, 0)
			setForTest(t, &pullNetworkLimit, 0)
			calls := fakeTools(t, append(tt.responses,
				response{match: "kubectl *apply *"}, response{match: "kubectl *delete pod *"},
				response{match: "kubectl *wait *", exit: 1, stderr: timedOut}))

			k := testKube()
			k.stderr = new(bytes.Buffer)

			_, err := startPod(t.Context(), k, map[string]any{"metadata": map[string]any{"name": "box"}})

			require.ErrorContains(t, err, tt.want)
			log := strings.Join(loggedCalls(t, calls), "\n")
			require.Equal(t, tt.waits, strings.Count(log, " wait "))
			require.Equal(t, min(tt.waits-1, 1), strings.Count(k.stderr.(*bytes.Buffer).String(), "does not start yet"))
			require.Contains(t, log, "delete pod box")
		})
	}
}
