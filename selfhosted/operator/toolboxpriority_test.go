package operator

import (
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

func TestStartPodNamesWhatBlocksThePod(t *testing.T) {
	const timedOut = "error: timed out waiting for the condition on pods/box"
	const waiting = `{"items":[{"metadata":{"name":"box"},"status":{"phase":"Pending","containerStatuses":[{"name":"toolbox","image":"schema-runner","state":{"waiting":{"reason":"ContainerCreating"}}}]}}]}`
	tests := []struct {
		name      string
		responses []response
		limit     time.Duration
		want      string
		waits     int
	}{
		{name: "a Secret that the Pod mounts does not exist", limit: time.Hour, waits: 2, want: `secret "github-app" not found`, responses: []response{
			{match: "kubectl *get pods *", out: waiting},
			{match: "kubectl *get events *", out: `{"items":[{"message":"MountVolume.SetUp failed for volume \"github-app\" : secret \"github-app\" not found"}]}`},
		}},
		{name: "a Secret key of the environment does not exist", limit: time.Hour, waits: 2, want: "CreateContainerConfigError: couldn't find key url", responses: []response{
			{match: "kubectl *get pods *", out: strings.Replace(waiting, `"reason":"ContainerCreating"`, `"reason":"CreateContainerConfigError","message":"couldn't find key url"`, 1)},
		}},
		{name: "no known reason at the end of the time", waits: 1, want: "timed out waiting for the condition", responses: []response{
			{match: "kubectl *get pods *", out: waiting},
			{match: "kubectl *get events *", out: `{"items":[]}`},
		}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			limit := toolboxStartLimit
			toolboxStartLimit = tt.limit
			t.Cleanup(func() { toolboxStartLimit = limit })
			calls := fakeTools(t, append(tt.responses,
				response{match: "kubectl *apply *"}, response{match: "kubectl *delete pod *"},
				response{match: "kubectl *wait *", exit: 1, stderr: timedOut}))

			_, err := startPod(t.Context(), testKube(), map[string]any{"metadata": map[string]any{"name": "box"}})

			require.ErrorContains(t, err, tt.want)
			log := strings.Join(loggedCalls(t, calls), "\n")
			require.Equal(t, tt.waits, strings.Count(log, " wait "))
			require.Contains(t, log, "delete pod box")
		})
	}
}
