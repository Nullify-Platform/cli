package operator

import (
	"os"
	"path/filepath"
	"testing"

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
