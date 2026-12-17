package operator

import (
	"bytes"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestResetRuntimeState(t *testing.T) {
	const apiTemplate = `{"spec":{"template":{"spec":{"initContainers":[{"name":"wait-for-schema","image":"schema-runner"}]}}}}`
	calls := fakeTools(t, []response{{match: kctl + "get deployment *", out: apiTemplate}})
	k := &kube{namespace: "nullify", release: "nullify", stdout: new(bytes.Buffer), stderr: new(bytes.Buffer)}
	values := &chartValues{}
	values.Advanced.PostgreSQL.Databases.App = "appdb"
	values.PostgreSQL.Mode, values.PostgreSQL.External.Host, values.PostgreSQL.External.Hosts.Runtime = "external", "app.test", "runtime.test"

	require.NoError(t, resetRuntimeState(t.Context(), k, values))

	log := strings.Join(loggedCalls(t, calls), "\n") + "\n"
	require.Contains(t, log, "-c toolbox -- psql -X -q -v ON_ERROR_STOP=1 --dbname=appdb\n")
	require.Contains(t, log, "-c toolbox -- psql -X -q -v ON_ERROR_STOP=1 --dbname=appdb --host=runtime.test\n")
}

func TestResetRuntimeSteps(t *testing.T) {
	step := func(name, set string) map[string]any {
		return map[string]any{"name": name, "args": []any{"--set", set, "status"}}
	}
	object := map[string]any{"spec": map[string]any{"template": map[string]any{"spec": map[string]any{
		"containers": []any{step("tenant", "tenant"), step("tenant-runtime", "tenant"), step("vuln-database", "vuln-database")},
	}}}}

	resetRuntimeSteps(object)

	require.Equal(t, []any{
		map[string]any{"name": "tenant", "args": []any{"--set", "tenant", "reset-runtime"}},
		map[string]any{"name": "tenant-runtime", "args": []any{"--set", "tenant", "reset-runtime"}},
	}, jobPodSpec(object)["containers"])
}
