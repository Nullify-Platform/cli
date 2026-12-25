package operator

import (
	"bytes"
	"path/filepath"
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

// TestResetRuntimeAfterAFailedUpgradeDeletesTheMigrationJob resets the state of
// a database that a provider snapshot restored. After a failed upgrade, the helm
// command that follows must run the migrations again.
func TestResetRuntimeAfterAFailedUpgradeDeletesTheMigrationJob(t *testing.T) {
	chart := chartArchive(t, nil)
	for _, tt := range []struct {
		name string
		j    journal
		want int
		// wantLocks is the number of locks that the command takes itself.
		wantLocks int
	}{
		{name: "an open maintenance window", j: journal{Operation: operationMaintenance, State: journalHeld}},
		{name: "a failed upgrade", j: journal{Operation: operationUpgrade, State: journalFailed}, want: 1, wantLocks: 1},
	} {
		t.Run(tt.name, func(t *testing.T) {
			c := newUpgradeCluster(t, chart, "", response{match: "helm*--set advanced.migrations.command=status --dry-run=client*", out: chartMigrationPlan(t)})
			c.set(t, "journal", journalConfigMap(t, tt.j))

			_, err := resetRuntimeAfterProviderRestore(t.Context(), testKube(), releaseOptions{chart: chartSource{ref: chart}}, true)

			require.NoError(t, err)
			require.Equal(t, tt.want, c.migrationDeletes(t))
			calls := string(mustRead(t, filepath.Join(c.dir, "calls.log")))
			require.Equal(t, tt.wantLocks, strings.Count(calls, " create --field-manager=nullify-maintenance"))
			require.Equal(t, tt.wantLocks, strings.Count(calls, "delete lease nullify-maintenance"))
		})
	}
}

func TestAllowsRuntimeReset(t *testing.T) {
	for _, tt := range []struct {
		name                   string
		j                      *journal
		allowed, failedUpgrade bool
	}{
		{name: "no maintenance"},
		{name: "an open maintenance window", j: &journal{Operation: operationMaintenance, State: journalHeld}, allowed: true},
		{name: "a failed upgrade", j: &journal{Operation: operationUpgrade, State: journalFailed}, allowed: true, failedUpgrade: true},
		{name: "an upgrade that runs", j: &journal{Operation: operationUpgrade, State: journalRunning}},
		{name: "an upgrade that ended", j: &journal{Operation: operationUpgrade, State: journalDone}},
		{name: "a failed restore", j: &journal{Operation: operationRestore, State: journalFailed}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			allowed, failedUpgrade := allowsRuntimeReset(tt.j)

			require.Equal(t, tt.allowed, allowed)
			require.Equal(t, tt.failedUpgrade, failedUpgrade)
		})
	}
}
