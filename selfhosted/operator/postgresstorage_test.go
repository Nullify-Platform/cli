package operator

import (
	"bytes"
	"cmp"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/spf13/cobra"
	"github.com/stretchr/testify/require"
)

const installedPostgres = `{"spec":{"volumeClaimTemplates":[{"spec":{"resources":{"requests":{"storage":"20Gi"}}}}]}}`

func TestPostgresStorage(t *testing.T) {
	for _, tt := range []struct {
		name     string
		response response
		want     string
		wantErr  bool
	}{
		{name: "a new database", want: "50Gi"},
		{name: "an installed database keeps its size", response: response{out: installedPostgres}, want: "20Gi"},
		{name: "a cluster that does not answer", response: response{exit: 1, stderr: "forbidden"}, wantErr: true},
	} {
		t.Run(tt.name, func(t *testing.T) {
			tt.response.match = "kubectl *get statefulset nullify-postgresql *"
			fakeTools(t, []response{tt.response})

			got, err := (&kube{release: "nullify", namespace: "nullify"}).postgresStorage(t.Context())

			if tt.wantErr {
				require.Error(t, err)
				return
			}
			require.NoError(t, err)
			require.Equal(t, tt.want, got)
		})
	}
}

func TestConfigInitSizesTheDatabase(t *testing.T) {
	for _, tt := range []struct {
		name     string
		args     []string
		response response
		want     string
		wantNote bool
	}{
		{name: "without a cluster", want: "storage: 50Gi", wantNote: true},
		{name: "a new install", args: []string{"--kube-context", "prod"}, want: "storage: 50Gi"},
		{name: "an existing install", args: []string{"--kube-context", "prod"}, response: response{out: installedPostgres}, want: "storage: 20Gi"},
		{name: "a cluster that does not answer", args: []string{"--kube-context", "prod"}, response: response{exit: 1}, want: "storage: 50Gi", wantNote: true},
	} {
		t.Run(tt.name, func(t *testing.T) {
			testHome(t)
			t.Setenv("K8S_CONTEXT", "")
			tt.response.match = "kubectl *get statefulset nullify-postgresql *"
			fakeTools(t, []response{tt.response})
			output := filepath.Join(t.TempDir(), "values.yaml")
			stderr := new(bytes.Buffer)
			root := &cobra.Command{Use: "nullify", SilenceUsage: true, SilenceErrors: true}
			root.AddCommand(New(Options{}))
			root.SetOut(new(bytes.Buffer))
			root.SetErr(stderr)
			root.SetArgs(append([]string{"selfhosted", "config", "init", "--values-output", output, "--kube-api-cidrs", "10.96.0.1/32", "--platform", "onprem",
				"--domain", "nullify.acme.example", "--tls-issuer", "letsencrypt", "--admin-email", "admin@acme.example", "--postgres-mode", "internal",
				"--scm", "gitlab", "--gitlab-base-url", "https://gitlab.acme.example", "--gitlab-group-id", "9", "--gitlab-group-name", "acme", "--gitlab-signin-client-id", "signin-app"}, tt.args...))

			require.NoError(t, root.Execute())

			written, err := os.ReadFile(output)
			require.NoError(t, err)
			require.Contains(t, string(written), tt.want)
			require.Equal(t, tt.wantNote, bytes.Contains(stderr.Bytes(), []byte(postgresSizeNote)), stderr.String())
			require.Equal(t, tt.wantNote, bytes.Contains(written, []byte("# "+postgresSizeNote)), "the file can be used later on another install")
		})
	}
}

func TestPostgresStorageIsOnlyForADatabaseInTheRelease(t *testing.T) {
	inside := (&answers{postgresMode: "internal", postgresStorage: "50Gi"}).values()
	size, _ := valuesAt(inside, "postgresql.internal.storage")
	require.Equal(t, "50Gi", size)

	outside := (&answers{postgresMode: "external", postgresStorage: "50Gi"}).values()
	_, ok := valuesAt(outside, "postgresql.internal.storage")
	require.False(t, ok)
}

func TestSetupKeepsTheDatabaseSizeOfTheFiles(t *testing.T) {
	final := map[string]any{}
	file := map[string]any{"postgresql": map[string]any{"internal": map[string]any{"storage": "200Gi"}}}
	for _, layer := range []map[string]any{(&answers{postgresMode: "internal", postgresStorage: "50Gi"}).values(), file} {
		mergeValues(final, deepCopyValues(layer))
	}

	size, _ := valuesAt(final, "postgresql.internal.storage")
	require.Equal(t, "200Gi", size)
}

const (
	postgresDown  = `{"kind":"StatefulSet","metadata":{"name":"nullify-postgresql","generation":1},"spec":{"replicas":1},"status":{"replicas":1}}`
	postgresNew   = `{"kind":"StatefulSet","metadata":{"name":"nullify-postgresql","generation":2},"spec":{"replicas":1},"status":{"replicas":1}}`
	postgresReady = `{"kind":"StatefulSet","metadata":{"name":"nullify-postgresql"},"spec":{"replicas":1},"status":{"replicas":1,"readyReplicas":1,"updatedReplicas":1}}`
)

// TestPlanMigrationsWithAStoppedDatabase makes the plan fail each time that it
// runs, as it does when the database does not answer.
func TestPlanMigrationsWithAStoppedDatabase(t *testing.T) {
	const (
		repair = "nullify selfhosted config set postgresql.internal.<setting>=<value> --apply"
		pod    = "delete pod nullify-postgresql-0"
		unlike = "cannot prove that this change keeps the migrations"
	)
	release := func(image string) *chartValues {
		return &chartValues{facts: chartFacts{SchemaRunnerImage: image, Version: "1.2.0"}}
	}
	for _, tt := range []struct {
		name        string
		change      *postgresChange
		installed   *chartValues
		target      string
		database    response
		wantErr     error
		want        []string
		notWant     string
		wantPlan    int
		wantRepairs *postgresChange
	}{
		{name: "a change that repairs the database", change: &postgresChange{repairs: true}, installed: release("n/a"), target: "n/a", database: response{out: postgresDown}, notWant: repair, wantRepairs: &postgresChange{repairs: true}},
		{name: "the database stops after the first read", change: &postgresChange{}, installed: release("n/a"), target: "n/a", database: response{out: postgresDown}, notWant: repair, wantRepairs: &postgresChange{repairs: true}},
		{name: "the database stops while the plan runs", change: &postgresChange{}, installed: release("n/a"), target: "n/a", database: response{out: postgresReady, next: postgresDown}, notWant: repair, wantPlan: 1, wantRepairs: &postgresChange{repairs: true}},
		{name: "a repair that also moves the image to another registry", change: &postgresChange{repairs: true}, installed: release("old.example/n/schema-runner:1"), target: "new.example/n/schema-runner:1", database: response{out: postgresDown}, notWant: repair, wantRepairs: &postgresChange{repairs: true}},
		{name: "a repair with other migrations", change: &postgresChange{repairs: true}, installed: release("n/a"), target: "n/b", database: response{out: postgresDown}, wantErr: ErrCommand, want: []string{unlike}, notWant: repair, wantPlan: 1, wantRepairs: &postgresChange{repairs: true}},
		{name: "a repair of a release without the image", change: &postgresChange{repairs: true}, installed: release(""), database: response{out: postgresDown}, wantErr: ErrCommand, want: []string{unlike}, notWant: repair, wantPlan: 1, wantRepairs: &postgresChange{repairs: true}},
		{name: "a repair of a release that cannot be read", change: &postgresChange{repairs: true}, target: "n/a", database: response{out: postgresDown}, wantErr: ErrCommand, want: []string{unlike}, notWant: repair, wantPlan: 1, wantRepairs: &postgresChange{repairs: true}},
		{name: "another change while the database is stopped", installed: release("n/a"), target: "n/a", database: response{out: postgresDown}, wantErr: ErrCommand, want: []string{repair, pod}, notWant: unlike, wantPlan: 1},
		{name: "a change of a ready database", change: &postgresChange{}, installed: release("n/a"), target: "n/a", database: response{out: postgresReady}, wantErr: ErrCommand, notWant: repair, wantPlan: 1, wantRepairs: &postgresChange{}},
		{name: "the database is ready", installed: release("n/a"), target: "n/a", database: response{out: postgresReady}, wantErr: ErrCommand, notWant: repair, wantPlan: 1},
		{name: "a database outside the release", installed: release("n/a"), target: "n/a", wantErr: ErrCommand, notWant: repair, wantPlan: 1},
		{name: "the database cannot be read", installed: release("n/a"), target: "n/a", database: response{exit: 1, stderr: "Forbidden"}, wantErr: ErrCommand, want: []string{"read StatefulSet nullify-postgresql"}, notWant: repair, wantPlan: 1},
	} {
		t.Run(tt.name, func(t *testing.T) {
			tt.database.match = "kubectl*get statefulset nullify-postgresql *"
			calls := fakeToolsWithInput(t, []response{tt.database, {match: "helm*--dry-run=client*", exit: 1, stderr: "connection refused"}})
			u := &upgradeRun{k: testKube(), values: release(tt.target), o: upgradeOptions{postgresChange: tt.change, release: releaseOptions{chart: chartSource{ref: "/chart"}}}}

			err := u.planMigrations(t.Context(), tt.installed)

			require.ErrorIs(t, err, tt.wantErr)
			for _, want := range tt.want {
				require.ErrorContains(t, err, want)
			}
			require.NotContains(t, fmt.Sprint(err), tt.notWant)
			require.Len(t, callsWith(t, calls, "--dry-run=client"), tt.wantPlan)
			require.Equal(t, tt.wantRepairs, tt.change)
		})
	}
}

// TestARepairGoesOnBesideTheMigrationJobThatWaitsForTheDatabase has an active
// migration Job in each case.
func TestARepairGoesOnBesideTheMigrationJobThatWaitsForTheDatabase(t *testing.T) {
	for _, tt := range []struct {
		name     string
		change   *postgresChange
		target   string
		database string
		wantErr  error
	}{
		{name: "a repair that keeps the Job", change: &postgresChange{repairs: true}, target: "a", database: postgresDown},
		{name: "a repair that replaces the Job", change: &postgresChange{repairs: true}, target: "b", database: postgresDown, wantErr: ErrMigrationRunning},
		{name: "the database is ready again", change: &postgresChange{repairs: true}, target: "a", database: postgresReady, wantErr: ErrMigrationRunning},
		{name: "a change of a database that is ready", change: &postgresChange{}, target: "a", database: postgresReady, wantErr: ErrMigrationRunning},
		{name: "another change", target: "a", database: postgresDown, wantErr: ErrMigrationRunning},
	} {
		t.Run(tt.name, func(t *testing.T) {
			fakeTools(t, []response{
				{match: "kubectl*get statefulset nullify-postgresql *", out: tt.database},
				{match: "kubectl*get jobs*,app.kubernetes.io/component=migrate -o json", out: `{"items":[{"metadata":{"name":"nullify-migrate-abc"},"status":{"active":1}}]}`},
				{match: "helm*get values*", out: `{"platform":"eks","domain":"a.example"}`},
				{match: "helm*get metadata*", out: deployed},
				{match: "helm*get manifest*", out: "kind: ConfigMap\nmetadata: {name: nullify-operator}\ndata: {facts.json: '{\"migrationKey\":\"a\"}'}\n"},
				{match: "kubectl*get configmap nullify-operator*", out: `{"data":{"facts.json":"{\"migrationKey\":\"a\"}"}}`},
			})
			u := &upgradeRun{k: testKube(), values: &chartValues{facts: chartFacts{MigrationKey: tt.target}}, o: upgradeOptions{postgresChange: tt.change}}

			require.ErrorIs(t, u.checkNoMigrationRunning(t.Context()), tt.wantErr)
		})
	}
}

// TestAFailedRepairOfTheDatabaseKeepsTheNewValues makes each change fail after
// the start of helm upgrade.
func TestAFailedRepairOfTheDatabaseKeepsTheNewValues(t *testing.T) {
	const (
		keeps    = "Release nullify keeps the new values, because PostgreSQL had no ready Pod before the change. Revision 3 has the earlier values"
		unknown  = "Release nullify can have the new values: the CLI could not read it"
		noWay    = "It cannot prove that revision 3 does: PostgreSQL had no ready Pod with its settings"
		back     = "runs revision 3 with the earlier values again"
		noPlan   = "migrate plan skipped: PostgreSQL is not ready"
		facts    = `{\"schemaRunnerImage\":\"r/schema-runner:1\",\"version\":\"1.2.0\",\"publicURL\":{\"ui\":\"https://a.example\"}}`
		manifest = `kind: ConfigMap\nmetadata: {name: nullify-operator}\ndata: {facts.json: '` + facts + `'}\n---\nkind: StatefulSet\nmetadata: {name: nullify-postgresql}\nspec: {memory: LIMIT}\n`
		revision = `{"version":3,"info":{"status":"deployed"}}`
		failed   = `{"version":4,"info":{"status":"failed"}}`
		again    = "Release nullify keeps these values: the CLI does not roll back to revision 4, which helm did not complete"
		repair   = "postgresql.internal.resources.limits.memory=2Gi"
	)
	for _, tt := range []struct {
		name          string
		change        string
		limit         string
		metadata      string
		before        string
		database      response
		after         string
		rollback      response
		wantErr       error
		want          string
		wantNoPlan    int
		wantRollbacks int
		wantLong      int
	}{
		{name: "helm deployed the repair", database: response{out: postgresDown, next: postgresNew}, after: `{"version":4,"info":{"status":"deployed"}}`, wantErr: ErrCommand, want: keeps, wantNoPlan: 1, wantLong: 1},
		{name: "helm deployed settings that the database had already", database: response{out: postgresDown}, after: `{"version":4,"info":{"status":"deployed"}}`, wantErr: ErrCommand, want: keeps, wantNoPlan: 1, wantLong: 1},
		{name: "helm did not run", database: response{out: postgresDown, next: "no JSON"}, after: revision, wantErr: ErrCommand, want: "step ", wantNoPlan: 1, wantLong: 1},
		{name: "the same values after a revision that failed", change: "domain=a.example", limit: "12Mi", metadata: `{"version":"1.2.0","revision":4,"status":"failed"}`, before: failed, database: response{out: postgresDown}, after: failed, wantErr: ErrCommand, want: again, wantNoPlan: 1, wantLong: 1},
		{name: "the same values, and helm deployed them", change: "domain=a.example", limit: "12Mi", metadata: `{"version":"1.2.0","revision":4,"status":"failed"}`, before: failed, database: response{out: postgresDown}, after: `{"version":5,"info":{"status":"deployed"}}`, wantErr: ErrCommand, want: "had no ready Pod before the change. If helm did not complete", wantNoPlan: 1, wantLong: 1},
		{name: "a hook failed after the repair", database: response{out: postgresDown, next: postgresNew}, after: failed, wantErr: ErrCommand, want: keeps, wantNoPlan: 1, wantLong: 1},
		{name: "the database cannot be read after the failure", database: response{out: postgresDown, next: "no JSON"}, after: failed, wantErr: ErrCommand, want: unknown, wantNoPlan: 1, wantLong: 1},
		{name: "helm did not apply the repair", database: response{out: postgresDown}, after: failed, wantErr: ErrRolledBack, want: back, wantNoPlan: 1, wantRollbacks: 1, wantLong: 2},
		{name: "helm did not apply the repair and the rollback fails", database: response{out: postgresDown}, after: failed, rollback: response{exit: 1, stderr: "timed out"}, wantErr: ErrCommand, want: noWay, wantNoPlan: 1, wantRollbacks: 1, wantLong: 1},
		{name: "the database was ready before the change", database: response{out: postgresReady}, after: `{"version":4,"info":{"status":"deployed"}}`, wantErr: ErrRolledBack, want: back, wantRollbacks: 1, wantLong: 3},
	} {
		t.Run(tt.name, func(t *testing.T) {
			testHome(t)
			runHolder(t, "me@host/run-1")
			tt.database.match, tt.rollback.match = "kubectl*get statefulset nullify-postgresql *", "helm*rollback nullify 3*"
			calls := fakeToolsWithInput(t, []response{
				tt.database,
				tt.rollback,
				{match: "kubectl*nullify get deployment,statefulset,daemonset *", out: `{"items":[` + postgresReady + `]}`},
				{match: "helm*upgrade nullify *--timeout*", exit: 1, stderr: "timed out"},
				{match: "helm*status nullify --output json", out: cmp.Or(tt.before, revision), next: tt.after},
				{match: "helm*history nullify*", out: `[{"revision":3,"status":"deployed","chart":"nullify-1.2.0"}]`},
				{match: "helm*list*", out: installed},
				{match: "kubectl*version --output=json*", out: `{"serverVersion":{"major":"1","minor":"32","gitVersion":"v1.32.2"}}`},
				{match: "helm*get values*", out: `{"platform":"eks","domain":"a.example","admin":{"email":"admin@example.com"}}`},
				{match: "helm*get metadata*", out: cmp.Or(tt.metadata, deployed)},
				{match: "helm*--dry-run=client*", out: `{"manifest":"` + strings.Replace(manifest, "LIMIT", cmp.Or(tt.limit, "2Gi"), 1) + `","chart":{"metadata":{"version":"1.2.0"},"values":{"platform":"eks","domain":"a.example","webhooks":"direct","advanced":{"install":{"testInstall":true}},"admin":{"email":"admin@example.com"}}}}`},
				{match: "helm*get manifest*", out: strings.NewReplacer("LIMIT", "12Mi", `\n`, "\n", `\"`, `"`).Replace(manifest)},
				{match: "kubectl*get configmap nullify-operator*", out: `{"data":{"facts.json":"` + facts + `"}}`},
				{match: "kubectl*get secret nullify-generated*", out: generatedSecret(t, secretLabels("nullify"))},
				{match: "kubectl*get secret nullify-license*", out: licenseSecretJSON(t, euGatewayLicense)},
				{match: "kubectl*get runtimeclass*", out: "runsc"},
				{match: "kubectl*get secret*"},
				{match: "kubectl*get *", out: `{"items":[]}`},
			})
			_, warnings, err := runSelfhosted(t, Options{}, "--kube-context", "prod", "config", "set", cmp.Or(tt.change, repair), "--chart", "/chart", "--apply", "--yes")

			require.ErrorIs(t, err, tt.wantErr)
			require.ErrorContains(t, err, tt.want)
			require.Equal(t, tt.wantNoPlan, strings.Count(warnings, noPlan))
			require.Len(t, callsWith(t, calls, "helm --kube-context prod --namespace nullify rollback nullify 3"), tt.wantRollbacks)
			require.Len(t, callsWith(t, calls, "--timeout 45m"), tt.wantLong, "the change, a rollback to a revision that was ready, and the licence values after a rollback")
		})
	}
}

// TestConfigSetWarnsWhenItRepairsTheDatabase checks the preview of a change of
// the bundled PostgreSQL and of another workload.
func TestConfigSetWarnsWhenItRepairsTheDatabase(t *testing.T) {
	const warning = "warning: PostgreSQL (statefulset/nullify-postgresql) is not ready, and this change gives it new settings"
	for _, tt := range []struct {
		name     string
		changed  string
		database string
		want     int
	}{
		{name: "the database is stopped", changed: "nullify-postgresql", database: postgresDown, want: 1},
		{name: "the database is ready", changed: "nullify-postgresql", database: postgresReady},
		{name: "the change is for another StatefulSet", changed: "nullify-minio", database: postgresDown},
	} {
		t.Run(tt.name, func(t *testing.T) {
			testHome(t)
			manifest := `kind: ConfigMap\nmetadata: {name: nullify-operator}\ndata: {facts.json: '{}'}\n---\nkind: StatefulSet\nmetadata: {name: ` + tt.changed + `}\nspec: {memory: LIMIT}\n`
			fakeToolsWithInput(t, []response{
				{match: "kubectl*get statefulset nullify-postgresql *", out: tt.database},
				{match: "helm*list*", out: installed},
				{match: "helm*get values*", out: `{"platform":"eks","domain":"a.example","admin":{"email":"admin@example.com"}}`},
				{match: "helm*get metadata*", out: deployed},
				{match: "helm*--dry-run=client*", out: `{"manifest":"` + strings.Replace(manifest, "LIMIT", "2Gi", 1) + `","chart":{"metadata":{"version":"1.2.0"},"values":{"platform":"eks","domain":"a.example","admin":{"email":"admin@example.com"}}}}`},
				{match: "helm*get manifest*", out: strings.ReplaceAll(strings.Replace(manifest, "LIMIT", "12Mi", 1), `\n`, "\n")},
				{match: "kubectl*get secret nullify-license*", out: licenseSecretJSON(t, euGatewayLicense)},
			})
			_, warnings, err := runSelfhosted(t, Options{}, "--kube-context", "prod", "config", "set", "postgresql.internal.resources.limits.memory=2Gi", "--chart", "/chart")

			require.NoError(t, err)
			require.Equal(t, tt.want, strings.Count(warnings, warning))
		})
	}
}

// TestConfigSetOfTheSameValues gives the values that the release has already.
func TestConfigSetOfTheSameValues(t *testing.T) {
	const (
		manifest = `kind: ConfigMap\nmetadata: {name: nullify-operator}\ndata: {facts.json: '{}'}\n`
		same     = "No setting changes: the release already has these values."
		again    = "helm did not complete revision 4: --apply gives them to it again"
		stopped  = "its PostgreSQL has no ready Pod. If the Pod of PostgreSQL still has the earlier settings"
	)
	for _, tt := range []struct {
		name, status, database string
		args                   []string
		wantErr                error
		want                   string
	}{
		{name: "helm completed the revision", status: "deployed", database: postgresReady, want: same},
		{name: "helm completed the revision, apply", status: "deployed", database: postgresReady, args: []string{"--apply", "--yes"}, want: same},
		{name: "a database outside the release", status: "deployed", args: []string{"--apply", "--yes"}, want: same},
		{name: "the database is stopped", status: "deployed", database: postgresDown, args: []string{"--apply", "--yes"}, wantErr: ErrChecksFailed, want: stopped},
		{name: "helm did not complete the revision", status: "failed", database: postgresReady, want: again},
		{name: "helm did not complete the revision, JSON", status: "failed", database: postgresReady, args: []string{"--output", "json"}, want: again},
	} {
		t.Run(tt.name, func(t *testing.T) {
			testHome(t)
			fakeToolsWithInput(t, []response{
				{match: "kubectl*get statefulset nullify-postgresql *", out: tt.database},
				{match: "helm*list*", out: installed},
				{match: "helm*get values*", out: `{"platform":"eks","domain":"a.example","admin":{"email":"admin@example.com"}}`},
				{match: "helm*get metadata*", out: `{"version":"1.2.0","revision":4,"status":"` + tt.status + `"}`},
				{match: "helm*--dry-run=client*", out: `{"manifest":"` + manifest + `","chart":{"metadata":{"version":"1.2.0"},"values":{"platform":"eks","domain":"a.example","admin":{"email":"admin@example.com"}}}}`},
				{match: "helm*get manifest*", out: strings.ReplaceAll(manifest, `\n`, "\n")},
				{match: "kubectl*get secret nullify-license*", out: licenseSecretJSON(t, euGatewayLicense)},
			})
			stdout, stderr, err := runSelfhosted(t, Options{}, append([]string{"--kube-context", "prod", "config", "set", "domain=a.example", "--chart", "/chart"}, tt.args...)...)

			require.ErrorIs(t, err, tt.wantErr)
			require.Contains(t, stdout+stderr+fmt.Sprint(err), tt.want)
		})
	}
}
