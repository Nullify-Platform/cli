package operator

import (
	"bytes"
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
	postgresDown  = `{"kind":"StatefulSet","metadata":{"name":"nullify-postgresql"},"spec":{"replicas":1},"status":{"replicas":1}}`
	postgresReady = `{"kind":"StatefulSet","metadata":{"name":"nullify-postgresql"},"spec":{"replicas":1},"status":{"replicas":1,"readyReplicas":1}}`
)

// TestPlanMigrationsWithAStoppedDatabase makes the plan fail each time that it
// runs, as it does when the database does not answer.
func TestPlanMigrationsWithAStoppedDatabase(t *testing.T) {
	const (
		repair = "nullify selfhosted config set postgresql.internal.<setting>=<value> --apply"
		plan   = "--dry-run=client"
	)
	withKey := func(key string) *chartValues { return &chartValues{facts: chartFacts{MigrationKey: key}} }
	for _, tt := range []struct {
		name      string
		repairs   bool
		installed *chartValues
		target    string
		database  response
		wantErr   error
		want      string
		notWant   string
		wantPlan  int
	}{
		{name: "a change that repairs the database", repairs: true, installed: withKey("a"), target: "a", database: response{out: postgresDown}, notWant: repair},
		{name: "a repair with other migrations", repairs: true, installed: withKey("a"), target: "b", database: response{out: postgresDown}, wantErr: ErrCommand, want: repair, notWant: "read StatefulSet", wantPlan: 1},
		{name: "a repair of a release without a migration key", repairs: true, installed: withKey(""), database: response{out: postgresDown}, wantErr: ErrCommand, want: repair, notWant: "read StatefulSet", wantPlan: 1},
		{name: "a repair of a release that cannot be read", repairs: true, target: "a", database: response{out: postgresDown}, wantErr: ErrCommand, want: repair, notWant: "read StatefulSet", wantPlan: 1},
		{name: "another change while the database is stopped", installed: withKey("a"), target: "a", database: response{out: postgresDown}, wantErr: ErrCommand, want: repair, notWant: "read StatefulSet", wantPlan: 1},
		{name: "the database is ready", installed: withKey("a"), target: "a", database: response{out: postgresReady}, wantErr: ErrCommand, notWant: repair, wantPlan: 1},
		{name: "a database outside the release", installed: withKey("a"), target: "a", wantErr: ErrCommand, notWant: repair, wantPlan: 1},
		{name: "the database cannot be read", installed: withKey("a"), target: "a", database: response{exit: 1, stderr: "Forbidden"}, wantErr: ErrCommand, want: "read StatefulSet nullify-postgresql", notWant: repair, wantPlan: 1},
	} {
		t.Run(tt.name, func(t *testing.T) {
			tt.database.match = "kubectl*get statefulset nullify-postgresql *"
			calls := fakeToolsWithInput(t, []response{tt.database, {match: "helm*--dry-run=client*", exit: 1, stderr: "connection refused"}})
			u := &upgradeRun{k: testKube(), values: withKey(tt.target), o: upgradeOptions{repairsPostgres: tt.repairs, release: releaseOptions{chart: chartSource{ref: "/chart"}}}}

			err := u.planMigrations(t.Context(), tt.installed)

			require.ErrorIs(t, err, tt.wantErr)
			require.Contains(t, fmt.Sprint(err), tt.want)
			require.NotContains(t, fmt.Sprint(err), tt.notWant)
			require.Equal(t, tt.wantPlan, strings.Count(strings.Join(loggedCalls(t, calls), "\n"), plan))
		})
	}
}

// TestConfigSetWarnsWhenItRepairsTheDatabase checks the preview of a change of
// the bundled PostgreSQL and of another workload.
func TestConfigSetWarnsWhenItRepairsTheDatabase(t *testing.T) {
	const warning = "warning: the PostgreSQL of the release (statefulset/nullify-postgresql) is not ready, and this change gives it new settings"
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
			root, out := commandRoot(t, "--kube-context", "prod", "config", "set", "postgresql.internal.resources.limits.memory=2Gi", "--chart", "/chart")

			require.NoError(t, root.Execute())

			require.Equal(t, tt.want, strings.Count(out.String(), warning))
		})
	}
}
