package operator

import (
	"bytes"
	"os"
	"path/filepath"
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
