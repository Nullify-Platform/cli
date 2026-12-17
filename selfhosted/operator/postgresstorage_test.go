package operator

import (
	"testing"

	"github.com/stretchr/testify/require"
)

func TestSetupSizesTheDatabaseVolume(t *testing.T) {
	const installed = `{"spec":{"volumeClaimTemplates":[{"spec":{"resources":{"requests":{"storage":"20Gi"}}}}]}}`
	for _, tt := range []struct {
		name          string
		response      response
		releaseExists bool
		want          string
		wantErr       bool
	}{
		{name: "a new database", want: "50Gi"},
		{name: "an installed database keeps its size", response: response{out: installed}, releaseExists: true, want: "20Gi"},
		{name: "a first install that stopped keeps its size", response: response{out: installed}, want: "20Gi"},
		{name: "an installed database that cannot be read", response: response{exit: 1, stderr: "forbidden"}, releaseExists: true, wantErr: true},
	} {
		t.Run(tt.name, func(t *testing.T) {
			tt.response.match = "kubectl *get statefulset nullify-postgresql *"
			fakeTools(t, []response{tt.response})
			r := &setupRun{k: &kube{release: "nullify", namespace: "nullify"}, releaseExists: tt.releaseExists}

			got, err := r.postgresStorage(t.Context())

			if tt.wantErr {
				require.Error(t, err)
				return
			}
			require.NoError(t, err)
			require.Equal(t, tt.want, got)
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
