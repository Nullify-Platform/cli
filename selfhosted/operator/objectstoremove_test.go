package operator

import (
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestObjectStoreMoveNeedsAStoreThatTheCopyCanWrite(t *testing.T) {
	store := func(mode, provider, auth string) *chartValues {
		values := &chartValues{}
		values.ObjectStore.Mode, values.ObjectStore.External.Provider, values.ObjectStore.External.Auth = mode, provider, auth
		return values
	}
	inCluster := store("internal", "", "")
	for _, tt := range []struct {
		name             string
		current, planned *chartValues
		wantErr          error
	}{
		{name: "S3 with access keys", current: inCluster, planned: store("external", "s3", "accessKey")},
		{name: "another S3 store with access keys", current: inCluster, planned: store("external", "s3Compatible", "accessKey")},
		{name: "workload identity", current: inCluster, planned: store("external", "s3", "workloadIdentity"), wantErr: ErrInvalidOption},
		{name: "Azure Blob Storage", current: inCluster, planned: store("external", "azureBlob", "accessKey"), wantErr: ErrInvalidOption},
		{name: "the store stays in the cluster", current: inCluster, planned: inCluster, wantErr: ErrInvalidOption},
		{name: "the store is already outside", current: store("external", "s3", "accessKey"), planned: store("external", "s3", "accessKey"), wantErr: ErrInvalidOption},
	} {
		t.Run(tt.name, func(t *testing.T) {
			require.ErrorIs(t, checkObjectStoreMove(tt.current, tt.planned), tt.wantErr)
		})
	}
}

// TestUpgradeMovesTheObjectStore copies the files between the stop of the
// workloads and helm upgrade. When the copy fails, the release runs again on its
// earlier store.
func TestUpgradeMovesTheObjectStore(t *testing.T) {
	const (
		stop   = "patch deployment/nullify-api"
		copies = `--set-json advanced.objectStore.moveTo={"endpoint":"https://s3.test","region":"","existingSecret":"files","buckets":{"A":"new"}}`
		wait   = "get job nullify-objectstore-move -o json"
		helm   = "--timeout 45m"
	)
	planned := strings.Replace(plannedExternal, "'{}'", `'{\"blob\":{\"endpoint\":\"https://s3.test\",\"secret\":\"files\",\"buckets\":{\"A\":\"new\"}}}'`, 1)
	planned = strings.Replace(planned, `"objectStore":{"mode":"external"}`, `"objectStore":{"mode":"external","external":{"provider":"s3","auth":"accessKey"}}`, 1)
	chart := chartArchive(t, nil)
	for _, tt := range []struct {
		name      string
		condition string
		wantOrder []string
		wantHelm  bool
		wantState string
		wantErr   error
	}{
		{name: "every file is copied", condition: "Complete", wantOrder: []string{stop, copies, wait, helm}, wantHelm: true, wantState: journalDone},
		{name: "a file is missing", condition: "Failed", wantOrder: []string{stop, copies, wait}, wantState: journalAborted, wantErr: ErrCommand},
	} {
		t.Run(tt.name, func(t *testing.T) {
			c := newUpgradeCluster(t, chart, "",
				response{match: "helm*get values*", out: `{"postgresql":{"mode":"external"},"objectStore":{"mode":"internal"}}`},
				response{match: "helm*--set-json*--dry-run=client*", out: `{"manifest":"kind: Job\nmetadata: {name: nullify-objectstore-move}\nspec: {activeDeadlineSeconds: 60}\n"}`},
				response{match: "helm*--dry-run=client*", out: planned},
				response{match: "kubectl*" + wait, out: `{"status":{"conditions":[{"type":"` + tt.condition + `","status":"True"}]}}`})
			c.set(t, "cronjobs", "active")
			c.set(t, "result", helmWorks)
			o := upgradeOptions{release: releaseOptions{chart: chartSource{ref: c.chart}, timeout: "45m", skipPreflight: true}, moveObjectStore: true,
				noBackup: true, skipVerify: true, apply: true, yes: true, confirmRelease: testConfirmation, cliVersion: "0.44.0"}

			err := runUpgrade(t.Context(), testKube(), strings.NewReader(""), o, nil)

			require.ErrorIs(t, err, tt.wantErr)
			log := loggedCalls(t, filepath.Join(c.dir, "calls.log"))
			at := -1
			for _, call := range tt.wantOrder {
				at += indexOf(t, log[at+1:], call) + 1
			}
			require.Equal(t, tt.wantHelm, strings.Contains(strings.Join(c.events(t), " "), "helm"))
			require.Equal(t, tt.wantState, c.journal(t).State)
			c.requireRuns(t)
		})
	}
}
