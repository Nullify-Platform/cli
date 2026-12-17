package operator

import (
	"fmt"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestCheckVolumeSizes(t *testing.T) {
	planned := func(size string) *chartValues {
		return &chartValues{manifest: fmt.Sprintf("kind: StatefulSet\nmetadata: {name: nullify-postgresql}\n"+
			"spec: {volumeClaimTemplates: [{metadata: {name: data}, spec: {resources: {requests: {storage: %s}}}}]}\n", size)}
	}
	const installed = `{"items":[{"metadata":{"name":"nullify-postgresql"},"spec":{"volumeClaimTemplates":[{"metadata":{"name":"data"},"spec":{"resources":{"requests":{"storage":"20Gi"}}}}]}}]}`
	claims := func(size string) string {
		return `{"items":[{"metadata":{"name":"data-nullify-postgresql-0"},"spec":{"storageClassName":"gp3","resources":{"requests":{"storage":"` + size + `"}}}},
{"metadata":{"name":"data-nullify-postgresql-backup-0"},"spec":{"storageClassName":"fixed"}}]}`
	}
	const recreate = `  1. kubectl --context prod --namespace nullify delete statefulset nullify-postgresql --cascade=orphan   (its Pods and volumes stay)
  2. this command again`
	const steps = `  1. kubectl --context prod --namespace nullify patch pvc data-nullify-postgresql-0 --type merge --patch '{"spec":{"resources":{"requests":{"storage":"50Gi"}}}}'
  2. kubectl --context prod --namespace nullify get pvc   (wait until CAPACITY shows the new size)
  3. kubectl --context prod --namespace nullify delete statefulset nullify-postgresql --cascade=orphan   (its Pods and volumes stay)
  4. this command again, with --apply: it makes the StatefulSet again with the new size`

	for _, tt := range []struct {
		name, size, sets, claim, expands string
		want                             string
	}{
		{name: "the same size in another unit", size: "20480Mi", sets: installed},
		{name: "a StatefulSet that the operator deleted", size: "50Gi", sets: `{"items":[]}`},
		{name: "a larger size", size: "50Gi", sets: installed, expands: "true", want: steps},
		{name: "a larger size on a fixed StorageClass", size: "50Gi", sets: installed, want: "data-nullify-postgresql-0 (StorageClass gp3)"},
		{name: "the claim has the planned size already", size: "40Gi", sets: installed, claim: "40Gi", want: recreate},
		{name: "the claim is larger than the planned size", size: "30Gi", sets: installed, claim: "40Gi", want: "data-nullify-postgresql-0 has 40Gi, the values make 30Gi"},
		{name: "the claim grew and the values did not change", size: "20Gi", sets: installed, claim: "40Gi"},
		{name: "a smaller size", size: "10Gi", sets: installed, want: "a volume cannot become smaller (StatefulSet nullify-postgresql volume data: 20Gi, the values make 10Gi)"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			fakeTools(t, []response{
				{match: "kubectl * get statefulset *", out: tt.sets},
				{match: "kubectl * get persistentvolumeclaims *", out: claims(firstNonEmpty(tt.claim, "20Gi"))},
				{match: "kubectl * get storageclass gp3 *", out: tt.expands},
			})

			err := checkVolumeSizes(t.Context(), testKube(), planned(tt.size))

			if tt.want == "" {
				require.NoError(t, err)
				return
			}
			require.ErrorIs(t, err, ErrInvalidOption)
			require.ErrorContains(t, err, tt.want)
		})
	}
}

func TestHelmRollbackPastAVolumeSize(t *testing.T) {
	const manifest = "kind: StatefulSet\nmetadata: {name: nullify-postgresql}\n" +
		"spec: {volumeClaimTemplates: [{metadata: {name: data}, spec: {resources: {requests: {storage: 20Gi}}}}]}\n"
	for size, deletes := range map[string]bool{"20Gi": false, "50Gi": true} {
		t.Run(size, func(t *testing.T) {
			calls := fakeTools(t, []response{
				{match: "helm * get manifest nullify --revision 3*", out: manifest},
				{match: "kubectl * get statefulset *", out: `{"items":[{"metadata":{"name":"nullify-postgresql"},"spec":{"volumeClaimTemplates":[{"metadata":{"name":"data"},"spec":{"resources":{"requests":{"storage":"` + size + `"}}}}]}}]}`},
			})

			require.NoError(t, orphanResizedSets(t.Context(), testKube(), 3))

			log := strings.Join(loggedCalls(t, calls), "\n")
			require.Equal(t, deletes, strings.Contains(log, "delete statefulset nullify-postgresql --cascade=orphan"), log)
		})
	}
}
