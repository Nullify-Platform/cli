package operator

import (
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

const (
	storageClasses = `{"items":[{"metadata":{"name":"gp3"},"provisioner":"ebs.csi.aws.com"},{"metadata":{"name":"gp2"},"provisioner":"kubernetes.io/aws-ebs"},{"metadata":{"name":"efs"},"provisioner":"efs.csi.aws.com"}]}`
	defaultClass   = `{"items":[{"metadata":{"name":"gp3","annotations":{"storageclass.kubernetes.io/is-default-class":"true"}},"provisioner":"ebs.csi.aws.com"}]}`
	ebsDriver      = `{"items":[{"metadata":{"name":"ebs.csi.aws.com"}}]}`
)

// volumeManifest is a render with a database, an object store and a shared
// claim, whose classes the caller gives.
func volumeManifest(database, objects, shared string) string {
	class := func(name string) string {
		if name == "" {
			return ""
		}
		return `"storageClassName":"` + name + `",`
	}
	return `{"kind":"StatefulSet","metadata":{"name":"nullify-postgresql","labels":{"app.kubernetes.io/component":"postgresql"}},"spec":{"volumeClaimTemplates":[{"metadata":{"name":"data"},"spec":{` + class(database) + `"accessModes":["ReadWriteOnce"]}}]}}
---
{"kind":"StatefulSet","metadata":{"name":"nullify-minio","labels":{"app.kubernetes.io/component":"minio"}},"spec":{"volumeClaimTemplates":[{"metadata":{"name":"data"},"spec":{` + class(objects) + `"accessModes":["ReadWriteOnce"]}}]}}
---
{"kind":"PersistentVolumeClaim","metadata":{"name":"nullify-cache"},"spec":{` + class(shared) + `"accessModes":["ReadWriteMany"]}}
`
}

func TestCheckStorage(t *testing.T) {
	for _, tt := range []struct {
		name, manifest, classes, drivers, claims string
		want                                     []checkResult
	}{
		{name: "every class exists", manifest: volumeManifest("gp3", "gp3", "efs"), classes: storageClasses,
			drivers: `{"items":[{"metadata":{"name":"ebs.csi.aws.com"}},{"metadata":{"name":"efs.csi.aws.com"}}]}`, claims: noItems,
			want: []checkResult{{check: volumesCheck, status: statusPass,
				detail: "3 volumes use StorageClass gp3 (ebs.csi.aws.com), StorageClass efs (efs.csi.aws.com). Not proved: that the cloud permissions and the quota let it make a volume"}}},
		{name: "the object store names no class and the cluster has no default", manifest: volumeManifest("gp3", "", "efs"), classes: storageClasses, drivers: ebsDriver, claims: noItems,
			want: []checkResult{{check: volumesCheck, status: statusFail,
				detail: "StatefulSet nullify-minio volume data: the values name no StorageClass, and the cluster has no default one",
				fix:    "set objectStore.internal.storageClassName=gp3"}}},
		{name: "a class that does not exist", manifest: volumeManifest("gp3", "fast", "efs"), classes: storageClasses, drivers: ebsDriver, claims: noItems,
			want: []checkResult{{check: volumesCheck, status: statusFail,
				detail: "StatefulSet nullify-minio volume data: StorageClass fast does not exist", fix: "set objectStore.internal.storageClassName=gp3"}}},
		{name: "a class without its driver", manifest: volumeManifest("gp2", "gp2", "efs"), classes: storageClasses, drivers: noItems, claims: noItems,
			want: []checkResult{
				{check: volumesCheck, status: statusFail, detail: "StatefulSet nullify-postgresql volume data: StorageClass gp2 needs the CSI driver ebs.csi.aws.com, and the cluster does not have it",
					fix: "set advanced.storageClassName=efs, or to another StorageClass of the cluster (gp3, gp2, efs)"},
				{check: volumesCheck, status: statusFail, detail: "StatefulSet nullify-minio volume data: StorageClass gp2 needs the CSI driver ebs.csi.aws.com, and the cluster does not have it",
					fix: "set objectStore.internal.storageClassName=efs, or to another StorageClass of the cluster (gp3, gp2, efs)"},
			}},
		{name: "a shared volume on a disk", manifest: volumeManifest("gp3", "gp3", "gp3"), classes: storageClasses, drivers: ebsDriver, claims: noItems,
			want: []checkResult{{check: volumesCheck, status: statusFail,
				detail: "PersistentVolumeClaim nullify-cache volume nullify-cache: the volume is shared between nodes, and StorageClass gp3 makes disks for one node",
				fix:    "set advanced.storageClassName=efs, or to another StorageClass of the cluster (gp3, gp2, efs)"}}},
		{name: "the claims are bound already", manifest: volumeManifest("", "", ""), classes: noItems, drivers: noItems,
			claims: `{"items":[{"metadata":{"name":"data-nullify-postgresql-0","namespace":"nullify"},"status":{"phase":"Bound"}},{"metadata":{"name":"data-nullify-minio-0","namespace":"nullify"},"status":{"phase":"Bound"}},{"metadata":{"name":"nullify-cache","namespace":"nullify"},"status":{"phase":"Bound"}}]}`,
			want:   []checkResult{{check: volumesCheck, status: statusPass, detail: "the claims of 3 volumes are bound"}}},
		{name: "a class for zones without a node", manifest: volumeManifest("zonal", "zonal", "zonal"),
			classes: `{"items":[{"metadata":{"name":"zonal"},"provisioner":"csi.acme.example","allowedTopologies":[{"matchLabelExpressions":[{"key":"topology.kubernetes.io/zone","values":["z9"]}]}]}]}`, drivers: noItems, claims: noItems,
			want: []checkResult{
				{check: volumesCheck, status: statusFail, detail: "StatefulSet nullify-postgresql volume data, PersistentVolumeClaim nullify-cache volume nullify-cache: StorageClass zonal makes volumes only in zones where the cluster has no node (allowedTopologies)",
					fix: "make a StorageClass whose driver runs in the cluster, then set advanced.storageClassName to its name"},
				{check: volumesCheck, status: statusFail, detail: "StatefulSet nullify-minio volume data: StorageClass zonal makes volumes only in zones where the cluster has no node (allowedTopologies)",
					fix: "make a StorageClass whose driver runs in the cluster, then set objectStore.internal.storageClassName to its name"},
			}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			fakeTools(t, []response{
				{match: "kubectl*get storageclasses*", out: tt.classes},
				{match: "kubectl*get csidrivers*", out: tt.drivers},
				{match: "kubectl*get nodes*", out: `{"items":[{"metadata":{"name":"n1","labels":{"topology.kubernetes.io/zone":"z1"}}}]}`},
				{match: "kubectl*get persistentvolumeclaims*", out: tt.claims},
			})
			values := valuesFrom(t, `{"platform":"eks","advanced":{"storageClassName":"gp3"}}`)
			values.manifest = tt.manifest
			r := &report{table: true}

			checkStorage(t.Context(), testKube(), values, r)

			require.Equal(t, tt.want, r.results)
		})
	}
}

// TestCheckVolumeTemplates gives the commands that repair an install whose
// object store has a class that never made a volume.
func TestCheckVolumeTemplates(t *testing.T) {
	const installed = `{"items":[{"metadata":{"name":"nullify-minio"},"spec":{"volumeClaimTemplates":[{"metadata":{"name":"data"},"spec":{"storageClassName":"gp2"}}]}}]}`
	const commands = "kubectl --context prod --namespace nullify delete statefulset nullify-minio && kubectl --context prod --namespace nullify delete pvc data-nullify-minio-0"
	for _, tt := range []struct {
		name, planned, phase string
		want                 []string
	}{
		{name: "the same class", planned: "gp2", phase: "Pending"},
		{name: "a claim that never got a volume", planned: "gp3", phase: "Pending",
			want: []string{"run " + commands + ", then the same command again. No claim has a volume yet, so this deletes no data"}},
		{name: "a claim that lost its volume", planned: "gp3", phase: "Lost",
			want: []string{"keep the installed class in the values. To change it, take a backup first, then run " + commands + ": this DELETES ALL DATA in the volumes of data-nullify-minio-0"}},
		{name: "a claim with data", planned: "gp3", phase: "Bound",
			want: []string{"keep the installed class in the values. To change it, take a backup first, then run " + commands + ": this DELETES ALL DATA in the volumes of data-nullify-minio-0"}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			calls := fakeTools(t, []response{
				{match: "kubectl*get statefulset*", out: installed},
				{match: "kubectl*get persistentvolumeclaims*", out: `{"items":[{"metadata":{"name":"data-nullify-minio-replica-0"},"status":{"phase":"Bound"}},{"metadata":{"name":"data-nullify-minio-0"},"status":{"phase":"` + tt.phase + `"}}]}`},
			})
			values := &chartValues{manifest: volumeManifest("gp3", tt.planned, "efs")}
			r := &report{table: true}

			checkVolumeTemplates(t.Context(), testKube(), values, r)

			var fixes []string
			for _, result := range r.results {
				fixes = append(fixes, result.fix)
			}
			require.Equal(t, tt.want, fixes)
			require.NotContains(t, strings.Join(loggedCalls(t, calls), "\n"), " delete ")
		})
	}
}
