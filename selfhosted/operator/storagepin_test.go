package operator

import (
	"bytes"
	"testing"

	"github.com/stretchr/testify/require"
)

const plannedGP3 = `apiVersion: apps/v1
kind: StatefulSet
metadata:
  name: nullify-postgresql
spec:
  volumeClaimTemplates:
  - metadata:
      name: data
    spec:
      storageClassName: gp3
---
apiVersion: v1
kind: Service
metadata:
  name: nullify-api
`

const installedGP2 = `{"items":[{"kind":"StatefulSet","metadata":{"name":"nullify-postgresql"},
"spec":{"volumeClaimTemplates":[{"metadata":{"name":"data"},"spec":{"storageClassName":"gp2"}}]}}]}`

func TestPinStorageClassKeepsTheInstalledClass(t *testing.T) {
	fakeTools(t, []response{{match: "kubectl * get statefulset *", out: installedGP2}})
	var stderr bytes.Buffer
	k := &kube{namespace: "nullify", release: "nullify", stdout: &bytes.Buffer{}, stderr: &stderr}
	o := releaseOptions{}
	planned := &chartValues{manifest: plannedGP3}

	pinned, err := pinStorageClass(t.Context(), k, &o, planned)

	require.NoError(t, err)
	require.Equal(t, "gp2", pinned)
	require.Equal(t, []string{"advanced.storageClassName=gp2"}, o.set)
	require.Contains(t, stderr.String(), "StatefulSet nullify-postgresql volume data: gp2, the values make gp3")
}

func TestPinStorageClassKeepsTheValuesClass(t *testing.T) {
	calls := fakeTools(t, []response{{match: "kubectl * get statefulset *", out: installedGP2}})
	k := &kube{namespace: "nullify", release: "nullify", stdout: &bytes.Buffer{}, stderr: &bytes.Buffer{}}
	o := releaseOptions{}
	planned := &chartValues{manifest: plannedGP3}
	planned.Advanced.StorageClassName = "gp3"

	pinned, err := pinStorageClass(t.Context(), k, &o, planned)

	require.NoError(t, err)
	require.Empty(t, pinned)
	require.Empty(t, o.set)
	require.Empty(t, loggedCalls(t, calls))
}

func TestPinStorageClassNoChange(t *testing.T) {
	fakeTools(t, []response{{match: "kubectl * get statefulset *", out: installedGP2}})
	k := &kube{namespace: "nullify", release: "nullify", stdout: &bytes.Buffer{}, stderr: &bytes.Buffer{}}
	o := releaseOptions{}

	pinned, err := pinStorageClass(t.Context(), k, &o, &chartValues{manifest: `kind: StatefulSet
metadata:
  name: nullify-postgresql
spec:
  volumeClaimTemplates:
  - metadata:
      name: data
    spec:
      storageClassName: gp2
`})

	require.NoError(t, err)
	require.Empty(t, pinned)
	require.Empty(t, o.set)
}

func TestPinStorageClassRefusesMixedClasses(t *testing.T) {
	fakeTools(t, []response{{match: "kubectl * get statefulset *", out: `{"items":[
{"kind":"StatefulSet","metadata":{"name":"a"},"spec":{"volumeClaimTemplates":[{"metadata":{"name":"data"},"spec":{"storageClassName":"gp2"}}]}},
{"kind":"StatefulSet","metadata":{"name":"b"},"spec":{"volumeClaimTemplates":[{"metadata":{"name":"data"},"spec":{"storageClassName":"fast"}}]}}]}`},
		{match: "kubectl * get persistentvolumeclaims *", out: `{"items":[]}`}})
	k := &kube{namespace: "nullify", release: "nullify", stdout: &bytes.Buffer{}, stderr: &bytes.Buffer{}}
	o := releaseOptions{}
	manifest := "kind: StatefulSet\nmetadata: {name: a}\nspec: {volumeClaimTemplates: [{metadata: {name: data}, spec: {storageClassName: gp3}}]}\n---\n" +
		"kind: StatefulSet\nmetadata: {name: b}\nspec: {volumeClaimTemplates: [{metadata: {name: data}, spec: {storageClassName: gp3}}]}\n"

	_, err := pinStorageClass(t.Context(), k, &o, &chartValues{manifest: manifest})

	require.ErrorIs(t, err, ErrInvalidOption)
	require.ErrorContains(t, err, "StatefulSet a volume data: gp2")
	require.ErrorContains(t, err, "StatefulSet b volume data: fast")
}
