package operator

import (
	"io"
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestCheckClusterObjects(t *testing.T) {
	const (
		role  = `{"apiVersion":"rbac.authorization.k8s.io/v1","kind":"ClusterRole","metadata":{"name":"nullify-tokens"}}`
		class = `{"apiVersion":"scheduling.k8s.io/v1","kind":"PriorityClass","metadata":{"name":"nullify-platform"}}`
		local = `{"apiVersion":"v1","kind":"ConfigMap","metadata":{"name":"nullify"}}`
	)
	owned := func(kind, name, release, namespace string) string {
		return `{"kind":"` + kind + `","metadata":{"name":"` + name + `","annotations":{"meta.helm.sh/release-name":"` + release + `","meta.helm.sh/release-namespace":"` + namespace + `"}}}`
	}
	hook := func(release string) string {
		return `{"kind":"PriorityClass","metadata":{"name":"nullify-platform","labels":{"app.kubernetes.io/instance":"` + release + `"}}}`
	}

	for _, tt := range []struct {
		name, manifest, hooks, role, class string
		want                               []checkResult
	}{
		{name: "nothing outside the namespace", manifest: local},
		{name: "new names", manifest: role, hooks: class,
			want: []checkResult{{check: clusterObjectsCheck, status: statusPass, detail: "no other release has the names of the 2 objects without a namespace"}}},
		{name: "objects of this release", manifest: role, hooks: class, role: owned("ClusterRole", "nullify-tokens", "nullify", "nullify"), class: hook("nullify"),
			want: []checkResult{{check: clusterObjectsCheck, status: statusPass, detail: "no other release has the names of the 2 objects without a namespace"}}},
		{name: "a role of the same release name in another namespace", manifest: role, role: owned("ClusterRole", "nullify-tokens", "nullify", "trial"),
			want: []checkResult{{check: clusterObjectsCheck, status: statusFail, detail: "ClusterRole nullify-tokens belong to release nullify in namespace trial, and this release uses the same names",
				fix: "give this release another name (--release) or another Job namespace (advanced.jobs.namespace)"}}},
		{name: "a PriorityClass of another release", manifest: role, hooks: class, class: hook("trial"),
			want: []checkResult{{check: clusterObjectsCheck, status: statusWarn, detail: "PriorityClass nullify-platform belong to release trial, and this release uses the same names",
				fix: "install or upgrade to a release whose PriorityClasses have the name of the namespace and the release, or set advanced.jobs.priorityClasses.create=false on this release"}}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			fakeTools(t, []response{
				{match: "kubectl*get clusterrole.rbac.authorization.k8s.io nullify-tokens*", out: tt.role},
				{match: "kubectl*get priorityclass.scheduling.k8s.io nullify-platform*", out: tt.class},
			})
			r := &report{out: io.Discard, table: true}

			checkClusterObjects(t.Context(), testKube(), &chartValues{manifest: tt.manifest, hooks: tt.hooks}, r)

			require.Equal(t, tt.want, r.results)
		})
	}
}

func TestPriorityClassesLeft(t *testing.T) {
	fakeTools(t, []response{{match: "kubectl*get priorityclasses --selector app.kubernetes.io/instance=nullify*",
		out: `{"items":[{"metadata":{"name":"nullify.nullify.platform"}},{"metadata":{"name":"trial.nullify.platform"}},{"metadata":{"name":"nullify-jobs-scan"}}]}`}})

	names, err := priorityClassesLeft(t.Context(), testKube())

	require.NoError(t, err)
	require.Equal(t, []string{"nullify-jobs-scan", "nullify.nullify.platform"}, names)
}

func TestQuestionChoice(t *testing.T) {
	yesNo := question{choices: []string{"yes", "no"}}
	for _, tt := range []struct {
		answer, want string
		question     question
	}{
		{answer: "y", want: "yes", question: yesNo},
		{answer: "N", want: "no", question: yesNo},
		{answer: "Yes", want: "yes", question: yesNo},
		{answer: "", want: "", question: yesNo},
		{answer: "maybe", want: "maybe", question: yesNo},
		{answer: "Direct", want: "direct", question: question{choices: []string{"direct", "relay"}}},
		{answer: "y", want: "y", question: question{choices: []string{"direct", "relay"}}},
	} {
		t.Run(tt.answer, func(t *testing.T) {
			require.Equal(t, tt.want, tt.question.choice(tt.answer))
		})
	}
}

func TestCheckPurgeHelm(t *testing.T) {
	for _, tt := range []struct {
		name, script, version string
		wantErr               error
	}{
		{name: "Helm 4 and a script for Helm 3", script: "helm list --all --short", version: "v4.0.1+g1", wantErr: ErrInvalidOption},
		{name: "Helm 3", script: "helm list --all --short", version: "v3.19.0+g1"},
		{name: "Helm 4 and a script for both", script: "helm status nullify", version: "v4.0.1+g1"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			chart := chartFixture(t)
			require.NoError(t, os.WriteFile(filepath.Join(chart, "scripts", purgeScriptName), []byte(tt.script), 0o700))
			fakeTools(t, []response{{match: "helm version --short", out: tt.version}})

			require.ErrorIs(t, checkPurgeHelm(t.Context(), chart), tt.wantErr)
		})
	}
}
