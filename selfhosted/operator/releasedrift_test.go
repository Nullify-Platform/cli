package operator

import (
	"bytes"
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestRefuseGitOps(t *testing.T) {
	for _, tt := range []struct{ name, metadata, want string }{
		{name: "helm", metadata: `{"labels":{"app.kubernetes.io/managed-by":"Helm"}}`},
		{name: "Flux", metadata: `{"labels":{"helm.toolkit.fluxcd.io/name":"nullify","helm.toolkit.fluxcd.io/namespace":"flux-system"}}`, want: "Flux (HelmRelease flux-system/nullify)"},
		{name: "Argo CD", metadata: `{"annotations":{"argocd.argoproj.io/tracking-id":"security:apps/Deployment:nullify/nullify-api"}}`, want: "Argo CD (application security)"},
		{name: "Argo CD by label", metadata: `{"labels":{"argocd.argoproj.io/instance":"security"}}`, want: "Argo CD (application security)"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			fakeTools(t, []response{{match: "kubectl *get deployment *", out: `{"items":[{"metadata":` + tt.metadata + `}]}`}})

			err := refuseGitOps(t.Context(), testKube())

			if tt.want == "" {
				require.NoError(t, err)
				require.ErrorIs(t, missingRelease(t.Context(), testKube(), ""), ErrReleaseMissing)
				return
			}
			require.ErrorIs(t, err, ErrInvalidOption)
			require.ErrorContains(t, err, tt.want)
			require.ErrorContains(t, missingRelease(t.Context(), testKube(), ""), "Git repository", "helm has no release when Argo CD renders the chart")
		})
	}
}

func TestNoteDroppedValuesPrintsNoValue(t *testing.T) {
	fakeTools(t, []response{{match: "helm *get values*", out: `{"domain":"a.example","identity":{"scopes":["openid"]},"licenseKey":"s3cret","extra":"kept"}`}})
	dir := t.TempDir()
	files, license := filepath.Join(dir, "values.yaml"), filepath.Join(dir, "license.yaml")
	require.NoError(t, os.WriteFile(files, []byte("domain: b.example\nextra: kept\n"), 0o600))
	require.NoError(t, os.WriteFile(license, []byte("licenseKey: s3cret\n"), 0o600))
	var stderr bytes.Buffer
	k := testKube()
	k.stderr = &stderr

	noteDroppedValues(t.Context(), k, releaseOptions{values: []string{files}, licenseValues: license})

	require.Contains(t, stderr.String(), "defaults of the chart: identity")
	require.NotContains(t, stderr.String(), "domain")
	require.NotContains(t, stderr.String(), "s3cret")
}

func TestNoteDroppedValuesWithDottedKeys(t *testing.T) {
	for _, tt := range []struct {
		name  string
		files string
		want  string
	}{
		{name: "dotted key with a changed value", files: "advanced:\n  jobs:\n    nodeSelector:\n      nullify.io/pool: tasks\n"},
		{name: "dotted key left out", files: "advanced:\n  jobs:\n    nodeSelector:\n      zone: a\n",
			want: "nullify selfhosted: NOTE: your values files leave out settings that release nullify has now, so they go back to the defaults of the chart: advanced.jobs.nodeSelector.nullify\\.io/pool\n"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			fakeTools(t, []response{{match: "helm *get values*", out: `{"advanced":{"jobs":{"nodeSelector":{"nullify.io/pool":"jobs"}}}}`}})
			files := filepath.Join(t.TempDir(), "values.yaml")
			require.NoError(t, os.WriteFile(files, []byte(tt.files), 0o600))
			var stderr bytes.Buffer
			k := testKube()
			k.stderr = &stderr

			noteDroppedValues(t.Context(), k, releaseOptions{values: []string{files}})

			require.Equal(t, tt.want, stderr.String())
		})
	}
}

func TestNoteUnscheduledPods(t *testing.T) {
	fakeTools(t, []response{{match: "kubectl *get pods*", out: `{"items":[
		{"metadata":{"name":"scan-1"},"status":{"phase":"Pending","conditions":[{"type":"PodScheduled","status":"False","reason":"Unschedulable","message":"0/3 nodes are available: 3 Insufficient cpu."}]}},
		{"metadata":{"name":"api-1"},"status":{"phase":"Running"}}]}`}})
	var stderr bytes.Buffer
	k := testKube()
	k.stderr = &stderr

	noteUnscheduledPods(t.Context(), k, &chartValues{})

	require.Contains(t, stderr.String(), "scan-1 (0/3 nodes are available: 3 Insufficient cpu.)")
	require.NotContains(t, stderr.String(), "api-1")
}

func TestCheckGitOpsRecovery(t *testing.T) {
	const flux = `{"items":[{"metadata":{"labels":{"helm.toolkit.fluxcd.io/name":"nullify","helm.toolkit.fluxcd.io/namespace":"flux-system"}}}]}`
	for _, tt := range []struct {
		name, deployments, helmRelease, want string
	}{
		{name: "helm alone", deployments: `{"items":[{"metadata":{}}]}`},
		{name: "Flux suspended", deployments: flux, helmRelease: `{"spec":{"suspend":true}}`},
		{name: "Flux active", deployments: flux, helmRelease: `{"spec":{}}`, want: "flux suspend helmrelease nullify --namespace flux-system"},
		{name: "Argo CD", deployments: `{"items":[{"metadata":{"labels":{"argocd.argoproj.io/instance":"security"}}}]}`, want: "Turn off the automatic sync"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			fakeTools(t, []response{
				{match: "kubectl * get deployment *", out: tt.deployments},
				{match: "kubectl * get helmreleases.helm.toolkit.fluxcd.io nullify --namespace flux-system -o json", out: tt.helmRelease},
			})

			err := checkGitOpsRecovery(t.Context(), testKube())

			if tt.want == "" {
				require.NoError(t, err)
				return
			}
			require.ErrorIs(t, err, ErrInvalidOption)
			require.ErrorContains(t, err, tt.want)
		})
	}
}
