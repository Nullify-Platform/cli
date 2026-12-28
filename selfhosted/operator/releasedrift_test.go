package operator

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestReleaseOwnerFromMetadata(t *testing.T) {
	tests := []struct {
		name        string
		labels      map[string]string
		annotations map[string]string
		wantOwner   ReleaseOwner
		wantGitOps  bool
		wantString  string
	}{
		{
			name:       "nil labels and annotations",
			wantOwner:  ReleaseOwner{Mode: DeliveryCLI},
			wantString: "Helm",
		},
		{
			name:        "empty labels and annotations",
			labels:      map[string]string{},
			annotations: map[string]string{},
			wantOwner:   ReleaseOwner{Mode: DeliveryCLI},
			wantString:  "Helm",
		},
		{
			name:       "helm managed-by label",
			labels:     map[string]string{"app.kubernetes.io/managed-by": "Helm"},
			wantOwner:  ReleaseOwner{Mode: DeliveryCLI},
			wantString: "Helm",
		},
		{
			name:        "unrelated labels and annotations",
			labels:      map[string]string{"example.com/owner": "platform"},
			annotations: map[string]string{"example.com/note": "manual"},
			wantOwner:   ReleaseOwner{Mode: DeliveryCLI},
			wantString:  "Helm",
		},
		{
			name:       "Flux HelmRelease with namespace",
			labels:     map[string]string{"helm.toolkit.fluxcd.io/name": "nullify", "helm.toolkit.fluxcd.io/namespace": "flux-system"},
			wantOwner:  ReleaseOwner{Mode: DeliveryFlux, Namespace: "flux-system", Name: "nullify"},
			wantGitOps: true,
			wantString: "Flux (HelmRelease flux-system/nullify)",
		},
		{
			name:       "Flux HelmRelease without namespace",
			labels:     map[string]string{"helm.toolkit.fluxcd.io/name": "nullify"},
			wantOwner:  ReleaseOwner{Mode: DeliveryFlux, Name: "nullify"},
			wantGitOps: true,
			wantString: "Flux (HelmRelease /nullify)",
		},
		{
			name:       "Flux namespace without name falls back to CLI",
			labels:     map[string]string{"helm.toolkit.fluxcd.io/namespace": "flux-system"},
			wantOwner:  ReleaseOwner{Mode: DeliveryCLI},
			wantString: "Helm",
		},
		{
			name:        "Argo CD tracking-id with resource suffix",
			annotations: map[string]string{"argocd.argoproj.io/tracking-id": "security:apps/Deployment:nullify/nullify-api"},
			wantOwner:   ReleaseOwner{Mode: DeliveryArgoCD, Name: "security"},
			wantGitOps:  true,
			wantString:  "Argo CD (application security)",
		},
		{
			name:        "Argo CD tracking-id without colon",
			annotations: map[string]string{"argocd.argoproj.io/tracking-id": "security"},
			wantOwner:   ReleaseOwner{Mode: DeliveryArgoCD, Name: "security"},
			wantGitOps:  true,
			wantString:  "Argo CD (application security)",
		},
		{
			name:       "Argo CD instance label",
			labels:     map[string]string{"argocd.argoproj.io/instance": "security"},
			wantOwner:  ReleaseOwner{Mode: DeliveryArgoCD, Name: "security"},
			wantGitOps: true,
			wantString: "Argo CD (application security)",
		},
		{
			name: "mixed Flux and Argo CD metadata prefers Flux",
			labels: map[string]string{
				"helm.toolkit.fluxcd.io/name":      "nullify",
				"helm.toolkit.fluxcd.io/namespace": "flux-system",
				"argocd.argoproj.io/instance":      "security",
			},
			annotations: map[string]string{"argocd.argoproj.io/tracking-id": "tracked:apps/Deployment:nullify/nullify-api"},
			wantOwner:   ReleaseOwner{Mode: DeliveryFlux, Namespace: "flux-system", Name: "nullify"},
			wantGitOps:  true,
			wantString:  "Flux (HelmRelease flux-system/nullify)",
		},
		{
			name:        "mixed Argo CD tracking-id and instance label prefers tracking-id",
			labels:      map[string]string{"argocd.argoproj.io/instance": "instance-app"},
			annotations: map[string]string{"argocd.argoproj.io/tracking-id": "tracked-app:apps/Deployment:nullify/nullify-api"},
			wantOwner:   ReleaseOwner{Mode: DeliveryArgoCD, Name: "tracked-app"},
			wantGitOps:  true,
			wantString:  "Argo CD (application tracked-app)",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := releaseOwnerFromMetadata(tt.labels, tt.annotations)
			require.Equal(t, tt.wantOwner, got)
			require.Equal(t, tt.wantGitOps, got.IsGitOps())
			require.Equal(t, tt.wantString, got.String())
		})
	}
}

func TestReleaseOwnerModes(t *testing.T) {
	tests := []struct {
		name       string
		owner      ReleaseOwner
		wantGitOps bool
		wantString string
		wantErr    error
	}{
		{name: "zero value", owner: ReleaseOwner{}},
		{name: "CLI mode", owner: ReleaseOwner{Mode: DeliveryCLI}, wantString: "Helm"},
		{name: "unknown mode", owner: ReleaseOwner{Mode: DeliveryMode("custom"), Namespace: "ns", Name: "app"}},
		{name: "Flux mode", owner: ReleaseOwner{Mode: DeliveryFlux, Namespace: "flux-system", Name: "nullify"},
			wantGitOps: true, wantString: "Flux (HelmRelease flux-system/nullify)", wantErr: ErrInvalidOption},
		{name: "rendered mode", owner: ReleaseOwner{Mode: DeliveryRendered},
			wantGitOps: true, wantString: "a tool that renders the chart, such as Argo CD,", wantErr: ErrInvalidOption},
		{name: "Argo CD mode", owner: ReleaseOwner{Mode: DeliveryArgoCD, Name: "security"},
			wantGitOps: true, wantString: "Argo CD (application security)", wantErr: ErrInvalidOption},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			require.Equal(t, tt.wantGitOps, tt.owner.IsGitOps())
			require.Equal(t, tt.wantString, tt.owner.String())
			require.ErrorIs(t, tt.owner.checkMutation(testKube()), tt.wantErr)
		})
	}
}

func TestDetectReleaseOwner(t *testing.T) {
	const flux = `{"items":[{"metadata":{"labels":{"app.kubernetes.io/managed-by":"Helm"}}},{"metadata":{"labels":{"helm.toolkit.fluxcd.io/name":"nullify","helm.toolkit.fluxcd.io/namespace":"flux-system"}}}]}`
	const unlabelled = `{"items":[{"metadata":{"labels":{"app.kubernetes.io/instance":"nullify"}}}]}`
	helmKnows, helmKnowsNothing := response{match: "helm*list*", out: installed}, response{match: "helm*list*", out: "[]"}
	rendered := response{match: "kubectl*get configmaps *", out: "configmap/nullify-operator\n"}
	tests := []struct {
		name         string
		responses    []response
		want         ReleaseOwner
		wantErr      error
		wantMutation error
		wantRecovery error
	}{
		{name: "helm", responses: []response{{match: "kubectl *get deployment *", out: unlabelled}, helmKnows}, want: ReleaseOwner{Mode: DeliveryCLI}},
		{name: "no release", responses: []response{helmKnowsNothing}, want: ReleaseOwner{Mode: DeliveryCLI}},
		{name: "Flux on a later Deployment", responses: []response{{match: "kubectl *get deployment *", out: flux}, {match: "kubectl*get helmreleases*", out: `{"spec":{}}`}},
			want: ReleaseOwner{Mode: DeliveryFlux, Namespace: "flux-system", Name: "nullify"}, wantMutation: ErrInvalidOption, wantRecovery: ErrInvalidOption},
		{name: "Argo CD on a later Deployment",
			responses: []response{{match: "kubectl *get deployment *", out: `{"items":[{"metadata":{}},{"metadata":{"annotations":{"argocd.argoproj.io/tracking-id":"security:apps/Deployment:nullify/nullify-api"}}}]}`}},
			want:      ReleaseOwner{Mode: DeliveryArgoCD, Name: "security"}, wantMutation: ErrInvalidOption, wantRecovery: ErrInvalidOption},
		{name: "Argo CD that tracks with the label of the chart", responses: []response{{match: "kubectl *get deployment *", out: unlabelled}, helmKnowsNothing, rendered},
			want: ReleaseOwner{Mode: DeliveryRendered}, wantMutation: ErrInvalidOption, wantRecovery: ErrInvalidOption},
		{name: "Deployments that cannot be read", responses: []response{{match: "kubectl *get deployment *", stderr: "forbidden", exit: 1}, helmKnows}, wantErr: ErrCommand},
		{name: "a release list that cannot be read", responses: []response{{match: "helm*list*", stderr: "forbidden", exit: 1}}, wantErr: ErrCommand},
		{name: "facts that cannot be read", responses: []response{helmKnowsNothing, {match: "kubectl*get configmaps *", stderr: "forbidden", exit: 1}}, wantErr: ErrCommand},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			fakeTools(t, tt.responses)

			owner, err := detectReleaseOwner(t.Context(), testKube())

			require.ErrorIs(t, err, tt.wantErr)
			require.Equal(t, tt.want, owner)
			require.ErrorIs(t, owner.checkMutation(testKube()), tt.wantMutation)
			require.ErrorIs(t, owner.checkRecovery(t.Context(), testKube(), recoverRestore, false), tt.wantRecovery)
		})
	}
}

// TestChangesStopWhenTheOwnerIsNotKnown fails the read of the Deployments once.
func TestChangesStopWhenTheOwnerIsNotKnown(t *testing.T) {
	dir := rollbackBackup(t)
	for _, args := range [][]string{
		{"upgrade", "--apply", "--yes", "--no-backup", "--no-maintenance", "--skip-verify", "--skip-preflight", "--chart", "/chart", "--set", "domain=a.example"},
		{"rollback", "--apply", "--yes", "--backup", dir},
		{"restore", "--apply", "--yes", "--stamp", "20261130T023000Z", "--chart", "/chart"},
	} {
		t.Run(args[0], func(t *testing.T) {
			testHome(t)
			calls := fakeTools(t, []response{
				{match: "helm*list*", out: installed},
				{match: "kubectl*get deployment --selector *", exit: 1, stderr: "error: timed out waiting for the condition"},
			})

			_, _, err := runSelfhosted(t, Options{}, append(args, "--kube-context", "prod", "--confirm-release", testConfirmation)...)

			require.ErrorIs(t, err, ErrCommand)
			require.ErrorContains(t, err, "find out what manages release nullify")
			require.NotRegexp(t, " (apply|create|patch|replace|delete|upgrade|rollback) ", strings.Join(loggedCalls(t, calls), "\n"))
		})
	}
}

func TestReviseFix(t *testing.T) {
	const inGit = "change the values or the chart version in the Git repository of the release, then sync it"
	for _, tt := range []struct {
		name  string
		owner ReleaseOwner
		fix   string
		want  string
	}{
		{name: "an upgrade of a rendered release", owner: ReleaseOwner{Mode: DeliveryRendered}, fix: "nullify selfhosted upgrade with the same values renders them again", want: inGit},
		{name: "a setting of a Flux release", owner: ReleaseOwner{Mode: DeliveryFlux}, fix: "nullify selfhosted config set domain=a.example --apply", want: inGit},
		{name: "a command that works for every owner", owner: ReleaseOwner{Mode: DeliveryArgoCD}, fix: "nullify selfhosted secrets init --apply", want: "nullify selfhosted secrets init --apply"},
		{name: "a release of helm", owner: ReleaseOwner{Mode: DeliveryCLI}, fix: "nullify selfhosted upgrade", want: "nullify selfhosted upgrade"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			require.Equal(t, checkResult{check: "a", fix: tt.want}, tt.owner.reviseFix(checkResult{check: "a", fix: tt.fix}))
		})
	}
}

func TestRefuseGitOps(t *testing.T) {
	for _, tt := range []struct {
		name     string
		metadata string
		wantMode DeliveryMode
		want     string
	}{
		{name: "helm", metadata: `{"labels":{"app.kubernetes.io/managed-by":"Helm"}}`, wantMode: DeliveryCLI},
		{name: "Flux", metadata: `{"labels":{"helm.toolkit.fluxcd.io/name":"nullify","helm.toolkit.fluxcd.io/namespace":"flux-system"}}`, wantMode: DeliveryFlux, want: "Flux (HelmRelease flux-system/nullify)"},
		{name: "Argo CD", metadata: `{"annotations":{"argocd.argoproj.io/tracking-id":"security:apps/Deployment:nullify/nullify-api"}}`, wantMode: DeliveryArgoCD, want: "Argo CD (application security)"},
		{name: "Argo CD by label", metadata: `{"labels":{"argocd.argoproj.io/instance":"security"}}`, wantMode: DeliveryArgoCD, want: "Argo CD (application security)"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			fakeTools(t, []response{{match: "kubectl *get deployment *", out: `{"items":[{"metadata":` + tt.metadata + `}]}`}, {match: "helm*list*", out: "[]"}})

			owner, err := detectReleaseOwner(t.Context(), testKube())
			require.NoError(t, err)
			require.Equal(t, tt.wantMode, owner.Mode)

			err = owner.checkMutation(testKube())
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
		name        string
		deployments string
		helmRelease response
		wantErr     error
		wantText    string
		wantStderr  string
	}{
		{name: "helm alone", deployments: `{"items":[{"metadata":{}}]}`},
		{
			name:        "Flux suspended",
			deployments: flux,
			helmRelease: response{match: "kubectl * get helmreleases.helm.toolkit.fluxcd.io nullify --namespace flux-system -o json", out: `{"spec":{"suspend":true}}`},
			wantStderr:  "Flux (HelmRelease flux-system/nullify) is suspended",
		},
		{
			name:        "Flux active",
			deployments: flux,
			helmRelease: response{match: "kubectl * get helmreleases.helm.toolkit.fluxcd.io nullify --namespace flux-system -o json", out: `{"spec":{}}`},
			wantErr:     ErrInvalidOption,
			wantText:    "flux suspend helmrelease nullify --namespace flux-system",
		},
		{
			name:        "Flux HelmRelease unreadable",
			deployments: flux,
			helmRelease: response{match: "kubectl * get helmreleases.helm.toolkit.fluxcd.io nullify --namespace flux-system -o json", stderr: "forbidden", exit: 1},
			wantErr:     ErrCommand,
			wantText:    "read whether Flux (HelmRelease flux-system/nullify) is suspended",
		},
		{
			name:        "Flux HelmRelease malformed JSON",
			deployments: flux,
			helmRelease: response{match: "kubectl * get helmreleases.helm.toolkit.fluxcd.io nullify --namespace flux-system -o json", out: `{`},
			wantText:    "decode HelmRelease flux-system/nullify",
		},
		{
			name:        "Argo CD",
			deployments: `{"items":[{"metadata":{"labels":{"argocd.argoproj.io/instance":"security"}}}]}`,
			wantErr:     ErrInvalidOption,
			wantText:    "Turn off the automatic sync",
		},
	} {
		t.Run(tt.name, func(t *testing.T) {
			responses := []response{{match: "kubectl * get deployment *", out: tt.deployments}, {match: "helm*list*", out: installed}}
			if tt.helmRelease.match != "" {
				responses = append(responses, tt.helmRelease)
			}
			fakeTools(t, responses)

			var stderr bytes.Buffer
			k := testKube()
			k.stderr = &stderr

			err := refuseGitOpsRecovery(t.Context(), k, recoverRestore, false)

			if tt.wantText == "" {
				require.NoError(t, err)
				require.Contains(t, stderr.String(), tt.wantStderr)
				return
			}
			if tt.wantErr != nil {
				require.ErrorIs(t, err, tt.wantErr)
			}
			require.ErrorContains(t, err, tt.wantText)
		})
	}
}

func TestReleaseOwnerCheckRecoveryIgnoresNonGitOpsModes(t *testing.T) {
	tests := []struct {
		name  string
		owner ReleaseOwner
	}{
		{name: "zero value", owner: ReleaseOwner{}},
		{name: "CLI mode", owner: ReleaseOwner{Mode: DeliveryCLI}},
		{name: "unknown mode", owner: ReleaseOwner{Mode: DeliveryMode("custom")}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			require.NoError(t, tt.owner.checkRecovery(t.Context(), testKube(), recoverRestore, false))
		})
	}
}

func TestRecoveryOfARenderedRelease(t *testing.T) {
	application := func(policy string) response {
		return response{match: "kubectl*get applications.argoproj.io --all-namespaces *", out: `{"items":[{"metadata":{"name":"other","namespace":"argocd"},"spec":{"syncPolicy":{"automated":{}}}},{"metadata":{"name":"security","namespace":"argocd"},"spec":{"syncPolicy":{` + policy + `}}}]}`}
	}
	argo, rendered := ReleaseOwner{Mode: DeliveryArgoCD, Name: "security"}, ReleaseOwner{Mode: DeliveryRendered}
	unread := response{match: "kubectl*get applications.argoproj.io *", exit: 1, stderr: "the server doesn't have a resource type"}
	for _, tt := range []struct {
		name     string
		owner    ReleaseOwner
		response response
		purpose  recoveryPurpose
		syncOff  bool
		wantErr  error
		wantText string
	}{
		{name: "an automatic sync", owner: argo, response: application(`"automated":{"selfHeal":true}`), purpose: recoverMaintenance, wantErr: ErrInvalidOption, wantText: "would undo this change"},
		{name: "an automatic sync that is off", owner: argo, response: application(`"automated":{"enabled":false}`), purpose: recoverMaintenance},
		{name: "a manual sync", owner: argo, response: application(""), purpose: recoverRestore},
		{name: "an application in its own namespace", owner: ReleaseOwner{Mode: DeliveryArgoCD, Name: "argocd_security"}, response: application(""), purpose: recoverRestore},
		{name: "an application that cannot be read", owner: argo, response: unread, purpose: recoverRestore, wantErr: ErrInvalidOption, wantText: "add --sync-off"},
		{name: "the word of the operator", owner: argo, response: unread, purpose: recoverRestore, syncOff: true},
		{name: "a tool without a name", owner: rendered, response: application(""), purpose: recoverMaintenance, wantErr: ErrInvalidOption, wantText: "add --sync-off"},
		{name: "a rollback", owner: argo, response: application(""), purpose: recoverRollback, syncOff: true, wantErr: ErrInvalidOption, wantText: "restore --from"},
		{name: "an uninstall", owner: argo, response: application(""), purpose: recoverUninstall, syncOff: true, wantErr: ErrInvalidOption, wantText: "Delete the application first"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			fakeTools(t, []response{tt.response})

			err := tt.owner.checkRecovery(t.Context(), testKube(), tt.purpose, tt.syncOff)

			require.ErrorIs(t, err, tt.wantErr)
			require.Contains(t, errorText(err), tt.wantText)
		})
	}
}
