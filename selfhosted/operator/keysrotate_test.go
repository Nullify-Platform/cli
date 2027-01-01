package operator

import (
	"errors"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestKeyRotationPlan(t *testing.T) {
	const packages, integrations = "PACKAGE_REGISTRY_ENCRYPTION", "INTEGRATIONS_ENCRYPTION"
	tests := []struct {
		name     string
		purpose  string
		from     int
		retire   map[string]string
		wantLast int
		wantErr  error
	}{
		{name: "one purpose", purpose: packages, from: 1, wantLast: 6},
		{name: "purposes with one original key rotate together", purpose: "JIRA_ENCRYPTION", from: 1, wantLast: 12},
		{name: "unknown purpose", purpose: "OTHER", from: 1, wantErr: ErrInvalidOption},
		{name: "step 0", purpose: packages, wantErr: ErrInvalidOption},
		{name: "step after the last", purpose: packages, from: 8, wantErr: ErrInvalidOption},
		{name: "continue without the version to retire", purpose: packages, from: 3, wantErr: ErrInvalidOption},
		{name: "continue with the version to retire", purpose: packages, from: 3, retire: map[string]string{packages: "1"}, wantLast: 6},
		{name: "continue without the version of one purpose", purpose: integrations, from: 5, retire: map[string]string{integrations: "1", "AZURE_ENCRYPTION": "1"}, wantErr: ErrInvalidOption},
		{name: "continue when every version is retired", purpose: packages, from: 7, wantLast: 6},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			r := keyRotation{purpose: tt.purpose, from: tt.from, retire: tt.retire}

			err := r.plan()

			require.ErrorIs(t, err, tt.wantErr)
			if tt.wantErr == nil {
				require.Equal(t, keyStep{command: keyRestart}, r.steps[tt.wantLast])
				require.Len(t, r.steps, tt.wantLast+1)
			}
		})
	}
}

func TestKeyRotationContinuesAtTheFailedStep(t *testing.T) {
	r := keyRotation{purpose: "PACKAGE_REGISTRY_ENCRYPTION", retire: map[string]string{"PACKAGE_REGISTRY_ENCRYPTION": "2"}}

	require.Equal(t, "nullify selfhosted keys rotate PACKAGE_REGISTRY_ENCRYPTION --from-step 5 --retire-version PACKAGE_REGISTRY_ENCRYPTION=2 --apply", r.continueCommand(5))
}

func TestKeyRotationRunsTheCronJobOfTheChart(t *testing.T) {
	const manifest = `apiVersion: batch/v1
kind: CronJob
metadata: {name: nullify-keys, labels: {app.kubernetes.io/component: keys}}
spec:
  suspend: true
  jobTemplate:
    spec:
      backoffLimit: 0
      template:
        spec: {serviceAccountName: nullify-keys, containers: [{name: keys, args: [keys, stage]}]}
---
apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata: {name: nullify-keys}
spec: {podSelector: {matchLabels: {app.kubernetes.io/component: keys}}}
`
	tests := []struct {
		name string
		step keyStep
		want []string
	}{
		{name: "stage", step: keyStep{command: keyStage, purpose: "AZURE_ENCRYPTION"},
			want: []string{"advanced.keys.rotation.command=stage", "advanced.keys.rotation.purpose=AZURE_ENCRYPTION"}},
		{name: "rewrap", step: keyStep{command: keyRewrap}, want: []string{"advanced.keys.rotation.command=rewrap"}},
		{name: "retire", step: keyStep{command: keyRetire, purpose: "AZURE_ENCRYPTION"},
			want: []string{"advanced.keys.rotation.command=retire", "advanced.keys.rotation.purpose=AZURE_ENCRYPTION", "advanced.keys.rotation.version=1"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			calls := fakeTools(t, []response{
				{match: "helm*--dry-run=client*", out: string(mustJSON(t, map[string]any{"manifest": manifest}))},
			})
			r := keyRotation{timeout: "45m", retire: map[string]string{"AZURE_ENCRYPTION": "1"}}

			j, err := r.job(t.Context(), testKube(), chartSource{ref: "/chart"}, tt.step)

			require.NoError(t, err)
			require.True(t, strings.HasPrefix(j.name, "nullify-keys-"+tt.step.command+"-"), j.name)
			var kinds []any
			for _, object := range j.objects {
				kinds = append(kinds, object["kind"])
			}
			require.Equal(t, []any{"NetworkPolicy"}, kinds)
			rendered := strings.Join(loggedCalls(t, calls), "\n")
			require.Equal(t, len(tt.want), strings.Count(rendered, "--set advanced.keys.rotation."))
			for _, setting := range tt.want {
				require.Contains(t, rendered, "--set "+setting)
			}
		})
	}
}

func TestStagedRingLine(t *testing.T) {
	line := "[pod/nullify-keys-stage-a1b2c3-x/keys] ring ring-1 of JIRA_ENCRYPTION: 2 versions, current 1. Restart every workload, then run promote.\n"

	require.Equal(t, []string{"JIRA_ENCRYPTION", "1"}, stagedRing.FindStringSubmatch(line)[1:])
}

func TestKeyRotationCheckRingsArraySchema(t *testing.T) {
	r := keyRotation{purpose: "INTEGRATIONS_ENCRYPTION", from: 1}
	require.NoError(t, r.plan())

	err := r.checkRings(map[string]any{"advanced": map[string]any{"keys": map[string]any{"rings": []any{"INTEGRATIONS_ENCRYPTION"}}}})
	require.ErrorIs(t, err, ErrInvalidOption)
	require.ErrorContains(t, err, "AZURE_ENCRYPTION, JIRA_ENCRYPTION")
	require.ErrorContains(t, err, "advanced.keys.rings=[INTEGRATIONS_ENCRYPTION, AZURE_ENCRYPTION, JIRA_ENCRYPTION]")

	require.NoError(t, r.checkRings(map[string]any{"advanced": map[string]any{"keys": map[string]any{
		"rings": []any{"INTEGRATIONS_ENCRYPTION", "AZURE_ENCRYPTION", "JIRA_ENCRYPTION"},
	}}}))
}

func TestKeyRotationInterruptedPreservesContinueCommand(t *testing.T) {
	s := &settings{kubeContext: "prod", namespace: "nullify", release: "nullify"}
	cmd := keysRotateCommand(s)
	r := keyRotation{
		purpose: "PACKAGE_REGISTRY_ENCRYPTION",
		retire:  map[string]string{"PACKAGE_REGISTRY_ENCRYPTION": "2"},
	}
	continueCmd := r.continueCommand(4)
	err := &interruptedRun{
		err:  errors.Join(ErrInterrupted, errors.New("step 4 failed")),
		next: strings.TrimPrefix(continueCmd, "nullify selfhosted "),
	}
	failed := s.failed(cmd, []string{"PACKAGE_REGISTRY_ENCRYPTION"}, err)
	var f *failure
	require.ErrorAs(t, failed, &f)
	require.Contains(t, f.next, "nullify selfhosted keys rotate PACKAGE_REGISTRY_ENCRYPTION --from-step 4 --retire-version PACKAGE_REGISTRY_ENCRYPTION=2 --apply")
}
