package operator

import (
	"testing"

	"github.com/stretchr/testify/require"
)

func TestDoctorFixesFollowTheRemedy(t *testing.T) {
	values, err := decodeValues(mustMap(t, `{"advanced":{"images":{"pullCredentials":{"enabled":true}}}}`))
	require.NoError(t, err)
	tests := []struct {
		name   string
		result checkResult
		want   []string
	}{
		{name: "image pull Secrets", result: checkResult{status: statusFail, remedy: remedyPullSecret}, want: []string{"pull-secret"}},
		{name: "a login that expires soon", result: checkResult{status: statusWarn, remedy: remedyPullSecret}, want: []string{"pull-secret"}},
		{name: "missing keys", result: checkResult{status: statusFail, remedy: remedySecretsInit}, want: []string{"secrets-init"}},
		{name: "lost keys", result: checkResult{status: statusFail, remedy: remedyRestoreKeys}, want: []string{"install-keys"}},
		{name: "object store users", result: checkResult{status: statusFail, remedy: remedyObjectStoreUsers}, want: []string{"object-store-users"}},
		{name: "admission policies", result: checkResult{status: statusFail, remedy: remedyPolicies}, want: []string{"admission-policies"}},
		{name: "a network that a person changes", result: checkResult{status: statusFail, remedy: remedySandboxNetwork}},
		{name: "a check that passes", result: checkResult{status: statusPass, remedy: remedySecretsInit}},
		{name: "text without a remedy", result: checkResult{status: statusFail, fix: secretsInitFix}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			fakeTools(t, nil)

			fixes, err := (&settings{}).doctorFixes(t.Context(), testKube(), values, &report{results: []checkResult{tt.result}}, false)

			require.NoError(t, err)
			var got []string
			for _, fix := range fixes {
				got = append(got, fix.Name)
			}
			require.Equal(t, tt.want, got)
		})
	}
}
