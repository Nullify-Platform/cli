package operator

import (
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestCheckAdmissionPolicies(t *testing.T) {
	const manifest = `kind: ConfigMap
metadata: {name: other}
---
kind: ValidatingAdmissionPolicy
metadata: {name: nullify-jobs}
spec:
  failurePolicy: Fail
  matchConstraints: {resourceRules: [{apiGroups: [batch], operations: [CREATE]}]}
  validations: [{expression: "true"}]
---
kind: ValidatingAdmissionPolicyBinding
metadata: {name: nullify-jobs}
spec: {policyName: nullify-jobs, validationActions: [Deny]}
`
	const policy = `{"kind":"ValidatingAdmissionPolicy","metadata":{"name":"nullify-jobs"},"spec":{"failurePolicy":"Fail","matchConstraints":{"matchPolicy":"Equivalent","namespaceSelector":{},"objectSelector":{},"resourceRules":[{"apiGroups":["batch"],"operations":["CREATE"],"scope":"*"}]},"validations":[{"expression":"true"}]}}`
	const binding = `{"kind":"ValidatingAdmissionPolicyBinding","metadata":{"name":"nullify-jobs"},"spec":{"policyName":"nullify-jobs","validationActions":["Deny"]}}`
	tests := []struct {
		name   string
		live   response
		status string
		detail string
	}{
		{name: "the defaults of the API server are no difference", live: response{out: `{"items":[` + policy + `,` + binding + `]}`}, status: statusPass, detail: "2 policies"},
		{name: "a missing binding", live: response{out: `{"items":[` + policy + `]}`}, status: statusFail, detail: "ValidatingAdmissionPolicyBinding nullify-jobs is missing"},
		{name: "a missing policy", live: response{out: `{"items":[` + binding + `]}`}, status: statusFail, detail: "ValidatingAdmissionPolicy nullify-jobs is missing"},
		{name: "a binding that only warns", live: response{out: `{"items":[` + policy + `,` + strings.Replace(binding, "Deny", "Warn", 1) + `]}`}, status: statusFail, detail: "Binding nullify-jobs differs"},
		{name: "a rule that allows more", live: response{out: `{"items":[` + strings.Replace(policy, `["CREATE"]`, `["DELETE"]`, 1) + `,` + binding + `]}`}, status: statusFail, detail: "Policy nullify-jobs differs"},
		{name: "a condition that the release does not have", live: response{out: `{"items":[` + strings.Replace(policy, `"validations"`, `"matchConditions":[{"name":"x","expression":"false"}],"validations"`, 1) + `,` + binding + `]}`}, status: statusFail, detail: "Policy nullify-jobs differs"},
		{name: "no right to read is not a pass", live: response{exit: 1, stderr: `Error from server (Forbidden): validatingadmissionpolicies.admissionregistration.k8s.io is forbidden: User "viewer" cannot list resource "validatingadmissionpolicies" in API group "admissionregistration.k8s.io" at the cluster scope`}, status: statusNotChecked, detail: "your account may not list validatingadmissionpolicies"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			tt.live.match = "kubectl*get validatingadmissionpolicies,*"
			fakeTools(t, []response{{match: "helm*get manifest*", out: manifest}, tt.live})
			r := &report{out: new(strings.Builder)}

			checkAdmissionPolicies(t.Context(), testKube(), r)

			require.Equal(t, tt.status, r.results[0].status, r.results[0].detail)
			require.Contains(t, r.results[0].detail, tt.detail)
		})
	}
}

func TestRestorePolicies(t *testing.T) {
	const manifest = `kind: ValidatingAdmissionPolicy
metadata: {name: nullify-a}
spec: {failurePolicy: Fail}
---
kind: ValidatingAdmissionPolicyBinding
metadata: {name: nullify-a}
spec: {policyName: nullify-a, validationActions: [Deny]}
`
	calls := fakeTools(t, []response{{match: "helm*get manifest*", out: manifest},
		{match: "kubectl*get validating*", out: `{"items":[{"kind":"ValidatingAdmissionPolicyBinding","metadata":{"name":"nullify-a"},"spec":{"policyName":"nullify-a","validationActions":["Audit"]}}]}`}})

	require.NoError(t, restorePolicies(t.Context(), testKube()))

	log := strings.Join(loggedCalls(t, calls), "\n")
	require.Equal(t, 1, strings.Count(log, "create -f -"), log)
	require.Equal(t, 1, strings.Count(log, "replace -f -"), log)
}
