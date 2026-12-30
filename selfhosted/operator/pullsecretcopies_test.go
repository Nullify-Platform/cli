package operator

import (
	"encoding/json"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

// pullSecretJSON is an image pull Secret with login, and with the labels of the
// CLI for a copy that it made.
func pullSecretJSON(t *testing.T, login string, labels map[string]string) string {
	t.Helper()
	raw, err := json.Marshal(map[string]any{"type": "kubernetes.io/dockerconfigjson", "metadata": map[string]any{"labels": labels}, "data": map[string][]byte{".dockerconfigjson": []byte(login)}})
	require.NoError(t, err)
	return string(raw)
}

const (
	sourcePullSecret = "kubectl --context prod --namespace nullify get secret corp --ignore-not-found -o json"
	jobPullSecret    = "kubectl --context prod --namespace nullify-jobs get secret corp --ignore-not-found -o json"
	jobNamespace     = "kubectl*get namespace nullify-jobs --ignore-not-found -o name"
	ownRegistry      = `{"advanced":{"images":{"pullSecrets":[{"name":"corp"}]}}}`
)

// countWrites counts the calls that write a Secret.
func countWrites(calls []string) int {
	return len(slices.DeleteFunc(calls, func(call string) bool { return !strings.HasSuffix(call, " -f -") }))
}

func TestCopyPullSecrets(t *testing.T) {
	const create, replace = "kubectl --context prod --namespace nullify-jobs create -f -", "kubectl --context prod --namespace nullify-jobs replace -f -"
	source := response{match: sourcePullSecret, out: pullSecretJSON(t, "new", nil)}
	namespace := response{match: jobNamespace, out: "namespace/nullify-jobs\n"}
	existing := response{match: "kubectl*nullify-jobs get secret corp --ignore-not-found -o name", out: "secret/corp\n"}
	tests := []struct {
		name      string
		values    string
		responses []response
		want      []string
		wantSaid  string
		wantErr   error
	}{
		{name: "no Secret of the customer", values: `{}`},
		{name: "the Job namespace does not exist yet", values: ownRegistry, responses: []response{source}},
		{name: "a missing copy", values: ownRegistry, responses: []response{source, namespace}, want: []string{create}},
		{name: "an old copy", values: ownRegistry, responses: []response{source, namespace, {match: jobPullSecret, out: pullSecretJSON(t, "old", secretLabels("nullify"))}, existing}, want: []string{replace}},
		{name: "a copy with the same login", values: ownRegistry, responses: []response{source, namespace, {match: jobPullSecret, out: pullSecretJSON(t, "new", nil)}}},
		{name: "a Secret of another owner", values: ownRegistry, responses: []response{source, namespace, {match: jobPullSecret, out: pullSecretJSON(t, "old", nil)}}, wantSaid: "Secret nullify-jobs/corp stays as it is"},
		{name: "no Secret in the release namespace", values: ownRegistry, responses: []response{namespace}, wantErr: ErrInvalidOption},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			calls := fakeTools(t, tt.responses)
			k, said := testKube(), &strings.Builder{}
			k.stderr = said

			err := copyPullSecrets(t.Context(), k, valuesFrom(t, tt.values))

			require.ErrorIs(t, err, tt.wantErr)
			require.Subset(t, loggedCalls(t, calls), tt.want)
			require.Equal(t, len(tt.want), countWrites(loggedCalls(t, calls)))
			require.Contains(t, said.String(), tt.wantSaid)
		})
	}
}

// TestFollowPullSecretCopies makes the copy as soon as helm made the namespace.
func TestFollowPullSecretCopies(t *testing.T) {
	interval := pullSecretCopyInterval
	pullSecretCopyInterval = 10 * time.Millisecond
	t.Cleanup(func() { pullSecretCopyInterval = interval })
	calls := fakeTools(t, []response{
		{match: sourcePullSecret, out: pullSecretJSON(t, "new", nil)},
		{match: jobNamespace, next: "namespace/nullify-jobs\n"},
		{match: jobPullSecret, next: pullSecretJSON(t, "new", secretLabels("nullify"))},
	})

	stop := followPullSecretCopies(t.Context(), testKube(), valuesFrom(t, ownRegistry))
	require.Eventually(t, func() bool { return countWrites(loggedCalls(t, calls)) == 1 }, time.Minute, 10*time.Millisecond)

	require.NoError(t, stop())
	require.Equal(t, 1, countWrites(loggedCalls(t, calls)))
}

func TestCheckPullSecretCopies(t *testing.T) {
	const check = "image pull Secret nullify-jobs/corp"
	source := response{match: sourcePullSecret, out: pullSecretJSON(t, "new", nil)}
	tests := []struct {
		name string
		copy string
		want checkResult
	}{
		{name: "missing", want: checkResult{check: check, status: statusFail, detail: "missing: no Pod of namespace nullify-jobs can pull an image from your registry", fix: pullSecretFix}},
		{name: "the same login", copy: pullSecretJSON(t, "new", nil), want: checkResult{check: check, status: statusPass, detail: "has the login of namespace nullify"}},
		{name: "an old login", copy: pullSecretJSON(t, "old", secretLabels("nullify")), want: checkResult{check: check, status: statusFail, detail: "has another login than the Secret of namespace nullify", fix: pullSecretFix}},
		{name: "another login of another owner", copy: pullSecretJSON(t, "old", nil),
			want: checkResult{check: check, status: statusWarn, detail: "has another login than the Secret of namespace nullify, and the CLI did not make it", fix: "when its login is old, delete it and run " + pullSecretFix}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			fakeTools(t, []response{source, {match: jobPullSecret, out: tt.copy}})
			r := &report{table: true}

			checkPullCredentials(t.Context(), testKube(), valuesFrom(t, ownRegistry), testNow, r)

			require.Equal(t, []checkResult{tt.want}, r.results)
		})
	}
}

// TestPullSecretRefreshCopiesTheSecretOfTheCustomer needs no licence and no
// distribution service.
func TestPullSecretRefreshCopiesTheSecretOfTheCustomer(t *testing.T) {
	testHome(t)
	calls := fakeTools(t, []response{
		{match: "helm*list*", out: installed}, {match: "helm*get values*", out: ownRegistry},
		{match: sourcePullSecret, out: pullSecretJSON(t, "new", nil)}, {match: jobNamespace, out: "namespace/nullify-jobs\n"},
	})
	refresh := []string{"registry", "pull-secret", "refresh", "--kube-context", "prod"}

	preview, _, err := runSelfhosted(t, Options{}, refresh...)
	require.NoError(t, err)
	require.Contains(t, preview, "add --apply to write nullify-jobs/corp from the Secrets of namespace nullify.")
	require.Zero(t, countWrites(loggedCalls(t, calls)))

	applied, _, err := runSelfhosted(t, Options{}, append(refresh, "--apply")...)
	require.NoError(t, err)
	require.Contains(t, applied, "up to date: nullify-jobs/corp")
	require.Equal(t, 1, countWrites(loggedCalls(t, calls)))
}

// TestPullSecretRefreshWritesTheExtraSecrets makes the Secret of a GitOps
// controller, and only changes the login of one that exists.
func TestPullSecretRefreshWritesTheExtraSecrets(t *testing.T) {
	const values = `{"advanced":{"images":{"pullCredentials":{"enabled":true,"extraSecrets":[{"namespace":"argocd","name":"charts","format":"argocdRepository"}]}}}}`
	const existing = "kubectl*--namespace argocd get secret charts --ignore-not-found -o json"
	tests := []struct {
		name    string
		found   string
		want    string
		wantErr error
	}{
		{name: "a new repository Secret", want: "kubectl --context prod --namespace argocd create -f -"},
		{name: "a Secret that exists", found: `{"type":"Opaque","data":{"url":"eA=="}}`, want: "kubectl --context prod --namespace argocd patch secret charts --type merge --patch-file "},
		{name: "a Secret of another type", found: `{"type":"kubernetes.io/tls"}`, want: existing[len("kubectl*"):], wantErr: ErrInvalidOption},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			testHome(t)
			f := newReleaseFixture(t)
			licence := writeLicenseFile(t, LicenseClaims{ID: "lic-1", Region: "eu"})
			calls := fakeTools(t, []response{{match: "helm*list*", out: installed}, {match: "helm*get values*", out: values}, {match: existing, out: tt.found}})

			_, _, err := runSelfhosted(t, f.options(), "registry", "pull-secret", "refresh", "--apply", "--kube-context", "prod", "--license", licence, "--dist-url", f.server.URL)

			require.ErrorIs(t, err, tt.wantErr)
			logged := loggedCalls(t, calls)
			require.Contains(t, logged[len(logged)-1], tt.want)
		})
	}
}
