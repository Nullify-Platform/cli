package operator

import (
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

const preflightHooks = `---
apiVersion: v1
kind: ServiceAccount
metadata: {name: nullify-preflight, annotations: {eks.amazonaws.com/role-arn: role}}
---
apiVersion: v1
kind: ConfigMap
metadata: {name: nullify-hook-trust}
data: {ca-bundle.pem: ca}
---
apiVersion: batch/v1
kind: Job
metadata: {name: nullify-preflight}
spec:
  template:
    metadata: {labels: {app.kubernetes.io/component: preflight}}
    spec:
      serviceAccountName: nullify-preflight
      imagePullSecrets: [{name: nullify-registry}]
      containers:
        - name: preflight
          image: schema-runner
          command: [/usr/local/bin/k8s-preflight, -phase, install]
          env: [{name: PREFLIGHT_POSTGRES_URL, value: postgres://owner@db/postgres}]
      volumes:
        - {name: postgres-passwords, secret: {secretName: db-passwords}}
        - {name: trust, projected: {sources: [{configMap: {name: nullify-hook-trust}}]}}
        - {name: extra, secret: {secretName: not-needed, optional: true}}
`

func externalDatabase() *chartValues {
	values := &chartValues{hooks: preflightHooks}
	values.PostgreSQL.Mode = "external"
	return values
}

func TestCheckPlannedDatabaseRunsThePreflightOfTheChart(t *testing.T) {
	calls := fakeToolsWithInput(t, []response{
		{match: "kubectl*get secret*", out: "secret/found"},
		{match: "kubectl*exec*k8s-preflight*", out: `{"check":"postgres.extension.vector","status":"fail","detail":"available (0.8.2), not created","fix":"as a superuser, run in database nullify: CREATE EXTENSION IF NOT EXISTS vector;"}`, exit: 1},
	})
	r := &report{out: new(strings.Builder)}

	checkPlannedDatabase(t.Context(), testKube(), externalDatabase(), r)

	require.Equal(t, []checkResult{{check: "postgres.extension.vector", status: statusFail, detail: "available (0.8.2), not created",
		fix: "as a superuser, run in database nullify: CREATE EXTENSION IF NOT EXISTS vector;"}}, r.results)
	got := strings.Join(loggedCalls(t, calls), "\n")
	pod, _, err := plannedPreflight(preflightHooks, "nullify")
	require.NoError(t, err)
	require.NotNil(t, namedContainer(pod["spec"].(map[string]any), "containers", toolboxContainer))
	require.Contains(t, got, "-c "+toolboxContainer+" -- /usr/local/bin/k8s-preflight")
	require.Contains(t, got, "-phase install -format json -checks postgres")
	require.Contains(t, got, "delete configmap/nullify-hook-trust")
	require.Contains(t, got, "delete serviceaccount/nullify-preflight")
}

func TestCheckPlannedDatabaseSaysWhatItDidNotCheck(t *testing.T) {
	tests := []struct {
		name   string
		change func(*chartValues)
		want   string
	}{
		{name: "a missing Secret", change: func(*chartValues) {}, want: "needs secret/nullify-registry, secret/db-passwords, which does not exist yet"},
		{name: "no preflight in the chart", change: func(v *chartValues) { v.hooks = "" }, want: "turn the preflight of the chart off"},
		{name: "the internal database", change: func(v *chartValues) { v.PostgreSQL.Mode = "internal" }},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			calls := fakeTools(t, nil)
			values := externalDatabase()
			tt.change(values)
			r := &report{out: new(strings.Builder)}

			checkPlannedDatabase(t.Context(), testKube(), values, r)

			requireNoWrites(t, calls)
			if tt.want == "" {
				require.Empty(t, r.results)
				return
			}
			require.Len(t, r.results, 1)
			require.Equal(t, statusSkip, r.results[0].status)
			require.Contains(t, r.results[0].detail, tt.want)
		})
	}
}

func TestDatabaseResultsOfAnOlderImage(t *testing.T) {
	old := []checkResult{{check: "postgres.extensions", status: statusPass}}

	got := databaseResults(old)

	require.Len(t, got, 2)
	require.Equal(t, statusSkip, got[1].status)
	require.Contains(t, got[1].detail, "not checked")
	require.Len(t, databaseResults([]checkResult{{check: "postgres.extension.vector", status: statusPass}}), 1)
}
