package operator

import (
	"encoding/json"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestCNPGClusterResults(t *testing.T) {
	fix := "kubectl get cluster nullify-pg -o yaml and kubectl get pods -l cnpg.io/cluster=nullify-pg" +
		"; a lost instance PVC needs kubectl cnpg destroy, then CloudNativePG creates a new replica"
	tests := []struct {
		name string
		body string
		want []checkResult
	}{
		{name: "healthy",
			body: `{"metadata":{"name":"nullify-pg"},"spec":{"instances":2},"status":{"phase":"Cluster in healthy state","readyInstances":2,"currentPrimary":"nullify-pg-1","instancesStatus":{"healthy":["nullify-pg-1","nullify-pg-2"]}}}`,
			want: []checkResult{{check: "postgres cluster nullify-pg", status: statusPass, detail: "2/2 instances ready, primary nullify-pg-1"}}},
		{name: "dead replica",
			body: `{"metadata":{"name":"nullify-pg"},"spec":{"instances":2},"status":{"phase":"Waiting for the instances to become active","readyInstances":1,"currentPrimary":"nullify-pg-1","instancesStatus":{"healthy":["nullify-pg-1"],"failed":["nullify-pg-2"]}}}`,
			want: []checkResult{{check: "postgres cluster nullify-pg", status: statusFail,
				detail: `1/2 instances ready, primary nullify-pg-1, phase "Waiting for the instances to become active", not ready: nullify-pg-2 (failed)`, fix: fix}}},
		{name: "switchover in progress",
			body: `{"metadata":{"name":"nullify-pg"},"spec":{"instances":2},"status":{"phase":"Switchover in progress","readyInstances":2,"currentPrimary":"nullify-pg-2"}}`,
			want: []checkResult{{check: "postgres cluster nullify-pg", status: statusWarn, detail: `phase "Switchover in progress", 2/2 instances ready`, fix: fix}}},
		{name: "archive failing",
			body: `{"metadata":{"name":"nullify-pg"},"spec":{"instances":2},"status":{"phase":"Cluster in healthy state","readyInstances":2,"currentPrimary":"nullify-pg-1","conditions":[{"type":"ContinuousArchiving","status":"False","message":"unexpected failure invoking barman-cloud-wal-archive"}]}}`,
			want: []checkResult{
				{check: "postgres cluster nullify-pg", status: statusPass, detail: "2/2 instances ready, primary nullify-pg-1"},
				{check: "postgres cluster nullify-pg WAL archive", status: statusWarn, detail: "unexpected failure invoking barman-cloud-wal-archive",
					fix: "check postgresql.cloudnativepg.backup (destination, credentials) and the Barman Cloud plugin"},
			}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var cluster cnpgCluster
			require.NoError(t, json.Unmarshal([]byte(tt.body), &cluster))
			require.Equal(t, tt.want, cnpgClusterResults(cluster))
		})
	}
}
