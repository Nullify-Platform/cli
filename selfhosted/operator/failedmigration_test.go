package operator

import (
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestDeleteFailedMigrationsKeepsOtherJobs(t *testing.T) {
	calls := fakeTools(t, []response{{match: "kubectl * get jobs *", out: `{"items":[
		{"metadata":{"name":"nullify-migrate-old"},"status":{"conditions":[{"type":"Complete","status":"True"}]}},
		{"metadata":{"name":"nullify-migrate-failed"},"status":{"conditions":[{"type":"Failed","status":"True"}]}},
		{"metadata":{"name":"nullify-migrate-running"},"status":{"active":1}}]}`}})

	require.NoError(t, deleteFailedMigrations(t.Context(), testKube()))

	got := strings.Join(loggedCalls(t, calls), "\n")
	require.Contains(t, got, "delete job nullify-migrate-failed ")
	require.Equal(t, 1, strings.Count(got, "delete job"))
}
