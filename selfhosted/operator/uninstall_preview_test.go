package operator

import (
	"testing"

	"github.com/spf13/cobra"
	"github.com/stretchr/testify/require"
)

// TestUninstallPreviewNamesOnlyTheNamespacesThatAPurgeDeletes checks that the
// preview of uninstall --purge says what the purge script deletes: a Job
// namespace that the release did not create stays, only its Jobs go, and a
// namespace that does not exist is not named.
func TestUninstallPreviewNamesOnlyTheNamespacesThatAPurgeDeletes(t *testing.T) {
	tests := []struct {
		name      string
		jobsOwner string
		want      []string
		notWant   []string
	}{
		{name: "the release created the Job namespace", jobsOwner: "nullify/nullify/nullify",
			want: []string{"namespace scan-jobs"}, notWant: []string{"nullify-recipe-sandbox", "Jobs of release"}},
		{name: "the operator created the Job namespace", jobsOwner: "//",
			want:    []string{"the Jobs of release nullify in namespace scan-jobs (the release did not create the namespace, so the namespace and its other objects stay)"},
			notWant: []string{"namespace scan-jobs\n", "nullify-recipe-sandbox"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			fakeTools(t, []response{
				{match: "helm*list*", out: `[{"name":"nullify"}]`},
				{match: "helm*get values*", out: `{"advanced":{"jobs":{"namespace":"scan-jobs"}}}`},
				{match: "kubectl*get namespace scan-jobs*", out: tt.jobsOwner},
				{match: "kubectl*get namespace nullify-recipe-sandbox*", out: ""},
			})
			k := testKube()
			cmd := &cobra.Command{}
			cmd.SetContext(t.Context())
			cmd.SetOut(k.stdout)

			require.NoError(t, previewUninstall(cmd, k, true, false, false))

			out := k.stdout.(interface{ String() string }).String()
			for _, want := range append(tt.want, "the pipeline worker Deployments of every build") {
				require.Contains(t, out, want)
			}
			for _, notWant := range tt.notWant {
				require.NotContains(t, out, notWant)
			}
		})
	}
}
