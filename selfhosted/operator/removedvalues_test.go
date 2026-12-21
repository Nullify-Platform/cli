package operator

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestRefuseRemovedValues(t *testing.T) {
	installed := `{"domain":"a.example","webhooks":"direct","identity":{"adminGroup":"admins"},"advanced":{"storageClassName":"gp3","jobs":{"nodeSelector":{"nullify.io/pool":"jobs"}}},
"postgresql":{"external":{"bootstrap":{"masterSecret":"nullify-postgres-bootstrap"}}}}`
	defaults := map[string]any{"domain": "", "webhooks": "direct", "identity": map[string]any{"adminGroup": ""}, "advanced": map[string]any{"storageClassName": ""}}

	for _, tt := range []struct {
		name    string
		config  map[string]any
		want    string
		wantErr error
	}{
		{name: "one setting only", config: map[string]any{"advanced": map[string]any{"storageClassName": "gp2"}}, want: `has: advanced.jobs.nodeSelector.nullify\.io/pool, domain, identity.adminGroup. With -f`, wantErr: ErrInvalidOption},
		{name: "every setting with new values", config: map[string]any{"domain": "b.example", "identity": map[string]any{"adminGroup": ""}, "advanced": map[string]any{"storageClassName": "gp3", "jobs": map[string]any{"nodeSelector": map[string]any{"nullify.io/pool": "jobs"}}}}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			fakeTools(t, []response{{match: "helm * get values *", out: installed}})
			merged := map[string]any{}
			mergeValues(merged, defaults)
			mergeValues(merged, tt.config)

			err := refuseRemovedValues(t.Context(), testKube(), &chartValues{config: tt.config, merged: merged})

			require.ErrorIs(t, err, tt.wantErr)
			require.Contains(t, fmt.Sprint(err), tt.want)
			require.NotContains(t, fmt.Sprint(err), "a.example")
		})
	}
}

// TestUpgradeWithValuesFilesThatTheChartRefuses proves that an upgrade with a
// values file that leaves out the settings of the release names them, also
// when the chart does not render without them.
func TestUpgradeWithValuesFilesThatTheChartRefuses(t *testing.T) {
	testHome(t)
	runHolder(t, "me@host/run-1")
	file := filepath.Join(t.TempDir(), "backup.yaml")
	require.NoError(t, os.WriteFile(file, []byte("advanced:\n  backup:\n    enabled: true\n"), 0o600))
	const platformRefused = "platform must be eks, gke, aks, oke, iks, ack, openshift or onprem"
	tests := []struct {
		name    string
		args    []string
		refused bool
		want    string
	}{
		{name: "the left out settings are named", args: []string{"upgrade", "--chart", "/chart", "-f", file},
			refused: true, want: `(?s)leave out settings that release nullify has: domain, platform\..*config show.*` + platformRefused},
		{name: "with --allow-removed-values the chart error stays", args: []string{"upgrade", "--chart", "/chart", "-f", file, "--allow-removed-values"},
			want: platformRefused},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			fakeToolsWithInput(t, []response{
				{match: "helm*list*", out: installed},
				{match: "helm*get values*", out: `{"platform":"eks","domain":"a.example"}`},
				{match: "helm*get metadata*", out: deployed},
				{match: "helm*status nullify --output json", out: `{"version":3,"info":{"status":"deployed"}}`},
				{match: "helm*--dry-run=client*", exit: 1, stderr: `Error: UPGRADE FAILED: execution error at (nullify/templates/tests/preflight.yaml:11:13): ` + platformRefused + ` (now ""): set the platform where the cluster runs`},
				{match: "kubectl*version --output=json*", out: `{"serverVersion":{"gitVersion":"v1.32.2"}}`},
				{match: "kubectl*get configmap nullify-operator*", out: operator},
			})
			root, _ := commandRoot(t, append([]string{"--kube-context", "prod"}, tt.args...)...)

			err := root.Execute()

			require.Equal(t, tt.refused, errors.Is(err, ErrInvalidOption))
			require.Regexp(t, tt.want, fmt.Sprint(err))
		})
	}
}
