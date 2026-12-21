package operator

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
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
// when the chart does not render without them. The settings that the licence,
// --set and the defaults of the chart give are not left out.
func TestUpgradeWithValuesFilesThatTheChartRefuses(t *testing.T) {
	testHome(t)
	runHolder(t, "me@host/run-1")
	file := filepath.Join(t.TempDir(), "backup.yaml")
	require.NoError(t, os.WriteFile(file, []byte("advanced:\n  backup:\n    enabled: true\n"), 0o600))
	const (
		platformRefused = "platform must be eks, gke, aks, oke, iks, ack, openshift or onprem"
		release         = `{"platform":"eks","domain":"a.example","webhooks":"direct"}`
		licensed        = `{"platform":"eks","domain":"a.example","webhooks":"direct","billing":{"mode":"remote","cloud":{"region":"eu"}},"ai":{"mode":"nullifyGateway"}}`
	)
	upgrade := []string{"upgrade", "--chart", "/chart", "-f", file}
	tests := []struct {
		name      string
		args      []string
		installed string
		license   []response
		refused   bool
		want      string
	}{
		{name: "the left out settings are named", args: upgrade, installed: release,
			refused: true, want: `(?s)leave out settings that release nullify has: domain, platform\. .*config show.*` + platformRefused},
		{name: "the settings of the licence are not left out", args: upgrade, installed: licensed,
			license: []response{{match: "kubectl*get secret nullify-license*", out: licenseSecretJSON(t, euGatewayLicense)}},
			refused: true, want: `(?s)leave out settings that release nullify has: domain, platform\. `},
		{name: "a --set value is not left out", args: append(slices.Clone(upgrade), "--set", "platform=eks"), installed: release,
			refused: true, want: `(?s)leave out settings that release nullify has: domain\. `},
		{name: "with --allow-removed-values the chart error stays", args: append(slices.Clone(upgrade), "--allow-removed-values"), installed: release,
			want: platformRefused},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			fakeToolsWithInput(t, append(tt.license,
				response{match: "helm*list*", out: installed},
				response{match: "helm*get values*", out: tt.installed},
				response{match: "helm*get metadata*", out: deployed},
				response{match: "helm*status nullify --output json", out: `{"version":3,"info":{"status":"deployed"}}`},
				response{match: "helm*show values*", out: "platform: \"\"\ndomain: \"\"\nwebhooks: direct\n"},
				response{match: "helm*--dry-run=client*", exit: 1, stderr: `Error: UPGRADE FAILED: execution error at (nullify/templates/tests/preflight.yaml:11:13): ` + platformRefused + ` (now ""): set the platform where the cluster runs`},
				response{match: "kubectl*version --output=json*", out: `{"serverVersion":{"gitVersion":"v1.32.2"}}`},
				response{match: "kubectl*get configmap nullify-operator*", out: operator},
			))
			root, _ := commandRoot(t, append([]string{"--kube-context", "prod"}, tt.args...)...)

			err := root.Execute()

			require.Equal(t, tt.refused, errors.Is(err, ErrInvalidOption))
			require.Regexp(t, tt.want, fmt.Sprint(err))
			require.NotContains(t, fmt.Sprint(err), "a.example")
		})
	}
}
