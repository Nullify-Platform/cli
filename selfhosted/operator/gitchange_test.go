package operator

import (
	"bytes"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/nullify-platform/cli/selfhosted/release"
)

const argoDeployment = `{"items":[{"metadata":{"annotations":{"argocd.argoproj.io/tracking-id":"security:apps/Deployment:nullify/nullify-api"}}}]}`

func TestUpgradeOfARenderedReleasePrintsTheChangeForGit(t *testing.T) {
	planned := strings.Replace(plannedExternal, `"chart":{`, `"chart":{"metadata":{"version":"1.3.0"},`, 1)
	for _, tt := range []struct {
		name    string
		apply   bool
		values  []string
		want    []string
		wantErr error
	}{
		{name: "the preview", values: []string{"/tmp/v.yaml"}, want: []string{"  - 1.3.0: set ai.providers", "chart version 1.3.0", "nullify selfhosted secrets init --chart ", " -f /tmp/v.yaml --apply"}},
		{name: "the refusal of --apply", apply: true, values: []string{"/tmp/v.yaml"}, want: []string{"chart version 1.3.0"}, wantErr: ErrInvalidOption},
		{name: "a preview without the values of Git", wantErr: ErrInvalidOption},
	} {
		t.Run(tt.name, func(t *testing.T) {
			src := testSource(chartArchive(t, nil), release.IndexEntry{Version: "1.2.0"}, release.IndexEntry{Version: "1.3.0"})
			src.manifests["1.3.0"].Upgrade.RequiredActions = []string{"set ai.providers"}
			calls := fakeTools(t, append([]response{
				{match: "helm*list*", out: "[]"},
				{match: "helm*--dry-run=client*", out: planned},
			}, append(renderedRelease(t, map[string]any{"domain": "a.example"}),
				response{match: "kubectl*get secret nullify-generated*", out: generatedSecret(t, secretLabels("nullify"))})...))
			k := testKube()
			o := upgradeOptions{release: releaseOptions{values: tt.values, timeout: "45m", skipPreflight: true}, to: "1.3.0", apply: tt.apply, yes: true, cliVersion: "0.44.0"}

			err := runUpgrade(t.Context(), k, strings.NewReader(""), o, src)

			require.ErrorIs(t, err, tt.wantErr)
			for _, text := range tt.want {
				require.Contains(t, k.stdout.(*bytes.Buffer).String(), text)
			}
			requireNoWrites(t, calls)
		})
	}
}

func TestCommandsThatStopWorkloadsRefuseAnApplicationThatSyncs(t *testing.T) {
	const automated = `{"items":[{"metadata":{"name":"security","namespace":"argocd"},"spec":{"syncPolicy":{"automated":{}}}}]}`
	for _, tt := range []struct {
		name string
		run  func(*testing.T, *kube) error
	}{
		{name: "maintenance on", run: func(t *testing.T, k *kube) error { return maintenanceOn(t.Context(), k, "45m", windowOptions{}) }},
		{name: "backup --quiesce", run: func(t *testing.T, k *kube) error {
			return quiescedBackup(t.Context(), k, backupOptions{output: t.TempDir(), timeout: "45m", quiesce: true})
		}},
		{name: "uninstall", run: func(t *testing.T, k *kube) error {
			return uninstall(t.Context(), k, strings.NewReader(""), uninstallOptions{yes: true, confirmRelease: testConfirmation})
		}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			calls := fakeTools(t, append([]response{
				{match: "kubectl*get deployment --selector *", out: argoDeployment},
				{match: "kubectl*get applications.argoproj.io *", out: automated},
			}, renderedRelease(t, map[string]any{"domain": "a.example"})...))

			require.ErrorIs(t, tt.run(t, testKube()), ErrInvalidOption)
			requireNoWrites(t, calls)
		})
	}
}

func TestLicenseInstallAsksForTheValuesInGitFirst(t *testing.T) {
	bundle, err := readLicenseBundle(writeLicenseFile(t, LicenseClaims{ID: "lic-1", InstallID: "install-1", BillingModes: []string{"offline"}, ExpiresAt: time.Now().Add(time.Hour)}))
	require.NoError(t, err)
	claims, err := bundle.claims()
	require.NoError(t, err)
	settings, err := licenseSettings(claims)
	require.NoError(t, err)
	for _, tt := range []struct {
		name        string
		deployments string
		values      map[string]any
		wantGit     bool
		wantErr     error
	}{
		{name: "Git lacks the settings", deployments: argoDeployment, values: map[string]any{"domain": "a.example"}, wantGit: true, wantErr: ErrLicenseConflict},
		{name: "Git has the settings", deployments: argoDeployment, values: licenseValues(settings), wantGit: true},
	} {
		t.Run(tt.name, func(t *testing.T) {
			fakeTools(t, append([]response{{match: "kubectl*get deployment --selector *", out: tt.deployments}}, renderedRelease(t, tt.values)...))

			inGit, err := refuseLicenseBeforeGit(t.Context(), testKube(), bundle)

			require.ErrorIs(t, err, tt.wantErr)
			require.Equal(t, tt.wantGit, inGit)
		})
	}
}
