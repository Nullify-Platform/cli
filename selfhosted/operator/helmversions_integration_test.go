package operator

import (
	"encoding/json"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

// helmVersionsChart is a chart with a Deployment and a CronJob that an upgrade
// stops. The arguments are the version and the image.
const helmVersionsChart = `apiVersion: v1
kind: ConfigMap
metadata: {name: nullify-operator}
data: {facts.json: '{"migrationKey":"0123456789abcdef"}'}
---
apiVersion: apps/v1
kind: Deployment
metadata:
  name: nullify-api
  labels: {app.kubernetes.io/instance: nullify, app.kubernetes.io/name: nullify}
spec:
  replicas: 1
  selector: {matchLabels: {app: api}}
  template:
    metadata:
      labels: {app: api, app.kubernetes.io/instance: nullify, app.kubernetes.io/name: nullify, nullify.io/workload: "true"}
      annotations: {chart: "%[1]s"}
    spec:
      terminationGracePeriodSeconds: 1
      containers: [{name: api, image: "%[2]s"}]
---
apiVersion: batch/v1
kind: CronJob
metadata:
  name: nullify-cleanup
  labels: {app.kubernetes.io/instance: nullify, app.kubernetes.io/name: nullify}
spec:
  schedule: "0 0 1 1 *"
  suspend: false
  jobTemplate: {spec: {template: {spec: {restartPolicy: Never, containers: [{name: cleanup, image: "%[2]s"}]}}}}
`

// TestIntegrationHelmVersions upgrades a release with Helm 3 and Helm 4, and
// takes a failed upgrade back. It needs a kind cluster and both versions:
// NULLIFY_TEST_KIND_CONTEXT is the context of the cluster, and
// NULLIFY_TEST_HELM_3 and NULLIFY_TEST_HELM_4 are folders with a helm.
func TestIntegrationHelmVersions(t *testing.T) {
	kubeContext := os.Getenv("NULLIFY_TEST_KIND_CONTEXT")
	if !strings.HasPrefix(kubeContext, "kind-") {
		t.Skip("NULLIFY_TEST_KIND_CONTEXT is not the context of a kind cluster")
	}
	config := os.Getenv("KUBECONFIG")
	if config == "" {
		home, err := os.UserHomeDir()
		require.NoError(t, err)
		config = filepath.Join(home, ".kube", "config")
	}
	helm3, helm4 := os.Getenv("NULLIFY_TEST_HELM_3"), os.Getenv("NULLIFY_TEST_HELM_4")
	const image = "registry.k8s.io/pause:3.10"
	charts := map[string]string{
		"1.1.0": writeHelmVersionsChart(t, "1.1.0", image),
		"1.2.0": writeHelmVersionsChart(t, "1.2.0", image),
		"1.3.0": writeHelmVersionsChart(t, "1.3.0", "registry.invalid/none:1"),
	}
	path := os.Getenv("PATH")
	// The image of the chart has no program that reports a failed upgrade.
	setForTest(t, &upgradeReportTimeout, 5*time.Second)

	for _, tt := range []struct {
		namespace string
		installer string
		upgrader  string
	}{
		{namespace: "helm-3", installer: helm3, upgrader: helm3},
		{namespace: "helm-4", installer: helm4, upgrader: helm4},
		{namespace: "helm-3-then-4", installer: helm3, upgrader: helm4},
		{namespace: "helm-4-then-3", installer: helm4, upgrader: helm3},
	} {
		t.Run(tt.namespace, func(t *testing.T) {
			testHome(t)
			t.Setenv("KUBECONFIG", config)
			t.Setenv("PATH", tt.upgrader+string(os.PathListSeparator)+path)
			run := func(name string, args ...string) string {
				out, err := exec.CommandContext(t.Context(), name, args...).CombinedOutput()
				require.NoError(t, err, "%s %v: %s", name, args, out)
				return string(out)
			}
			run("kubectl", "--context", kubeContext, "create", "namespace", tt.namespace)
			t.Cleanup(func() {
				_ = exec.Command("kubectl", "--context", kubeContext, "delete", "namespace", tt.namespace, "--wait=false").Run()
			})
			run(filepath.Join(tt.installer, "helm"), "--kube-context", kubeContext, "--namespace", tt.namespace, "install", "nullify", charts["1.1.0"], "--wait")
			k := &kube{context: kubeContext, namespace: tt.namespace, release: "nullify", stdout: io.Discard, stderr: io.Discard}
			confirmation, err := k.confirmation(t.Context())
			require.NoError(t, err)

			requireServes := func(chart string) {
				t.Helper()
				var deployment struct {
					Spec struct {
						Replicas int `json:"replicas"`
						Template struct {
							Metadata objectMeta `json:"metadata"`
						} `json:"template"`
					} `json:"spec"`
				}
				require.NoError(t, json.Unmarshal([]byte(run("kubectl", "--context", kubeContext, "--namespace", tt.namespace, "get", "deployment", "nullify-api", "-o", "json")), &deployment))
				require.Equal(t, 1, deployment.Spec.Replicas)
				require.Equal(t, chart, deployment.Spec.Template.Metadata.Annotations["chart"])
				require.Equal(t, "false", run("kubectl", "--context", kubeContext, "--namespace", tt.namespace, "get", "cronjob", "nullify-cleanup", "-o", "jsonpath={.spec.suspend}"))
			}

			for _, step := range []struct {
				chart, want string
				wantErr     error
			}{
				{chart: "1.3.0", want: "1.1.0", wantErr: ErrRolledBack},
				{chart: "1.2.0", want: "1.2.0"},
				{chart: "1.3.0", want: "1.2.0", wantErr: ErrRolledBack},
			} {
				_, output, err := runSelfhosted(t, Options{}, "upgrade", "--kube-context", kubeContext, "--namespace", tt.namespace, "--chart", charts[step.chart],
					"--no-backup", "--skip-preflight", "--skip-verify", "--timeout", "30s", "--apply", "--yes", "--confirm-release", confirmation)

				require.ErrorIs(t, err, step.wantErr, output)
				requireServes(step.want)
			}

			// rollback --backup stops the workloads before it runs helm rollback.
			require.NoError(t, quiesce(t.Context(), k, &chartValues{}, "1m"))
			require.NoError(t, helmRollback(t.Context(), k, "1m", 1))
			requireServes("1.1.0")
		})
	}
}

func writeHelmVersionsChart(t *testing.T, version, image string) string {
	t.Helper()
	dir := t.TempDir()
	require.NoError(t, os.Mkdir(filepath.Join(dir, "templates"), 0o700))
	require.NoError(t, os.WriteFile(filepath.Join(dir, "Chart.yaml"), []byte("apiVersion: v2\nname: nullify\nversion: "+version+"\n"), 0o600))
	require.NoError(t, os.WriteFile(filepath.Join(dir, "templates", "all.yaml"), fmt.Appendf(nil, helmVersionsChart, version, image), 0o600))
	return dir
}
