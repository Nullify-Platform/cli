package operator

import (
	"bytes"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

const apiDeployment = `{"spec":{"template":{"metadata":{"labels":{"app.kubernetes.io/instance":"nullify","app.kubernetes.io/component":"api","nullify.io/workload":"true"}},
"spec":{"serviceAccountName":"nullify-api","imagePullSecrets":[{"name":"nullify-registry"}],
"volumes":[{"name":"config","configMap":{"name":"nullify-config"}}],
"containers":[{"name":"api","image":"registry.example.com/nullify/api@sha256:0123","args":["serve"],"ports":[{"containerPort":8080}],
"envFrom":[{"configMapRef":{"name":"nullify-env"}}],"volumeMounts":[{"name":"config","mountPath":"/etc/nullify"}],"readinessProbe":{"httpGet":{"path":"/readyz"}}}]}}}}`

func TestAPIJobManifest(t *testing.T) {
	var deployment struct {
		Spec struct {
			Template podTemplate `json:"template"`
		} `json:"spec"`
	}
	require.NoError(t, json.Unmarshal([]byte(apiDeployment), &deployment))
	inputs := []jobInput{{secret: "nullify-license", key: "license.json"}, {secret: "nullify-generated", key: "usage-signing-key.pem"}, {secret: "nullify-license", key: "other"}}

	manifest, err := apiJobManifest("nullify", deployment.Spec.Template, []string{"selfhosted", "usage-export", "--from", "x"}, inputs)
	require.NoError(t, err)

	spec := manifest["spec"].(map[string]any)
	require.Equal(t, 0, spec["backoffLimit"])
	template := spec["template"].(map[string]any)
	labels := template["metadata"].(map[string]any)["labels"].(map[string]string)
	require.Equal(t, "toolbox", labels["app.kubernetes.io/component"])
	require.Equal(t, "true", labels["nullify.io/workload"])
	require.Equal(t, "api", deployment.Spec.Template.Metadata.Labels["app.kubernetes.io/component"], "the template of the Deployment is not changed")

	pod := template["spec"].(map[string]any)
	require.Equal(t, "Never", pod["restartPolicy"])
	require.Equal(t, "nullify-api", pod["serviceAccountName"])
	require.Len(t, pod["volumes"], 3)
	container := pod["containers"].([]any)[0].(map[string]any)
	require.Equal(t, "registry.example.com/nullify/api@sha256:0123", container["image"])
	require.Equal(t, []string{"selfhosted", "usage-export", "--from", "x"}, container["args"])
	require.NotContains(t, container, "ports")
	require.NotContains(t, container, "readinessProbe")
	require.Equal(t, []any{
		map[string]any{"name": "config", "mountPath": "/etc/nullify"},
		map[string]any{"name": "nullify-input-0", "mountPath": "/var/run/nullify/input/nullify-license", "readOnly": true},
		map[string]any{"name": "nullify-input-1", "mountPath": "/var/run/nullify/input/nullify-generated", "readOnly": true},
	}, container["volumeMounts"])
	require.Equal(t, "/var/run/nullify/input/nullify-license/license.json", inputs[0].path())
}

func TestJobResult(t *testing.T) {
	result, ok := jobResult([]byte("{\"level\":\"info\"}\nnullify-result: {\"id\":\"a\"}\nmore logs\n"))
	require.True(t, ok)
	require.JSONEq(t, `{"id":"a"}`, string(result))

	_, ok = jobResult([]byte("only logs\n"))
	require.False(t, ok)

	waitErr := errors.New("Job failed")
	err := decodeJobError([]byte(`{"code":"wrong_install","message":"licence lic-1 names install b"}`), waitErr)
	require.ErrorIs(t, err, ErrLicenseWrongInstall)
	require.ErrorContains(t, err, "licence lic-1 names install b")
	require.ErrorIs(t, decodeJobError([]byte(`{"code":"other","message":"database down"}`), waitErr), ErrCommand)
	require.Equal(t, waitErr, decodeJobError([]byte(`not json`), waitErr))
}

func TestClusterLicenseAuthority(t *testing.T) {
	const kctl = "kubectl --context prod --namespace nullify "
	summary := `{"id":"lic-1","customer":"acme","plan":"enterprise","installId":"install-a","expiresAt":"2027-12-01T00:00:00Z","problems":[{"check":"license billing","detail":"no remote billing"}]}`
	for _, tt := range []struct {
		name      string
		req       LicenseRequest
		job       string
		logs      string
		want      LicenseSummary
		wantErr   error
		wantCalls []string
	}{
		{name: "installed licence", req: LicenseRequest{Secret: "nullify-license", InstallID: "install-a", Deployment: Deployment{BillingMode: "remote"}},
			job: `{"status":{"conditions":[{"type":"Complete","status":"True"}]}}`, logs: "nullify-result: " + summary + "\n",
			want: LicenseSummary{ID: "lic-1", Customer: "acme", Plan: "enterprise", InstallID: "install-a", ExpiresAt: time.Date(2027, 12, 1, 0, 0, 0, 0, time.UTC),
				Problems: []LicenseProblem{{Check: "license billing", Detail: "no remote billing"}}},
			wantCalls: []string{kctl + "get deployment nullify-api -o json", kctl + "create -f -", kctl + "get job * -o json", kctl + "logs job/* -c job --tail=1000", kctl + "delete job * --ignore-not-found --wait=false --cascade=background"}},
		{name: "candidate licence of another install", req: LicenseRequest{License: []byte(`{"format":"f"}`), InstallID: "install-a"},
			job: `{"status":{"conditions":[{"type":"Failed","status":"True"}]}}`, logs: `nullify-result: {"code":"wrong_install","message":"licence lic-1 names install b"}` + "\n",
			wantErr: ErrLicenseWrongInstall,
			wantCalls: []string{kctl + "get secret nullify-license-candidate-* --ignore-not-found -o name", kctl + "create -f -",
				kctl + "get deployment nullify-api -o json", kctl + "create -f -", kctl + "get job * -o json", kctl + "logs job/* -c job --tail=1000",
				kctl + "delete job * --ignore-not-found --wait=false --cascade=background", kctl + "delete secret nullify-license-candidate-* --ignore-not-found"}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			calls := fakeTools(t, []response{
				{match: kctl + "get deployment nullify-api -o json", out: apiDeployment},
				{match: kctl + "get job * -o json", out: tt.job},
				{match: kctl + "logs job/*", out: tt.logs},
			})
			k := &kube{context: "prod", namespace: "nullify", release: "nullify", stdout: &bytes.Buffer{}, stderr: &bytes.Buffer{}}

			got, err := clusterLicenseAuthority{k: k}.Verify(t.Context(), tt.req)

			require.ErrorIs(t, err, tt.wantErr)
			require.Equal(t, tt.want, got)
			logged := loggedCalls(t, calls)
			require.Len(t, logged, len(tt.wantCalls))
			for i, pattern := range tt.wantCalls {
				ok, err := filepath.Match(pattern, logged[i])
				require.NoError(t, err)
				require.True(t, ok, "call %d: %s does not match %s", i, logged[i], pattern)
			}
		})
	}
}

func TestClusterUsageExporter(t *testing.T) {
	const kctl = "kubectl --namespace nullify "
	charge := int64(2_500_000)
	for _, tt := range []struct {
		name       string
		summary    UsageSummary
		wantDetail string
	}{
		{name: "licence with local credits", summary: UsageSummary{LicenseID: "lic-1", AILines: 3, ScanLines: 2, PlatformMicrocredits: &charge}, wantDetail: "3 AI usage lines, 2 scan lines, 2.500000 platform credits"},
		{name: "licence without local credits", summary: UsageSummary{LicenseID: "lic-1", AILines: 3, ScanLines: 2, TotalUSDMicros: 1_500_000}, wantDetail: "3 AI usage lines, 2 scan lines"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			result, err := json.Marshal(UsageExportResult{Report: json.RawMessage(`{"format":"nullify-usage/v2","payload":"x"}`),
				Summary: tt.summary})
			require.NoError(t, err)
			fakeTools(t, []response{
				{match: "helm*list*", out: "[]"},
				{match: kctl + "get secret nullify-license -o json", out: `{"data":{"license.json":"e30="}}`},
				{match: kctl + "get secret nullify-generated -o json", out: `{"data":{"usage-signing-key.pem":"cGVt"}}`},
				{match: kctl + "get deployment nullify-api -o json", out: apiDeployment},
				{match: kctl + "get job * -o json", out: `{"status":{"conditions":[{"type":"Complete","status":"True"}]}}`},
				{match: kctl + "logs job/*", out: "nullify-result: " + string(result) + "\n"},
			})
			var stdout bytes.Buffer
			k := &kube{namespace: "nullify", release: "nullify", stdout: &stdout, stderr: &bytes.Buffer{}}
			output := filepath.Join(t.TempDir(), "usage.json")

			err = usageExport(t.Context(), k, usageExportOptions{from: "2026-11-01", to: "2026-12-01", output: output, signingKeyName: usageSigningKeyName}, time.Now())

			require.NoError(t, err)
			written, err := os.ReadFile(output)
			require.NoError(t, err)
			require.JSONEq(t, `{"format":"nullify-usage/v2","payload":"x"}`, string(written))
			require.Equal(t, "wrote "+output+" for licence lic-1, 2026-11-01 to 2026-12-01, "+tt.wantDetail+"\n", stdout.String())
			manifest, err := os.ReadFile(filepath.Join(os.Getenv("FAKE_DIR"), "stdin.last"))
			require.NoError(t, err)
			require.Contains(t, string(manifest), `"--license-file","/var/run/nullify/input/nullify-license/license.json","--signing-key-file","/var/run/nullify/input/nullify-generated/usage-signing-key.pem","--from","2026-11-01T00:00:00Z","--to","2026-12-01T00:00:00Z"`)
		})
	}
}
