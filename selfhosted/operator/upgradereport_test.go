package operator

import (
	"bytes"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestReportUpgradeFailureRunsTheJob(t *testing.T) {
	const kctl = "kubectl --namespace nullify "
	result, err := json.Marshal(UpgradeFailureResult{Recorded: true, Class: "upgrade/1.2.0->1.3.0/upgrade"})
	require.NoError(t, err)
	fakeTools(t, []response{
		{match: kctl + "get deployment nullify-api -o json", out: apiDeployment},
		{match: kctl + "get job * -o json", out: `{"status":{"conditions":[{"type":"Complete","status":"True"}]}}`},
		{match: kctl + "logs job/*", out: "nullify-result: " + string(result) + "\n"},
	})
	var stderr bytes.Buffer
	k := &kube{namespace: "nullify", release: "nullify", stdout: &bytes.Buffer{}, stderr: &stderr}

	reportUpgradeFailure(t.Context(), k, "1.2.0", "1.3.0", stepUpgrade, errors.New(`migration failed: {"password":"example-password"}`+strings.Repeat("x", 2000)))

	require.Contains(t, stderr.String(), "recorded the failed upgrade (upgrade/1.2.0->1.3.0/upgrade)")
	manifest, err := os.ReadFile(filepath.Join(os.Getenv("FAKE_DIR"), "stdin.last"))
	require.NoError(t, err)
	require.Contains(t, string(manifest), `"args":["selfhosted","upgrade-failure","--from","1.2.0","--to","1.3.0","--step","upgrade","--message","migration failed: {\"password\":\"[REDACTED]\"}`)
	require.NotContains(t, string(manifest), "example-password")
	require.NotContains(t, string(manifest), strings.Repeat("x", maxUpgradeReportMessage))
}

func TestReportUpgradeFailureOnlyWarnsWhenTheJobFails(t *testing.T) {
	const kctl = "kubectl --namespace nullify "
	fakeTools(t, []response{
		{match: kctl + "get deployment nullify-api -o json", out: apiDeployment},
		{match: kctl + "get job * -o json", out: `{"status":{"conditions":[{"type":"Failed","status":"True"}]}}`},
		{match: kctl + "logs job/*", out: "unknown selfhosted command \"upgrade-failure\"\n"},
	})
	var stderr bytes.Buffer
	k := &kube{namespace: "nullify", release: "nullify", stdout: &bytes.Buffer{}, stderr: &stderr}

	reportUpgradeFailure(t.Context(), k, "1.2.0", "1.3.0", stepUpgrade, errors.New("helm upgrade failed"))

	require.Contains(t, stderr.String(), "warning: could not record the failed upgrade for the error reports")
	require.Contains(t, stderr.String(), "may not have the command selfhosted upgrade-failure")
}
