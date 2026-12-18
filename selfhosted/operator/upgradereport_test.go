package operator

import (
	"bytes"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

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

func TestARolledBackUpgradeRecordsItsFailureAfterTheRestore(t *testing.T) {
	holder := runHolder(t, "me@host/run-1")
	dir := rollbackBackup(t)
	calls := fakeToolsWithInput(t, []response{
		{match: "helm*status*", out: `{"version":4,"info":{"status":"failed"}}`},
		{match: "helm*list*", out: installed},
		{match: "helm*history*", out: `[{"revision":3,"status":"superseded","chart":"nullify-1.2.0"},{"revision":4,"status":"failed","chart":"nullify-1.3.0"}]`},
		{match: "helm*get values*", out: `{"postgresql":{"mode":"external"}}`},
		{match: "kubectl*get configmap nullify-operator*", out: `{"data":{"facts.json":"{\"version\":\"1.3.0\",\"databases\":[\"nullify\"]}"}}`},
		{match: "kubectl*get lease*", out: leaseJSON(t, holder, time.Now())},
		{match: "kubectl*get deployment nullify-api*", out: strings.Replace(apiDeployment, `"containers":`, `"initContainers":[{"name":"wait-for-schema","image":"schema-runner"}],"containers":`, 1)},
		{match: "kubectl*get cronjobs*", out: `{"items":[]}`},
		{match: "kubectl*get deployments*", out: `{"items":[]}`},
		{match: "kubectl*get pods*", out: `{"items":[]}`},
		{match: "kubectl*pg_restore --list*", out: tocAnswer("", 0)},
		{match: "kubectl*get jobs*", out: `{"items":[]}`},
		{match: "kubectl*get job *-o json", out: `{"status":{"conditions":[{"type":"Complete","status":"True"}]}}`},
		{match: "kubectl*logs job/* -c job *", out: `nullify-result: {"recorded":true,"class":"upgrade/1.2.0->1.3.0/upgrade"}` + "\n"},
	})
	u := &upgradeRun{k: testKube(), o: upgradeOptions{release: releaseOptions{timeout: "45m"}}, in: strings.NewReader(""), now: time.Now, cleanup: t.Context(),
		journal: &journal{Operation: operationUpgrade, Holder: holder, State: journalRunning, From: "1.2.0", To: "1.3.0", BackupDir: dir, FromRevision: 3,
			Steps: []journalStep{{Name: stepUpgrade, State: stepFailed}}}}

	err := u.finish(t.Context(), holder, errors.New("helm upgrade failed"))

	require.ErrorIs(t, err, ErrRolledBack)
	got := loggedCalls(t, calls)
	restored := indexOf(t, got, "-c toolbox -- sh -c "+restoreScript+" sh nullify ")
	reported := indexOf(t, got, " logs job/")
	require.Less(t, restored, reported, "the report goes into the restored app database")
	require.Len(t, slices.DeleteFunc(got, func(call string) bool { return !strings.Contains(call, " logs job/") }), 1, "the failure is recorded once")
}
