package operator

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/spf13/cobra"
	"github.com/stretchr/testify/require"
)

// fakeTool stands in for helm and kubectl: it logs each call and answers
// with the output and exit code of the first response whose glob matches. The
// test fails when a call names an object or a container that the chart does
// not have (requireChartNames).
const fakeTool = `#!/usr/bin/env bash
call="$(basename "$0") $*"
printf '%s\n' "$call" >>"$FAKE_DIR/calls.log"
input="$(cat)"
if [[ -n "$input" ]]; then printf '%s' "$input" >"$FAKE_DIR/stdin.last"; fi
if [[ -n "$input" ]]; then printf '%s\n---\n' "$input" >>"$FAKE_DIR/stdin.all.$$"; fi
i=0
while IFS=$'\t' read -r pattern code; do
  if [[ "$call" == $pattern ]]; then
    cat "$FAKE_DIR/out.$i"
    if [[ -s "$FAKE_DIR/err.$i" ]]; then cat "$FAKE_DIR/err.$i" >&2; fi
    if [[ -s "$FAKE_DIR/next.$i" ]]; then mv "$FAKE_DIR/next.$i" "$FAKE_DIR/out.$i"; fi
    if [[ "$call" == *"--single-transaction"* ]]; then printf '\nnullify-status:%s\n' "$code"; fi
    exit "$code"
  fi
  i=$((i + 1))
done <"$FAKE_DIR/responses"
if [[ "$call" == *"--single-transaction"* ]]; then printf '\nnullify-status:%s\n' 0; fi
`

// testClusterUID is the UID of each namespace of fakeTools, and testConfirmation
// the value that confirms a change of its release nullify. A command that
// changes the release first makes factsCall.
const (
	testClusterUID   = "3f2a9c1b-5d7e-4c1a-9b0e-000000000001"
	testConfirmation = "nullify/nullify@3f2a9c1b"
	namespaceUIDCall = "kubectl --context prod get namespace nullify --ignore-not-found --request-timeout 30s --output jsonpath={.metadata.uid}"
	factsCall        = "kubectl --context prod --namespace nullify get configmap nullify-operator -o json"
	clusterIDCall    = "kubectl --context prod get namespace kube-system --request-timeout 30s --output jsonpath={.metadata.uid}"
	keptSecretsCall  = `kubectl --context prod --namespace nullify get secrets --output=jsonpath={range .items[*]}{.metadata.name}{" "}{.metadata.labels.app\.kubernetes\.io/instance}{"\n"}{end}`
)

type response struct {
	match  string
	exit   int
	out    string
	stderr string
	next   string
}

func fakeTools(t *testing.T, responses []response) string {
	t.Helper()
	dir := t.TempDir()
	responses = append(slices.Clone(responses),
		response{match: "kubectl*get namespace *jsonpath={.metadata.uid}", out: testClusterUID},
		response{match: "kubectl*get jobs*,app.kubernetes.io/component in (migrate,temporal-schema,temporal-namespace) -o json", out: `{"items":[]}`},
		response{match: "kubectl*get statefulset --selector app.kubernetes.io/instance=* -o json", out: `{"items":[]}`},
		response{match: "kubectl*get jobs*,app.kubernetes.io/component=migrate -o json", out: `{"items":[]}`},
		response{match: "kubectl*get jobs*,app.kubernetes.io/component=restore -o json", out: `{"items":[]}`},
		response{match: "kubectl*-jobs get jobs -o json", out: `{"items":[]}`},
		response{match: "kubectl*-recipe-sandbox get jobs -o json", out: `{"items":[]}`},
		response{match: "kubectl*get deployment --selector app.kubernetes.io/instance=* -o json", out: `{"items":[]}`},
		response{match: "helm*list*", out: installed},
		response{match: "kubectl*get configmap *-operator -o json", exit: 1, stderr: "Error from server (NotFound): configmaps not found"})
	var table strings.Builder
	for i, r := range responses {
		_, _ = fmt.Fprintf(&table, "%s\t%d\n", r.match, r.exit)
		require.NoError(t, os.WriteFile(filepath.Join(dir, fmt.Sprintf("out.%d", i)), []byte(r.out), 0o600))
		require.NoError(t, os.WriteFile(filepath.Join(dir, fmt.Sprintf("next.%d", i)), []byte(r.next), 0o600))
		require.NoError(t, os.WriteFile(filepath.Join(dir, fmt.Sprintf("err.%d", i)), []byte(r.stderr), 0o600))
	}
	require.NoError(t, os.WriteFile(filepath.Join(dir, "responses"), []byte(table.String()), 0o600))
	for _, tool := range []string{"aws", "helm", "kubectl"} {
		require.NoError(t, os.WriteFile(filepath.Join(dir, tool), []byte(fakeTool), 0o700))
	}
	t.Setenv("FAKE_DIR", dir)
	t.Setenv("PATH", dir+string(os.PathListSeparator)+os.Getenv("PATH"))
	t.Cleanup(func() { requireChartNames(t, dir) })
	return filepath.Join(dir, "calls.log")
}

// allInput returns the stdin of all calls of the fake tools. Bash writes one
// line at a time, so each process has its own file: in one file, the manifests
// of parallel calls would mix.
func allInput(t *testing.T, dir string) []byte {
	t.Helper()
	files, err := filepath.Glob(filepath.Join(dir, "stdin.all.*"))
	require.NoError(t, err)
	var input []byte
	for _, file := range files {
		input = append(input, mustRead(t, file)...)
	}
	return input
}

func TestRunHelmTestFailure(t *testing.T) {
	const helm = "helm --kube-context west --kubeconfig test.config --namespace team test acme --timeout 3m"
	const logs = "kubectl --context west --kubeconfig test.config --namespace team logs --selector app.kubernetes.io/instance=acme,app.kubernetes.io/name=nullify,app.kubernetes.io/component=test --all-containers --prefix --tail=100 --limit-bytes=65536 --ignore-errors"
	for _, tt := range []struct {
		name    string
		output  string
		logExit int
		want    string
	}{
		{"retained AI Pod", "[pod/acme-test-ai/ai] {\"msg\":\"model unavailable\",\"password\":\"example-password\"}\n", 0, `"msg":"model unavailable","password":"[REDACTED]"`},
		{"partial logs", "[pod/acme-test-health/health] FAILED http://acme-api:8080/readyz\n", 1, "FAILED http://acme-api:8080/readyz"},
		{"no retained Pods", "", 0, "Check for retained test Pods"},
		{"logs denied", "", 1, "Check for retained test Pods"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			calls := fakeTools(t, []response{
				{match: helm, exit: 9, stderr: "test failed\n"},
				{match: logs, out: tt.output, exit: tt.logExit, stderr: "example-password"},
			})
			var stderr bytes.Buffer
			k := &kube{context: "west", kubeconfig: "test.config", namespace: "team", release: "acme", stdout: new(bytes.Buffer), stderr: &stderr}

			err := runHelmTest(t.Context(), k, "3m")
			require.ErrorIs(t, err, ErrCommand)
			require.ErrorContains(t, err, "helm test acme: exit 9")
			require.Contains(t, stderr.String(), "test failed")
			require.Contains(t, stderr.String(), tt.want)
			require.NotContains(t, stderr.String(), "example-password")
			require.Equal(t, []string{helm, logs}, loggedCalls(t, calls))
		})
	}
}

func TestToolboxPSQLSelectsAuthentication(t *testing.T) {
	calls := fakeTools(t, nil)
	k := &kube{namespace: "nullify", stderr: &bytes.Buffer{}}
	password := &toolbox{k: k, pod: "password"}
	token := &toolbox{k: k, pod: "token", tokenAuth: true}
	out := &bytes.Buffer{}

	require.NoError(t, password.psql(t.Context(), nil, out, "-XAtqc", "SELECT 1"))
	require.NoError(t, token.psql(t.Context(), strings.NewReader("SELECT 1"), out, "-XAtq"))
	require.Equal(t, []string{
		"kubectl --namespace nullify exec password -c toolbox -- psql -XAtqc SELECT 1",
		"kubectl --namespace nullify exec -i token -c toolbox -- /usr/local/bin/schema-runner --psql -XAtq",
	}, loggedCalls(t, calls))
}

// echoTestInstall is a TestInstallRunner that prints its arguments.
type echoTestInstall struct{}

func (echoTestInstall) Bootstrap(cmd *cobra.Command, kubeContext string, args []string) error {
	_, err := fmt.Fprintf(cmd.OutOrStdout(), "bootstrap|%s|%s\n", kubeContext, strings.Join(args, " "))
	return err
}

func (echoTestInstall) Test(cmd *cobra.Command, kubeContext string, args []string) error {
	_, err := fmt.Fprintf(cmd.OutOrStdout(), "test|%s|%s\n", kubeContext, strings.Join(args, " "))
	return err
}

// purgeScript stands in for the chart's scripts/uninstall-purge.sh and shows
// the context and kubeconfig it runs with.
const purgeScript = "#!/usr/bin/env bash\nprintf '%s %s context %s config %s\\n' \"$(basename \"$0\")\" \"$*\" \"$HELM_KUBECONTEXT\" \"$(cat \"$KUBECONFIG\")\"\n"

func chartFixture(t *testing.T) string {
	t.Helper()
	chart := t.TempDir()
	require.NoError(t, os.MkdirAll(filepath.Join(chart, "scripts"), 0o700))
	require.NoError(t, os.WriteFile(filepath.Join(chart, "scripts", "uninstall-purge.sh"), []byte(purgeScript), 0o700))
	return chart
}

func noCheckout(t *testing.T) string { return t.TempDir() }

// loggedCalls returns the helm and kubectl calls, one per line, or nil.
func loggedCalls(t *testing.T, path string) []string {
	t.Helper()
	data, err := os.ReadFile(path)
	if os.IsNotExist(err) {
		return nil
	}
	require.NoError(t, err)
	return strings.Split(strings.TrimSpace(string(data)), "\n")
}

// stoppedRelease answers the calls that stop the workloads of a release that
// has none running.
var stoppedRelease = []response{
	{match: "kubectl*get cronjobs*", out: `{"items":[]}`},
	{match: "kubectl*get deployments*", out: `{"items":[]}`},
	{match: "kubectl*get pods*", out: `{"items":[]}`},
	{match: "kubectl*get jobs -o json", out: `{"items":[]}`},
}

// plannedExternal is the dry run of a release with an external PostgreSQL and
// object store and no observability, which reads only the install keys.
const plannedExternal = `{"manifest":"kind: ConfigMap\nmetadata: {name: nullify-operator}\ndata: {facts.json: '{}'}\n",` +
	`"chart":{"values":{"postgresql":{"mode":"external"},"objectStore":{"mode":"external"},"observability":{"mode":"off"}}}}`

// generatedSecret is a complete install keys Secret with the keep annotations
// and labels.
func generatedSecret(t *testing.T, labels map[string]string) string {
	data := map[string]string{}
	for _, key := range secretPlans(&chartValues{}, "nullify", "nullify")[0].keys() {
		data[key] = "eA=="
	}
	data[guestKey] = base64.StdEncoding.EncodeToString([]byte(strings.Repeat("a", 48)))
	_, annotations := secretMetadata("nullify")
	out, err := json.Marshal(map[string]any{"metadata": map[string]any{"labels": labels, "annotations": annotations}, "data": data})
	require.NoError(t, err)
	return string(out)
}

// backupFixture writes a backup directory of release nullify with one
// database and the install keys Secret, encrypted to a new certificate. It
// returns the directory and the private key of the certificate.
func backupFixture(t *testing.T) (string, string) {
	t.Helper()
	dir := t.TempDir()
	manifest := `{"release":"nullify","namespace":"nullify","chartVersion":"1.2.0","createdAt":"2026-12-01T00:00:00Z","databases":["nullify"]}`
	require.NoError(t, os.WriteFile(filepath.Join(dir, "release.json"), []byte(manifest), 0o600))
	require.NoError(t, os.WriteFile(filepath.Join(dir, "values.yaml"), []byte("{}\n"), 0o600))
	require.NoError(t, os.MkdirAll(filepath.Join(dir, "databases"), 0o700))
	require.NoError(t, os.WriteFile(filepath.Join(dir, "databases", "nullify.dump"), []byte("dump"), 0o600))

	key, certificate := filepath.Join(dir, "key.pem"), filepath.Join(dir, "cert.pem")
	output, err := exec.CommandContext(t.Context(), "openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-keyout", key, "-out", certificate, "-subj", "/CN=backup", "-days", "1").CombinedOutput()
	require.NoError(t, err, "%s", output)
	encrypt := exec.CommandContext(t.Context(), "openssl", "cms", "-encrypt", "-binary", "-aes-256-cbc", "-outform", "DER", "-out", filepath.Join(dir, secretsFile), certificate)
	encrypt.Stdin = strings.NewReader(`{"items":[{"apiVersion":"v1","kind":"Secret","metadata":{"name":"nullify-generated"},"data":{"k":"eA=="}}]}`)
	output, err = encrypt.CombinedOutput()
	require.NoError(t, err, "%s", output)
	return dir, key
}

func TestBackupVerifyOfflineSecretsKey(t *testing.T) {
	dir, key := backupFixture(t)
	_, wrongKey := backupFixture(t)
	calls := fakeTools(t, nil)

	out, _, err := runSelfhosted(t, Options{}, "backup", "verify", dir, "--offline", "--secrets-key", key)
	require.NoError(t, err)
	require.Contains(t, out, "PASS  key Secrets: the private key "+key+" opens "+secretsFile)

	out, _, err = runSelfhosted(t, Options{}, "backup", "verify", dir, "--offline", "--secrets-key", wrongKey)
	require.ErrorIs(t, err, ErrChecksFailed)
	require.Contains(t, out, "FAIL  key Secrets")
	require.Empty(t, loggedCalls(t, calls))
}

// preflightPod is the name of the Pod that asks the databases of a release
// that does not exist.
var preflightPod = regexp.MustCompile(`nullify-preflight-[0-9a-f]{6}`)

// plannedRestore is the dry run of the release that a restore of
// backupFixture installs: an external PostgreSQL and object store, no
// observability, and the database of the backup.
const plannedRestore = `{"manifest":"kind: ConfigMap\nmetadata: {name: nullify-operator}\ndata: {facts.json: '{\"databases\":[\"nullify\"],\"postgresHost\":\"db.test\",\"postgresEnv\":[{\"name\":\"PGHOST\",\"value\":\"db.test\"}]}'}\n",` +
	`"hooks":[{"manifest":"kind: Job\nmetadata: {name: nullify-preflight}\nspec: {template: {spec: {containers: [{name: preflight, image: schema-runner}]}}}\n"}],` +
	`"chart":{"values":{"postgresql":{"mode":"external"},"objectStore":{"mode":"external"},"observability":{"mode":"off"}}}}`

// plannedReadonly is plannedExternal with the read-only database role of an
// external PostgreSQL. passwordFact is the fact of the password: token auth,
// or the Secret and key of the password.
func plannedReadonly(passwordFact string) string {
	facts := `{\"readonlyPostgres\":{\"url\":\"postgres://nullify_readonly@db.example.internal:5432/nullify\",` + passwordFact + `}}`
	return strings.Replace(plannedExternal, `facts.json: '{}'`, `facts.json: '`+facts+`'`, 1)
}

const (
	deployed  = `{"chart":"nullify","version":"1.2.0","appVersion":"1.2.0","revision":3,"status":"deployed"}`
	installed = `[{"name":"nullify"}]`
	migrated  = `{"items":[{"metadata":{"name":"nullify-migrate-0123456789abcdef","labels":{"nullify.io/migration-key":"0123456789abcdef"}},"status":{"succeeded":1}}]}`
	operator  = `{"metadata":{"name":"nullify-operator"},"data":{"facts.json":"{\"migrationKey\":\"0123456789abcdef\"}"}}`
	selector  = "--selector app.kubernetes.io/instance=nullify"
)

func TestCommand(t *testing.T) {
	runHolder(t, "me@host/run-1")
	statusCalls := func(global string) []string {
		return []string{
			"helm " + strings.ReplaceAll(global, "--context", "--kube-context") + " --namespace nullify list --deployed --failed --pending --superseded --uninstalling --uninstalled --filter ^nullify$ --output json",
			"kubectl " + global + " --namespace nullify get deployment " + selector + " -o json",
			"helm " + strings.ReplaceAll(global, "--context", "--kube-context") + " --namespace nullify list --deployed --failed --pending --superseded --uninstalling --uninstalled --filter ^nullify$ --output json",
			"helm " + strings.ReplaceAll(global, "--context", "--kube-context") + " --namespace nullify get metadata nullify --output json",
			"kubectl " + global + " --namespace nullify get lease nullify-maintenance --ignore-not-found -o json",
			"helm " + strings.ReplaceAll(global, "--context", "--kube-context") + " --namespace nullify get values nullify --all --output json",
			"kubectl " + global + " --namespace nullify get configmap nullify-maintenance --ignore-not-found -o json",
			"kubectl " + global + " --namespace nullify get cronjobs " + selector + ",app.kubernetes.io/component=backfill -o json",
			"kubectl " + global + " --namespace nullify get deployment,statefulset,daemonset,job,cronjob " + selector + " --output=wide",
			"kubectl " + global + " --namespace nullify get pods " + selector + " --output=custom-columns=" + podColumns,
			"helm " + strings.ReplaceAll(global, "--context", "--kube-context") + " --namespace nullify get values nullify --all --output json",
			"kubectl " + global + " --namespace nullify-jobs get pods " + selector + " --output=custom-columns=" + podColumns + " --no-headers",
			"kubectl " + global + " --namespace nullify-jobs get pods --selector nullify.io/job-owner=nullify --output=custom-columns=" + podColumns + " --no-headers",
		}
	}
	licenceNotRead := "WARN  license: licence not checked: the values of the release cannot be read: decode values of release nullify: unexpected end of JSON input " +
		"(fix: correct the cause and run the command again; the licence check needs get on Secrets and on the api Deployment, create, get and delete on Jobs, " +
		"and get on Pods and their logs, in the namespace of the release)\n"
	statusCommandCalls := func(global string) []string {
		return append(statusCalls(global), "helm "+strings.ReplaceAll(global, "--context", "--kube-context")+" --namespace nullify get values nullify --all --output json")
	}
	tests := []struct {
		name      string
		dir       func(*testing.T) string
		args      []string
		stdin     string
		responses []response
		want      string
		wantCalls []string
		wantErr   error
		// wantOutput lists substrings of the output, instead of want.
		wantOutput []string
		wantStderr string
	}{
		{name: "status uses the named context", dir: noCheckout,
			args:      []string{"status", "--kube-context", "prod"},
			responses: []response{{match: "helm*list*", out: installed}, {match: "helm*get metadata*", out: deployed}},
			want:      "PASS  release: revision 3, chart 1.2.0, app 1.2.0, deployed\n\n\n" + licenceNotRead,
			wantCalls: statusCommandCalls("--context prod")},
		{name: "without a flag the current context", dir: noCheckout,
			args:      []string{"status"},
			responses: []response{{match: "kubectl config current-context", out: "ctx-a\n"}, {match: "helm*list*", out: installed}, {match: "helm*get metadata*", out: deployed}},
			want:      "PASS  release: revision 3, chart 1.2.0, app 1.2.0, deployed\n\n\n" + licenceNotRead,
			wantCalls: append([]string{"kubectl config current-context"}, statusCommandCalls("--context ctx-a")...)},
		{name: "status of an unreachable cluster names the way out", dir: noCheckout,
			args:      []string{"status", "--kube-context", "gone"},
			responses: []response{{match: "helm*list*", exit: 1, stderr: "Error: Kubernetes cluster unreachable: context \"gone\" does not exist"}},
			wantCalls: []string{"helm --kube-context gone --namespace nullify list --deployed --failed --pending --superseded --uninstalling --uninstalled --filter ^nullify$ --output json"},
			wantErr:   ErrContextNotFound},
		{name: "status of an absent release says it is not installed", dir: noCheckout,
			args:      []string{"status", "--kube-context", "prod"},
			responses: []response{{match: "helm*list*", out: "[]"}},
			wantCalls: []string{
				"helm --kube-context prod --namespace nullify list --deployed --failed --pending --superseded --uninstalling --uninstalled --filter ^nullify$ --output json",
				"kubectl --context prod --namespace nullify get configmaps --field-selector metadata.name=nullify-operator --output=name",
				"kubectl --context prod --namespace nullify get deployment --selector app.kubernetes.io/instance=nullify -o json",
				"helm --kube-context prod --namespace nullify list --deployed --failed --pending --superseded --uninstalling --uninstalled --filter ^nullify$ --output json",
				"kubectl --context prod --namespace nullify get configmaps --field-selector metadata.name=nullify-operator --output=name",
			},
			wantErr: ErrReleaseMissing},
		{name: "status of a failed release identifies the recovery target and fails", dir: noCheckout,
			args:      []string{"status", "--kube-context", "prod"},
			responses: []response{{match: "helm*list*", out: installed}, {match: "helm*get metadata*", out: strings.Replace(deployed, "deployed", "failed", 1)}},
			want: "FAIL  release: revision 3, chart 1.2.0, app 1.2.0, failed (fix: Review the Helm history and migration Job logs for " +
				"release \"nullify\" in namespace \"nullify\" on context \"prod\". Migrations are forward only. Roll back only to a chart that supports the current database schema.)\n\n\n" + licenceNotRead,
			wantCalls: statusCommandCalls("--context prod"),
			wantErr:   ErrChecksFailed},
		{name: "doctor of an unreachable cluster fails the cluster check with its fix", dir: noCheckout,
			args: []string{"doctor", "--kube-context", "gone", "--chart", "/chart"},
			responses: []response{
				{match: "helm*list*", exit: 1, stderr: "Error: Kubernetes cluster unreachable: context \"gone\" does not exist"},
				{match: "kubectl*version --output=json*", exit: 1, stderr: "error: context \"gone\" does not exist"},
			},
			want: "PASS  helm\nPASS  kubectl\nFAIL  cluster reachable: kubectl cannot reach the cluster: command failed: kubectl version: exit 1: error: context \"gone\" does not exist (" + ErrContextNotFound.Error() + ") " +
				"(fix: kubectl config get-contexts lists the contexts; pass --kube-context or --kubeconfig, and check the VPN and the credentials)\n",
			wantCalls: []string{
				"helm --kube-context gone --namespace nullify list --deployed --failed --pending --superseded --uninstalling --uninstalled --filter ^nullify$ --output json",
				"helm version --short",
				"kubectl version --client --output=yaml",
				"kubectl --context gone version --output=json",
			},
			wantErr: ErrChecksFailed},
		{name: "doctor --fix --apply fails when a check failed", dir: noCheckout,
			args: []string{"doctor", "--fix", "--apply", "--kube-context", "prod", "--chart", "/chart"},
			responses: []response{{match: "helm*list*", out: installed}, {match: "helm*get values*", out: "{}"}, {match: "helm*get metadata*", out: deployed},
				{match: "kubectl*get configmap nullify-operator*", out: operator}, {match: "kubectl*get jobs*migration-key*", out: migrated}},
			wantOutput: []string{"FAIL  "},
			wantErr:    ErrChecksFailed},
		{name: "upgrade refuses a chart older than the installed one", dir: noCheckout,
			args: []string{"upgrade", "--kube-context", "prod", "--chart", "/chart", "-f", "/tmp/v.yaml"},
			responses: []response{{match: "helm*list*", out: installed}, {match: "helm*get values*", out: "{}"}, {match: "helm*get metadata*", out: deployed},
				{match: "helm*--dry-run=client*", out: strings.Replace(plannedExternal, `"chart":{`, `"chart":{"metadata":{"version":"1.1.9"},`, 1)}},
			wantCalls: []string{
				"helm --kube-context prod --namespace nullify list --deployed --failed --pending --superseded --uninstalling --uninstalled --filter ^nullify$ --output json",
				"kubectl --context prod --namespace nullify get deployment --selector app.kubernetes.io/instance=nullify -o json",
				"helm --kube-context prod --namespace nullify list --deployed --failed --pending --superseded --uninstalling --uninstalled --filter ^nullify$ --output json",
				"kubectl --context prod --namespace nullify get secret nullify-setup --ignore-not-found -o json",
				"helm --kube-context prod --namespace nullify get values nullify --all --output json",
				"kubectl --context prod --namespace nullify get secret nullify-license --ignore-not-found -o json",
				"helm --kube-context prod --namespace nullify get values nullify --all --output json",
				"kubectl --context prod --namespace nullify get configmap nullify-operator -o json",
				"helm --kube-context prod --namespace nullify upgrade nullify /chart --values /tmp/v.yaml --dry-run=client --output json",
				"helm --kube-context prod --namespace nullify get values nullify --all --output json",
				"kubectl --context prod --namespace nullify get pods -o json",
				"kubectl --context prod --namespace nullify-jobs get pods -o json",
				"helm --kube-context prod --namespace nullify get metadata nullify --output json",
			},
			wantErr: ErrDowngrade},
		{name: "upgrade dry run prints the chart versions and changes nothing", dir: noCheckout,
			args: []string{"upgrade", "--skip-preflight", "--kube-context", "prod", "--chart", "/chart", "-f", "/tmp/v.yaml"},
			responses: []response{{match: "helm*list*", out: installed}, {match: "helm*get values*", out: "{}"}, {match: "helm*get metadata*", out: deployed}, {match: "kubectl*get pods --selector*", out: `{"items":[]}`},
				{match: "helm*--dry-run=client*", out: strings.Replace(plannedExternal, `"chart":{`, `"chart":{"metadata":{"version":"1.3.0"},`, 1)}},
			want: "dry run: release nullify would upgrade from chart 1.2.0 to chart 1.3.0 (/chart); the chart renders\n" +
				"dry run: secrets init would create Secret nullify-generated with 25 generated keys\n" +
				"dry run: the preflight was skipped (--skip-preflight)\n",
			wantCalls: []string{
				"helm --kube-context prod --namespace nullify list --deployed --failed --pending --superseded --uninstalling --uninstalled --filter ^nullify$ --output json",
				"kubectl --context prod --namespace nullify get deployment --selector app.kubernetes.io/instance=nullify -o json",
				"helm --kube-context prod --namespace nullify list --deployed --failed --pending --superseded --uninstalling --uninstalled --filter ^nullify$ --output json",
				"kubectl --context prod --namespace nullify get secret nullify-setup --ignore-not-found -o json",
				"helm --kube-context prod --namespace nullify get values nullify --all --output json",
				"kubectl --context prod --namespace nullify get secret nullify-license --ignore-not-found -o json",
				"helm --kube-context prod --namespace nullify get values nullify --all --output json",
				"kubectl --context prod --namespace nullify get configmap nullify-operator -o json",
				"helm --kube-context prod --namespace nullify upgrade nullify /chart --values /tmp/v.yaml --dry-run=client --output json",
				"helm --kube-context prod --namespace nullify get values nullify --all --output json",
				"kubectl --context prod --namespace nullify get pods -o json",
				"kubectl --context prod --namespace nullify-jobs get pods -o json",
				"helm --kube-context prod --namespace nullify get metadata nullify --output json",
				"helm --kube-context prod --namespace nullify get values nullify --output json",
				"kubectl --context prod --namespace nullify get pods --selector app.kubernetes.io/instance=nullify -o json",
				"kubectl --context prod --namespace nullify-jobs get jobs -o json",
				"helm --kube-context prod --namespace nullify get metadata nullify --output json",
				"kubectl --context prod --namespace nullify get statefulset --selector app.kubernetes.io/instance=nullify -o json",
				"kubectl --context prod --namespace nullify get secret nullify-generated --ignore-not-found -o json",
				"helm --kube-context prod --namespace nullify get manifest nullify",
			}},
		{name: "upgrade dry run reports missing release labels without patching the Secret", dir: noCheckout,
			args: []string{"upgrade", "--skip-preflight", "--kube-context", "prod", "--chart", "/chart", "-f", "/tmp/v.yaml"},
			responses: []response{{match: "helm*list*", out: installed}, {match: "helm*get values*", out: "{}"}, {match: "helm*get metadata*", out: deployed}, {match: "kubectl*get pods --selector*", out: `{"items":[]}`},
				{match: "helm*--dry-run=client*", out: plannedExternal},
				{match: "kubectl*get secret nullify-generated*", out: generatedSecret(t, nil)}},
			wantOutput: []string{"dry run: secrets init would update the keep annotations and release labels on Secret nullify-generated"},
			wantCalls: []string{
				"helm --kube-context prod --namespace nullify list --deployed --failed --pending --superseded --uninstalling --uninstalled --filter ^nullify$ --output json",
				"kubectl --context prod --namespace nullify get deployment --selector app.kubernetes.io/instance=nullify -o json",
				"helm --kube-context prod --namespace nullify list --deployed --failed --pending --superseded --uninstalling --uninstalled --filter ^nullify$ --output json",
				"kubectl --context prod --namespace nullify get secret nullify-setup --ignore-not-found -o json",
				"helm --kube-context prod --namespace nullify get values nullify --all --output json",
				"kubectl --context prod --namespace nullify get secret nullify-license --ignore-not-found -o json",
				"helm --kube-context prod --namespace nullify get values nullify --all --output json",
				"kubectl --context prod --namespace nullify get configmap nullify-operator -o json",
				"helm --kube-context prod --namespace nullify upgrade nullify /chart --values /tmp/v.yaml --dry-run=client --output json",
				"helm --kube-context prod --namespace nullify get values nullify --all --output json",
				"kubectl --context prod --namespace nullify get pods -o json",
				"kubectl --context prod --namespace nullify-jobs get pods -o json",
				"helm --kube-context prod --namespace nullify get values nullify --output json",
				"kubectl --context prod --namespace nullify get pods --selector app.kubernetes.io/instance=nullify -o json",
				"kubectl --context prod --namespace nullify-jobs get jobs -o json",
				"helm --kube-context prod --namespace nullify get metadata nullify --output json",
				"kubectl --context prod --namespace nullify get statefulset --selector app.kubernetes.io/instance=nullify -o json",
				"kubectl --context prod --namespace nullify get secret nullify-generated --ignore-not-found -o json",
			}},
		{name: "upgrade refuses a backup without a recipient before it writes a Secret", dir: noCheckout,
			args: []string{"upgrade", "--backup-dir", "/tmp/nullify-backup-test-unused", "--kube-context", "prod", "--chart", "/chart", "-f", "/tmp/v.yaml"},
			responses: []response{{match: "helm*list*", out: installed}, {match: "helm*get metadata*", out: deployed},
				{match: "helm*get values*", out: "{}"}, {match: "kubectl*get configmap*", out: operator},
				{match: "helm*--dry-run=client*", out: strings.Replace(plannedExternal, `"chart":{`, `"chart":{"metadata":{"version":"1.3.0"},`, 1)}},
			wantCalls: []string{
				"helm --kube-context prod --namespace nullify list --deployed --failed --pending --superseded --uninstalling --uninstalled --filter ^nullify$ --output json",
				"kubectl --context prod --namespace nullify get deployment --selector app.kubernetes.io/instance=nullify -o json",
				"helm --kube-context prod --namespace nullify list --deployed --failed --pending --superseded --uninstalling --uninstalled --filter ^nullify$ --output json",
				"kubectl --context prod --namespace nullify get secret nullify-setup --ignore-not-found -o json",
				"helm --kube-context prod --namespace nullify get values nullify --all --output json",
				"kubectl --context prod --namespace nullify get secret nullify-license --ignore-not-found -o json",
				"helm --kube-context prod --namespace nullify get values nullify --all --output json",
				"kubectl --context prod --namespace nullify get configmap nullify-operator -o json",
				"helm --kube-context prod --namespace nullify upgrade nullify /chart --values /tmp/v.yaml --dry-run=client --output json",
				"helm --kube-context prod --namespace nullify get values nullify --all --output json",
				"kubectl --context prod --namespace nullify get pods -o json",
				"kubectl --context prod --namespace nullify-jobs get pods -o json",
				"helm --kube-context prod --namespace nullify get metadata nullify --output json",
			},
			want: "backup before the upgrade: includes the vulnerability database, because release /chart of --chart has no signed release.json, so the CLI cannot tell whether it adds migrations to it " +
				"(--backup-skip-vuln-database leaves it out). A rollback to the backup returns it to the schema of release installed now\n",
			wantErr: ErrInvalidOption},
		{name: "upgrade dry run refuses an older chart", dir: noCheckout,
			args: []string{"upgrade", "--kube-context", "prod", "--chart", "/chart", "-f", "/tmp/v.yaml"},
			responses: []response{{match: "helm*list*", out: installed}, {match: "helm*get values*", out: "{}"}, {match: "helm*get metadata*", out: deployed},
				{match: "helm*--dry-run=client*", out: strings.Replace(plannedExternal, `"chart":{`, `"chart":{"metadata":{"version":"1.1.9"},`, 1)}},
			wantCalls: []string{
				"helm --kube-context prod --namespace nullify list --deployed --failed --pending --superseded --uninstalling --uninstalled --filter ^nullify$ --output json",
				"kubectl --context prod --namespace nullify get deployment --selector app.kubernetes.io/instance=nullify -o json",
				"helm --kube-context prod --namespace nullify list --deployed --failed --pending --superseded --uninstalling --uninstalled --filter ^nullify$ --output json",
				"kubectl --context prod --namespace nullify get secret nullify-setup --ignore-not-found -o json",
				"helm --kube-context prod --namespace nullify get values nullify --all --output json",
				"kubectl --context prod --namespace nullify get secret nullify-license --ignore-not-found -o json",
				"helm --kube-context prod --namespace nullify get values nullify --all --output json",
				"kubectl --context prod --namespace nullify get configmap nullify-operator -o json",
				"helm --kube-context prod --namespace nullify upgrade nullify /chart --values /tmp/v.yaml --dry-run=client --output json",
				"helm --kube-context prod --namespace nullify get values nullify --all --output json",
				"kubectl --context prod --namespace nullify get pods -o json",
				"kubectl --context prod --namespace nullify-jobs get pods -o json",
				"helm --kube-context prod --namespace nullify get metadata nullify --output json",
			},
			wantErr: ErrDowngrade},
		{name: "upgrade dry run fails when the preflight refuses", dir: noCheckout,
			args: []string{"upgrade", "--kube-context", "gone", "--chart", "/chart", "-f", "/tmp/v.yaml"},
			responses: []response{{match: "helm*list*", out: installed}, {match: "helm*get values*", out: "{}"}, {match: "helm*get metadata*", out: deployed},
				{match: "helm*--dry-run=client*", out: strings.Replace(plannedExternal, `"chart":{`, `"chart":{"metadata":{"version":"1.3.0"},`, 1)},
				{match: "kubectl*version --output=json*", exit: 1, stderr: "error: context \"gone\" does not exist"}},
			wantOutput: []string{"dry run: release nullify would upgrade from chart 1.2.0 to chart 1.3.0 (/chart); the chart renders\n", "FAIL  cluster", "dry run: the upgrade would stop here; nothing changed\n"},
			wantErr:    ErrChecksFailed},
		{name: "upgrade dry run fails when secrets init would refuse a Secret", dir: noCheckout,
			args: []string{"upgrade", "--skip-preflight", "--kube-context", "prod", "--chart", "/chart", "-f", "/tmp/v.yaml"},
			responses: []response{{match: "helm*list*", out: installed}, {match: "helm*get values*", out: "{}"}, {match: "helm*get metadata*", out: deployed}, {match: "kubectl*get pods --selector*", out: `{"items":[]}`},
				{match: "helm*--dry-run=client*", out: strings.Replace(plannedExternal, `"chart":{`, `"chart":{"metadata":{"version":"1.3.0"},`, 1)},
				{match: "kubectl*get secret nullify-generated*", out: `{"metadata":{"annotations":{"` + keepAnnotation + `":"keep"}},"data":{"ai-gateway-public.pem":"cA=="}}`}},
			wantOutput: []string{"dry run: secrets init refuses: secret nullify-generated: secret is incomplete: ai-gateway-public.pem exists without ai-gateway-private.pem", "dry run: secrets init refuses this upgrade; nothing changed\n"},
			wantErr:    ErrSecretIncomplete},
		{name: "upgrade dry run reports the read-only database URL Secret", dir: noCheckout,
			args: []string{"upgrade", "--skip-preflight", "--kube-context", "prod", "--chart", "/chart", "-f", "/tmp/v.yaml"},
			responses: []response{{match: "helm*list*", out: installed}, {match: "helm*get values*", out: "{}"}, {match: "helm*get metadata*", out: deployed}, {match: "kubectl*get pods --selector*", out: `{"items":[]}`},
				{match: "helm*--dry-run=client*", out: plannedReadonly(`\"tokenAuth\":true`)},
				{match: "kubectl*get secret nullify-generated*", out: generatedSecret(t, secretLabels("nullify"))}},
			wantOutput: []string{"dry run: secrets init would create Secret nullify-postgres-readonly with the read-only database URL\n"}},
		{name: "upgrade dry run fails when the read-only database password is missing", dir: noCheckout,
			args: []string{"upgrade", "--skip-preflight", "--kube-context", "prod", "--chart", "/chart", "-f", "/tmp/v.yaml"},
			responses: []response{{match: "helm*list*", out: installed}, {match: "helm*get values*", out: "{}"}, {match: "helm*get metadata*", out: deployed}, {match: "kubectl*get pods --selector*", out: `{"items":[]}`},
				{match: "helm*--dry-run=client*", out: plannedReadonly(`\"secret\":\"external-postgres\",\"passwordKey\":\"readonly-password\"`)},
				{match: "kubectl*get secret nullify-generated*", out: generatedSecret(t, secretLabels("nullify"))}},
			wantOutput: []string{"dry run: secrets init refuses: secret is incomplete: Secret external-postgres has no key readonly-password\n", "dry run: secrets init refuses this upgrade; nothing changed\n"},
			wantErr:    ErrSecretIncomplete},
		{name: "install refuses an installed release", dir: noCheckout,
			args:      []string{"install", "--kube-context", "prod", "--chart", "/chart", "--skip-preflight"},
			responses: []response{{match: "helm*list*", out: installed}},
			wantCalls: []string{"helm --kube-context prod --namespace nullify list --deployed --failed --pending --superseded --uninstalling --uninstalled --filter ^nullify$ --output json"},
			wantErr:   ErrReleaseExists},
		{name: "the install wizard names every missing answer", dir: noCheckout,
			args:      []string{"install", "--kube-context", "prod", "--chart", "/chart", "--domain", "acme.example", "--tls-issuer", "letsencrypt", "--dex-github-org", "acme"},
			responses: []response{{match: "helm*list*", out: "[]"}},
			wantCalls: []string{
				"helm --kube-context prod --namespace nullify list --deployed --failed --pending --superseded --uninstalling --uninstalled --filter ^nullify$ --output json",
				"kubectl --context prod --namespace nullify get configmaps --field-selector metadata.name=nullify-operator --output=name",
				"kubectl --context prod get crd certificates.cert-manager.io -o name",
				"kubectl --context prod get pods --all-namespaces --output=jsonpath={range .items[*]}{.metadata.name}{\"\\n\"}{range .spec.containers[*]}{.name}{\"\\n\"}{end}{end}",
				"kubectl --context prod get daemonset aws-node --namespace kube-system --ignore-not-found --output=json",
				"kubectl --context prod get configmap amazon-vpc-cni --namespace kube-system --ignore-not-found --output=json",
			},
			wantErr: ErrInvalidOption},
		{name: "install refuses --create-secrets with values files", dir: noCheckout,
			args:      []string{"install", "--kube-context", "prod", "--chart", "/chart", "-f", "/tmp/values.yaml", "--create-secrets"},
			responses: []response{{match: "helm*list*", out: "[]"}},
			wantCalls: []string{"helm --kube-context prod --namespace nullify list --deployed --failed --pending --superseded --uninstalling --uninstalled --filter ^nullify$ --output json", "kubectl --context prod --namespace nullify get configmaps --field-selector metadata.name=nullify-operator --output=name"},
			wantErr:   ErrInvalidOption},
		{name: "install with values files stops when the chart does not render", dir: noCheckout,
			args:      []string{"install", "--kube-context", "prod", "--chart", "/chart", "-f", "/tmp/values.yaml"},
			responses: []response{{match: "helm*list*", out: "[]"}, {match: "helm*install*", exit: 1}},
			wantCalls: []string{
				"helm --kube-context prod --namespace nullify list --deployed --failed --pending --superseded --uninstalling --uninstalled --filter ^nullify$ --output json",
				"kubectl --context prod --namespace nullify get configmaps --field-selector metadata.name=nullify-operator --output=name",
				"helm --kube-context prod --namespace nullify install nullify /chart --values /tmp/values.yaml --dry-run=client --output json",
			},
			wantErr: ErrCommand},
		{name: "purge needs the value that names the install", dir: noCheckout,
			args: []string{"uninstall", "--purge", "--apply", "--kube-context", "prod", "--chart", "{chart}"}, stdin: "other\n",
			responses:  []response{{match: "helm*list*", out: "[]"}},
			wantStderr: "Purge deletes the generated Secrets (wrapping and encryption keys), the volumes of the release in this cluster and the namespaces of its Jobs and nullify-recipe-sandbox. Data encrypted under the deleted keys cannot be read again, and the licence stops working: it names the install id in these Secrets, so a new install needs a new licence, unless you restore a backup of them. It does not delete the external databases, buckets and backups that the release used (the release is not installed, so the CLI cannot name them); the app or OAuth client of Nullify in your source control, which still has access to your code. This is release nullify in namespace nullify of cluster context prod. Type nullify/nullify@3f2a9c1b to continue: ",
			wantCalls:  []string{factsCall, namespaceUIDCall, "helm --kube-context prod --namespace nullify list --deployed --failed --pending --superseded --uninstalling --uninstalled --filter ^nullify$ --output json", "kubectl --context prod --namespace nullify get configmaps --field-selector metadata.name=nullify-operator --output=name", keptSecretsCall, clusterIDCall},
			wantErr:    ErrNotConfirmed},
		{name: "delete-namespace needs purge", dir: noCheckout,
			args:    []string{"uninstall", "--delete-namespace", "--confirm-release", testConfirmation, "--apply", "--kube-context", "prod"},
			wantErr: ErrInvalidOption},
		{name: "purge keeps a release namespace that holds another release", dir: noCheckout,
			args: []string{"uninstall", "--purge", "--delete-namespace", "--confirm-release", testConfirmation, "--apply", "--jobs-namespace", "scan-jobs", "--kube-context", "prod", "--chart", "{chart}"},
			responses: []response{{match: "helm*list*--short", out: "nullify\nbilling-app\n"}, {match: "helm*list*", out: "[]"},
				{match: "kubectl*get pods*", out: `{"items":[{"metadata":{"name":"billing-0","labels":{"app.kubernetes.io/instance":"billing-app"}}}]}`},
				{match: "kubectl*get persistentvolumeclaims*", out: `{"items":[]}`}},
			wantCalls: []string{factsCall, namespaceUIDCall,
				"helm --kube-context prod --namespace nullify list --deployed --failed --pending --superseded --uninstalling --uninstalled --filter ^nullify$ --output json",
				"kubectl --context prod --namespace nullify get configmaps --field-selector metadata.name=nullify-operator --output=name",
				clusterIDCall,
				"helm --kube-context prod --namespace nullify list --deployed --failed --pending --superseded --uninstalling --uninstalled --short",
				"kubectl --context prod --namespace nullify get pods -o json",
				"kubectl --context prod get crd certificates.cert-manager.io -o name",
				"kubectl --context prod get crd clusters.postgresql.cnpg.io -o name",
				"kubectl --context prod --namespace nullify get " + namespaceKinds + ",certificates.cert-manager.io,clusters.postgresql.cnpg.io -o json",
			},
			wantErr: ErrInvalidOption},
		{name: "purge runs the chart's purge script on the selected context", dir: noCheckout,
			args: []string{"uninstall", "--purge", "--confirm-release", testConfirmation, "--apply", "--kube-context", "prod", "--chart", "{chart}"},
			responses: append([]response{{match: "helm*list*", out: installed}, {match: "helm*get values*", out: `{"advanced":{"jobs":{"namespace":"scan-jobs"}}}`}, {match: "kubectl*config view*", out: "kind: Config\n"},
				{match: factsCall, out: `{"data":{"facts.json":"{\"factsSchema\":3}"}}`},
				{match: "kubectl*get secrets*", out: "nullify-generated-before-restore\nother-before-restore\n"}}, stoppedRelease...),
			want: "uninstall-purge.sh nullify nullify --yes-delete-all-data context prod config kind: Config\n" +
				"release nullify is purged. The purge did not delete:\n" +
				"  - the Secrets nullify-generated-before-restore, in which a restore saved old keys and passwords: kubectl --context prod --namespace nullify delete secret nullify-generated-before-restore\n" +
				"  - the app or OAuth client of Nullify in your source control, which still has access to your code\n",
			wantCalls: []string{factsCall, namespaceUIDCall,
				"helm --kube-context prod --namespace nullify list --deployed --failed --pending --superseded --uninstalling --uninstalled --filter ^nullify$ --output json",
				"kubectl --context prod --namespace nullify get deployment --selector app.kubernetes.io/instance=nullify -o json",
				"helm --kube-context prod --namespace nullify list --deployed --failed --pending --superseded --uninstalling --uninstalled --filter ^nullify$ --output json",
				"helm --kube-context prod --namespace nullify get values nullify --all --output json",
				factsCall, keptSecretsCall, clusterIDCall,
				"kubectl --context prod --namespace nullify get configmap nullify-maintenance --ignore-not-found -o json",
				"kubectl --context prod --namespace nullify get lease nullify-maintenance --ignore-not-found -o json",
				"kubectl --context prod --namespace nullify create --field-manager=nullify-maintenance --filename -",
				"kubectl --context prod --namespace nullify get cronjobs " + selector + ",app.kubernetes.io/name=nullify -o json",
				"kubectl --context prod --namespace nullify get deployments " + selector + ",app.kubernetes.io/name=nullify -o json",
				"kubectl --context prod --namespace nullify get statefulset " + selector + ",app.kubernetes.io/name=nullify -o json",
				"kubectl --context prod --namespace nullify get pods " + selector + ",app.kubernetes.io/name=nullify,nullify.io/workload=true,app.kubernetes.io/component!=toolbox,!cnpg.io/cluster,!batch.kubernetes.io/job-name --field-selector status.phase!=Succeeded,status.phase!=Failed -o json",
				"kubectl --context prod --namespace nullify get jobs -o json",
				"kubectl --context prod --namespace scan-jobs get jobs -o json",
				"kubectl --context prod --namespace nullify get pods " + selector + ",app.kubernetes.io/name=nullify,nullify.io/workload=true,app.kubernetes.io/component!=toolbox,!cnpg.io/cluster --field-selector status.phase!=Succeeded,status.phase!=Failed -o json",
				"kubectl --context prod --namespace scan-jobs get pods --selector nullify.io/job-owner=nullify --field-selector status.phase!=Succeeded,status.phase!=Failed -o json",
				"kubectl --context prod --namespace nullify get jobs -o json",
				"kubectl --context prod --namespace scan-jobs get jobs -o json",
				"kubectl --context prod --namespace nullify get pods " + selector + ",app.kubernetes.io/component=toolbox -o json",
				"kubectl --context prod --namespace scan-jobs get jobs -o json",
				"kubectl --context prod --namespace nullify-recipe-sandbox get jobs -o json",
				"kubectl --context prod --namespace nullify delete deployment " + selector + ",app.kubernetes.io/name=nullify,app.kubernetes.io/component=pipelineworker --ignore-not-found --wait=true --timeout=10m",
				"kubectl --context prod config view --minify --flatten --context prod",
				"kubectl --context prod --namespace nullify get lease nullify-maintenance --ignore-not-found -o json",
			}},
		{name: "purge of an absent release passes the Job namespace", dir: noCheckout,
			args:      []string{"uninstall", "--purge", "--confirm-release", testConfirmation, "--apply", "--jobs-namespace", "scan-jobs", "--kube-context", "prod", "--chart", "{chart}"},
			responses: []response{{match: "helm*list*", out: "[]"}, {match: "kubectl*config view*", out: "kind: Config\n"}},
			want: "uninstall-purge.sh nullify nullify --yes-delete-all-data scan-jobs context prod config kind: Config\n" +
				"release nullify is purged. The purge did not delete:\n" +
				"  - the external databases, buckets and backups that the release used (the release is not installed, so the CLI cannot name them)\n" +
				"  - the app or OAuth client of Nullify in your source control, which still has access to your code\n",
			wantCalls: []string{factsCall, namespaceUIDCall,
				"helm --kube-context prod --namespace nullify list --deployed --failed --pending --superseded --uninstalling --uninstalled --filter ^nullify$ --output json",
				"kubectl --context prod --namespace nullify get configmaps --field-selector metadata.name=nullify-operator --output=name",
				keptSecretsCall, clusterIDCall,
				"kubectl --context prod --namespace nullify get lease nullify-maintenance --ignore-not-found -o json",
				"kubectl --context prod --namespace nullify get pods " + selector + ",app.kubernetes.io/component=toolbox -o json",
				"kubectl --context prod --namespace scan-jobs get jobs -o json",
				"kubectl --context prod --namespace nullify-recipe-sandbox get jobs -o json",
				"kubectl --context prod --namespace nullify delete deployment " + selector + ",app.kubernetes.io/name=nullify,app.kubernetes.io/component=pipelineworker --ignore-not-found --wait=true --timeout=10m",
				"kubectl --context prod config view --minify --flatten --context prod",
			}},
		{name: "failed upgrade reports the target and reads its history", dir: noCheckout,
			args: []string{"upgrade", "--apply", "--yes", "--confirm-release", testConfirmation, "--no-backup", "--no-maintenance", "--skip-verify", "--kube-context", "prod", "--chart", "/chart", "-f", "/tmp/v.yaml", "--skip-preflight"},
			responses: []response{{match: "helm*list*", out: installed}, {match: "helm*get values*", out: "{}"}, {match: "helm*--dry-run=client*", out: plannedExternal},
				{match: "kubectl*get secret nullify-generated*", out: generatedSecret(t, secretLabels("nullify"))},
				{match: "helm*upgrade*--timeout*", exit: 1}},
			wantStderr: "the upgrade did not finish. Review the Helm history and migration Job logs for release \"nullify\" in namespace \"nullify\" on context \"prod\". Migrations are forward only.",
			wantCalls: []string{factsCall,
				"helm --kube-context prod --namespace nullify list --deployed --failed --pending --superseded --uninstalling --uninstalled --filter ^nullify$ --output json",
				"kubectl --context prod --namespace nullify get deployment --selector app.kubernetes.io/instance=nullify -o json",
				"helm --kube-context prod --namespace nullify list --deployed --failed --pending --superseded --uninstalling --uninstalled --filter ^nullify$ --output json",
				"kubectl --context prod --namespace nullify get secret nullify-setup --ignore-not-found -o json",
				"helm --kube-context prod --namespace nullify get values nullify --all --output json",
				"kubectl --context prod --namespace nullify get secret nullify-license --ignore-not-found -o json",
				"helm --kube-context prod --namespace nullify upgrade nullify /chart --values /tmp/v.yaml --dry-run=client --output json",
				"helm --kube-context prod --namespace nullify get values nullify --all --output json",
				"kubectl --context prod --namespace nullify get pods -o json",
				"kubectl --context prod --namespace nullify-jobs get pods -o json",
				"helm --kube-context prod --namespace nullify get values nullify --output json",
				"kubectl --context prod --namespace nullify get configmap nullify-maintenance --ignore-not-found -o json",
				"kubectl --context prod --namespace nullify get secret nullify-generated --ignore-not-found -o json",
				namespaceUIDCall,
				"kubectl --context prod --namespace nullify get lease nullify-maintenance --ignore-not-found -o json",
				"kubectl --context prod --namespace nullify get configmap nullify-maintenance --ignore-not-found -o json",
				"kubectl --context prod --namespace nullify get secret nullify-generated --ignore-not-found -o json",
				"helm --kube-context prod --namespace nullify status nullify --output json",
				"kubectl --context prod --namespace nullify get jobs " + selector + ",app.kubernetes.io/component=migrate -o json",
				"kubectl --context prod --namespace nullify get pods " + selector + ",app.kubernetes.io/component in (preflight,postgres-bootstrap,stop-workloads,migrate,temporal-schema,temporal-namespace) -o json",
				"helm version --short",
				"kubectl --context prod --namespace nullify get jobs " + selector + ",app.kubernetes.io/component in (migrate,temporal-schema,temporal-namespace) -o json",
				"helm --kube-context prod --namespace nullify upgrade nullify /chart --values /tmp/v.yaml --timeout 45m",
				"helm --kube-context prod --namespace nullify history nullify --max 5",
				"kubectl --context prod --namespace nullify get pods " + selector + ",app.kubernetes.io/component in (preflight,postgres-bootstrap,stop-workloads,migrate,temporal-schema,temporal-namespace) -o json",
				"kubectl --context prod --namespace nullify logs --selector app.kubernetes.io/instance=nullify,app.kubernetes.io/component=preflight --all-containers --prefix --tail=50 --ignore-errors",
				"kubectl --context prod --namespace nullify logs --selector app.kubernetes.io/instance=nullify,app.kubernetes.io/component=migrate --all-containers --prefix --tail=50 --ignore-errors",
			},
			wantErr: ErrCommand},
		{name: "config set keeps the chart version of the release", dir: noCheckout,
			args: []string{"config", "set", "domain=b.example", "--apply", "--kube-context", "prod", "--chart", "/chart"},
			responses: []response{{match: "helm*list*", out: installed}, {match: "helm*get values*", out: `{"admin":{"email":"admin@example.com"}}`}, {match: "helm*get metadata*", out: deployed},
				{match: "kubectl*get secret nullify-license*", out: licenseSecretJSON(t, euGatewayLicense)},
				{match: "helm*--dry-run=client*", out: strings.Replace(plannedExternal, `"chart":{`, `"chart":{"metadata":{"version":"1.3.0"},`, 1)}},
			wantOutput: []string{},
			wantErr:    ErrInvalidOption},
		{name: "an upgrade to a new chart without a backup or the lock needs the confirmation of the install", dir: noCheckout,
			args: []string{"upgrade", "--apply", "--yes", "--no-backup", "--no-maintenance", "--skip-verify", "--kube-context", "prod", "--chart", "/chart", "-f", "/tmp/v.yaml", "--skip-preflight"},
			responses: []response{{match: "helm*list*", out: installed}, {match: "helm*get values*", out: "{}"}, {match: "helm*get metadata*", out: deployed},
				{match: "helm*--dry-run=client*", out: strings.Replace(plannedExternal, `"chart":{`, `"chart":{"metadata":{"version":"1.3.0"},`, 1)},
				{match: "kubectl*get secret nullify-generated*", out: generatedSecret(t, secretLabels("nullify"))}},
			wantOutput: []string{},
			wantErr:    ErrNotConfirmable},
		{name: "upgrade with values files resets the rest to the chart defaults", dir: noCheckout,
			args: []string{"upgrade", "--apply", "--yes", "--confirm-release", testConfirmation, "--no-backup", "--no-maintenance", "--skip-verify", "--kube-context", "prod", "--chart", "/chart", "-f", "/tmp/v.yaml", "--skip-preflight"},
			responses: []response{{match: "helm*list*", out: installed}, {match: "helm*get values*", out: "{}"}, {match: "helm*get metadata*", out: deployed},
				{match: "helm*--dry-run=client*", out: plannedExternal}, {match: "kubectl*get secret nullify-generated*", out: generatedSecret(t, secretLabels("nullify"))}},
			want: "PASS  release: revision 3, chart 1.2.0, app 1.2.0, deployed\n\n\n",
			wantCalls: append([]string{factsCall,
				"helm --kube-context prod --namespace nullify list --deployed --failed --pending --superseded --uninstalling --uninstalled --filter ^nullify$ --output json",
				"kubectl --context prod --namespace nullify get deployment --selector app.kubernetes.io/instance=nullify -o json",
				"helm --kube-context prod --namespace nullify list --deployed --failed --pending --superseded --uninstalling --uninstalled --filter ^nullify$ --output json",
				"kubectl --context prod --namespace nullify get secret nullify-setup --ignore-not-found -o json",
				"helm --kube-context prod --namespace nullify get values nullify --all --output json",
				"kubectl --context prod --namespace nullify get secret nullify-license --ignore-not-found -o json",
				"helm --kube-context prod --namespace nullify upgrade nullify /chart --values /tmp/v.yaml --dry-run=client --output json",
				"helm --kube-context prod --namespace nullify get values nullify --all --output json",
				"kubectl --context prod --namespace nullify get pods -o json",
				"kubectl --context prod --namespace nullify-jobs get pods -o json",
				"helm --kube-context prod --namespace nullify get values nullify --output json",
				"kubectl --context prod --namespace nullify get configmap nullify-maintenance --ignore-not-found -o json",
				"kubectl --context prod --namespace nullify get secret nullify-generated --ignore-not-found -o json",
				namespaceUIDCall,
				"kubectl --context prod --namespace nullify get lease nullify-maintenance --ignore-not-found -o json",
				"kubectl --context prod --namespace nullify get configmap nullify-maintenance --ignore-not-found -o json",
				"kubectl --context prod --namespace nullify get secret nullify-generated --ignore-not-found -o json",
				"helm --kube-context prod --namespace nullify status nullify --output json",
				"kubectl --context prod --namespace nullify get jobs " + selector + ",app.kubernetes.io/component=migrate -o json",
				"kubectl --context prod --namespace nullify get pods " + selector + ",app.kubernetes.io/component in (preflight,postgres-bootstrap,stop-workloads,migrate,temporal-schema,temporal-namespace) -o json",
				"helm version --short",
				"kubectl --context prod --namespace nullify get jobs " + selector + ",app.kubernetes.io/component in (migrate,temporal-schema,temporal-namespace) -o json",
				"helm --kube-context prod --namespace nullify upgrade nullify /chart --values /tmp/v.yaml --timeout 45m",
				"helm --kube-context prod --namespace nullify get manifest nullify",
			}, append(statusCalls("--context prod"), "kubectl --context prod --namespace nullify get configmap nullify-maintenance --ignore-not-found -o json", clusterIDCall, "kubectl --context prod --namespace nullify get secret nullify-setup --ignore-not-found -o json")...)},
		{name: "upgrade with --set keeps the values of the release", dir: noCheckout,
			args: []string{"upgrade", "--apply", "--yes", "--confirm-release", testConfirmation, "--no-backup", "--no-maintenance", "--skip-verify", "--kube-context", "prod", "--chart", "/chart", "--set", "domain=a.example", "--skip-preflight"},
			responses: []response{{match: "helm*list*", out: installed}, {match: "helm*get values*", out: "{}"}, {match: "helm*get metadata*", out: deployed},
				{match: "helm*--dry-run=client*", out: plannedExternal}, {match: "kubectl*get secret nullify-generated*", out: generatedSecret(t, secretLabels("nullify"))}},
			want: "PASS  release: revision 3, chart 1.2.0, app 1.2.0, deployed\n\n\n",
			wantCalls: append([]string{factsCall,
				"helm --kube-context prod --namespace nullify list --deployed --failed --pending --superseded --uninstalling --uninstalled --filter ^nullify$ --output json",
				"kubectl --context prod --namespace nullify get deployment --selector app.kubernetes.io/instance=nullify -o json",
				"helm --kube-context prod --namespace nullify list --deployed --failed --pending --superseded --uninstalling --uninstalled --filter ^nullify$ --output json",
				"kubectl --context prod --namespace nullify get secret nullify-setup --ignore-not-found -o json",
				"helm --kube-context prod --namespace nullify get values nullify --all --output json",
				"kubectl --context prod --namespace nullify get secret nullify-license --ignore-not-found -o json",
				"helm --kube-context prod --namespace nullify upgrade nullify /chart --reset-then-reuse-values --set domain=a.example --dry-run=client --output json",
				"helm --kube-context prod --namespace nullify get values nullify --all --output json",
				"kubectl --context prod --namespace nullify get pods -o json",
				"kubectl --context prod --namespace nullify-jobs get pods -o json",
				"kubectl --context prod --namespace nullify get configmap nullify-maintenance --ignore-not-found -o json",
				"kubectl --context prod --namespace nullify get secret nullify-generated --ignore-not-found -o json",
				namespaceUIDCall,
				"kubectl --context prod --namespace nullify get lease nullify-maintenance --ignore-not-found -o json",
				"kubectl --context prod --namespace nullify get configmap nullify-maintenance --ignore-not-found -o json",
				"kubectl --context prod --namespace nullify get secret nullify-generated --ignore-not-found -o json",
				"helm --kube-context prod --namespace nullify status nullify --output json",
				"kubectl --context prod --namespace nullify get jobs " + selector + ",app.kubernetes.io/component=migrate -o json",
				"kubectl --context prod --namespace nullify get pods " + selector + ",app.kubernetes.io/component in (preflight,postgres-bootstrap,stop-workloads,migrate,temporal-schema,temporal-namespace) -o json",
				"helm version --short",
				"kubectl --context prod --namespace nullify get jobs " + selector + ",app.kubernetes.io/component in (migrate,temporal-schema,temporal-namespace) -o json",
				"helm --kube-context prod --namespace nullify upgrade nullify /chart --reset-then-reuse-values --set domain=a.example --timeout 45m",
				"helm --kube-context prod --namespace nullify get manifest nullify",
			}, append(statusCalls("--context prod"), "kubectl --context prod --namespace nullify get configmap nullify-maintenance --ignore-not-found -o json", clusterIDCall, "kubectl --context prod --namespace nullify get secret nullify-setup --ignore-not-found -o json")...)},

		{name: "secrets-only restore reads no Helm state and applies only the key Secret", dir: noCheckout,
			args: []string{"restore", "--apply", "--from", "{backup}", "--secrets-key", "{backup-key}", "--secrets-only", "--yes", "--kube-context", "prod"},
			responses: []response{
				{match: "kubectl * get namespace nullify --ignore-not-found -o name", out: "namespace/nullify"},
				{match: "kubectl * get secret nullify-generated *"},
				{match: "kubectl * create --filename -"},
			},
			wantOutput: []string{"1 key Secrets of release nullify restored in namespace nullify"},
			wantCalls: []string{factsCall,
				"kubectl --context prod --namespace nullify get lease nullify-maintenance --ignore-not-found -o json",
				"kubectl --context prod get namespace nullify --ignore-not-found -o name",
				"kubectl --context prod --namespace nullify get secret nullify-generated --ignore-not-found --output=json",
				"kubectl --context prod --namespace nullify create --filename -",
			}},
		{name: "forced secrets-only restore without a prompt needs --confirm-release, not only yes", dir: noCheckout,
			args:      []string{"restore", "--apply", "--from", "{backup}", "--secrets-key", "{backup-key}", "--secrets-only", "--force", "--yes", "--kube-context", "prod"},
			wantCalls: []string{factsCall, namespaceUIDCall},
			wantErr:   ErrNotConfirmable},
		{name: "a restore of the backup of another release replaces nothing", dir: noCheckout,
			args:      []string{"restore", "--apply", "--from", "{backup}", "--secrets-key", "{backup-key}", "--release", "staging", "--confirm-release", "nullify/staging@3f2a9c1b", "--kube-context", "prod", "--chart", "/chart"},
			responses: []response{{match: "helm*list*", out: installed}},
			wantCalls: []string{strings.Replace(factsCall, "nullify-operator", "staging-operator", 1), namespaceUIDCall},
			wantErr:   ErrInvalidOption},
		{name: "the preview of a restore refuses the backup of another release too", dir: noCheckout,
			args:      []string{"restore", "--from", "{backup}", "--secrets-key", "{backup-key}", "--release", "staging", "--kube-context", "prod", "--chart", "/chart"},
			responses: []response{{match: "helm*list*", out: "[]"}, {match: "helm*show chart*", out: "version: 1.2.0\n"}, {match: "helm*--dry-run=client*", out: plannedRestore}},
			wantCalls: []string{namespaceUIDCall},
			wantErr:   ErrInvalidOption},
		{name: "forced secrets-only restore asks on a terminal", dir: noCheckout,
			args:       []string{"restore", "--apply", "--from", "{backup}", "--secrets-key", "{backup-key}", "--secrets-only", "--force", "--kube-context", "prod"},
			wantStderr: "Type nullify/nullify@3f2a9c1b to continue:",
			wantCalls:  []string{factsCall, namespaceUIDCall},
			wantErr:    ErrNotConfirmed},
		{name: "restore without --apply reads the backup and changes nothing", dir: noCheckout,
			args:       []string{"restore", "--from", "{backup}", "--secrets-key", "{backup-key}", "--secrets-only", "--kube-context", "prod"},
			wantOutput: []string{"dry run: would restore the key Secrets of release nullify in namespace nullify from ", "--confirm-release nullify/nullify@3f2a9c1b --apply"}},
		{name: "a restore of only the missing Secrets stops when nothing shows that the backup is of this install", dir: noCheckout,
			args: []string{"restore", "--apply", "--from", "{backup}", "--secrets-key", "{backup-key}", "--secrets-only", "--only-missing", "--yes", "--kube-context", "prod"},
			wantCalls: []string{factsCall,
				"kubectl --context prod --namespace nullify get lease nullify-maintenance --ignore-not-found -o json",
				"kubectl --context prod --namespace nullify get secret nullify-generated --ignore-not-found --output=json",
				namespaceUIDCall,
			},
			wantErr: ErrNotConfirmable},
		{name: "a restore of only the missing Secrets with the value of the install", dir: noCheckout,
			args: []string{"restore", "--apply", "--from", "{backup}", "--secrets-key", "{backup-key}", "--secrets-only", "--only-missing", "--confirm-release", testConfirmation,
				"--kube-context", "prod"},
			wantOutput: []string{"Secret nullify-generated restored in namespace nullify"}},
		{name: "the preview of a restore of only the missing Secrets says what it cannot compare", dir: noCheckout,
			args:       []string{"restore", "--from", "{backup}", "--secrets-key", "{backup-key}", "--secrets-only", "--only-missing", "--kube-context", "prod"},
			wantOutput: []string{"Nothing shows that the backup is of this install", "made on 2026-12-01 00:00 UTC", "--confirm-release " + testConfirmation + " --apply"}},
		{name: "the preview of a restore of only the missing Secrets when nothing is missing", dir: noCheckout,
			args:       []string{"restore", "--from", "{backup}", "--secrets-key", "{backup-key}", "--secrets-only", "--only-missing", "--kube-context", "prod"},
			responses:  []response{{match: "kubectl*get secret nullify-generated *", out: `{"data":{"k":"eA=="}}`}},
			wantOutput: []string{"It replaces nothing. To make the change, run the same command with --yes --apply"}},
		{name: "a restore of only the missing Secrets needs the key of the backup", dir: noCheckout,
			args:    []string{"restore", "--from", "{backup}", "--secrets-only", "--only-missing", "--kube-context", "prod"},
			wantErr: ErrInvalidOption},
		{name: "a restore of only the missing Secrets replaces none", dir: noCheckout,
			args:      []string{"restore", "--apply", "--from", "{backup}", "--secrets-key", "{backup-key}", "--secrets-only", "--only-missing", "--force", "--kube-context", "prod"},
			wantCalls: []string{factsCall},
			wantErr:   ErrInvalidOption},
		{name: "the preview of a secrets-only restore into a new cluster", dir: noCheckout,
			args:       []string{"restore", "--from", "{backup}", "--secrets-key", "{backup-key}", "--secrets-only", "--kube-context", "prod"},
			responses:  []response{{match: "kubectl*get namespace nullify *"}},
			wantOutput: []string{"dry run: would restore the key Secrets of release nullify", "run the same command with --yes --apply"}},
		{name: "a restore refuses a chart older than the installed one", dir: noCheckout,
			args:      []string{"restore", "--apply", "--stamp", "20261130T023000Z", "--yes", "--confirm-release", testConfirmation, "--kube-context", "prod", "--chart", "/chart"},
			responses: []response{{match: "helm*list*", out: installed}, {match: "helm*get metadata*", out: deployed}, {match: "helm*show chart*", out: "version: 1.1.9\n"}},
			wantCalls: []string{factsCall, namespaceUIDCall,
				"kubectl --context prod --namespace nullify get configmap nullify-maintenance --ignore-not-found -o json",
				"kubectl --context prod --namespace nullify get deployment --selector app.kubernetes.io/instance=nullify -o json",
				"helm --kube-context prod --namespace nullify list --deployed --failed --pending --superseded --uninstalling --uninstalled --filter ^nullify$ --output json",
				"helm --kube-context prod --namespace nullify list --deployed --failed --pending --superseded --uninstalling --uninstalled --filter ^nullify$ --output json",
				"helm --kube-context prod --namespace nullify status nullify --output json",
				"helm --kube-context prod --namespace nullify get metadata nullify --output json",
				"helm --kube-context prod --namespace nullify show chart /chart",
			},
			wantErr: ErrInvalidOption},
		{name: "a restore checks Temporal before it stops or changes anything of the release", dir: noCheckout,
			args: []string{"restore", "--apply", "--stamp", "20261130T023000Z", "--yes", "--confirm-release", testConfirmation, "--kube-context", "prod", "--chart", "/chart"},
			responses: []response{
				{match: "helm*status nullify*", out: helmDeployed}, {match: "helm*list*", out: installed}, {match: "helm*get metadata*", out: deployed}, {match: "helm*show chart*", out: "version: 1.2.0\n"},
				{match: "helm*get values*", out: `{"advanced":{"temporal":{"mode":"external"},"postgresql":{"databases":{"temporal":"temporal"}}}}`},
				{match: "kubectl*get configmap*", out: `{"metadata":{"name":"nullify-operator"},"data":{"facts.json":"{\"databases\":[\"nullify\",\"temporal\"]}"}}`},
				{match: "helm*--dry-run=client*", out: `{"manifest":"kind: Job\nmetadata: {name: nullify-restore-20261130t023000z}\n"}`},
				{match: "kubectl*get deployment*", out: `{"spec":{"template":{"spec":{"initContainers":[{"name":"wait-for-schema"}]}}}}`},
				{match: "kubectl*apply*", exit: 1},
			},
			wantCalls: []string{factsCall, namespaceUIDCall,
				"kubectl --context prod --namespace nullify get configmap nullify-maintenance --ignore-not-found -o json",
				"kubectl --context prod --namespace nullify get deployment --selector app.kubernetes.io/instance=nullify -o json",
				"helm --kube-context prod --namespace nullify list --deployed --failed --pending --superseded --uninstalling --uninstalled --filter ^nullify$ --output json",
				"helm --kube-context prod --namespace nullify list --deployed --failed --pending --superseded --uninstalling --uninstalled --filter ^nullify$ --output json",
				"helm --kube-context prod --namespace nullify status nullify --output json",
				"helm --kube-context prod --namespace nullify get metadata nullify --output json",
				"helm --kube-context prod --namespace nullify show chart /chart",
				"helm --kube-context prod --namespace nullify get values nullify --all --output json",
				"kubectl --context prod --namespace nullify get configmap nullify-operator -o json",
				"helm --kube-context prod --namespace nullify status nullify --output json",
				"helm --kube-context prod --namespace nullify upgrade nullify /chart --reset-then-reuse-values --set advanced.backup.restore.stamp=20261130T023000Z --dry-run=client --output json",
				"kubectl --context prod --namespace nullify get deployment nullify-api -o json",
				"kubectl --context prod --namespace nullify apply -f -",
			},
			wantErr: ErrCommand},
		{name: "a restore of an absent release makes the Secrets that the backup lacks before the install", dir: noCheckout,
			args: []string{"restore", "--apply", "--from", "{backup}", "--secrets-key", "{backup-key}", "--yes", "--confirm-release", testConfirmation, "--kube-context", "prod", "--chart", "/chart"},
			responses: []response{
				{match: "helm*list*", out: "[]"}, {match: "helm*show chart*", out: "version: 1.2.0\n"},
				{match: "helm*--dry-run=client*", out: plannedRestore},
				{match: "kubectl*get secret nullify-generated --ignore-not-found -o json", out: generatedSecret(t, secretLabels("nullify"))},
				{match: "helm*--timeout 45m*", exit: 1},
				{match: "kubectl*get lease*", out: "", next: leaseJSON(t, "me@host/run-1", time.Now())},
			},
			wantCalls: []string{factsCall, namespaceUIDCall,
				"kubectl --context prod --namespace nullify get configmap nullify-maintenance --ignore-not-found -o json",
				"kubectl --context prod --namespace nullify get deployment --selector app.kubernetes.io/instance=nullify -o json",
				"helm --kube-context prod --namespace nullify list --deployed --failed --pending --superseded --uninstalling --uninstalled --filter ^nullify$ --output json",
				"kubectl --context prod --namespace nullify get configmaps --field-selector metadata.name=nullify-operator --output=name",
				"helm --kube-context prod --namespace nullify list --deployed --failed --pending --superseded --uninstalling --uninstalled --filter ^nullify$ --output json",
				"kubectl --context prod --namespace nullify get configmaps --field-selector metadata.name=nullify-operator --output=name",
				"helm --kube-context prod --namespace nullify show chart /chart",
				"helm --kube-context prod --namespace nullify upgrade --install nullify /chart --values {backup}/values.yaml --set advanced.maintenance.mode=stopped --dry-run=client --output json",
				"kubectl --context prod --namespace nullify get secret nullify-generated --ignore-not-found --output=json",
				"helm --kube-context prod --namespace nullify upgrade --install nullify /chart --values {backup}/values.yaml --set advanced.maintenance.mode=stopped --set advanced.preflight.enabled=true --dry-run=client --output json",
				"kubectl --context prod --namespace nullify apply -f -",
				"kubectl --context prod --namespace nullify apply -f -",
				"kubectl --context prod --namespace nullify wait --for=condition=Ready pod/{pod} --timeout=15s",
				"kubectl --context prod --namespace nullify exec -i {pod} -c toolbox -- psql -XAtq -v ON_ERROR_STOP=1 -v databases=nullify -v roles= --dbname=postgres",
				"kubectl --context prod --namespace nullify exec -i {pod} -c toolbox -- psql -XAtq -v ON_ERROR_STOP=1 -v databases=nullify -v roles= --dbname=postgres",
				"kubectl --context prod --namespace nullify delete pod {pod} --ignore-not-found --wait=false",
				"kubectl --context prod --namespace nullify get configmap nullify-maintenance --ignore-not-found -o json",
				"kubectl --context prod --namespace nullify apply -f -",
				"kubectl --context prod --namespace nullify get lease nullify-maintenance --ignore-not-found -o json",
				"kubectl --context prod --namespace nullify create --field-manager=nullify-maintenance --filename -",
				"kubectl --context prod --namespace nullify get lease nullify-maintenance --ignore-not-found -o json",
				"kubectl --context prod --namespace nullify apply --field-manager=nullify-maintenance --filename -",
				"kubectl --context prod --namespace nullify create --filename -",
				"kubectl --context prod --namespace nullify get lease nullify-maintenance --ignore-not-found -o json",
				"kubectl --context prod --namespace nullify apply --field-manager=nullify-maintenance --filename -",
				"kubectl --context prod --namespace nullify get secret nullify-generated --ignore-not-found -o json",
				"helm version --short",
				"kubectl --context prod --namespace nullify get jobs " + selector + ",app.kubernetes.io/component in (migrate,temporal-schema,temporal-namespace) -o json",
				"helm --kube-context prod --namespace nullify upgrade --install nullify /chart --values {backup}/values.yaml --set advanced.maintenance.mode=stopped --timeout 45m",
				"kubectl --context prod --namespace nullify get lease nullify-maintenance --ignore-not-found -o json",
				"kubectl --context prod --namespace nullify apply --field-manager=nullify-maintenance --filename -",
				"kubectl --context prod --namespace nullify get lease nullify-maintenance --ignore-not-found -o json",
				"kubectl --context prod --namespace nullify apply --field-manager=nullify-maintenance --filename -",
			},
			wantErr: ErrCommand},
		{name: "uninstall without purge keeps the data and needs no chart", dir: noCheckout,
			args: []string{"uninstall", "--apply", "--confirm-release", testConfirmation, "--kube-context", "prod"},
			responses: append([]response{{match: "helm*list*", out: installed}, {match: "helm*get values*", out: `{}`}, {match: "kubectl*get namespace nullify-recipe-sandbox --ignore-not-found*", out: "namespace/nullify-recipe-sandbox"}, {match: "kubectl*get namespace nullify-jobs --ignore-not-found*", out: "namespace/nullify-jobs"},
				{match: "kubectl*nullify-recipe-sandbox get jobs -o json", out: `{"items":[{"metadata":{"name":"nullify-recipe-1","labels":{"nullify.io/job-owner":"nullify"}}},` +
					`{"metadata":{"name":"nullify-recipe-0","labels":{"nullify.io/job-owner":"nullify"}},"status":{"conditions":[{"type":"Complete","status":"True"}]}}]}`}}, stoppedRelease...),
			want: "release nullify removed. Kept: the generated Secrets, the PersistentVolumeClaims and their PersistentVolumes (cloud disks that still cost money), " +
				"namespace nullify-recipe-sandbox, namespace nullify-jobs. uninstall --purge deletes them\n",
			wantCalls: []string{factsCall, namespaceUIDCall,
				"helm --kube-context prod --namespace nullify list --deployed --failed --pending --superseded --uninstalling --uninstalled --filter ^nullify$ --output json",
				"kubectl --context prod --namespace nullify get deployment --selector app.kubernetes.io/instance=nullify -o json",
				"helm --kube-context prod --namespace nullify list --deployed --failed --pending --superseded --uninstalling --uninstalled --filter ^nullify$ --output json",
				"helm --kube-context prod --namespace nullify get values nullify --all --output json",
				"helm --kube-context prod --namespace nullify get manifest nullify",
				"kubectl --context prod --namespace nullify get configmap nullify-maintenance --ignore-not-found -o json",
				"kubectl --context prod --namespace nullify get lease nullify-maintenance --ignore-not-found -o json",
				"kubectl --context prod --namespace nullify create --field-manager=nullify-maintenance --filename -",
				"kubectl --context prod --namespace nullify get cronjobs " + selector + ",app.kubernetes.io/name=nullify -o json",
				"kubectl --context prod --namespace nullify get deployments " + selector + ",app.kubernetes.io/name=nullify -o json",
				"kubectl --context prod --namespace nullify get statefulset " + selector + ",app.kubernetes.io/name=nullify -o json",
				"kubectl --context prod --namespace nullify get pods " + selector + ",app.kubernetes.io/name=nullify,nullify.io/workload=true,app.kubernetes.io/component!=toolbox,!cnpg.io/cluster,!batch.kubernetes.io/job-name --field-selector status.phase!=Succeeded,status.phase!=Failed -o json",
				"kubectl --context prod --namespace nullify get jobs -o json",
				"kubectl --context prod --namespace nullify-jobs get jobs -o json",
				"kubectl --context prod --namespace nullify get pods " + selector + ",app.kubernetes.io/name=nullify,nullify.io/workload=true,app.kubernetes.io/component!=toolbox,!cnpg.io/cluster --field-selector status.phase!=Succeeded,status.phase!=Failed -o json",
				"kubectl --context prod --namespace nullify-jobs get pods --selector nullify.io/job-owner=nullify --field-selector status.phase!=Succeeded,status.phase!=Failed -o json",
				"kubectl --context prod --namespace nullify get jobs -o json",
				"kubectl --context prod --namespace nullify-jobs get jobs -o json",
				"kubectl --context prod --namespace nullify get pods " + selector + ",app.kubernetes.io/component=toolbox -o json",
				"kubectl --context prod --namespace nullify-jobs get jobs -o json",
				"kubectl --context prod --namespace nullify-recipe-sandbox get jobs -o json",
				"kubectl --context prod --namespace nullify-recipe-sandbox delete job nullify-recipe-1 --ignore-not-found --wait=false",
				"helm --kube-context prod --namespace nullify uninstall nullify --wait --timeout 30m",
				"kubectl --context prod --namespace nullify delete deployment " + selector + ",app.kubernetes.io/name=nullify,app.kubernetes.io/component=pipelineworker --ignore-not-found --wait=true --timeout=10m",
				"kubectl --context prod --namespace nullify get lease nullify-maintenance --ignore-not-found -o json",
				"kubectl --context prod get namespace nullify-recipe-sandbox --ignore-not-found -o name",
				"kubectl --context prod get namespace nullify-jobs --ignore-not-found -o name",
			}},
		{name: "a failed uninstall frees the maintenance lock so the same command can run again", dir: noCheckout,
			args: []string{"uninstall", "--apply", "--confirm-release", testConfirmation, "--kube-context", "prod"},
			responses: append([]response{{match: "helm*list*", out: installed}, {match: "helm*get values*", out: `{}`},
				{match: "helm*uninstall*", exit: 1, stderr: "Error: timed out waiting for the condition"}}, stoppedRelease...),
			wantCalls: []string{factsCall, namespaceUIDCall,
				"helm --kube-context prod --namespace nullify list --deployed --failed --pending --superseded --uninstalling --uninstalled --filter ^nullify$ --output json",
				"kubectl --context prod --namespace nullify get deployment --selector app.kubernetes.io/instance=nullify -o json",
				"helm --kube-context prod --namespace nullify list --deployed --failed --pending --superseded --uninstalling --uninstalled --filter ^nullify$ --output json",
				"helm --kube-context prod --namespace nullify get values nullify --all --output json",
				"helm --kube-context prod --namespace nullify get manifest nullify",
				"kubectl --context prod --namespace nullify get configmap nullify-maintenance --ignore-not-found -o json",
				"kubectl --context prod --namespace nullify get lease nullify-maintenance --ignore-not-found -o json",
				"kubectl --context prod --namespace nullify create --field-manager=nullify-maintenance --filename -",
				"kubectl --context prod --namespace nullify get cronjobs " + selector + ",app.kubernetes.io/name=nullify -o json",
				"kubectl --context prod --namespace nullify get deployments " + selector + ",app.kubernetes.io/name=nullify -o json",
				"kubectl --context prod --namespace nullify get statefulset " + selector + ",app.kubernetes.io/name=nullify -o json",
				"kubectl --context prod --namespace nullify get pods " + selector + ",app.kubernetes.io/name=nullify,nullify.io/workload=true,app.kubernetes.io/component!=toolbox,!cnpg.io/cluster,!batch.kubernetes.io/job-name --field-selector status.phase!=Succeeded,status.phase!=Failed -o json",
				"kubectl --context prod --namespace nullify get jobs -o json",
				"kubectl --context prod --namespace nullify-jobs get jobs -o json",
				"kubectl --context prod --namespace nullify get pods " + selector + ",app.kubernetes.io/name=nullify,nullify.io/workload=true,app.kubernetes.io/component!=toolbox,!cnpg.io/cluster --field-selector status.phase!=Succeeded,status.phase!=Failed -o json",
				"kubectl --context prod --namespace nullify-jobs get pods --selector nullify.io/job-owner=nullify --field-selector status.phase!=Succeeded,status.phase!=Failed -o json",
				"kubectl --context prod --namespace nullify get jobs -o json",
				"kubectl --context prod --namespace nullify-jobs get jobs -o json",
				"kubectl --context prod --namespace nullify get pods " + selector + ",app.kubernetes.io/component=toolbox -o json",
				"kubectl --context prod --namespace nullify-jobs get jobs -o json",
				"kubectl --context prod --namespace nullify-recipe-sandbox get jobs -o json",
				"helm --kube-context prod --namespace nullify uninstall nullify --wait --timeout 30m",
				"kubectl --context prod --namespace nullify get lease nullify-maintenance --ignore-not-found -o json",
			},
			wantErr: ErrCommand},
		{name: "bootstrap of a test install runs the test install bootstrap on the selected context", dir: noCheckout,
			args:      []string{"bootstrap", "--kube-context", "kind-x", "--", "--owner-login", "o"},
			responses: []response{{match: "helm*get values*", out: `{"advanced":{"install":{"testInstall":true},"mocks":{"enabled":true}}}`}},
			want:      "bootstrap|kind-x|--owner-login o\n",
			wantCalls: []string{"helm --kube-context kind-x --namespace nullify get values nullify --all --output json"}},
		{name: "test of a real install runs the smoke test", dir: noCheckout,
			args: []string{"test", "--kube-context", "prod"},
			responses: []response{
				{match: "helm*get values*", out: `{}`},
				{match: "helm*get metadata*", out: deployed},
				{match: "kubectl*get deployment,statefulset*", out: `{"items":[{"kind":"Deployment","metadata":{"name":"nullify-api"},"spec":{"replicas":2},"status":{"readyReplicas":2,"replicas":2,"updatedReplicas":2,"availableReplicas":2}}]}`},
				{match: "kubectl*get configmap*", out: operator},
				{match: "kubectl*get jobs*", out: migrated},
			},
			want: "PASS  release: revision 3, chart 1.2.0, app 1.2.0, deployed\nPASS  rollout: 1 Deployments, StatefulSets and DaemonSets rolled out\nPASS  migrations: Job nullify-migrate-0123456789abcdef complete\n",
			wantCalls: []string{
				"helm --kube-context prod --namespace nullify get values nullify --all --output json",
				"helm --kube-context prod --namespace nullify get metadata nullify --output json",
				"helm --kube-context prod --namespace nullify get values nullify --all --output json",
				"kubectl --context prod --namespace nullify get configmap nullify-operator -o json",
				"kubectl --context prod --namespace nullify get deployment,statefulset,daemonset " + selector + " -o json",
				"kubectl --context prod --namespace nullify get jobs " + selector + ",nullify.io/migration-key=0123456789abcdef -o json",
				"helm --kube-context prod --namespace nullify test nullify --timeout 10m",
			}},
		{name: "the smoke test stops at a workload that is not ready", dir: noCheckout,
			args: []string{"test", "--kube-context", "prod", "--smoke"},
			responses: []response{
				{match: "helm*get values*", out: `{"advanced":{"install":{"testInstall":true},"mocks":{"enabled":true}}}`},
				{match: "helm*get metadata*", out: deployed},
				{match: "kubectl*get deployment,statefulset*", out: `{"items":[{"kind":"Deployment","metadata":{"name":"nullify-api"},"spec":{"replicas":2},"status":{"readyReplicas":1}}]}`},
				{match: "kubectl*get configmap*", out: operator},
				{match: "kubectl*get jobs*", out: migrated},
			},
			want: "PASS  release: revision 3, chart 1.2.0, app 1.2.0, deployed\nFAIL  rollout: deployment/nullify-api 1/2 ready, 0 updated (fix: nullify selfhosted --kube-context prod status shows why; nullify selfhosted --kube-context prod logs <component>)\nPASS  migrations: Job nullify-migrate-0123456789abcdef complete\n",
			wantCalls: []string{
				"helm --kube-context prod --namespace nullify get values nullify --all --output json",
				"helm --kube-context prod --namespace nullify get metadata nullify --output json",
				"helm --kube-context prod --namespace nullify get values nullify --all --output json",
				"kubectl --context prod --namespace nullify get configmap nullify-operator -o json",
				"kubectl --context prod --namespace nullify get deployment,statefulset,daemonset " + selector + " -o json",
				"kubectl --context prod --namespace nullify get pods " + selector + " -o json",
				"kubectl --context prod --namespace nullify get pods " + selector + " -o json",
				"kubectl --context prod --namespace nullify get jobs " + selector + ",nullify.io/migration-key=0123456789abcdef -o json",
			},
			wantErr: ErrChecksFailed},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			calls := fakeTools(t, append(slices.Clone(tt.responses), response{match: "kubectl*get cronjobs*component=backfill*", out: noItems}, response{match: "kubectl*get configmap nullify-operator -o json", out: operator}))
			t.Chdir(tt.dir(t))
			testHome(t)
			t.Setenv("K8S_TIMEOUT", "")

			var out, stderr bytes.Buffer
			root := &cobra.Command{Use: "nullify", SilenceUsage: true, SilenceErrors: true}
			root.AddCommand(New(Options{TestInstall: echoTestInstall{}}))
			root.SetOut(&out)
			root.SetErr(&stderr)
			root.SetIn(strings.NewReader(tt.stdin))
			placeholders := []string{"{chart}", chartFixture(t)}
			if slices.Contains(tt.args, "{backup}") {
				backup, backupKey := backupFixture(t)
				placeholders = append(placeholders, "{backup-key}", backupKey, "{backup}", backup)
			}
			fill := strings.NewReplacer(placeholders...)
			args := make([]string, 0, len(tt.args)+1)
			for _, arg := range append([]string{"selfhosted"}, tt.args...) {
				args = append(args, fill.Replace(arg))
			}
			root.SetArgs(args)
			wantCalls := slices.Clone(tt.wantCalls)
			for i, call := range wantCalls {
				wantCalls[i] = fill.Replace(call)
			}

			err := root.Execute()
			require.ErrorIs(t, err, tt.wantErr)
			if tt.wantStderr != "" {
				require.Contains(t, stderr.String(), tt.wantStderr)
				require.NotContains(t, stderr.String(), "helm rollback")
			}
			if tt.wantOutput != nil {
				for _, want := range tt.wantOutput {
					require.Contains(t, out.String(), want)
				}
			} else {
				require.Equal(t, tt.want, out.String())
			}
			if tt.wantCalls != nil || tt.wantOutput == nil {
				got := loggedCalls(t, calls)
				for i, call := range got {
					got[i] = preflightPod.ReplaceAllString(call, "{pod}")
				}
				require.Equal(t, wantCalls, got)
			}
			if slices.Contains(tt.args, "--dry-run") {
				for _, call := range loggedCalls(t, calls) {
					require.NotContains(t, call, "--wait")
					require.NotRegexp(t, ` (apply|create|patch|delete) `, call)
				}
			}
		})
	}
}

func TestRecoveryHints(t *testing.T) {
	k := &kube{context: "production EU", namespace: "security", release: "scanner", kubeconfig: "/config/prod EU"}
	target := "release \"scanner\" in namespace \"security\" on context \"production EU\" with kubeconfig \"/config/prod EU\""
	for _, status := range []string{"pending-install", "pending-upgrade", "pending-rollback"} {
		t.Run(status, func(t *testing.T) {
			hint := releaseFix(status, k)
			require.Contains(t, hint, "Wait for any active Helm operation")
			require.Contains(t, hint, target)
			require.Contains(t, hint, "supports the current database schema")
			require.NotContains(t, hint, "helm rollback")
		})
	}
	t.Run("refused downgrade", func(t *testing.T) {
		fakeTools(t, []response{{match: "helm*get metadata*", out: deployed}})
		err := refuseDowngrade(t.Context(), k, "1.1.9", false)
		require.ErrorIs(t, err, ErrDowngrade)
		require.ErrorContains(t, err, target)
		require.ErrorContains(t, err, "Migrations are forward only")
		require.NotContains(t, err.Error(), "helm rollback")
		require.NotContains(t, err.Error(), "--allow-downgrade")
	})
}

func TestLogsComponents(t *testing.T) {
	tests := []struct {
		name      string
		args      []string
		responses []response
		wantErr   string
		wantCall  string
	}{
		{name: "container flag drops all-containers",
			args:      []string{"migrate", "-c", "vuln-database"},
			responses: []response{{match: "kubectl get pods *--output=name", out: "pod/nullify-migrate-x\n"}},
			wantCall:  "--namespace nullify logs --selector app.kubernetes.io/instance=nullify,app.kubernetes.io/component=migrate --prefix --max-log-requests=20 -c vuln-database",
		},
		{name: "no flag reads every container",
			args:      []string{"api"},
			responses: []response{{match: "kubectl get pods *--output=name", out: "pod/nullify-api-x\n"}},
			wantCall:  "--prefix --max-log-requests=20 --all-containers --tail=200",
		},
		{name: "unknown component names the components that have pods",
			args: []string{"vulndb"},
			responses: []response{
				{match: "kubectl get pods *--output=name", out: ""},
				{match: "kubectl get pods *--sort-by*", out: ""},
				{match: "kubectl get pods *jsonpath*", out: "api\npipelineworker\n"},
			},
			wantErr: `no pods of component "vulndb"`,
		},
		{name: "a CronJob name reads its newest run",
			args: []string{"nullify-vulndb-refresh"},
			responses: []response{
				{match: "kubectl get pods *--output=name", out: ""},
				{match: "kubectl*get pods *job-name *--sort-by*", out: "nullify-vulndb-refresh-100\nnullify-vulndb-refresh-200\nnullify-vulndb-refresh-osv-300\n"},
			},
			wantCall: "logs --selector batch.kubernetes.io/job-name=nullify-vulndb-refresh-200",
		},
		{name: "task Jobs read the Job namespace by owner",
			args: []string{"jobs"},
			responses: []response{
				{match: "helm * get values *", out: "{}"},
				{match: "kubectl get pods *--output=name", out: "pod/nullify-task\n"},
			},
			wantCall: "--namespace nullify-jobs logs --selector nullify.io/job-owner=nullify",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			calls := fakeTools(t, tt.responses)
			var stdout, stderr bytes.Buffer
			k := &kube{namespace: "nullify", release: "nullify", stdout: &stdout, stderr: &stderr}

			err := logs(t.Context(), k, tt.args[0], tt.args[1:])

			if tt.wantErr != "" {
				require.ErrorIs(t, err, ErrInvalidOption)
				require.ErrorContains(t, err, tt.wantErr)
				require.ErrorContains(t, err, "api, jobs, pipelineworker")
				return
			}
			require.NoError(t, err)
			require.Contains(t, strings.Join(loggedCalls(t, calls), "\n"), tt.wantCall)
		})
	}
}

func TestNamespaceCheckWorksWithHelm4(t *testing.T) {
	fakeTools(t, []response{
		{match: "helm * list --all *", exit: 1, stderr: "Error: unknown flag: --all"},
		{match: "helm * list *", out: "nullify\nbilling-app\n"},
		{match: "kubectl*get pods*", out: `{"items":[]}`},
		{match: "kubectl*get persistentvolumeclaims*", out: `{"items":[]}`},
	})
	k := &kube{namespace: "nullify", release: "nullify", stdout: &bytes.Buffer{}, stderr: &bytes.Buffer{}}

	err := checkNamespaceHoldsOnlyRelease(t.Context(), k, &chartValues{})

	require.ErrorContains(t, err, "Helm release billing-app")
}

func TestReleaseInstalledWorksWithHelm4(t *testing.T) {
	fakeTools(t, []response{
		{match: "helm * list --all *", exit: 1, stderr: "Error: unknown flag: --all"},
		{match: "helm * list *", out: `[{"name":"nullify","status":"pending-upgrade"}]`},
	})
	k := &kube{namespace: "nullify", release: "nullify", stdout: &bytes.Buffer{}, stderr: &bytes.Buffer{}}

	installed, err := k.releaseInstalled(t.Context())

	require.NoError(t, err)
	require.True(t, installed)
}

func TestBackupVerifyJSONPopulatesChecks(t *testing.T) {
	dir, key := backupFixture(t)
	fakeTools(t, nil)

	out, _, err := runSelfhosted(t, Options{}, "backup", "verify", dir, "--offline", "--secrets-key", key, "--output", "json")
	require.NoError(t, err)
	env := decodeEnvelope(t, out)
	require.True(t, env.OK)
	require.NotEmpty(t, env.Checks)
	var names []string
	for _, c := range env.Checks {
		names = append(names, c.Check)
	}
	require.Contains(t, names, "files")
	require.Contains(t, names, "checksums")
	require.Contains(t, names, "key Secrets")
	var data map[string]any
	dataOf(t, env, &data)
	require.Equal(t, dir, data["dir"])
	require.Contains(t, data["report"], "PASS  key Secrets")
}
