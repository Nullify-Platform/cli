package operator

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/spf13/cobra"
	"github.com/stretchr/testify/require"

	"github.com/nullify-platform/cli/selfhosted/release"
)

// fakeToolWithInput is fakeTool that keeps the stdin of each call in
// stdin.<call number>.
const fakeToolWithInput = `#!/usr/bin/env bash
call="$(basename "$0") $*"
printf '%s\n' "$call" >>"$FAKE_DIR/calls.log"
n="$(wc -l <"$FAKE_DIR/calls.log" | tr -d ' ')"
input="$(cat)"
if [[ -n "$input" ]]; then printf '%s' "$input" >"$FAKE_DIR/stdin.$n"; fi
i=0
while IFS=$'\t' read -r pattern code; do
  if [[ "$call" == $pattern ]]; then
    cat "$FAKE_DIR/out.$i"
    if [[ -s "$FAKE_DIR/err.$i" ]]; then cat "$FAKE_DIR/err.$i" >&2; fi
    if [[ -s "$FAKE_DIR/next.$i" ]]; then mv "$FAKE_DIR/next.$i" "$FAKE_DIR/out.$i"; fi
    exit "$code"
  fi
  i=$((i + 1))
done <"$FAKE_DIR/responses"
`

// fakeToolsWithInput installs fakeToolWithInput and returns the call log.
func fakeToolsWithInput(t *testing.T, responses []response) string {
	t.Helper()
	calls := fakeTools(t, responses)
	for _, tool := range []string{"helm", "kubectl"} {
		require.NoError(t, os.WriteFile(filepath.Join(filepath.Dir(calls), tool), []byte(fakeToolWithInput), 0o700))
	}
	return calls
}

// callInput returns the stdin of call number n (from 1) of the call log.
func callInput(t *testing.T, calls string, n int) []byte {
	t.Helper()
	data, err := os.ReadFile(filepath.Join(filepath.Dir(calls), fmt.Sprintf("stdin.%d", n)))
	require.NoError(t, err)
	return data
}

const journalWrite = "apply " + maintenanceFieldManager

// journalWrites returns the ConfigMaps of each journal write, in order.
func journalWrites(t *testing.T, calls string) []string {
	t.Helper()
	var writes []string
	for i, call := range loggedCalls(t, calls) {
		if strings.Contains(call, journalWrite) {
			writes = append(writes, string(callInput(t, calls, i+1)))
		}
	}
	return writes
}

// lastJournal decodes the last journal write of the call log.
func lastJournal(t *testing.T, calls string) (*journal, string) {
	t.Helper()
	writes := journalWrites(t, calls)
	require.NotEmpty(t, writes)
	configMap := writes[len(writes)-1]
	var object manifestObject
	require.NoError(t, json.Unmarshal([]byte(configMap), &object))
	var j journal
	require.NoError(t, json.Unmarshal([]byte(object.Data[journalKey]), &j))
	return &j, configMap
}

func stepStates(j *journal) []string {
	states := make([]string, 0, len(j.Steps))
	for _, s := range j.Steps {
		states = append(states, s.Name+"="+s.State)
	}
	return states
}

func indexOf(t *testing.T, calls []string, substring string) int {
	t.Helper()
	i := slices.IndexFunc(calls, func(call string) bool { return strings.Contains(call, substring) })
	require.GreaterOrEqual(t, i, 0, "no call with %q in %v", substring, calls)
	return i
}

func leaseJSON(t *testing.T, holder string, renewed time.Time) string {
	t.Helper()
	l := maintenanceLease{APIVersion: "coordination.k8s.io/v1", Kind: "Lease"}
	l.Metadata.Name = "nullify-maintenance"
	l.Metadata.ResourceVersion = "42"
	l.Metadata.Annotations = map[string]string{operationAnnotation: operationUpgrade}
	l.Spec.HolderIdentity = holder
	l.Spec.LeaseDurationSeconds = int(leaseDuration.Seconds())
	l.Spec.AcquireTime = renewed.UTC().Format(leaseTimeFormat)
	l.Spec.RenewTime = l.Spec.AcquireTime
	data, err := json.Marshal(l)
	require.NoError(t, err)
	return string(data)
}

func testKube() *kube {
	return &kube{context: "prod", namespace: "nullify", release: "nullify", stdout: new(bytes.Buffer), stderr: new(bytes.Buffer)}
}

const (
	kubectlProd = "kubectl --context prod --namespace nullify "
	getLease    = kubectlProd + "get lease nullify-maintenance --ignore-not-found -o json"
)

func TestAcquireLease(t *testing.T) {
	holder := holderIdentity()
	now := time.Now()
	tests := []struct {
		name      string
		responses []response
		wantCalls []string
		wantErr   error
	}{
		{name: "a free lock is created",
			wantCalls: []string{getLease, kubectlProd + "create " + maintenanceFieldManager + " --filename -"}},
		{name: "a lock that another operator created first is refused",
			responses: []response{{match: "kubectl*create*", exit: 1, stderr: `leases "nullify-maintenance" already exists`}},
			wantCalls: []string{getLease, kubectlProd + "create " + maintenanceFieldManager + " --filename -"},
			wantErr:   ErrMaintenanceLocked},
		{name: "a valid lock of another operator is refused without a write",
			responses: []response{{match: "kubectl*get lease*", out: leaseJSON(t, "other@laptop", now.Add(-time.Minute))}},
			wantCalls: []string{getLease},
			wantErr:   ErrMaintenanceLocked},
		{name: "an expired lock of another operator is taken over at its resourceVersion",
			responses: []response{{match: "kubectl*get lease*", out: leaseJSON(t, "other@laptop", now.Add(-3*time.Hour))}},
			wantCalls: []string{getLease, kubectlProd + "replace " + maintenanceFieldManager + " --filename -"}},
		{name: "the lock of this operator is renewed",
			responses: []response{{match: "kubectl*get lease*", out: leaseJSON(t, holder, now.Add(-time.Hour))}},
			wantCalls: []string{getLease, kubectlProd + "replace " + maintenanceFieldManager + " --filename -"}},
		{name: "a takeover that loses the race is refused",
			responses: []response{
				{match: "kubectl*get lease*", out: leaseJSON(t, "other@laptop", now.Add(-3*time.Hour))},
				{match: "kubectl*replace*", exit: 1, stderr: "the object has been modified"},
			},
			wantCalls: []string{getLease, kubectlProd + "replace " + maintenanceFieldManager + " --filename -"},
			wantErr:   ErrMaintenanceLocked},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			calls := fakeToolsWithInput(t, tt.responses)

			_, err := acquireLease(t.Context(), testKube(), holder, operationUpgrade, now)

			require.ErrorIs(t, err, tt.wantErr)
			require.Equal(t, tt.wantCalls, loggedCalls(t, calls))
		})
	}
}

func TestLeaseWriteKeepsResourceVersion(t *testing.T) {
	calls := fakeToolsWithInput(t, []response{{match: "kubectl*get lease*", out: leaseJSON(t, "other@laptop", time.Now().Add(-3*time.Hour))}})

	_, err := acquireLease(t.Context(), testKube(), "me@host", operationRollback, time.Now())

	require.NoError(t, err)
	var written maintenanceLease
	require.NoError(t, json.Unmarshal(callInput(t, calls, 2), &written))
	require.Equal(t, "42", written.Metadata.ResourceVersion)
	require.Equal(t, "me@host", written.Spec.HolderIdentity)
	require.Equal(t, operationRollback, written.Metadata.Annotations[operationAnnotation])
}

func TestMaintenanceOnRefusesAHeldLockBeforeItStopsAnything(t *testing.T) {
	calls := fakeToolsWithInput(t, []response{
		{match: "helm*get values*", out: "{}"},
		{match: "kubectl*get configmap nullify-operator*", out: operator},
		{match: "kubectl*get lease*", out: leaseJSON(t, "other@laptop", time.Now())},
	})

	err := maintenanceOn(t.Context(), testKube(), "45m")

	require.ErrorIs(t, err, ErrMaintenanceLocked)
	require.ErrorContains(t, err, "other@laptop")
	for _, call := range loggedCalls(t, calls) {
		require.NotRegexp(t, ` (patch|delete|create|apply|replace) `, call)
	}
}

func TestMaintenanceUnlock(t *testing.T) {
	running := `{"data":{"journal.json":"{\"operation\":\"upgrade\",\"holder\":\"other@laptop\",\"state\":\"running\",\"steps\":[]}"}}`
	calls := fakeToolsWithInput(t, []response{
		{match: "kubectl*get lease*", out: leaseJSON(t, "other@laptop", time.Now())},
		{match: "kubectl*get configmap nullify-maintenance*", out: running},
	})
	var out bytes.Buffer
	root := &cobra.Command{Use: "nullify", SilenceUsage: true, SilenceErrors: true}
	root.AddCommand(New(Options{}))
	root.SetOut(&out)
	root.SetErr(new(bytes.Buffer))

	root.SetArgs([]string{"selfhosted", "maintenance", "unlock", "--kube-context", "prod"})
	require.ErrorIs(t, root.Execute(), ErrInvalidOption)
	require.Empty(t, loggedCalls(t, calls))

	root.SetArgs([]string{"selfhosted", "maintenance", "unlock", "--force", "--yes", "--kube-context", "prod"})
	require.NoError(t, root.Execute())
	require.Contains(t, out.String(), "dry run: would remove the maintenance lock")
	for _, call := range loggedCalls(t, calls) {
		require.NotRegexp(t, ` (patch|delete|create|apply|replace) `, call)
	}

	root.SetArgs([]string{"selfhosted", "maintenance", "unlock", "--force", "--apply", "--yes", "--kube-context", "prod"})
	require.NoError(t, root.Execute())
	got := loggedCalls(t, calls)
	require.Contains(t, got, kubectlProd+"delete lease nullify-maintenance --ignore-not-found")
	j, _ := lastJournal(t, calls)
	require.Equal(t, journalFailed, j.State)
	require.Contains(t, j.Error, "maintenance unlock --force")
}

// fakeSource is a releaseSource of fixed, already verified releases.
type fakeSource struct {
	index     *release.Index
	manifests map[string]*release.Manifest
	chart     string
}

func (f *fakeSource) Index(context.Context) (*release.Index, error) { return f.index, nil }

func (f *fakeSource) Manifest(_ context.Context, version string) (*release.Manifest, error) {
	m, ok := f.manifests[version]
	if !ok {
		return nil, release.ErrNotCached
	}
	return m, nil
}

func (f *fakeSource) Notes(_ context.Context, m *release.Manifest) ([]byte, error) {
	return []byte("notes of " + m.Version), nil
}

func (f *fakeSource) Chart(context.Context, *release.Manifest) (string, error) { return f.chart, nil }

func testManifest(version, archiveSHA256 string) *release.Manifest {
	return &release.Manifest{
		SchemaVersion: release.SchemaV3,
		Version:       version,
		Chart:         release.Chart{Reference: "oci://registry.example.com/nullify/charts/nullify", Version: version, ArchiveSHA256: archiveSHA256},
		Upgrade:       &release.Upgrade{},
		Notes:         &release.File{File: "RELEASE-NOTES.md"},
		CLI:           &release.CLIRequirement{MinVersion: "0.44.0"},
		FactsSchema:   1,
	}
}

func testSource(chart string, entries ...release.IndexEntry) *fakeSource {
	src := &fakeSource{index: &release.Index{SchemaVersion: release.IndexSchemaV1, GeneratedAt: time.Now(), Releases: entries}, manifests: map[string]*release.Manifest{}, chart: chart}
	sum := ""
	if data, err := os.ReadFile(chart); err == nil {
		sum = sha256Hex(data)
	}
	for _, entry := range entries {
		m := testManifest(entry.Version, sum)
		m.Upgrade.MinUpgradeFrom, m.Upgrade.RollbackSafeTo = entry.MinUpgradeFrom, entry.RollbackSafeTo
		src.manifests[entry.Version] = m
	}
	return src
}

func factsVersion(version string) string {
	return `{"metadata":{"name":"nullify-operator"},"data":{"facts.json":"{\"version\":\"` + version + `\",\"factsSchema\":1,\"migrationKey\":\"0123456789abcdef\"}"}}`
}

func TestResolveTargetSkew(t *testing.T) {
	entries := []release.IndexEntry{
		{Version: "1.1.0"},
		{Version: "1.2.0", RollbackSafeTo: "1.2.0"},
		{Version: "1.3.0", MinUpgradeFrom: "1.1.0"},
		{Version: "1.5.0", MinUpgradeFrom: "1.3.0"},
	}
	factsCall := kubectlProd + "get configmap nullify-operator -o json"
	tests := []struct {
		name      string
		to        string
		cli       string
		mutate    func(*release.Manifest)
		wantErr   error
		wantText  string
		wantCalls []string
	}{
		{name: "a CLI older than cli.minVersion is told to update", to: "1.3.0", cli: "0.40.0", wantErr: release.ErrCLITooOld, wantText: "nullify update"},
		{name: "an unknown facts schema is refused", to: "1.3.0", cli: "0.44.0", mutate: func(m *release.Manifest) { m.FactsSchema = 3 },
			wantErr: release.ErrUnsupportedSchema, wantText: "nullify update"},
		{name: "a release outside the licence index is refused", to: "1.9.0", cli: "0.44.0", wantErr: release.ErrNotEntitled},
		{name: "an upgrade from below minUpgradeFrom is refused", to: "1.5.0", cli: "0.44.0", wantErr: release.ErrUpgradePath, wantText: "upgrade 1.2.0 to 1.3.0 first",
			wantCalls: []string{factsCall}},
		{name: "a downgrade below rollbackSafeTo is refused", to: "1.1.0", cli: "0.44.0", wantErr: release.ErrUpgradePath, wantText: "restore the backup",
			wantCalls: []string{factsCall}},
		{name: "a development CLI build passes the CLI check", to: "1.3.0", cli: "dev", wantCalls: []string{factsCall}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			calls := fakeToolsWithInput(t, []response{{match: "kubectl*get configmap nullify-operator*", out: factsVersion("1.2.0")}})
			src := testSource("/charts/nullify.tgz", entries...)
			if tt.mutate != nil {
				tt.mutate(src.manifests[tt.to])
			}
			k := testKube()

			target, err := resolveTarget(t.Context(), k, src, tt.to, tt.cli)

			require.ErrorIs(t, err, tt.wantErr)
			if tt.wantErr != nil {
				require.ErrorContains(t, err, tt.wantText)
				require.Nil(t, target)
			} else {
				require.Equal(t, "/charts/nullify.tgz", target.chart)
				require.Equal(t, "1.2.0", target.from)
				require.Contains(t, k.stdout.(*bytes.Buffer).String(), "== release 1.3.0\nnotes of 1.3.0\n")
			}
			require.Equal(t, tt.wantCalls, loggedCalls(t, calls))
		})
	}
}

func TestReleaseNotesListRequiredActionsOfEveryRelease(t *testing.T) {
	src := testSource("", release.IndexEntry{Version: "1.2.0"}, release.IndexEntry{Version: "1.2.1", SecurityFix: true}, release.IndexEntry{Version: "1.3.0"})
	src.manifests["1.2.1"].Upgrade.RequiredActions = []string{"rotate the webhook secret"}
	src.manifests["1.3.0"].Upgrade.RequiredActions = []string{"set ai.providers"}
	var out bytes.Buffer

	printReleaseNotes(t.Context(), &out, src, src.index, "1.2.0", src.manifests["1.3.0"])

	require.Equal(t, "== release 1.2.1\nsecurity fix release\nnotes of 1.2.1\n== release 1.3.0\nnotes of 1.3.0\n"+
		"Required actions before the upgrade:\n  - 1.2.1: rotate the webhook secret\n  - 1.3.0: set ai.providers\n", out.String())
}

func TestRetryOnceRetriesOnlyASignatureOrPinMismatch(t *testing.T) {
	saved := retryDelay
	retryDelay = 0
	t.Cleanup(func() { retryDelay = saved })
	tests := []struct {
		name      string
		first     error
		wantCalls int
		wantErr   error
	}{
		{name: "an index read with the old signature", first: release.ErrBadSignature, wantCalls: 2},
		{name: "a release.json that differs from its index pin", first: release.ErrDigestMismatch, wantCalls: 2},
		{name: "a refusal of the distribution service", first: release.ErrUnauthorized, wantCalls: 1, wantErr: release.ErrUnauthorized},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			count := 0
			_, err := retryOnce(t.Context(), func() (int, error) {
				count++
				if count == 1 {
					return 0, tt.first
				}
				return 1, nil
			})
			require.ErrorIs(t, err, tt.wantErr)
			require.Equal(t, tt.wantCalls, count)
		})
	}
}

// upgradeResponses are the answers of an installed release 1.2.0 with no
// workloads, for an upgrade to 1.3.0.
func upgradeResponses(t *testing.T, holder string, extra ...response) []response {
	t.Helper()
	planned := strings.Replace(plannedExternal, `"chart":{`, `"chart":{"metadata":{"version":"1.3.0"},`, 1)
	return append(extra,
		response{match: "helm*list*", out: installed},
		response{match: "kubectl*get configmap nullify-operator*", out: factsVersion("1.2.0")},
		response{match: "helm*get values*", out: "{}"},
		response{match: "helm*--dry-run=client*", out: planned},
		response{match: "helm*get metadata*", out: deployed},
		response{match: "kubectl*get lease*", out: "", next: leaseJSON(t, holder, time.Now())},
		response{match: "kubectl*get cronjobs*", out: `{"items":[]}`},
		response{match: "kubectl*get deployments*", out: `{"items":[]}`},
		response{match: "kubectl*get pods*", out: `{"items":[]}`},
		response{match: "kubectl*get jobs*", out: `{"items":[]}`},
		response{match: "kubectl*config view*", out: "kind: Config\n"},
		response{match: "kubectl*get secret nullify-generated*", out: generatedSecret(t, secretLabels("nullify"))},
	)
}

// exportScript stands in for the chart's scripts/export-secrets.sh: it logs
// the call and writes the encrypted Secrets file.
const exportScript = "#!/usr/bin/env bash\nprintf 'export-secrets.sh\\n' >>\"$FAKE_DIR/calls.log\"\nprintf secrets >\"$4\"\n"

func TestUpgradeBacksUpBeforeSecretsInit(t *testing.T) {
	holder := holderIdentity()
	calls := fakeToolsWithInput(t, upgradeResponses(t, holder))
	chart := t.TempDir()
	require.NoError(t, os.MkdirAll(filepath.Join(chart, "scripts"), 0o700))
	require.NoError(t, os.WriteFile(filepath.Join(chart, "scripts", "export-secrets.sh"), []byte(exportScript), 0o700))
	fixture, _ := backupFixture(t)
	output := filepath.Join(t.TempDir(), "backup")
	src := testSource(chart, release.IndexEntry{Version: "1.2.0"}, release.IndexEntry{Version: "1.3.0"})
	o := upgradeOptions{
		release: releaseOptions{backupDir: output, timeout: "45m", skipPreflight: true},
		backup:  backupOptions{recipient: filepath.Join(fixture, "cert.pem"), skipDatabases: true, timeout: "45m"},
		to:      "1.3.0", apply: true, yes: true, skipVerify: true, cliVersion: "0.44.0",
	}
	k := testKube()

	err := runUpgrade(t.Context(), k, strings.NewReader(""), o, src)

	require.NoError(t, err, "%s", k.stderr.(*bytes.Buffer).String())
	got := loggedCalls(t, calls)
	quiesced := indexOf(t, got, "get cronjobs")
	backedUp := indexOf(t, got, "export-secrets.sh")
	secrets := indexOf(t, got, "get secret nullify-generated")
	upgraded := indexOf(t, got, "upgrade nullify "+chart+" --reset-then-reuse-values --wait --wait-for-jobs --timeout 45m")
	require.Less(t, quiesced, backedUp)
	require.Less(t, backedUp, secrets)
	require.Less(t, secrets, upgraded)
	require.Equal(t, kubectlProd+"delete lease nullify-maintenance --ignore-not-found", got[len(got)-1])

	j, _ := lastJournal(t, calls)
	require.Equal(t, journalDone, j.State)
	require.Equal(t, "1.2.0", j.From)
	require.Equal(t, "1.3.0", j.To)
	require.Equal(t, []string{"preflight=skipped", "quiesce=done", "backup=done", "secrets=done", "upgrade=done", "check=skipped", "resume=done"}, stepStates(j))
	require.NoError(t, verifyChecksums(output))
}

func TestUpgradeFailureBeforeHelmUpgradeResumesTheWorkloads(t *testing.T) {
	holder := holderIdentity()
	calls := fakeToolsWithInput(t, upgradeResponses(t, holder, response{match: "kubectl*get secret nullify-generated*", exit: 1, stderr: "forbidden"}))
	src := testSource("/charts/nullify", release.IndexEntry{Version: "1.2.0"}, release.IndexEntry{Version: "1.3.0"})
	o := upgradeOptions{release: releaseOptions{timeout: "45m", skipPreflight: true}, to: "1.3.0", apply: true, yes: true, noBackup: true, cliVersion: "0.44.0"}

	err := runUpgrade(t.Context(), testKube(), strings.NewReader(""), o, src)

	require.ErrorIs(t, err, ErrCommand)
	require.ErrorContains(t, err, "was not upgraded and runs as before")
	got := loggedCalls(t, calls)
	require.NotContains(t, strings.Join(got, "\n"), "--wait-for-jobs")
	require.Greater(t, indexOf(t, got[indexOf(t, got, "get secret nullify-generated"):], "get cronjobs"), 0)
	require.Equal(t, kubectlProd+"delete lease nullify-maintenance --ignore-not-found", got[len(got)-1])
	j, _ := lastJournal(t, calls)
	require.Equal(t, journalFailed, j.State)
	require.Equal(t, stepSecrets, j.failedStep())
}

// migrationManifest is a rendered migration hook Job of chart 1.3.0.
const migrationManifest = `{"manifest":"kind: Job\napiVersion: batch/v1\nmetadata:\n  name: nullify-migrate\n  labels: {app.kubernetes.io/component: migrate, nullify.io/migration-key: abc123}\n` +
	`  annotations: {helm.sh/hook: pre-upgrade}\nspec:\n  template:\n    spec:\n      initContainers:\n      - {name: provision, image: schema-runner}\n` +
	`      - {name: tenant, image: schema-runner, args: [--set, tenant, COMMAND]}\n      containers:\n      - {name: record, image: schema-runner}\n",` +
	`"chart":{"metadata":{"version":"1.3.0"},"values":{}}}`

func TestUpgradeResumesAfterAnInterruptedMigration(t *testing.T) {
	holder := holderIdentity()
	chart := filepath.Join(t.TempDir(), "nullify-1.3.0.tgz")
	require.NoError(t, os.WriteFile(filepath.Join(chart), []byte("chart archive"), 0o600))
	src := testSource(chart, release.IndexEntry{Version: "1.2.0"}, release.IndexEntry{Version: "1.3.0"})
	upgradeCall := "upgrade nullify " + chart + " --reset-then-reuse-values --wait --wait-for-jobs --timeout 45m"

	// The migration hook fails: the release stays in maintenance mode.
	calls := fakeToolsWithInput(t, upgradeResponses(t, holder, response{match: "helm*" + upgradeCall, exit: 1, stderr: "pre-upgrade hooks failed"}))
	o := upgradeOptions{release: releaseOptions{timeout: "45m", skipPreflight: true}, to: "1.3.0", apply: true, yes: true, noBackup: true, skipVerify: true, cliVersion: "0.44.0"}
	err := runUpgrade(t.Context(), testKube(), strings.NewReader(""), o, src)
	require.ErrorIs(t, err, ErrCommand)
	require.ErrorContains(t, err, "migrate up --resume --apply")
	got := loggedCalls(t, calls)
	require.NotContains(t, strings.Join(got, "\n"), "delete lease")
	require.Contains(t, got, kubectlProd+"logs --selector app.kubernetes.io/instance=nullify,app.kubernetes.io/component=migrate --all-containers --prefix --tail=50 --ignore-errors")
	j, failedJournal := lastJournal(t, calls)
	require.Equal(t, journalFailed, j.State)
	require.Equal(t, []string{"preflight=skipped", "quiesce=done", "backup=skipped", "secrets=done", "upgrade=failed"}, stepStates(j))

	// migrate up --resume runs the migration Job of the journal's chart.
	calls = fakeToolsWithInput(t, []response{
		{match: "kubectl*get configmap nullify-maintenance*", out: failedJournal},
		{match: "kubectl*get lease*", out: leaseJSON(t, holder, time.Now())},
		{match: "helm*--set advanced.migrations.command=up --dry-run=client*", out: strings.Replace(migrationManifest, "COMMAND", "up", 1)},
		{match: "kubectl*get job nullify-migrate -o json", out: `{"status":{"conditions":[{"type":"Complete","status":"True"}]}}`},
		{match: "kubectl*get jobs*", out: `{"items":[]}`},
	})
	var out bytes.Buffer
	root := &cobra.Command{Use: "nullify", SilenceUsage: true, SilenceErrors: true}
	root.AddCommand(New(Options{}))
	root.SetOut(&out)
	root.SetErr(new(bytes.Buffer))
	root.SetArgs([]string{"selfhosted", "migrate", "up", "--resume", "--apply", "--kube-context", "prod"})
	require.NoError(t, root.Execute())
	got = loggedCalls(t, calls)
	require.Contains(t, got, "helm --kube-context prod --namespace nullify upgrade nullify "+chart+" --reset-then-reuse-values --set advanced.migrations.command=up --dry-run=client --output json")
	created := indexOf(t, got, "create -f -")
	require.Greater(t, created, indexOf(t, got, "delete job nullify-migrate"))
	var job map[string]any
	require.NoError(t, json.Unmarshal(callInput(t, calls, created+1), &job))
	metadata := job["metadata"].(map[string]any)
	require.Equal(t, "nullify-migrate", metadata["name"])
	require.Nil(t, metadata["annotations"])
	require.Equal(t, "abc123", metadata["labels"].(map[string]any)[migrationKeyLabel])
	require.Contains(t, out.String(), "continue the upgrade with nullify selfhosted upgrade --resume --apply")
	j, migratedJournal := lastJournal(t, calls)
	require.Equal(t, "migrate=done", stepStates(j)[len(j.Steps)-1])

	// upgrade --resume repeats helm upgrade and the steps after it only.
	calls = fakeToolsWithInput(t, upgradeResponses(t, holder,
		response{match: "kubectl*get configmap nullify-maintenance*", out: migratedJournal},
		response{match: "kubectl*get lease*", out: leaseJSON(t, holder, time.Now())},
	))
	o = upgradeOptions{release: releaseOptions{timeout: "45m"}, apply: true, resume: true, yes: true, cliVersion: "0.44.0"}
	require.NoError(t, runUpgrade(t.Context(), testKube(), strings.NewReader(""), o, nil))
	got = loggedCalls(t, calls)
	require.NotContains(t, strings.Join(got, "\n"), "get secret nullify-generated")
	upgraded := indexOf(t, got, upgradeCall)
	require.Greater(t, indexOf(t, got, "get cronjobs"), upgraded)
	require.Equal(t, kubectlProd+"delete lease nullify-maintenance --ignore-not-found", got[len(got)-1])
	j, _ = lastJournal(t, calls)
	require.Equal(t, journalDone, j.State)
	require.Equal(t, []string{"preflight=skipped", "quiesce=done", "backup=skipped", "secrets=done", "migrate=done", "upgrade=done", "check=skipped", "resume=done"}, stepStates(j))
}

func TestUpgradeResumeRefusesAChangedChart(t *testing.T) {
	chart := filepath.Join(t.TempDir(), "nullify-1.3.0.tgz")
	require.NoError(t, os.WriteFile(chart, []byte("changed"), 0o600))
	journalJSON, err := json.Marshal(journal{Operation: operationUpgrade, State: journalFailed, Chart: chart, ChartSHA256: sha256Hex([]byte("verified"))})
	require.NoError(t, err)
	configMap, err := json.Marshal(map[string]any{"data": map[string]string{journalKey: string(journalJSON)}})
	require.NoError(t, err)
	calls := fakeToolsWithInput(t, []response{
		{match: "helm*list*", out: installed},
		{match: "kubectl*get configmap nullify-maintenance*", out: string(configMap)},
	})
	o := upgradeOptions{release: releaseOptions{timeout: "45m"}, apply: true, resume: true, yes: true}

	err = runUpgrade(t.Context(), testKube(), strings.NewReader(""), o, nil)

	require.ErrorIs(t, err, release.ErrDigestMismatch)
	require.Len(t, loggedCalls(t, calls), 2)
}

func TestUpgradeResumeNeedsAnUnfinishedJournal(t *testing.T) {
	calls := fakeToolsWithInput(t, []response{
		{match: "helm*list*", out: installed},
		{match: "kubectl*get configmap nullify-maintenance*", out: `{"data":{"journal.json":"{\"operation\":\"upgrade\",\"state\":\"done\"}"}}`},
	})
	o := upgradeOptions{release: releaseOptions{timeout: "45m"}, apply: true, resume: true, yes: true}

	err := runUpgrade(t.Context(), testKube(), strings.NewReader(""), o, nil)

	require.ErrorIs(t, err, ErrNoJournal)
	require.Len(t, loggedCalls(t, calls), 2)
}

// rollbackBackup writes a backup of revision 3 on chart 1.2.0 with one
// database and checksums.
func rollbackBackup(t *testing.T) string {
	t.Helper()
	dir, _ := backupFixture(t)
	manifest := `{"release":"nullify","namespace":"nullify","revision":3,"chartVersion":"1.2.0","createdAt":"2026-12-01T00:00:00Z","databases":["nullify"]}`
	require.NoError(t, os.WriteFile(filepath.Join(dir, "release.json"), []byte(manifest), 0o600))
	require.NoError(t, os.WriteFile(filepath.Join(dir, "buckets.json"), []byte("{}\n"), 0o600))
	require.NoError(t, os.Remove(filepath.Join(dir, "key.pem")))
	require.NoError(t, os.Remove(filepath.Join(dir, "cert.pem")))
	require.NoError(t, writeChecksums(dir))
	return dir
}

func TestRollback(t *testing.T) {
	holder := holderIdentity()
	const apiTemplate = `{"spec":{"template":{"spec":{"initContainers":[{"name":"wait-for-schema","image":"schema-runner"}]}}}}`
	tests := []struct {
		name    string
		history string
		wantErr error
	}{
		{name: "restores the databases, then rolls helm back to the revision of the backup",
			history: `[{"revision":3,"status":"superseded","chart":"nullify-1.2.0"},{"revision":4,"status":"deployed","chart":"nullify-1.3.0"}]`},
		{name: "refuses a revision that runs another chart than the backup before it changes anything",
			history: `[{"revision":3,"status":"superseded","chart":"nullify-1.1.0"},{"revision":4,"status":"deployed","chart":"nullify-1.3.0"}]`,
			wantErr: ErrInvalidBackup},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			dir := rollbackBackup(t)
			calls := fakeToolsWithInput(t, []response{
				{match: "helm*list*", out: installed},
				{match: "helm*history*", out: tt.history},
				{match: "helm*get values*", out: `{"postgresql":{"mode":"external"}}`},
				{match: "kubectl*get configmap nullify-operator*", out: `{"data":{"facts.json":"{\"version\":\"1.3.0\",\"databases\":[\"nullify\"]}"}}`},
				{match: "kubectl*get lease*", out: "", next: leaseJSON(t, holder, time.Now())},
				{match: "kubectl*get deployment nullify-api*", out: apiTemplate},
				{match: "kubectl*get cronjobs*", out: `{"items":[]}`},
				{match: "kubectl*get deployments*", out: `{"items":[]}`},
				{match: "kubectl*get pods*", out: `{"items":[]}`},
				{match: "kubectl*get jobs*", out: `{"items":[]}`},
			})
			root := &cobra.Command{Use: "nullify", SilenceUsage: true, SilenceErrors: true}
			root.AddCommand(New(Options{}))
			root.SetOut(new(bytes.Buffer))
			root.SetErr(new(bytes.Buffer))
			root.SetArgs([]string{"selfhosted", "rollback", "--backup", dir, "--apply", "--yes", "--kube-context", "prod"})

			err := root.Execute()

			require.ErrorIs(t, err, tt.wantErr)
			got := loggedCalls(t, calls)
			for _, call := range got {
				require.NotContains(t, call, " upgrade ")
			}
			if tt.wantErr != nil {
				for _, call := range got {
					require.NotRegexp(t, ` (patch|delete|create|apply|replace|rollback) `, call)
				}
				return
			}
			restored := indexOf(t, got, "-c toolbox -- pg_restore --clean --if-exists --single-transaction --dbname=nullify")
			rolledBack := indexOf(t, got, "helm --kube-context prod --namespace nullify rollback nullify 3 --wait --wait-for-jobs --timeout 45m")
			require.Less(t, indexOf(t, got, "get cronjobs"), restored)
			require.Less(t, restored, rolledBack)
			require.Less(t, rolledBack, indexOf(t, got, kubectlProd+"delete lease nullify-maintenance --ignore-not-found"))
			j, _ := lastJournal(t, calls)
			require.Equal(t, journalDone, j.State)
			require.Equal(t, []string{"quiesce=done", "restore=done", "rollback=done", "resume=done"}, stepStates(j))
		})
	}
}

func TestRenderMigrationStatusJob(t *testing.T) {
	tests := []struct {
		name     string
		manifest string
		wantErr  error
	}{
		{name: "a chart with the migration command", manifest: strings.Replace(migrationManifest, "COMMAND", "status", 1)},
		{name: "a chart without the migration command", manifest: strings.Replace(migrationManifest, "COMMAND", "up", 1), wantErr: ErrMigrationUnsupported},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			fakeToolsWithInput(t, []response{{match: "helm*--dry-run=client*", out: tt.manifest}})

			j, err := renderMigrationJob(t.Context(), testKube(), releaseOptions{chart: chartSource{ref: "/chart"}}, migrateStatus)

			require.ErrorIs(t, err, tt.wantErr)
			if tt.wantErr != nil {
				return
			}
			var job map[string]any
			require.NoError(t, json.Unmarshal(j.manifest, &job))
			metadata := job["metadata"].(map[string]any)
			require.Regexp(t, `^nullify-migrate-status-[0-9a-f]{6}$`, metadata["name"])
			require.Nil(t, metadata["annotations"])
			require.NotContains(t, metadata["labels"], migrationKeyLabel)
			pod := jobPodSpec(job)
			require.Empty(t, pod["initContainers"])
			require.Equal(t, "tenant", pod["containers"].([]any)[0].(map[string]any)["name"])
			require.Equal(t, "Never", pod["restartPolicy"])
		})
	}
}

func TestMigrateRefusesWhileAMigrationRuns(t *testing.T) {
	calls := fakeToolsWithInput(t, []response{{match: "kubectl*get jobs*", out: `{"items":[{"metadata":{"name":"nullify-migrate"},"status":{"active":1}}]}`}})

	err := runMigrationJob(t.Context(), testKube(), &migrationJob{name: "nullify-migrate-status-abc"}, new(bytes.Buffer))

	require.ErrorIs(t, err, ErrMigrationRunning)
	require.Len(t, loggedCalls(t, calls), 1)
}

func TestBackupChecksums(t *testing.T) {
	tests := []struct {
		name    string
		change  func(t *testing.T, dir string)
		wantErr error
	}{
		{name: "an unchanged backup", change: func(*testing.T, string) {}},
		{name: "a changed dump", change: func(t *testing.T, dir string) {
			require.NoError(t, os.WriteFile(filepath.Join(dir, "databases", "nullify.dump"), []byte("other"), 0o600))
		}, wantErr: ErrInvalidBackup},
		{name: "a dump that the checksums do not list", change: func(t *testing.T, dir string) {
			require.NoError(t, os.WriteFile(filepath.Join(dir, "databases", "extra.dump"), []byte("extra"), 0o600))
		}, wantErr: ErrInvalidBackup},
		{name: "a backup without checksums", change: func(t *testing.T, dir string) {
			require.NoError(t, os.Remove(filepath.Join(dir, checksumsFile)))
		}, wantErr: ErrNoChecksums},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			dir := rollbackBackup(t)
			tt.change(t, dir)

			require.ErrorIs(t, verifyChecksums(dir), tt.wantErr)
		})
	}
}

func TestBackupVerifyReadsEachDump(t *testing.T) {
	const apiTemplate = `{"spec":{"template":{"spec":{"initContainers":[{"name":"wait-for-schema","image":"schema-runner"}]}}}}`
	tests := []struct {
		name    string
		toc     string
		wantErr error
		want    string
	}{
		{name: "a dump with a table of contents", toc: ";\n; Archive created\n;\n215; 1259 16385 TABLE public findings\n", want: "PASS  dump nullify: pg_restore lists 1 entries"},
		{name: "a dump with no entries", toc: ";\n", wantErr: ErrChecksFailed, want: "FAIL  dump nullify: pg_restore lists no entries"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			dir := rollbackBackup(t)
			fakeToolsWithInput(t, []response{
				{match: "helm*get values*", out: "{}"},
				{match: "kubectl*get configmap nullify-operator*", out: operator},
				{match: "kubectl*get deployment nullify-api*", out: apiTemplate},
				{match: "kubectl*-- pg_restore --list", out: tt.toc},
			})
			var out bytes.Buffer

			err := verifyBackup(t.Context(), testKube(), dir, &out)

			require.ErrorIs(t, err, tt.wantErr)
			require.Contains(t, out.String(), "PASS  checksums: every file matches checksums.sha256")
			require.Contains(t, out.String(), tt.want)
		})
	}
}

func TestListBackups(t *testing.T) {
	parent := t.TempDir()
	for i, created := range []string{"2026-12-01T00:00:00Z", "2026-12-02T00:00:00Z"} {
		dir := filepath.Join(parent, fmt.Sprintf("backup-%d", i))
		require.NoError(t, os.Mkdir(dir, 0o700))
		manifest := fmt.Sprintf(`{"release":"nullify","revision":%d,"chartVersion":"1.%d.0","createdAt":%q,"databases":["nullify"]}`, i+3, i+2, created)
		require.NoError(t, os.WriteFile(filepath.Join(dir, "release.json"), []byte(manifest), 0o600))
	}
	require.NoError(t, os.Mkdir(filepath.Join(parent, "other"), 0o700))
	var out bytes.Buffer

	backups, err := listBackups(parent)
	require.NoError(t, err)
	require.NoError(t, printBackups(backups, parent, &out))

	lines := strings.Split(strings.TrimSpace(out.String()), "\n")
	require.Len(t, lines, 3)
	require.Regexp(t, `^2026-12-02T00:00:00Z\s+nullify\s+4\s+1\.3\.0\s+1\s+no\s+`, lines[1])
	require.Regexp(t, `^2026-12-01T00:00:00Z\s+nullify\s+3\s+1\.2\.0\s+1\s+no\s+`, lines[2])
}

func TestUpgradeFlagsRefuseUnsafeCombinations(t *testing.T) {
	tests := []struct {
		name string
		args []string
	}{
		{name: "resume without apply", args: []string{"upgrade", "--resume"}},
		{name: "resume with a new target", args: []string{"upgrade", "--resume", "--apply", "--to", "1.3.0"}},
		{name: "resume without the journal", args: []string{"upgrade", "--resume", "--apply", "--no-maintenance"}},
		{name: "a release and a chart", args: []string{"upgrade", "--to", "1.3.0", "--chart", "/chart"}},
		{name: "apply without a backup choice", args: []string{"upgrade", "--to", "1.3.0", "--apply"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			calls := fakeToolsWithInput(t, nil)
			root := &cobra.Command{Use: "nullify", SilenceUsage: true, SilenceErrors: true}
			root.AddCommand(New(Options{}))
			root.SetOut(new(bytes.Buffer))
			root.SetErr(new(bytes.Buffer))
			root.SetArgs(append([]string{"selfhosted"}, tt.args...))

			err := root.Execute()

			require.ErrorIs(t, err, ErrInvalidOption)
			require.Empty(t, loggedCalls(t, calls))
		})
	}
}

// jsonRoot is the command tree of the CLI with the selfhosted group.
func jsonRoot(out *bytes.Buffer) *cobra.Command {
	root := &cobra.Command{Use: "nullify", SilenceUsage: true, SilenceErrors: true}
	root.AddCommand(New(Options{}))
	root.SetOut(out)
	root.SetErr(new(bytes.Buffer))
	return root
}

func TestMaintenanceCommandsPrintOneJSONDocument(t *testing.T) {
	tests := []struct {
		name      string
		args      []string
		responses []response
		wantOK    bool
		wantCalls []string
	}{
		{name: "maintenance status", args: []string{"maintenance", "status"},
			responses: []response{{match: "kubectl*get lease*", out: leaseJSON(t, "other@laptop", time.Now())}},
			wantOK:    true,
			wantCalls: []string{getLease, kubectlProd + "get configmap nullify-maintenance --ignore-not-found -o json"}},
		{name: "maintenance on without --apply changes nothing", args: []string{"maintenance", "on"},
			wantOK:    true,
			wantCalls: []string{getLease, kubectlProd + "get configmap nullify-maintenance --ignore-not-found -o json"}},
		{name: "a failed maintenance on", args: []string{"maintenance", "on", "--apply", "--yes"},
			responses: []response{
				{match: "helm*get values*", out: "{}"},
				{match: "kubectl*get configmap nullify-operator*", out: operator},
				{match: "kubectl*get lease*", out: leaseJSON(t, "other@laptop", time.Now())},
			}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			calls := fakeToolsWithInput(t, tt.responses)
			var out bytes.Buffer
			root := jsonRoot(&out)
			root.SetArgs(append(append([]string{"selfhosted"}, tt.args...), "--output", "json", "--kube-context", "prod"))

			err := root.Execute()

			require.Equal(t, tt.wantOK, err == nil, "%v", err)
			var document Envelope
			decoder := json.NewDecoder(&out)
			require.NoError(t, decoder.Decode(&document))
			require.False(t, decoder.More())
			require.Equal(t, EnvelopeSchema, document.Schema)
			require.Equal(t, tt.wantOK, document.OK)
			require.Equal(t, tt.wantOK, document.Error == "")
			if tt.wantCalls != nil {
				require.Equal(t, tt.wantCalls, loggedCalls(t, calls))
			}
		})
	}
}

func TestBackupCreateWithoutApplyWritesNothing(t *testing.T) {
	calls := fakeToolsWithInput(t, []response{{match: "helm*list*", out: installed}})
	fixture, _ := backupFixture(t)
	dir := filepath.Join(t.TempDir(), "backup")
	var out bytes.Buffer
	root := jsonRoot(&out)
	root.SetArgs([]string{"selfhosted", "backup", "create", "--dir", dir, "--recipient", filepath.Join(fixture, "cert.pem"), "--chart", "/chart", "--output", "json", "--kube-context", "prod"})

	require.NoError(t, root.Execute())

	var document struct {
		Schema string       `json:"schema"`
		OK     bool         `json:"ok"`
		Data   backupResult `json:"data"`
	}
	require.NoError(t, json.Unmarshal(out.Bytes(), &document))
	require.Equal(t, EnvelopeSchema, document.Schema)
	require.True(t, document.OK)
	require.Equal(t, backupResult{Dir: dir}, document.Data)
	require.NoDirExists(t, dir)
	for _, call := range loggedCalls(t, calls) {
		require.NotRegexp(t, ` (patch|delete|create|apply|replace|exec) `, call)
	}
}
