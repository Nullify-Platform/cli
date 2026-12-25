package operator

import (
	"fmt"
	"maps"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

// leaseKubectl keeps the maintenance Lease in a file, and leaves the other
// calls to the script after it.
const leaseKubectl = `#!/usr/bin/env bash
lease="$FAKE_DIR/lease.json"
case "$*" in
*"get lease "*) printf 'kubectl %s\n' "$*" >>"$FAKE_DIR/calls.log"; [[ -f "$lease" ]] && cat "$lease"; exit 0 ;;
*" create --field-manager=nullify-maintenance "*|*" replace --field-manager=nullify-maintenance "*) printf 'kubectl %s\n' "$*" >>"$FAKE_DIR/calls.log"; cat >"$lease"; exit 0 ;;
*"delete lease "*) printf 'kubectl %s\n' "$*" >>"$FAKE_DIR/calls.log"; rm -f "$lease"; exit 0 ;;
esac
`

// oldWorkerDeployment is a worker Deployment of a build that the release no longer
// has, and drainedTemporal says that no run is left on it.
const (
	oldWorkerDeployment = `{"items":[{"metadata":{"name":"nullify-pipelineworker-old"},"spec":{"template":{"spec":{"containers":[{"name":"pipelineworker","env":[
{"name":"PIPELINEWORKER_TEMPORAL_BUILD_ID","value":"v1.2.0"},{"name":"PIPELINEWORKER_TEMPORAL_DEPLOYMENT_NAME","value":"nullify-pipelineworker"}]}]}}}}]}`
	drainedTemporal = "#!/bin/sh\necho '{\"drainageInfo\":{\"drainageStatus\":\"drained\"}}'\n"
)

// TestCommandsHoldTheLockWhileTheyChangeTheRelease runs each command that
// changes the release and writes no journal: it takes the Lease before its change
// and frees it after.
func TestCommandsHoldTheLockWhileTheyChangeTheRelease(t *testing.T) {
	const bundleID = "vdb-0123456789abcdef"
	claims := euGatewayLicense
	claims.InstallID = "install-a"
	f := newReleaseFixture(t)
	dir := t.TempDir()
	bundle := vulnDataTar(t, dir, "vdb.tar", map[string]string{"manifest.json": "{}"})
	content, err := os.ReadFile(bundle)
	require.NoError(t, err)
	writeFile(t, dir, "vdb.tar.sig", string(f.signer.sign(t, content)))
	raw := mustJSON(t, VulnDataDescriptor{Format: VulnDataFormat, ID: bundleID, BuiltAt: "2026-12-14T00:00:00Z", SHA256: sha256Text(content)})
	descriptor := writeFile(t, dir, "vdb.json", string(raw))
	writeFile(t, dir, "vdb.json.sig", string(f.signer.sign(t, raw)))

	command := func(opts Options, args ...string) func(*testing.T) error {
		return func(t *testing.T) error {
			_, _, err := runSelfhosted(t, opts, append([]string{"--kube-context", "prod"}, args...)...)
			return err
		}
	}
	request := command(Options{}, "license", "request", "--apply")
	importBundle := command(f.options(), "vulndata", "import", bundle, "--descriptor", descriptor, "--apply")
	other := leaseJSON(t, "other@laptop/run-0", time.Now())
	vulnData := []response{
		{match: "helm*list*", out: installed},
		{match: "helm*get values*", out: `{"advanced":{"vulnDatabase":{"toolData":{"source":"bundle","bundleBucket":"vulndb"}}}}`},
		{match: "kubectl*get cronjob nullify-vulndb-bundle*", out: `{"spec":{"jobTemplate":{"spec":{"template":{"spec":{"containers":[{"name":"ghsa"}]}}}}}}`},
		{match: "kubectl*get job *", out: `{"status":{"conditions":[{"type":"Complete","status":"True"}]}}`},
	}
	for _, tt := range []struct {
		name    string
		cluster []response
		lease   string
		run     func(*testing.T) error
		// change is the first call that changes the release, a Secret or the databases.
		change  string
		want    []string
		wantErr error
	}{
		{name: "license install", change: "helm .* upgrade nullify ", want: []string{"lock", "change", "free"},
			cluster: []response{{match: "helm*list*", out: installed}, {match: "helm*get values*", out: `{"ai":{"mode":"byo"}}`}, {match: "helm*status nullify*", out: `{"version":4,"info":{"status":"deployed"}}`},
				{match: "kubectl*get secret nullify-generated*", out: generatedSecretJSON("install-a")}, {match: "kubectl*get secret nullify-license*", out: licenseSecretJSON(t, claims)}},
			run: command(Options{}, "license", "install", "--pending", "--chart", "/chart", "--apply")},
		{name: "secrets init", change: " create -f -", want: []string{"lock", "change", "free"},
			cluster: []response{{match: "helm*list*", out: "[]"}, {match: "helm*get manifest*", exit: 1, stderr: "Error: release: not found"}, {match: "helm*--dry-run=client*", out: plannedRestore},
				{match: "kubectl*exec * --dbname=postgres"}},
			run: command(Options{}, "secrets", "init", "--chart", "/chart", "-f", "/tmp/values.yaml", "--apply")},
		{name: "license request", change: " create -f -", want: []string{"lock", "change", "free"}, cluster: []response{{match: "helm*list*", out: "[]"}}, run: request},
		{name: "license request while another run holds the lock", change: " create -f -", lease: other, cluster: []response{{match: "helm*list*", out: "[]"}}, run: request, wantErr: ErrMaintenanceLocked},
		{name: "migrate backfill", change: " create job nullify-backfill-now-", want: []string{"lock", "change", "free"}, cluster: backfillResponses(backfillCron, failedBackfill), run: command(Options{}, "migrate", "backfill", "--apply")},
		{name: "vulndata import", change: " create -f -", want: []string{"lock", "change", "free", "wait"}, cluster: vulnData, run: importBundle, wantErr: ErrVulnDataUnconfirmed},
		{name: "vulndata import while another run holds the lock", change: " create -f -", lease: other, cluster: vulnData, run: importBundle, wantErr: ErrMaintenanceLocked},
		{name: "doctor --fix --apply", change: " replace -f -", want: []string{"lock", "change", "free"},
			cluster: []response{{match: "helm*status nullify*", out: `{"version":4,"info":{"status":"pending-upgrade","last_deployed":"2026-12-02T00:00:00Z"}}`}, {match: "kubectl*get secret sh.helm.release.v1.nullify.v4*", out: helmSecret(t, "1.3.0")},
				{match: "kubectl*get jobs*", out: `{"items":[]}`}, {match: "kubectl*get cronjob*", out: `{"items":[]}`}, {match: "kubectl*get namespace kube-system*", out: "3f2a9c1b-0000"}},
			run: func(t *testing.T) error {
				_, err := (&settings{}).doctorFixes(t.Context(), testKube(), nil, &report{}, true)
				return err
			}},
		{name: "doctor --drain-workers", change: "delete deployment nullify-pipelineworker-old", want: []string{"lock", "change", "free"},
			cluster: []response{{match: "kubectl*get deployments*", out: oldWorkerDeployment}},
			run: func(t *testing.T) error {
				r := &report{out: new(strings.Builder)}
				drainWorkers(t.Context(), testKube(), &chartValues{}, r)
				return r.result()
			}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			testHome(t)
			calls := fakeTools(t, tt.cluster)
			addFakeTool(t, calls, "kubectl", leaseKubectl+fakeTool)
			addFakeTool(t, calls, "temporal", drainedTemporal)
			lease := filepath.Join(filepath.Dir(calls), "lease.json")
			require.NoError(t, os.WriteFile(lease, []byte(tt.lease), 0o600))

			err := tt.run(t)

			require.ErrorIs(t, err, tt.wantErr)
			log := strings.Join(loggedCalls(t, calls), "\n")
			steps := map[string]string{"lock": " (create|replace) --field-manager=nullify-maintenance", "change": tt.change, "free": "delete lease nullify-maintenance", "wait": "get job nullify-vulndb-request-"}
			at := map[string]int{}
			for step, call := range steps {
				for _, found := range regexp.MustCompile(call).FindAllStringIndex(log, 1) {
					at[step] = found[0]
				}
			}
			require.Equal(t, tt.want, slices.SortedFunc(maps.Keys(at), func(a, b string) int { return at[a] - at[b] }), log)
		})
	}
}

// TestRepairsAfterAFailedOperation runs the commands that an operator can need
// after an operation failed or was killed: each one changes the release, or names
// what holds it, whether that still runs, and the next command.
func TestRepairsAfterAFailedOperation(t *testing.T) {
	const holder = "op@laptop/run-0"
	failedUpgrade := journalConfigMap(t, journal{Operation: operationUpgrade, Holder: holder, State: journalFailed, ChartVerified: true, Steps: []journalStep{{Name: stepUpgrade, State: stepFailed}}})
	killedUpgrade := journalConfigMap(t, journal{Operation: operationUpgrade, Holder: holder, State: journalRunning})
	failedRestore := journalConfigMap(t, journal{Operation: operationRestore, Holder: holder, State: journalFailed, BackupDir: "/backups/a", LoadStarted: true})
	const (
		stillRuns = "a run renews it every 5m0s, so it still runs, or it ended a short time ago. Wait until it ends"
		dead      = "so it probably no longer runs. When that run no longer runs, for example because it was killed, run nullify selfhosted maintenance unlock --force"
		again     = "restore by op@laptop/run-0 is failed; run nullify selfhosted restore --from /backups/a"
		resume    = "That run ended, and its upgrade is failed: continue it with nullify selfhosted upgrade --resume --apply"
	)

	doctor := func(t *testing.T) (string, error) {
		_, err := (&settings{}).doctorFixes(t.Context(), testKube(), nil, &report{results: []checkResult{{check: admissionCheck, status: statusFail, fix: policyFix}}}, true)
		return "", err
	}
	drain := func(t *testing.T) (string, error) {
		r := &report{out: new(strings.Builder)}
		drainWorkers(t.Context(), testKube(), &chartValues{}, r)
		return r.results[0].detail, r.result()
	}
	license := func(t *testing.T) (string, error) {
		_, stderr, err := runSelfhosted(t, Options{}, "--kube-context", "prod", "license", "install", "--pending", "--chart", "/chart", "--apply")
		return stderr, err
	}
	const policy, build = " create -f -", "delete deployment nullify-pipelineworker-old"
	for _, tt := range []struct {
		name        string
		run         func(*testing.T) (string, error)
		journal     string
		lease       string
		wantErr     error
		wantText    string
		wantChanges map[string]int
	}{
		{name: "doctor --fix after a failed upgrade", run: doctor, journal: failedUpgrade, lease: leaseJSON(t, holder, time.Now()), wantChanges: map[string]int{policy: 1, build: 0, "delete lease": 1}},
		{name: "doctor --fix after a failed upgrade whose lock is gone", run: doctor, journal: failedUpgrade, wantChanges: map[string]int{policy: 1, build: 0, "delete lease": 1}},
		{name: "doctor --fix after a failed upgrade that another run continues", run: doctor, journal: failedUpgrade, lease: leaseJSON(t, "other@laptop/run-1", time.Now()), wantErr: ErrMaintenanceLocked, wantText: stillRuns, wantChanges: map[string]int{policy: 0, build: 0, "delete lease": 0}},
		{name: "doctor --fix while an upgrade runs", run: doctor, journal: killedUpgrade, lease: leaseJSON(t, holder, time.Now()), wantErr: ErrMaintenanceLocked, wantText: stillRuns, wantChanges: map[string]int{policy: 0, build: 0, "delete lease": 0}},
		{name: "doctor --fix after a killed upgrade", run: doctor, journal: killedUpgrade, lease: leaseJSON(t, holder, time.Now().Add(-time.Hour)), wantErr: ErrMaintenanceLocked, wantText: dead, wantChanges: map[string]int{policy: 0, build: 0, "delete lease": 0}},
		{name: "doctor --fix after a killed upgrade whose lock expired", run: doctor, journal: killedUpgrade, lease: leaseJSON(t, holder, time.Now().Add(-3*time.Hour)), wantErr: ErrUnfinishedJournal, wantText: dead, wantChanges: map[string]int{policy: 0, build: 0, "delete lease": 0}},
		{name: "doctor --fix after a failed restore", run: doctor, journal: failedRestore, wantErr: ErrUnfinishedJournal, wantText: again, wantChanges: map[string]int{policy: 0, build: 0, "delete lease": 0}},
		{name: "doctor --drain-workers after a failed upgrade", run: drain, journal: failedUpgrade, lease: leaseJSON(t, holder, time.Now()), wantChanges: map[string]int{policy: 0, build: 1, "delete lease": 1}},
		{name: "doctor --drain-workers after a killed upgrade", run: drain, journal: killedUpgrade, lease: leaseJSON(t, holder, time.Now().Add(-time.Hour)), wantErr: ErrChecksFailed, wantText: dead, wantChanges: map[string]int{policy: 0, build: 0, "delete lease": 0}},
		{name: "license install after a failed upgrade", run: license, journal: failedUpgrade, lease: leaseJSON(t, holder, time.Now()), wantErr: ErrMaintenanceLocked, wantText: resume, wantChanges: map[string]int{" upgrade nullify ": 0, "delete lease": 0}},
		{name: "license install after a killed upgrade", run: license, journal: killedUpgrade, lease: leaseJSON(t, holder, time.Now().Add(-time.Hour)), wantErr: ErrMaintenanceLocked, wantText: dead, wantChanges: map[string]int{" upgrade nullify ": 0, "delete lease": 0}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			testHome(t)
			claims := euGatewayLicense
			claims.InstallID = "install-a"
			calls := fakeTools(t, []response{
				{match: "helm*list*", out: installed},
				{match: "helm*get values*", out: `{"ai":{"mode":"byo"}}`},
				{match: "helm*get manifest*", out: "kind: ValidatingAdmissionPolicy\nmetadata: {name: nullify-jobs}\nspec: {failurePolicy: Fail}\n"},
				{match: "helm*status nullify*", out: `{"version":4,"info":{"status":"deployed"}}`},
				{match: "kubectl*get configmap nullify-maintenance*", out: tt.journal},
				{match: "kubectl*get secret nullify-generated*", out: generatedSecretJSON("install-a")},
				{match: "kubectl*get secret nullify-license*", out: licenseSecretJSON(t, claims)},
				{match: "kubectl*get validating*", out: `{"items":[]}`},
				{match: "kubectl*get deployments*", out: oldWorkerDeployment},
			})
			addFakeTool(t, calls, "kubectl", leaseKubectl+fakeTool)
			addFakeTool(t, calls, "temporal", drainedTemporal)
			require.NoError(t, os.WriteFile(filepath.Join(filepath.Dir(calls), "lease.json"), []byte(tt.lease), 0o600))

			text, err := tt.run(t)

			require.ErrorIs(t, err, tt.wantErr)
			require.Contains(t, text+fmt.Sprint(err), tt.wantText)
			for call, want := range tt.wantChanges {
				require.Len(t, callsWith(t, calls, call), want, call)
			}
		})
	}
}
