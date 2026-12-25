package operator

import (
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
		{name: "vulndata import", change: " create -f -", want: []string{"lock", "change", "free"}, cluster: vulnData, run: importBundle, wantErr: ErrVulnDataUnconfirmed},
		{name: "vulndata import while another run holds the lock", change: " create -f -", lease: other, cluster: vulnData, run: importBundle, wantErr: ErrMaintenanceLocked},
		{name: "doctor --fix --apply", change: " replace -f -", want: []string{"lock", "change", "free"},
			cluster: []response{{match: "helm*status nullify*", out: `{"version":4,"info":{"status":"pending-upgrade","last_deployed":"2026-12-02T00:00:00Z"}}`}, {match: "kubectl*get secret sh.helm.release.v1.nullify.v4*", out: helmSecret(t, "1.3.0")},
				{match: "kubectl*get jobs*", out: `{"items":[]}`}, {match: "kubectl*get cronjob*", out: `{"items":[]}`}, {match: "kubectl*get namespace kube-system*", out: "3f2a9c1b-0000"}},
			run: func(t *testing.T) error {
				_, err := (&settings{}).doctorFixes(t.Context(), testKube(), nil, &report{}, true)
				return err
			}},
		{name: "doctor --drain-workers", change: "delete deployment nullify-pipelineworker-old", want: []string{"lock", "change", "free"},
			cluster: []response{{match: "kubectl*get deployments*", out: `{"items":[{"metadata":{"name":"nullify-pipelineworker-old"},"spec":{"template":{"spec":{"containers":[{"name":"pipelineworker","env":[
{"name":"PIPELINEWORKER_TEMPORAL_BUILD_ID","value":"v1.2.0"},{"name":"PIPELINEWORKER_TEMPORAL_DEPLOYMENT_NAME","value":"nullify-pipelineworker"}]}]}}}}]}`}},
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
			addFakeTool(t, calls, "temporal", "#!/bin/sh\necho '{\"drainageInfo\":{\"drainageStatus\":\"drained\"}}'\n")
			lease := filepath.Join(filepath.Dir(calls), "lease.json")
			require.NoError(t, os.WriteFile(lease, []byte(tt.lease), 0o600))

			err := tt.run(t)

			require.ErrorIs(t, err, tt.wantErr)
			log := strings.Join(loggedCalls(t, calls), "\n")
			steps := map[string]string{"lock": " (create|replace) --field-manager=nullify-maintenance", "change": tt.change, "free": "delete lease nullify-maintenance"}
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
