package operator

import (
	"archive/tar"
	"bytes"
	"cmp"
	"compress/gzip"
	"context"
	"encoding/json"
	"fmt"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/spf13/cobra"
	"github.com/stretchr/testify/require"

	"github.com/nullify-platform/cli/selfhosted/release"
	"github.com/nullify-platform/cli/selfhosted/trust"
)

// fakeToolWithInput is fakeTool that keeps the stdin of each call in
// stdin.<call number>.
const fakeToolWithInput = `#!/usr/bin/env bash
call="$(basename "$0") $*"
printf '%s\n' "$call" >>"$FAKE_DIR/calls.log"
n="$(wc -l <"$FAKE_DIR/calls.log" | tr -d ' ')"
input="$(cat)"
if [[ -n "$input" ]]; then printf '%s' "$input" >"$FAKE_DIR/stdin.$n"; fi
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

// runHolder makes every run of the test use holder, and returns it.
func runHolder(t *testing.T, holder string) string {
	t.Helper()
	saved := newHolder
	newHolder = func() string { return holder }
	t.Cleanup(func() { newHolder = saved })
	return holder
}

func testKube() *kube {
	return &kube{context: "prod", namespace: "nullify", release: "nullify", stdout: new(bytes.Buffer), stderr: new(bytes.Buffer)}
}

const (
	kubectlProd  = "kubectl --context prod --namespace nullify "
	getLease     = kubectlProd + "get lease nullify-maintenance --ignore-not-found -o json"
	getJournal   = kubectlProd + "get configmap nullify-maintenance --ignore-not-found -o json"
	getToolboxes = kubectlProd + "get pods --selector app.kubernetes.io/instance=nullify,app.kubernetes.io/component=toolbox -o json"
)

func TestAcquireLease(t *testing.T) {
	holder := runHolder(t, "me@host/run-1")
	now := time.Now()
	tests := []struct {
		name      string
		responses []response
		ended     string
		wantCalls []string
		wantErr   error
	}{
		{name: "a free lock is created",
			wantCalls: []string{getLease, kubectlProd + "create " + maintenanceFieldManager + " --filename -"}},
		{name: "a lock that another operator created first is refused",
			responses: []response{{match: "kubectl*create*", exit: 1, stderr: `leases "nullify-maintenance" already exists`}},
			wantCalls: []string{getLease, kubectlProd + "create " + maintenanceFieldManager + " --filename -", getLease},
			wantErr:   ErrMaintenanceLocked},
		{name: "a valid lock of another operator is refused without a write",
			responses: []response{{match: "kubectl*get lease*", out: leaseJSON(t, "other@laptop", now.Add(-time.Minute))}},
			wantCalls: []string{getLease, getJournal},
			wantErr:   ErrMaintenanceLocked},
		{name: "an expired lock of another operator is taken over at its resourceVersion",
			responses: []response{{match: "kubectl*get lease*", out: leaseJSON(t, "other@laptop", now.Add(-3*time.Hour))}},
			wantCalls: []string{getLease, kubectlProd + "replace " + maintenanceFieldManager + " --filename -", getToolboxes}},
		{name: "the lock of this operator is renewed",
			responses: []response{{match: "kubectl*get lease*", out: leaseJSON(t, holder, now.Add(-time.Hour))}},
			wantCalls: []string{getLease, kubectlProd + "replace " + maintenanceFieldManager + " --filename -"}},
		{name: "a valid lock of a run that ended is taken over",
			responses: []response{{match: "kubectl*get lease*", out: leaseJSON(t, "other@laptop/run-0", now.Add(-time.Minute))}},
			ended:     "other@laptop/run-0",
			wantCalls: []string{getLease, kubectlProd + "replace " + maintenanceFieldManager + " --filename -", getToolboxes}},
		{name: "a valid lock of the same operator in another run is refused",
			responses: []response{{match: "kubectl*get lease*", out: leaseJSON(t, "me@host/run-0", now.Add(-time.Minute))}},
			ended:     "me@host/run-9",
			wantCalls: []string{getLease, getJournal},
			wantErr:   ErrMaintenanceLocked},
		{name: "a takeover that loses the race is refused",
			responses: []response{
				{match: "kubectl*get lease*", out: leaseJSON(t, "other@laptop", now.Add(-3*time.Hour))},
				{match: "kubectl*replace*", exit: 1, stderr: "the object has been modified"},
			},
			wantCalls: []string{getLease, kubectlProd + "replace " + maintenanceFieldManager + " --filename -", getLease},
			wantErr:   ErrMaintenanceLocked},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			calls := fakeToolsWithInput(t, tt.responses)

			_, err := acquireLease(t.Context(), testKube(), holder, operationUpgrade, now, tt.ended)

			require.ErrorIs(t, err, tt.wantErr)
			require.Equal(t, tt.wantCalls, loggedCalls(t, calls))
		})
	}
}

func TestLeaseWriteKeepsResourceVersion(t *testing.T) {
	calls := fakeToolsWithInput(t, []response{{match: "kubectl*get lease*", out: leaseJSON(t, "other@laptop", time.Now().Add(-3*time.Hour))}})

	_, err := acquireLease(t.Context(), testKube(), "me@host", operationRollback, time.Now(), "")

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
		{match: "kubectl*get pods*", out: `{"items":[]}`},
	})

	err := maintenanceOn(t.Context(), testKube(), "45m", windowOptions{})

	require.ErrorIs(t, err, ErrMaintenanceLocked)
	require.ErrorContains(t, err, "other@laptop")
	for _, call := range loggedCalls(t, calls) {
		require.NotRegexp(t, ` (patch|delete|create|apply|replace) `, call)
	}
}

func TestMaintenanceUnlock(t *testing.T) {
	c := newUpgradeCluster(t, "", "")
	calls := filepath.Join(c.dir, "calls.log")
	c.set(t, "journal", journalConfigMap(t, journal{Operation: operationUpgrade, Holder: "other@laptop", State: journalRunning}))
	c.set(t, "lease", leaseJSON(t, "other@laptop", time.Now()))
	c.set(t, "toolbox", `{"kind":"Pod","metadata":{"name":"nullify-toolbox-a1","annotations":{"`+runAnnotation+`":"other@laptop"}}}`)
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

	root.SetArgs([]string{"selfhosted", "maintenance", "unlock", "--force", "--apply", "--yes", "--confirm-release", testConfirmation, "--kube-context", "prod"})
	require.NoError(t, root.Execute())
	got := loggedCalls(t, calls)
	locked := indexOf(t, got, "replace "+maintenanceFieldManager)
	require.Greater(t, indexOf(t, got, "delete pod nullify-toolbox-a1"), locked)
	require.Greater(t, indexOf(t, got, journalWrite), locked)
	free := indexOf(t, got, "delete lease nullify-maintenance")
	require.Greater(t, free, indexOf(t, got, "delete pod nullify-toolbox-a1"), "a run that takes the free lock loses nothing")
	require.Greater(t, free, indexOf(t, got, journalWrite), "a run that takes the free lock loses nothing")
	j := c.journal(t)
	require.Equal(t, journalFailed, j.State)
	require.True(t, j.Killed)
	require.Contains(t, j.Error, "maintenance unlock --force")
}

// TestUnlockKeepsTheLockWhileAHookJobRuns unlocks a killed configuration change
// whose migration still works: helm would refuse the next change.
func TestUnlockKeepsTheLockWhileAHookJobRuns(t *testing.T) {
	testHome(t)
	t.Setenv("K8S_CONTEXT", "prod")
	c := newUpgradeCluster(t, "", "", response{match: "helm*list*", out: installed},
		response{match: "kubectl*get jobs *", out: `{"items":[{"metadata":{"name":"nullify-migrate","annotations":{"helm.sh/hook":"pre-upgrade"}},"status":{"active":1}}]}`})
	c.set(t, "lease", strings.Replace(leaseJSON(t, "other@laptop/run-1", time.Now()), `"`+operationUpgrade+`"`, `"`+operationConfig+`"`, 1))
	c.set(t, "pending", pendingUpgrade)
	c.set(t, "made", time.Now().UTC().Format(time.RFC3339))

	printed, err := runCommand(t, removeLock+" --apply --yes --confirm-release "+testConfirmation)

	require.ErrorIs(t, err, errHookJobRuns, printed)
	require.ErrorContains(t, err, "Run this command again when that Job ended")
	require.NotContains(t, c.events(t), "revision failed")
	_, locked := c.state(t)
	require.True(t, locked)
}

// TestUnlockWithoutAHelmRecord unlocks a killed configuration change whose
// revision has no record that the unlock can change.
func TestUnlockWithoutAHelmRecord(t *testing.T) {
	tests := []struct {
		name        string
		record      string
		broken      string
		wantErr     error
		wantPrinted string
		wantLocked  bool
	}{
		{name: "no record", wantPrinted: "stays pending"},
		{name: "a record of another form", record: `{"data":{"release":"bm90IGhlbG0="}}`, wantPrinted: "stays pending"},
		{name: "the server gives an error", broken: " get secret sh.helm.release", wantErr: ErrCommand, wantLocked: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			testHome(t)
			t.Setenv("K8S_CONTEXT", "prod")
			c := newUpgradeCluster(t, "", "", response{match: "helm*list*", out: installed})
			c.set(t, "record", tt.record)
			c.set(t, "broken", tt.broken)
			c.set(t, "lease", strings.Replace(leaseJSON(t, "other@laptop/run-1", time.Now()), `"`+operationUpgrade+`"`, `"`+operationConfig+`"`, 1))
			c.set(t, "pending", pendingUpgrade)
			c.set(t, "made", time.Now().UTC().Format(time.RFC3339))

			printed, err := runCommand(t, removeLock+" --apply --yes --confirm-release "+testConfirmation)

			require.ErrorIs(t, err, tt.wantErr, printed)
			require.Contains(t, printed, tt.wantPrinted)
			_, locked := c.state(t)
			require.Equal(t, tt.wantLocked, locked)
		})
	}
}

// TestUnlockNamesTheNextCommand ends the lock of a run that has no journal of its
// own, and of one that finished. The first unlock cannot delete the Lease, so the
// second one ends what the first one left.
func TestUnlockNamesTheNextCommand(t *testing.T) {
	const killed, earlier = "other@laptop/run-1", "other@laptop/run-0"
	const configAgain = "next: check the release with nullify selfhosted health, then run the same command again: it applies the values that the release does not have yet. " +
		"When that command was an upgrade or a rollback, run nullify selfhosted license install --pending --apply instead: only the licence settings were left. " +
		"If that run changed Secret keys, make the application read them with kubectl --context prod --namespace nullify rollout restart deployment --selector app.kubernetes.io/instance=nullify\n"
	const uninstallAgain = "next: run the same nullify selfhosted uninstall command again. Or, to keep the release, start its workloads with nullify selfhosted maintenance off --apply\n"
	tests := []struct {
		name      string
		operation string
		journal   string
		// state is the state of the journal, done when it is empty.
		state     string
		releases  string
		pending   string
		madeAfter time.Duration
		// broken is the write that fails in the first unlock.
		broken    string
		want      string
		wantFreed int
	}{
		{name: "uninstall", operation: operationUninstall, journal: earlier, releases: installed, want: uninstallAgain},
		{name: "uninstall that replaced an unfinished journal", operation: operationUninstall, journal: killed, releases: installed, want: uninstallAgain},
		{name: "uninstall that did not remove a release with a failed upgrade", operation: operationUninstall, journal: earlier, state: journalFailed, releases: installed,
			want: "next: run the same nullify selfhosted uninstall command again. Or, to keep the release, end the open upgrade: continue it with nullify selfhosted upgrade --resume --apply" + resumeAsks + ", or end it with " + startAndUnlock + "\n"},
		{name: "uninstall that removed the release", operation: operationUninstall, journal: earlier, releases: "[]",
			want: "next: the release is not installed any more. If the uninstall was with --purge, run the same command again to delete what is left\n"},
		{name: "migrate", operation: operationMigrate, journal: earlier, releases: installed, want: "next: run nullify selfhosted migrate up --apply again with the same options\n"},
		{name: "a configuration change", operation: operationConfig, journal: earlier, releases: installed, want: configAgain},
		{name: "a configuration change in helm upgrade", operation: operationConfig, journal: earlier, releases: installed, pending: pendingUpgrade, want: configAgain, wantFreed: 1},
		{name: "a configuration change, and a later helm upgrade by hand", operation: operationConfig, journal: earlier, releases: installed, pending: pendingUpgrade, madeAfter: 10 * time.Minute, want: configAgain},
		{name: "a configuration change whose revision the first unlock could not mark", operation: operationConfig, journal: earlier, releases: installed, pending: pendingUpgrade, broken: " replace -f -", want: configAgain, wantFreed: 1},
		{name: "a configuration change of a release that is gone", operation: operationConfig, journal: earlier, releases: "[]", pending: pendingUpgrade, want: configAgain},
		{name: "secrets rotate", operation: operationRotate, journal: earlier, releases: installed, want: "next: run the same nullify selfhosted secrets rotate command again: until then, the workloads can have different values\n"},
		{name: "a command that writes no journal", operation: operationSecretsInit, journal: earlier, releases: installed, want: "next: run the same nullify selfhosted secrets init command again: it completes what that run did not\n"},
		{name: "restore before its journal", operation: operationRestore, journal: earlier, releases: installed, want: "next: the restore stopped before its first change: run it again\n"},
		{name: "restore that finished", operation: operationRestore, journal: killed, releases: installed},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			testHome(t)
			t.Setenv("K8S_CONTEXT", "prod")
			c := newUpgradeCluster(t, "", "", response{match: "helm*list*", out: tt.releases})
			c.set(t, "journal", journalConfigMap(t, journal{Operation: operationUpgrade, Holder: tt.journal, State: cmp.Or(tt.state, journalDone)}))
			c.set(t, "lease", strings.Replace(leaseJSON(t, killed, time.Now()), `"`+operationUpgrade+`"`, `"`+tt.operation+`"`, 1))
			c.set(t, "pending", tt.pending)
			c.set(t, "made", time.Now().Add(tt.madeAfter).UTC().Format(time.RFC3339))
			unlock := removeLock + " --apply --yes --confirm-release " + testConfirmation

			c.set(t, "broken", cmp.Or(tt.broken, "delete lease"))
			_, err := runCommand(t, unlock)
			require.ErrorContains(t, err, "run the same nullify selfhosted maintenance unlock command again")

			c.set(t, "broken", "")
			printed, err := runCommand(t, unlock)
			require.NoError(t, err, printed)
			require.Contains(t, printed, "maintenance status shows the journal)\n"+tt.want+"nullify selfhosted: context prod")
			freed := slices.DeleteFunc(c.events(t), func(event string) bool { return event != "revision failed" })
			require.Len(t, freed, tt.wantFreed)
			_, locked := c.state(t)
			require.False(t, locked)
		})
	}
}

// fakeSource is a releaseSource of fixed, already verified releases.
type fakeSource struct {
	index     *release.Index
	manifests map[string]*release.Manifest
	chart     string
}

func (f *fakeSource) Index(context.Context) (*release.Index, error) { return f.index, nil }

func (f *fakeSource) Origin() string { return originDistribution }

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
		FactsSchema:   3,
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
	return `{"metadata":{"name":"nullify-operator"},"data":{"facts.json":"{\"version\":\"` + version + `\",\"factsSchema\":3,\"migrationKey\":\"0123456789abcdef\"}"}}`
}

func TestResolveTargetSkew(t *testing.T) {
	entries := []release.IndexEntry{
		{Version: "1.1.0"},
		{Version: "1.2.0", RollbackSafeTo: "1.2.0"},
		{Version: "1.3.0", MinUpgradeFrom: "1.1.0"},
		{Version: "1.5.0", MinUpgradeFrom: "1.3.0"},
	}
	tests := []struct {
		name      string
		to        string
		cli       string
		mutate    func(*release.Manifest)
		wantErr   error
		wantText  string
		wantCalls []string
	}{
		{name: "a CLI older than cli.minVersion is refused", to: "1.3.0", cli: "0.40.0", wantErr: release.ErrCLITooOld, wantText: "needs CLI"},
		{name: "an unknown facts schema is refused", to: "1.3.0", cli: "0.44.0", mutate: func(m *release.Manifest) { m.FactsSchema = 4 },
			wantErr: release.ErrUnsupportedSchema, wantText: "facts schema 4"},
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

	actions := printReleaseNotes(t.Context(), &out, src, src.index, "1.2.0", src.manifests["1.3.0"])

	require.Equal(t, "== release 1.2.1\nsecurity fix release\nnotes of 1.2.1\n== release 1.3.0\nnotes of 1.3.0\n"+
		"Required actions before the upgrade:\n  - 1.2.1: rotate the webhook secret\n  - 1.3.0: set ai.providers\n", out.String())
	require.Equal(t, []RequiredAction{{"1.2.1", "rotate the webhook secret"}, {"1.3.0", "set ai.providers"}}, actions)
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
		{name: "an index read with the old signature", first: trust.ErrBadSignature, wantCalls: 2},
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

// helmDeployed is the helm status of a release that no helm command changes.
const helmDeployed = `{"version":3,"info":{"status":"deployed","last_deployed":"2026-12-02T00:00:00Z"}}`

// upgradeResponses are the answers of an installed release 1.2.0 with no
// workloads, for an upgrade to 1.3.0.
func upgradeResponses(t *testing.T, holder string, extra ...response) []response {
	t.Helper()
	planned := strings.Replace(plannedExternal, `"chart":{`, `"chart":{"metadata":{"version":"1.3.0"},`, 1)
	return append(extra,
		response{match: "helm*status nullify*", out: helmDeployed},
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

// chartArchive writes a chart archive nullify-1.3.0.tgz with the scripts of
// the chart and returns its path.
func chartArchive(t *testing.T, scripts map[string]string) string {
	t.Helper()
	archive := filepath.Join(t.TempDir(), "nullify-1.3.0.tgz")
	f, err := os.Create(archive)
	require.NoError(t, err)
	compressed := gzip.NewWriter(f)
	w := tar.NewWriter(compressed)
	for _, script := range slices.Sorted(maps.Keys(scripts)) {
		require.NoError(t, w.WriteHeader(&tar.Header{Name: "nullify/scripts/" + script, Mode: 0o700, Size: int64(len(scripts[script]))}))
		_, err := w.Write([]byte(scripts[script]))
		require.NoError(t, err)
	}
	require.NoError(t, w.Close())
	require.NoError(t, compressed.Close())
	require.NoError(t, f.Close())
	return archive
}

// helmUpgradeCall returns the helm upgrade call of got, which reads a private
// copy of the chart archive, and the path of that copy.
func helmUpgradeCall(t *testing.T, got []string) (int, string) {
	t.Helper()
	const suffix = " --reset-then-reuse-values --timeout 45m"
	i := indexOf(t, got, suffix)
	_, rest, ok := strings.Cut(got[i], " upgrade nullify ")
	require.True(t, ok, got[i])
	return i, strings.TrimSuffix(rest, suffix)
}

func TestUpgradeBacksUpBeforeSecretsInit(t *testing.T) {
	holder := runHolder(t, "me@host/run-1")
	calls := fakeToolsWithInput(t, upgradeResponses(t, holder))
	chart := chartArchive(t, map[string]string{"export-secrets.sh": exportScript})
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
	secrets := backedUp + indexOf(t, got[backedUp:], "get secret nullify-generated")
	upgraded, private := helmUpgradeCall(t, got)
	require.NotEqual(t, chart, private, "helm reads a private copy of the verified chart")
	require.Equal(t, "nullify-1.3.0.tgz", filepath.Base(private))
	require.NoFileExists(t, private, "the private copy is removed after the upgrade")
	require.Less(t, quiesced, backedUp)
	require.Less(t, secrets, upgraded)
	require.Equal(t, kubectlProd+"delete lease nullify-maintenance --ignore-not-found", got[len(got)-1])

	j, _ := lastJournal(t, calls)
	require.Equal(t, journalDone, j.State)
	require.Equal(t, "1.2.0", j.From)
	require.Equal(t, "1.3.0", j.To)
	require.True(t, j.ChartVerified)
	require.Equal(t, holder, j.Holder)
	require.True(t, j.SkipDatabases, "a resumed backup step keeps --backup-skip-databases")
	require.Equal(t, filepath.Join(fixture, "cert.pem"), j.Recipient)
	require.Equal(t, []string{"preflight=skipped", "quiesce=done", "backup=done", "secrets=done", "upgrade=done", "check=skipped", "resume=done"}, stepStates(j))
	require.NoError(t, verifyChecksums(output))
}

// stoppedAutoscaledAPI is an autoscaled api Deployment that the maintenance
// stop left at zero replicas. helm upgrade does not start it: the chart sets
// no replicas for it.
const stoppedAutoscaledAPI = `{"items":[{"metadata":{"name":"nullify-api","annotations":{"nullify.io/replicas-before-restore":"3"}},` +
	`"spec":{"replicas":0,"template":{"metadata":{"labels":{"nullify.io/workload":"true"}},"spec":{}}}}]}`

func TestUpgradeStartsTheDeploymentsBeforeItChecksTheRelease(t *testing.T) {
	holder := runHolder(t, "me@host/run-1")
	calls := fakeToolsWithInput(t, upgradeResponses(t, holder, response{match: "kubectl*get deployments*", out: stoppedAutoscaledAPI}))
	src := testSource(chartArchive(t, nil), release.IndexEntry{Version: "1.2.0"}, release.IndexEntry{Version: "1.3.0"})
	o := upgradeOptions{release: releaseOptions{timeout: "45m", skipPreflight: true}, to: "1.3.0", apply: true, yes: true, noBackup: true,
		skipVerify: true, confirmRelease: testConfirmation, cliVersion: "0.44.0"}
	k := testKube()

	err := runUpgrade(t.Context(), k, strings.NewReader(""), o, src)

	require.NoError(t, err, "%s", k.stderr.(*bytes.Buffer).String())
	got := loggedCalls(t, calls)
	upgraded, _ := helmUpgradeCall(t, got)
	afterUpgrade := got[upgraded+1:]
	started := indexOf(t, afterUpgrade, `patch deployment/nullify-api --type=merge --patch {"metadata":{"annotations":{"nullify.io/replicas-before-restore":null}},"spec":{"replicas":3}}`)
	statusRead := indexOf(t, afterUpgrade, "get metadata")
	require.Less(t, started, statusRead, "the upgrade step starts the autoscaled api before the release status and the checks")
}

func TestUpgradeFailureBeforeHelmUpgradeResumesTheWorkloads(t *testing.T) {
	holder := runHolder(t, "me@host/run-1")
	calls := fakeToolsWithInput(t, upgradeResponses(t, holder,
		response{match: "kubectl*get secret nullify-generated*", out: generatedSecret(t, nil)},
		response{match: "kubectl*patch secret nullify-generated*", exit: 1, stderr: "forbidden"}))
	src := testSource(chartArchive(t, nil), release.IndexEntry{Version: "1.2.0"}, release.IndexEntry{Version: "1.3.0"})
	o := upgradeOptions{release: releaseOptions{timeout: "45m", skipPreflight: true}, to: "1.3.0", apply: true, yes: true, noBackup: true, confirmRelease: testConfirmation, cliVersion: "0.44.0"}

	err := runUpgrade(t.Context(), testKube(), strings.NewReader(""), o, src)

	require.ErrorIs(t, err, ErrCommand)
	require.ErrorContains(t, err, "was not upgraded and runs as before (its workloads started again)")
	got := loggedCalls(t, calls)
	require.NotContains(t, strings.Join(got, "\n"), " --timeout 45m")
	require.Greater(t, indexOf(t, got[indexOf(t, got, "patch secret nullify-generated"):], "get cronjobs"), 0)
	require.Equal(t, kubectlProd+"delete lease nullify-maintenance --ignore-not-found", got[len(got)-1])
	afterFailure := got[indexOf(t, got, "patch secret nullify-generated"):]
	require.Less(t, indexOf(t, afterFailure, "get deployment nullify-api"), indexOf(t, afterFailure, "get cronjobs"), "the failed step is reported before the workloads start again")
	j, abortedJournal := lastJournal(t, calls)
	require.Equal(t, journalAborted, j.State)
	require.Equal(t, stepSecrets, j.failedStep())

	// The workloads run again, so the journal cannot resume: a resume would
	// skip the stop and the backup.
	calls = fakeToolsWithInput(t, []response{
		{match: "helm*list*", out: installed},
		{match: "kubectl*get configmap nullify-maintenance*", out: abortedJournal},
	})
	o.resume, o.to = true, ""
	err = runUpgrade(t.Context(), testKube(), strings.NewReader(""), o, src)
	require.ErrorIs(t, err, ErrNoJournal)
	require.ErrorContains(t, err, "nullify selfhosted maintenance off --apply, which starts them, then run the upgrade again without --resume")
	require.Len(t, loggedCalls(t, calls), 4)
}

// migrationManifest is a rendered migration hook Job of chart 1.3.0.
const migrationManifest = `{"manifest":"kind: Job\napiVersion: batch/v1\nmetadata:\n  name: nullify-migrate\n  labels: {app.kubernetes.io/component: migrate, nullify.io/migration-key: abc123}\n` +
	`  annotations: {helm.sh/hook: pre-upgrade}\nspec:\n  template:\n    spec:\n      initContainers:\n      - {name: provision, image: schema-runner}\n` +
	`      - {name: tenant, image: schema-runner, args: [--set, tenant, COMMAND]}\n      containers:\n      - {name: record, image: schema-runner}\n",` +
	`"chart":{"metadata":{"version":"1.3.0"},"values":{}}}`

func TestUpgradeResumesAfterAnInterruptedMigration(t *testing.T) {
	chart := chartArchive(t, nil)
	upgradeCall := "*nullify-1.3.0.tgz --reset-then-reuse-values --timeout 45m"

	// The migration hook fails: the release stays in maintenance mode.
	first := runHolder(t, "me@host/run-1")
	calls := fakeToolsWithInput(t, upgradeResponses(t, first,
		response{match: "helm*status nullify*", out: helmDeployed, next: `{"version":4,"info":{"status":"failed","last_deployed":"2026-12-03T00:00:00Z"}}`},
		response{match: "helm*upgrade nullify " + upgradeCall, exit: 1, stderr: "pre-upgrade hooks failed"}))
	o := upgradeOptions{release: releaseOptions{chart: chartSource{ref: chart}, timeout: "45m", skipPreflight: true}, apply: true, yes: true, noBackup: true, confirmRelease: testConfirmation, skipVerify: true, cliVersion: "0.44.0"}
	err := runUpgrade(t.Context(), testKube(), strings.NewReader(""), o, nil)
	require.ErrorIs(t, err, ErrCommand)
	require.ErrorIs(t, err, ErrMaintenanceKept)
	require.ErrorContains(t, err, "migrate up --resume --apply")
	got := loggedCalls(t, calls)
	require.NotContains(t, strings.Join(got, "\n"), "delete lease")
	require.Contains(t, got, kubectlProd+"logs --selector app.kubernetes.io/instance=nullify,app.kubernetes.io/component=migrate --all-containers --prefix --tail=50 --ignore-errors")
	j, failedJournal := lastJournal(t, calls)
	require.Equal(t, journalFailed, j.State)
	require.Equal(t, first, j.Holder)
	require.False(t, j.ChartVerified)
	require.Equal(t, sha256Hex(mustRead(t, chart)), j.ChartSHA256)
	require.Equal(t, []string{"preflight=skipped", "quiesce=done", "backup=skipped", "secrets=done", "upgrade=failed"}, stepStates(j))

	// migrate up --resume needs the unverified chart again, then runs the
	// migration Job of that chart under the Lease of the ended run.
	second := runHolder(t, "me@host/run-2")
	killedJournal := strings.Replace(failedJournal, `\"state\":\"failed\",\"error\"`, `\"state\":\"failed\",\"killed\":true,\"error\"`, 1)
	migrateResponses := []response{
		{match: "kubectl*get configmap nullify-maintenance*", out: killedJournal},
		{match: "kubectl*get lease*", out: leaseJSON(t, first, time.Now()), next: leaseJSON(t, second, time.Now())},
		{match: "helm*--set advanced.migrations.command=up --dry-run=client*", out: strings.Replace(migrationManifest, "COMMAND", "up", 1)},
		{match: "kubectl*get job nullify-migrate -o json", out: `{"status":{"conditions":[{"type":"Complete","status":"True"}]}}`},
		{match: "kubectl*get jobs*", out: `{"items":[]}`},
		{match: "helm*get values*", out: "{}"},
	}
	calls = fakeToolsWithInput(t, migrateResponses)
	var out bytes.Buffer
	root := &cobra.Command{Use: "nullify", SilenceUsage: true, SilenceErrors: true}
	root.AddCommand(New(Options{}))
	root.SetOut(&out)
	root.SetErr(new(bytes.Buffer))
	root.SetArgs([]string{"selfhosted", "migrate", "up", "--resume", "--apply", "--kube-context", "prod"})
	require.ErrorIs(t, root.Execute(), ErrUnverifiedChart)
	require.Len(t, loggedCalls(t, calls), 2)

	calls = fakeToolsWithInput(t, migrateResponses)
	root.SetArgs([]string{"selfhosted", "migrate", "up", "--resume", "--apply", "--kube-context", "prod", "--chart", chart})
	require.NoError(t, root.Execute())
	got = loggedCalls(t, calls)
	rendered := indexOf(t, got, "--set advanced.migrations.command=up --dry-run=client --output json")
	require.Contains(t, got[rendered], "nullify-1.3.0.tgz")
	require.NotContains(t, got[rendered], chart, "helm renders a private copy of the chart")
	created := indexOf(t, got, "create -f -")
	require.Greater(t, created, indexOf(t, got, "delete job nullify-migrate"))
	opened := indexOf(t, got, journalWrite)
	require.Less(t, opened, created)
	require.Contains(t, string(callInput(t, calls, opened+1)), `{\"name\":\"migrate\",\"state\":\"started\"`, "a run that is killed during the Job leaves its record")
	var job map[string]any
	require.NoError(t, json.Unmarshal(callInput(t, calls, created+1), &job))
	metadata := job["metadata"].(map[string]any)
	require.Equal(t, "nullify-migrate", metadata["name"])
	require.Nil(t, metadata["annotations"])
	require.Equal(t, "abc123", metadata["labels"].(map[string]any)[migrationKeyLabel])
	require.Contains(t, out.String(), "continue the upgrade with nullify selfhosted --kube-context prod upgrade --resume --apply")
	j, migratedJournal := lastJournal(t, calls)
	require.Equal(t, "migrate=done", stepStates(j)[len(j.Steps)-1])
	require.Equal(t, second, j.Holder)
	require.Equal(t, journalFailed, j.State)
	require.True(t, j.Killed, "the migration does not tell what the killed helm upgrade changed")

	// upgrade --resume --chart repeats helm upgrade and the steps after it
	// only. The CLI has no release signing key: the unverified chart of the
	// journal needs none.
	third := runHolder(t, "me@host/run-3")
	calls = fakeToolsWithInput(t, upgradeResponses(t, third,
		response{match: "kubectl*get configmap nullify-maintenance*", out: migratedJournal},
		response{match: "kubectl*get lease*", out: leaseJSON(t, second, time.Now()), next: leaseJSON(t, third, time.Now())},
		response{match: "helm*get values*", out: "{}"},
	))
	root.SetArgs([]string{"selfhosted", "upgrade", "--resume", "--apply", "--yes", "--timeout", "45m", "--kube-context", "prod", "--chart", chart})
	require.NoError(t, root.Execute())
	got = loggedCalls(t, calls)
	require.NotContains(t, strings.Join(got[indexOf(t, got, "get lease nullify-maintenance"):], "\n"), "get secret nullify-generated", "the secrets step does not run again")
	upgraded, _ := helmUpgradeCall(t, got)
	require.Less(t, indexOf(t, got, "status nullify --output json"), upgraded, "helm status is checked for a pending release first")
	require.Greater(t, indexOf(t, got, "get cronjobs"), upgraded)
	require.Greater(t, indexOf(t, got, "delete lease nullify-maintenance --ignore-not-found"), indexOf(t, got, "get cronjobs"))
	j, _ = lastJournal(t, calls)
	require.Equal(t, journalDone, j.State)
	require.Equal(t, []string{"preflight=skipped", "quiesce=done", "backup=skipped", "secrets=done", "migrate=done", "upgrade=done", "check=skipped", "resume=done"}, stepStates(j))
}

func mustRead(t *testing.T, path string) []byte {
	t.Helper()
	data, err := os.ReadFile(path)
	require.NoError(t, err)
	return data
}

// journalConfigMap returns the ConfigMap of a journal, as kubectl get prints
// it.
func journalConfigMap(t *testing.T, j journal) string {
	t.Helper()
	journalJSON, err := json.Marshal(j)
	require.NoError(t, err)
	configMap, err := json.Marshal(map[string]any{"data": map[string]string{journalKey: string(journalJSON)}})
	require.NoError(t, err)
	return string(configMap)
}

func TestUpgradeResumeRefusesAChartItCannotVerify(t *testing.T) {
	chart := chartArchive(t, nil)
	verified := sha256Hex(mustRead(t, chart))
	other := filepath.Join(t.TempDir(), "nullify-1.3.0.tgz")
	require.NoError(t, os.WriteFile(other, []byte("changed"), 0o600))
	src := testSource(chart, release.IndexEntry{Version: "1.2.0"}, release.IndexEntry{Version: "1.3.0"})
	changedSrc := testSource(other, release.IndexEntry{Version: "1.2.0"}, release.IndexEntry{Version: "1.3.0"})
	changedSrc.manifests["1.3.0"].Chart.ArchiveSHA256 = verified
	tests := []struct {
		name    string
		journal journal
		chart   string
		src     releaseSource
		wantErr error
		want    string
	}{
		{name: "a verified journal whose chart and sha256 someone blanked",
			journal: journal{To: "1.3.0", Chart: "oci://registry.example.com/other", ChartVerified: true},
			src:     src, wantErr: ErrUnverifiedChart},
		{name: "a verified release whose cached archive changed",
			journal: journal{To: "1.3.0", Chart: other, ChartSHA256: verified, ChartVerified: true},
			src:     changedSrc, wantErr: release.ErrDigestMismatch},
		{name: "a verified release that the source now pins with another sha256",
			journal: journal{To: "1.3.0", Chart: chart, ChartSHA256: sha256Hex([]byte("verified before")), ChartVerified: true},
			src:     src, wantErr: release.ErrDigestMismatch, want: "do not continue it: end it with " + startAndUnlock},
		{name: "a verified release that the source does not have any more",
			journal: journal{To: "1.9.0", Chart: chart, ChartSHA256: verified, ChartVerified: true},
			src:     src, wantErr: release.ErrNotEntitled, want: "do not continue the upgrade: end it with " + startAndUnlock},
		{name: "an unverified chart that the operator does not give again",
			journal: journal{Chart: "oci://registry.example.com/other"}, wantErr: ErrUnverifiedChart},
		{name: "an unverified chart that is not the chart the operator gives",
			journal: journal{Chart: "oci://registry.example.com/other"}, chart: chart, wantErr: ErrUnverifiedChart},
		{name: "an unverified archive that changed",
			journal: journal{Chart: other, ChartSHA256: verified}, chart: other, wantErr: release.ErrDigestMismatch},
		{name: "an unverified archive without its sha256",
			journal: journal{Chart: chart}, chart: chart, wantErr: ErrUnverifiedChart},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			tt.journal.Operation, tt.journal.State, tt.journal.Holder = operationUpgrade, journalFailed, "me@host/run-1"
			calls := fakeToolsWithInput(t, []response{
				{match: "helm*list*", out: installed},
				{match: "kubectl*get configmap nullify-maintenance*", out: journalConfigMap(t, tt.journal)},
				{match: "kubectl*get configmap nullify-operator*", out: factsVersion("1.2.0")},
			})
			o := upgradeOptions{release: releaseOptions{chart: chartSource{ref: tt.chart}, timeout: "45m"}, apply: true, resume: true, yes: true, cliVersion: "0.44.0"}

			err := runUpgrade(t.Context(), testKube(), strings.NewReader(""), o, tt.src)

			require.ErrorIs(t, err, tt.wantErr)
			require.ErrorContains(t, err, tt.want)
			for _, call := range loggedCalls(t, calls) {
				require.NotRegexp(t, ` (patch|delete|create|apply|replace|upgrade) `, call)
			}
		})
	}
}

func TestUpgradeResumeVerifiesTheReleaseAgain(t *testing.T) {
	chart := chartArchive(t, nil)
	src := testSource(chart, release.IndexEntry{Version: "1.2.0"}, release.IndexEntry{Version: "1.3.0", MinUpgradeFrom: "1.2.0"})
	j := journal{Operation: operationUpgrade, State: journalInterrupted, Holder: "me@host/run-1", To: "1.3.0", Chart: "/elsewhere/nullify-1.3.0.tgz",
		ChartSHA256: sha256Hex(mustRead(t, chart)), ChartVerified: true}
	fakeToolsWithInput(t, []response{{match: "kubectl*get configmap nullify-operator*", out: factsVersion("1.2.0")}})

	resumed, err := resumeChart(t.Context(), testKube(), &j, src, "0.44.0", "", false)

	require.NoError(t, err)
	defer resumed.remove()
	require.NotEqual(t, chart, resumed.ref)
	require.NotEqual(t, j.Chart, resumed.ref, "the resume never uses the chart path of the journal")
	require.Equal(t, mustRead(t, chart), mustRead(t, resumed.ref))
	require.False(t, resumed.downgrade)

	// A downgrade on resume follows the upgrade rules of the release index.
	fakeToolsWithInput(t, []response{{match: "kubectl*get configmap nullify-operator*", out: factsVersion("1.4.0")}})
	src = testSource(chart, release.IndexEntry{Version: "1.3.0"}, release.IndexEntry{Version: "1.4.0", RollbackSafeTo: "1.4.0"})
	_, err = resumeChart(t.Context(), testKube(), &j, src, "0.44.0", "", false)
	require.ErrorIs(t, err, release.ErrUpgradePath)
}

func TestUpgradeResumeNeedsAnUnfinishedJournal(t *testing.T) {
	calls := fakeToolsWithInput(t, []response{
		{match: "helm*list*", out: installed},
		{match: "kubectl*get configmap nullify-maintenance*", out: `{"data":{"journal.json":"{\"operation\":\"upgrade\",\"state\":\"done\"}"}}`},
	})
	o := upgradeOptions{release: releaseOptions{timeout: "45m"}, apply: true, resume: true, yes: true}

	err := runUpgrade(t.Context(), testKube(), strings.NewReader(""), o, nil)

	require.ErrorIs(t, err, ErrNoJournal)
	require.Len(t, loggedCalls(t, calls), 4)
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

func TestRollbackPlanNamesTheJobsThatItStops(t *testing.T) {
	const labels = `"labels":{"app.kubernetes.io/instance":"nullify","app.kubernetes.io/name":"nullify"}`
	const note = "note: these Jobs of the release did not finish, and the rollback stops and deletes them first: "
	const refused = `Error from server (Forbidden): jobs.batch is forbidden: User "viewer" cannot list resource "jobs"`
	tests := []struct {
		name      string
		jobs      string
		exit      int
		scanExit  int
		stderr    string
		wantNotes int
		want      string
	}{
		{name: "a migration that runs", jobs: `{"metadata":{"name":"nullify-migrate",` + labels + `},"status":{"active":1}}`, wantNotes: 1, want: note + "nullify-migrate\n"},
		{name: "a run of a CronJob of the release", jobs: `{"metadata":{"name":"nullify-import-1","ownerReferences":[{"kind":"CronJob","name":"nullify-import"}]},"status":{"active":1}}`, wantNotes: 1, want: note + "nullify-import-1\n"},
		{name: "a run of the CronJob that the rollback leaves", jobs: `{"metadata":{"name":"nullify-pull-1","ownerReferences":[{"kind":"CronJob","name":"nullify-pull"}]},"status":{"active":1}}`, want: "dry run: nothing changed"},
		{name: "the Jobs of scans", jobs: `{"metadata":{"name":"scan-1","labels":{"nullify.io/job-owner":"nullify"}},"status":{"active":1}},{"metadata":{"name":"scan-2","labels":{"nullify.io/job-owner":"nullify"}},"status":{}}`, wantNotes: 1, want: note + "2 of scans and tasks in namespace "},
		{name: "an account that cannot list Jobs", exit: 1, stderr: refused, want: "note: this account cannot list all Jobs"},
		{name: "an account that cannot list the Jobs of scans", jobs: `{"metadata":{"name":"nullify-migrate",` + labels + `},"status":{"active":1}}`, scanExit: 1, stderr: refused, wantNotes: 1, want: note + "nullify-migrate\nnote: this account cannot list all Jobs"},
		{name: "a migration that ended", jobs: `{"metadata":{"name":"nullify-migrate",` + labels + `},"status":{"succeeded":1,"conditions":[{"type":"Complete","status":"True"}]}}`, want: "dry run: nothing changed"},
		{name: "a Job of another release", jobs: `{"metadata":{"name":"other-migrate","labels":{"app.kubernetes.io/instance":"other","app.kubernetes.io/name":"nullify"}},"status":{"active":1}}`, want: "dry run: nothing changed"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			dir := rollbackBackup(t)
			calls := fakeToolsWithInput(t, []response{
				{match: "helm*list*", out: installed},
				{match: "helm*status nullify*", out: helmDeployed},
				{match: "helm*history*", out: `[{"revision":3,"status":"superseded","chart":"nullify-1.2.0"},{"revision":4,"status":"deployed","chart":"nullify-1.3.0"}]`},
				{match: "helm*get values*", out: `{"postgresql":{"mode":"external"}}`},
				{match: "kubectl*get configmap nullify-operator*", out: `{"data":{"facts.json":"{\"version\":\"1.3.0\",\"databases\":[\"nullify\"]}"}}`},
				{match: "kubectl*get cronjobs*", out: `{"items":[{"metadata":{"name":"nullify-import"}},{"metadata":{"name":"nullify-pull","labels":{"app.kubernetes.io/component":"pull-credentials"}}}]}`},
				{match: "kubectl*--namespace nullify-jobs get jobs*", exit: max(tt.exit, tt.scanExit), stderr: tt.stderr, out: `{"items":[` + tt.jobs + `]}`},
				{match: "kubectl*get jobs*", exit: tt.exit, stderr: tt.stderr, out: `{"items":[` + tt.jobs + `]}`},
			})

			out, _, err := runSelfhosted(t, Options{}, "rollback", "--backup", dir, "--kube-context", "prod")

			require.NoError(t, err)
			require.Contains(t, out, tt.want)
			require.Contains(t, out, "--confirm-release nullify/nullify@3f2a9c1b --apply")
			require.Equal(t, tt.wantNotes, strings.Count(out, note))
			require.Empty(t, callsWith(t, calls, "delete"))
		})
	}
}

func TestRollback(t *testing.T) {
	holder := runHolder(t, "me@host/run-1")
	const apiTemplate = `{"spec":{"template":{"spec":{"initContainers":[{"name":"wait-for-schema","image":"schema-runner"}]}}}}`
	tests := []struct {
		name    string
		history string
		// prior is the journal before the rollback, and facts the version that
		// the ConfigMap of the release names.
		prior    journal
		facts    string
		wantFrom string
		// wantTimeout is the helm timeout when it is not that of --timeout.
		wantTimeout string
		timeout     string
		wantErr     error
	}{
		{name: "waits a short time for a revision that helm recorded as failed",
			history: `[{"revision":3,"status":"failed","chart":"nullify-1.2.0"},{"revision":4,"status":"deployed","chart":"nullify-1.3.0"}]`, facts: "1.3.0", wantFrom: "1.3.0", wantTimeout: "10m0s"},
		{name: "keeps the timeout that the operator gives for such a revision", timeout: "45m",
			history: `[{"revision":3,"status":"failed","chart":"nullify-1.2.0"},{"revision":4,"status":"deployed","chart":"nullify-1.3.0"}]`, facts: "1.3.0", wantFrom: "1.3.0"},
		{name: "restores the databases, then rolls helm back to the revision of the backup",
			history: `[{"revision":3,"status":"superseded","chart":"nullify-1.2.0"},{"revision":4,"status":"deployed","chart":"nullify-1.3.0"}]`, facts: "1.3.0", wantFrom: "1.3.0"},
		{name: "names the target of an upgrade that stopped before the cluster had the facts of that release",
			history: `[{"revision":3,"status":"superseded","chart":"nullify-1.2.0"},{"revision":4,"status":"failed","chart":"nullify-1.3.0"}]`, facts: "1.2.0", wantFrom: "1.3.0",
			prior: journal{Operation: operationUpgrade, State: journalFailed, From: "1.2.0", To: "1.3.0", Steps: []journalStep{{Name: stepUpgrade, State: stepFailed}}}},
		{name: "keeps the version of an earlier run of the rollback",
			history: `[{"revision":3,"status":"superseded","chart":"nullify-1.2.0"},{"revision":4,"status":"failed","chart":"nullify-1.3.0"}]`, facts: "1.2.0", wantFrom: "1.3.0",
			prior: journal{Operation: operationRollback, State: journalFailed, From: "1.3.0", To: "1.2.0", TargetRevision: 3, Steps: []journalStep{{Name: stepQuiesce, State: stepFailed}}}},
		{name: "refuses a revision that runs another chart than the backup before it changes anything",
			history: `[{"revision":3,"status":"superseded","chart":"nullify-1.1.0"},{"revision":4,"status":"deployed","chart":"nullify-1.3.0"}]`,
			wantErr: ErrInvalidBackup},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			dir := rollbackBackup(t)
			calls := fakeToolsWithInput(t, []response{
				{match: "helm*list*", out: installed},
				{match: "helm*status nullify*", out: helmDeployed},
				{match: "helm*history*", out: tt.history},
				{match: "helm*get values*", out: `{"postgresql":{"mode":"external"}}`},
				{match: "kubectl*get configmap nullify-operator*", out: `{"data":{"facts.json":"{\"version\":\"` + tt.facts + `\",\"databases\":[\"nullify\"]}"}}`},
				{match: "kubectl*get configmap nullify-maintenance*", out: journalConfigMap(t, tt.prior)},
				{match: "kubectl*get lease*", out: "", next: leaseJSON(t, holder, time.Now())},
				{match: "kubectl*get deployment nullify-api*", out: apiTemplate},
				{match: "kubectl*get cronjobs*", out: `{"items":[]}`},
				{match: "kubectl*get deployments*", out: `{"items":[]}`},
				{match: "kubectl*get pods*", out: `{"items":[]}`},
				{match: "kubectl*pg_restore --list*", out: tocAnswer("", 0)},
				{match: "kubectl*get jobs*", out: `{"items":[]}`},
			})
			t.Setenv("K8S_TIMEOUT", tt.timeout)
			root := &cobra.Command{Use: "nullify", SilenceUsage: true, SilenceErrors: true}
			root.AddCommand(New(Options{}))
			root.SetOut(new(bytes.Buffer))
			root.SetErr(new(bytes.Buffer))
			root.SetArgs([]string{"selfhosted", "rollback", "--backup", dir, "--apply", "--yes", "--confirm-release", testConfirmation, "--kube-context", "prod"})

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
			restored := indexOf(t, got, "-c toolbox -- sh -c "+restoreScript+" sh nullify ")
			rolledBack := indexOf(t, got, "helm --kube-context prod --namespace nullify rollback nullify 3 --timeout "+cmp.Or(tt.wantTimeout, "45m"))
			require.Less(t, indexOf(t, got, "get cronjobs"), restored)
			require.Less(t, restored, rolledBack)
			require.Less(t, rolledBack, indexOf(t, got, kubectlProd+"delete lease nullify-maintenance --ignore-not-found"))
			j, _ := lastJournal(t, calls)
			require.Equal(t, journalDone, j.State)
			require.Equal(t, tt.wantFrom, j.From)
			require.Equal(t, "1.2.0", j.To)
			require.Equal(t, []string{"quiesce=done", "restore=done", "rollback=done", "resume=done"}, stepStates(j))
		})
	}
}

func TestRollbackFrom(t *testing.T) {
	upgrade := func(state string) *journal {
		return &journal{Operation: operationUpgrade, State: state, From: "1.2.0", To: "1.3.0"}
	}
	earlier := func(from string, target int) *journal {
		return &journal{Operation: operationRollback, State: journalFailed, From: from, To: "1.2.0", TargetRevision: target}
	}
	for _, tt := range []struct {
		name      string
		prior     *journal
		lastChart string
		current   bool
		want      string
	}{
		{name: "after an upgrade that finished", lastChart: "nullify-1.3.0", want: "1.3.0"},
		{name: "after an upgrade that failed", prior: upgrade(journalFailed), lastChart: "nullify-1.3.0", want: "1.3.0"},
		{name: "after a failed upgrade that maintenance off ended", prior: upgrade(journalForced), lastChart: "nullify-1.3.0", want: "1.3.0"},
		{name: "to an older backup, after an upgrade that stopped before helm", prior: upgrade(journalFailed), lastChart: "nullify-1.2.5", want: "1.2.5"},
		{name: "after the migrations of an upgrade that helm did not start", prior: upgrade(journalFailed), lastChart: "nullify-1.2.0", current: true, want: "1.3.0"},
		{name: "again, when helm already rolled back", prior: earlier("1.3.0", 3), lastChart: "nullify-1.2.0", want: "1.3.0"},
		{name: "again, after an earlier CLI recorded the target two times", prior: earlier("1.2.0", 3), lastChart: "nullify-1.3.0", want: "1.3.0"},
		{name: "to another backup than the earlier rollback", prior: earlier("1.3.0", 4), lastChart: "nullify-1.2.5", want: "1.2.5"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			revision := helmRevision{Revision: 3, Chart: "nullify-1.2.0", lastChart: tt.lastChart, current: tt.current}

			require.Equal(t, tt.want, rollbackFrom(tt.prior, backupManifest{ChartVersion: "1.2.0"}, revision, "1.2.0"))
		})
	}
}

func TestRollbackRefusesABackupThatPredatesLicenceTracking(t *testing.T) {
	holder := runHolder(t, "me@host/run-1")
	const apiTemplate = `{"spec":{"template":{"spec":{"initContainers":[{"name":"wait-for-schema","image":"schema-runner"}]}}}}`
	dir := rollbackBackup(t)
	calls := fakeToolsWithInput(t, []response{
		{match: "helm*list*", out: installed},
		{match: "helm*status nullify*", out: helmDeployed},
		{match: "helm*history*", out: `[{"revision":3,"status":"superseded","chart":"nullify-1.2.0"},{"revision":4,"status":"deployed","chart":"nullify-1.3.0"}]`},
		{match: "helm*get values*", out: `{"postgresql":{"mode":"external"},"advanced":{"postgresql":{"databases":{"app":"nullify"}}}}`},
		{match: "kubectl*get configmap nullify-operator*", out: `{"data":{"facts.json":"{\"version\":\"1.3.0\",\"databases\":[\"nullify\"],\"licenseStateSQL\":{\"keep\":\"KEEP;\",\"merge\":\"MERGE;\"}}"}}`},
		{match: "kubectl*get lease*", out: "", next: leaseJSON(t, holder, time.Now())},
		{match: "kubectl*get deployment nullify-api*", out: apiTemplate},
		{match: "kubectl*exec*psql -XAtqc " + strings.ReplaceAll(licenseTrackingSQL, "[", "[[]") + "*", out: "billing_license_state\n"},
		{match: "kubectl*pg_restore --list*", out: tocAnswer(";\n215; 1259 16390 TABLE public findings owner\n", 0)},
		{match: "kubectl*get jobs*", out: `{"items":[]}`},
	})
	root := &cobra.Command{Use: "nullify", SilenceUsage: true, SilenceErrors: true}
	root.AddCommand(New(Options{}))
	root.SetOut(new(bytes.Buffer))
	root.SetErr(new(bytes.Buffer))
	root.SetArgs([]string{"selfhosted", "rollback", "--backup", dir, "--apply", "--yes", "--confirm-release", testConfirmation, "--kube-context", "prod"})

	err := root.Execute()

	require.ErrorIs(t, err, ErrInvalidBackup)
	require.ErrorContains(t, err, "the backup predates licence tracking")
	got := strings.Join(loggedCalls(t, calls), "\n")
	require.NotContains(t, got, "get cronjobs", "the workloads are not stopped")
	require.NotContains(t, got, "sh -c "+restoreScript, "no database is restored")
	require.NotContains(t, got, " rollback nullify ", "helm is not rolled back")
	require.NotContains(t, got, "nullify-maintenance --filename", "the maintenance lock is not taken")
}

// TestRollbackAgainSkipsTheRestoreThatAnEarlierRunFinished checks that a
// rollback that runs again after a failed helm rollback does not restore the
// databases again, which would lose the data written since.
func TestRollbackAgainSkipsTheRestoreThatAnEarlierRunFinished(t *testing.T) {
	holder := runHolder(t, "me@host/run-2")
	const apiTemplate = `{"spec":{"template":{"spec":{"initContainers":[{"name":"wait-for-schema","image":"schema-runner"}]}}}}`
	dir := rollbackBackup(t)
	prior := journal{Operation: operationRollback, Holder: "me@host/run-1", BackupDir: dir, State: journalFailed,
		Steps: []journalStep{{Name: stepQuiesce, State: stepDone}, {Name: stepRestore, State: stepDone}, {Name: stepRollback, State: stepFailed}}}
	calls := fakeToolsWithInput(t, []response{
		{match: "helm*list*", out: installed},
		{match: "helm*status nullify*", out: helmDeployed},
		{match: "helm*history*", out: `[{"revision":3,"status":"superseded","chart":"nullify-1.2.0"},{"revision":4,"status":"deployed","chart":"nullify-1.3.0"}]`},
		{match: "helm*get values*", out: `{"postgresql":{"mode":"external"}}`},
		{match: "kubectl*get configmap nullify-operator*", out: `{"data":{"facts.json":"{\"version\":\"1.3.0\",\"databases\":[\"nullify\"]}"}}`},
		{match: "kubectl*get configmap nullify-maintenance*", out: journalConfigMap(t, prior)},
		{match: "kubectl*get lease*", out: "", next: leaseJSON(t, holder, time.Now())},
		{match: "kubectl*get deployment nullify-api*", out: apiTemplate},
		{match: "kubectl*get cronjobs*", out: `{"items":[` +
			`{"metadata":{"name":"nullify-retention","annotations":{"` + suspendAnnotation + `":"false"}},"spec":{"suspend":true}},` +
			`{"metadata":{"name":"nullify-keys","annotations":{"` + suspendAnnotation + `":"true"}},"spec":{"suspend":true}}]}`},
		{match: "kubectl*get deployments*", out: `{"items":[]}`},
		{match: "kubectl*get pods*", out: `{"items":[]}`},
		{match: "kubectl*get jobs*", out: `{"items":[]}`},
	})
	t.Chdir(filepath.Dir(dir))
	root := &cobra.Command{Use: "nullify", SilenceUsage: true, SilenceErrors: true}
	root.AddCommand(New(Options{}))
	root.SetOut(new(bytes.Buffer))
	root.SetErr(new(bytes.Buffer))
	root.SetArgs([]string{"selfhosted", "rollback", "--backup", "./" + filepath.Base(dir), "--apply", "--yes", "--confirm-release", testConfirmation, "--kube-context", "prod"})

	require.NoError(t, root.Execute())

	got := loggedCalls(t, calls)
	for _, call := range got {
		require.NotContains(t, call, "pg_restore")
	}
	require.Less(t, indexOf(t, got, "get cronjobs"), indexOf(t, got, "helm --kube-context prod --namespace nullify rollback nullify 3 --timeout 45m"))
	indexOf(t, got, `patch cronjob/nullify-retention --type=merge --patch {"metadata":{"annotations":{"`+suspendAnnotation+`":null}},"spec":{"suspend":false}}`)
	indexOf(t, got, `patch cronjob/nullify-keys --type=merge --patch {"metadata":{"annotations":{"`+suspendAnnotation+`":null}},"spec":{"suspend":true}}`)
	indexOf(t, got, "delete lease nullify-maintenance")
	j, _ := lastJournal(t, calls)
	require.Equal(t, journalDone, j.State)
	require.Equal(t, []string{"restore=done", "quiesce=done", "rollback=done", "resume=done"}, stepStates(j))
}

func TestRestoreAgainKeepsTheDatabasesThatAnEarlierRunRestored(t *testing.T) {
	holder := runHolder(t, "me@host/run-2")
	dir, key := backupFixture(t)
	manifest := `{"release":"nullify","namespace":"nullify","revision":3,"chartVersion":"1.2.0","createdAt":"2026-12-01T00:00:00Z","databases":["nullify"]}`
	require.NoError(t, os.WriteFile(filepath.Join(dir, "release.json"), []byte(manifest), 0o600))
	prior := journal{Operation: operationRestore, Holder: "me@host/run-1", BackupDir: dir, State: journalFailed,
		Steps: []journalStep{{Name: stepQuiesce, State: stepDone}, {Name: stepRestore, State: stepDone}, {Name: stepUpgrade, State: stepFailed}}}
	calls := fakeToolsWithInput(t, []response{
		{match: "helm*list*", out: installed},
		{match: "helm*status nullify*", out: helmDeployed},
		{match: "helm*get metadata*", out: deployed},
		{match: "helm*show chart*", out: "version: 1.2.0\n"},
		{match: "helm*get values*", out: `{"postgresql":{"mode":"external"}}`},
		{match: "kubectl*get configmap nullify-operator*", out: `{"data":{"facts.json":"{\"version\":\"1.2.0\",\"databases\":[\"nullify\"]}"}}`},
		{match: "kubectl*get configmap nullify-maintenance*", out: journalConfigMap(t, prior)},
		{match: "kubectl*get lease*", out: "", next: leaseJSON(t, holder, time.Now())},
		{match: "kubectl*exec*-v databases=nullify*", out: "0\n", next: "\n"},
		{match: "kubectl*get deployment nullify-api*", out: `{"spec":{"template":{"spec":{"initContainers":[{"name":"wait-for-schema","image":"schema-runner"}]}}}}`},
		{match: "kubectl*get cronjobs*", out: `{"items":[]}`},
		{match: "kubectl*get deployments*", out: `{"items":[]}`},
		{match: "kubectl*get pods*", out: `{"items":[]}`},
		{match: "kubectl*get jobs*", out: `{"items":[]}`},
	})
	root := &cobra.Command{Use: "nullify", SilenceUsage: true, SilenceErrors: true}
	root.AddCommand(New(Options{}))
	var stdout bytes.Buffer
	root.SetOut(&stdout)
	root.SetErr(new(bytes.Buffer))
	root.SetArgs([]string{"selfhosted", "restore", "--from", dir, "--secrets-key", key, "--apply", "--yes", "--confirm-release", testConfirmation, "--kube-context", "prod", "--chart", "/chart"})

	require.NoError(t, root.Execute())
	require.Contains(t, stdout.String(), "Next steps:\n  1. Check that the DNS names")

	got := loggedCalls(t, calls)
	for _, call := range got {
		require.NotContains(t, call, "pg_restore")
	}
	indexOf(t, got, "helm --kube-context prod --namespace nullify upgrade nullify /chart --reset-then-reuse-values --timeout 45m")
	indexOf(t, got, "delete lease nullify-maintenance")
	j, _ := lastJournal(t, calls)
	require.Equal(t, journalDone, j.State)
	require.Equal(t, []string{"restore=done", "secrets=done", "quiesce=done", "upgrade=done", "resume=done"}, stepStates(j))
}

func TestDatabasesAreRestoredAgainOnlyOnAnExplicitChoice(t *testing.T) {
	dir := t.TempDir()
	restored := []journalStep{{Name: stepRestore, State: stepDone}}
	for _, tt := range []struct {
		name     string
		prior    *journal
		again    bool
		wantKeep bool
		wantErr  error
	}{
		{name: "no earlier operation"},
		{name: "the failed upgrade before the rollback", prior: &journal{Operation: operationUpgrade, State: journalFailed, BackupDir: dir}},
		{name: "a restore that did not finish runs again in full",
			prior: &journal{Operation: operationRollback, State: journalInterrupted, BackupDir: dir, Steps: []journalStep{{Name: stepQuiesce, State: stepDone}, {Name: stepRestore, State: stepFailed}}}},
		{name: "a killed run that maintenance off --force ended", wantErr: ErrInvalidOption,
			prior: &journal{Operation: operationRollback, State: journalForced, BackupDir: dir, Steps: []journalStep{{Name: stepQuiesce, State: stepDone}}}},
		{name: "the failed restore of an older CLI", wantErr: ErrInvalidOption,
			prior: &journal{Operation: operationRestore, State: journalFailed, BackupDir: dir, Steps: []journalStep{{Name: stepRestore, State: stepFailed}}}},
		{name: "a restore that failed after the load", wantKeep: true,
			prior: &journal{Operation: operationRestore, State: journalFailed, BackupDir: dir, BackupSHA256: "sum", Steps: restored}},
		{name: "a restore that maintenance off --force ended", wantErr: ErrInvalidOption,
			prior: &journal{Operation: operationRestore, State: journalForced, BackupDir: dir, BackupSHA256: "sum", Steps: restored}},
		{name: "a finished restore runs again",
			prior: &journal{Operation: operationRestore, State: journalDone, BackupDir: dir, BackupSHA256: "sum", Steps: restored}},
		{name: "the same backup in another folder", wantKeep: true,
			prior: &journal{Operation: operationRollback, State: journalFailed, BackupDir: "/elsewhere", BackupSHA256: "sum", Steps: restored}},
		{name: "a journal without the checksum", wantKeep: true,
			prior: &journal{Operation: operationRollback, State: journalFailed, BackupDir: dir, Steps: restored}},
		{name: "another backup", wantErr: ErrInvalidOption,
			prior: &journal{Operation: operationRollback, State: journalFailed, BackupDir: dir, BackupSHA256: "other", Steps: restored}},
		{name: "a finished rollback", wantErr: ErrInvalidOption,
			prior: &journal{Operation: operationRollback, State: journalDone, BackupDir: dir, BackupSHA256: "sum", Steps: restored}},
		{name: "a rollback that maintenance off --force ended", wantErr: ErrInvalidOption,
			prior: &journal{Operation: operationRollback, State: journalForced, BackupDir: dir, BackupSHA256: "sum", Steps: restored}},
		{name: "the explicit choice", again: true,
			prior: &journal{Operation: operationRollback, State: journalFailed, BackupDir: dir, BackupSHA256: "sum", Steps: restored}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			operation := operationRollback
			if tt.prior != nil && tt.prior.Operation == operationRestore {
				operation = operationRestore
			}

			keep, err := keepsRestoredData(tt.prior, operation, backupIdentity{dir: dir, sha256: "sum"}, tt.again)

			require.ErrorIs(t, err, tt.wantErr)
			require.Equal(t, tt.wantKeep, keep)
			if tt.wantErr != nil {
				require.ErrorContains(t, err, "--restore-again")
			}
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

// The status Job runs before the upgrade, so it connects as the installed
// server allows.
func TestMigrationStatusConnectsAsTheInstalledServerAllows(t *testing.T) {
	planned := func(tls bool) string {
		return strings.Replace(strings.Replace(migrationManifest, "COMMAND", "status", 1), `"values":{}`,
			fmt.Sprintf(`"values":{"postgresql":{"mode":"internal","internal":{"tls":{"enabled":%t}}}}`, tls), 1)
	}
	const withoutTLS = "--set postgresql.internal.tls.enabled=false"
	for _, tt := range []struct {
		name, installed string
		target          bool
		want            string
	}{
		{name: "the upgrade turns TLS on", target: true, installed: `{"postgresql":{"mode":"internal"}}`, want: "without-tls"},
		{name: "the server has TLS", target: true, installed: `{"postgresql":{"mode":"internal","internal":{"tls":{"enabled":true}}}}`, want: "schema-runner"},
		{name: "the chart has no TLS", installed: `{"postgresql":{"mode":"internal"}}`, want: "schema-runner"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			calls := fakeToolsWithInput(t, []response{
				{match: "helm*" + withoutTLS + " --dry-run=client*", out: strings.ReplaceAll(planned(false), "image: schema-runner", "image: without-tls")},
				{match: "helm*--dry-run=client*", out: planned(tt.target)},
				{match: "helm*get values*", out: tt.installed},
			})

			j, err := renderMigrationJob(t.Context(), testKube(), releaseOptions{chart: chartSource{ref: "/chart"}}, migrateStatus)

			require.NoError(t, err)
			var job map[string]any
			require.NoError(t, json.Unmarshal(j.manifest, &job))
			require.Equal(t, tt.want, jobPodSpec(job)["containers"].([]any)[0].(map[string]any)["image"])
			require.Equal(t, tt.want == "without-tls", strings.Contains(strings.Join(loggedCalls(t, calls), "\n"), withoutTLS))
		})
	}
}

func TestUpgradePreviewWarnsAboutASecretThatSecretsInitMakes(t *testing.T) {
	fakeToolsWithInput(t, []response{
		{match: "helm*get metadata*", out: `{"version":"1.2.0"}`},
		{match: "kubectl*version --output=json*", out: `{"serverVersion":{"gitVersion":"v1.32.2"}}`},
	})
	values := &chartValues{}
	values.PostgreSQL.Mode, values.PostgreSQL.Internal.TLS.Enabled = "internal", true
	k := testKube()

	// The other checks of the empty test cluster fail.
	require.ErrorIs(t, upgradePlan(t.Context(), k, releaseOptions{chart: chartSource{ref: "/chart"}}, values), ErrChecksFailed)

	out := k.stdout.(*bytes.Buffer).String()
	require.Contains(t, out, "WARN  Secret nullify-postgresql-tls: Secret nullify-postgresql-tls does not exist (secrets init adds it after the backup)")
	require.NotContains(t, out, "FAIL  Secret nullify-postgresql-tls")
}

// chartMigrationPlan is the helm dry run of the chart with
// advanced.migrations.command=status. testdata/chart-migrate-status-jobs.yaml
// holds three Jobs of helm template of the chart with values-test.yaml: the
// status Job, the Job with the migration key and a Job of another component.
func chartMigrationPlan(t *testing.T) string {
	t.Helper()
	manifest, err := os.ReadFile(filepath.Join("testdata", "chart-migrate-status-jobs.yaml"))
	require.NoError(t, err)
	plan, err := json.Marshal(map[string]any{"manifest": string(manifest), "chart": map[string]any{"metadata": map[string]any{"version": "0.1.0"}}})
	require.NoError(t, err)
	return string(plan)
}

func TestRenderMigrationJobOfTheChart(t *testing.T) {
	tests := []struct {
		name           string
		command        string
		wantName       string
		wantKey        string
		wantComponent  string
		wantContainers []string
		wantArgs       []any
	}{
		{name: "status runs the status Job of the chart", command: migrateStatus, wantName: `^nullify-migrate-status-[0-9a-f]{6}$`,
			wantComponent: "migrate-status", wantContainers: []string{"tenant", "vuln-database"}, wantArgs: []any{"--set", "tenant", "status"}},
		{name: "up runs the Job with the migration key", command: migrateUp, wantName: `^nullify-migrate-up-c1859acf6226feb1$`, wantKey: "c1859acf6226feb1",
			wantComponent: "migrate", wantContainers: []string{"provision", "tenant", "vuln-database", "record"}, wantArgs: []any{"--set", "tenant", "up"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			fakeToolsWithInput(t, []response{{match: "helm*--dry-run=client*", out: chartMigrationPlan(t)}})

			j, err := renderMigrationJob(t.Context(), testKube(), releaseOptions{chart: chartSource{ref: "/chart"}}, tt.command)

			require.NoError(t, err)
			require.Regexp(t, tt.wantName, j.name)
			require.Equal(t, tt.wantKey, j.key)
			var job map[string]any
			require.NoError(t, json.Unmarshal(j.manifest, &job))
			labels := job["metadata"].(map[string]any)["labels"].(map[string]any)
			require.Equal(t, tt.wantComponent, labels["app.kubernetes.io/component"])
			require.Equal(t, tt.command, labels[migrationRunLabel])
			pod := jobPodSpec(job)
			initContainers, _ := pod["initContainers"].([]any)
			var names []string
			var args []any
			for _, container := range append(initContainers, pod["containers"].([]any)...) {
				c := container.(map[string]any)
				names = append(names, c["name"].(string))
				if c["name"] == "tenant" {
					args = c["args"].([]any)
				}
			}
			require.Equal(t, tt.wantContainers, names)
			require.Equal(t, tt.wantArgs, args)
		})
	}
}

func TestMigrateRefusesWhileAMigrationRuns(t *testing.T) {
	calls := fakeToolsWithInput(t, []response{{match: "kubectl*get jobs*", out: `{"items":[{"metadata":{"name":"nullify-migrate"},"status":{"active":1}}]}`}})

	err := runMigrationJob(t.Context(), testKube(), &chartJob{name: "nullify-migrate-status-abc"}, new(bytes.Buffer))

	require.ErrorIs(t, err, ErrMigrationRunning)
	require.Len(t, loggedCalls(t, calls), 1)
}

func TestHelmUpgradeRefusesWhileAMigrationRuns(t *testing.T) {
	tests := []struct {
		name        string
		jobs        string
		wantErr     error
		wantUpgrade bool
	}{
		{name: "an active migration Job", jobs: `{"items":[{"metadata":{"name":"nullify-migrate-abc"},"status":{"active":1}}]}`, wantErr: ErrMigrationRunning},
		{name: "a completed migration Job", jobs: `{"items":[{"metadata":{"name":"nullify-migrate-abc"},"status":{"succeeded":1,"conditions":[{"type":"Complete","status":"True"}]}}]}`,
			wantErr: ErrCommand, wantUpgrade: true},
		{name: "no migration Job", jobs: `{"items":[]}`, wantErr: ErrCommand, wantUpgrade: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			calls := fakeTools(t, []response{
				{match: "kubectl*get jobs*,app.kubernetes.io/component=migrate -o json", out: tt.jobs},
				{match: "helm*upgrade nullify*", exit: 1, stderr: "upgrade failed"},
			})
			u := &upgradeRun{k: testKube(), values: &chartValues{}, o: upgradeOptions{noMaintenance: true, release: releaseOptions{chart: chartSource{ref: "/chart"}, timeout: "45m"}}}

			err := u.helmUpgrade(t.Context())

			require.ErrorIs(t, err, tt.wantErr)
			require.Equal(t, tt.wantUpgrade, strings.Contains(strings.Join(loggedCalls(t, calls), "\n"), " upgrade nullify "))
		})
	}
}

func TestUpgradePreflightRefusesWhileAMigrationRuns(t *testing.T) {
	calls := fakeTools(t, []response{
		{match: "kubectl*get jobs*,app.kubernetes.io/component=migrate -o json", out: `{"items":[{"metadata":{"name":"nullify-migrate-abc"},"status":{"active":1}}]}`},
	})
	u := &upgradeRun{k: testKube(), values: &chartValues{}}

	err := u.preflight(t.Context())

	require.ErrorIs(t, err, ErrMigrationRunning)
	require.Len(t, loggedCalls(t, calls), 1, "the preflight reads nothing else before it refuses")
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
		target  string
		wantErr error
		want    string
	}{
		{name: "a dump that the database cannot take back", toc: "215; 1259 16385 TABLE public findings app\n", target: "17\nrole app owns objects of the dump, and owner cannot act as it\n",
			wantErr: ErrChecksFailed, want: "FAIL  dump nullify: a restore into this database would fail: role app owns"},
		{name: "a dump with a table of contents", toc: ";\n; Archive created\n;\n215; 1259 16385 TABLE public findings owner\n", target: "17\n", want: "PASS  dump nullify: pg_restore lists 1 entries"},
		{name: "a dump with no entries", toc: ";\n", wantErr: ErrChecksFailed, want: "FAIL  dump nullify: pg_restore lists no entries"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			testHome(t)
			dir := rollbackBackup(t)
			fakeToolsWithInput(t, []response{
				{match: "helm*get values*", out: "{}"},
				{match: "kubectl*get configmap nullify-operator*", out: operator},
				{match: "kubectl*get deployment nullify-api*", out: apiTemplate},
				{match: "kubectl*pg_restore --list*", out: tocAnswer(tt.toc, 0)},
				{match: "kubectl*exec*-v owners=*", out: tt.target},
			})
			var out bytes.Buffer

			err := verifyBackup(t.Context(), testKube(), dir, "", &out)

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
		want string
	}{
		{name: "resume without apply", args: []string{"upgrade", "--resume"}},
		{name: "resume with a new target", args: []string{"upgrade", "--resume", "--apply", "--to", "1.3.0"}},
		{name: "resume without the journal", args: []string{"upgrade", "--resume", "--apply", "--no-maintenance"}},
		{name: "a release and a chart", args: []string{"upgrade", "--to", "1.3.0", "--chart", "/chart"}},
		{name: "a backup and no backup", args: []string{"upgrade", "--to", "1.3.0", "--apply", "--backup-dir", "/backup", "--no-backup"}},
		{name: "a chart version without a chart", args: []string{"upgrade", "--version", "1.3.0"}, want: "give --to 1.3.0"},
		{name: "a chart version with a v", args: []string{"upgrade", "--version", "v1.3.0"}, want: "give --to 1.3.0"},
		{name: "a chart version with a chart directory", args: []string{"upgrade", "--version", "1.3.0", "--chart", "/chart"}, want: "Leave it out"},
		{name: "a chart version for the check", args: []string{"upgrade", "--check", "--version", "1.3.0"}, want: "Leave it out"},
		{name: "a chart version for a resume", args: []string{"upgrade", "--resume", "--apply", "--version", "1.3.0"}, want: "Leave it out"},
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
			require.ErrorContains(t, err, tt.want)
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

func TestMaintenanceTemporalPreview(t *testing.T) {
	fakeToolsWithInput(t, []response{
		{match: "kubectl*get configmap nullify-operator*", out: operator},
		{match: "helm*get values*", out: `{"advanced":{"temporal":{"mode":"bundled"}}}`},
		{match: "kubectl*get pods*", out: `{"items":[]}`},
	})
	var out bytes.Buffer
	root := jsonRoot(&out)
	root.SetArgs([]string{"selfhosted", "maintenance", "on", "--stop-temporal", "--kube-context", "prod"})
	require.NoError(t, root.Execute())
	require.Contains(t, out.String(), "dry run: would stop bundled Temporal")
	require.NotContains(t, out.String(), "Temporal is stopped")
}

func TestMaintenanceCommandsPrintOneJSONDocument(t *testing.T) {
	const getValues = "helm --kube-context prod --namespace nullify get values nullify --all --output json"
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
			wantCalls: []string{getLease, getValues, kubectlProd + "get configmap nullify-maintenance --ignore-not-found -o json"}},
		{name: "maintenance on without --apply changes nothing", args: []string{"maintenance", "on"},
			responses: []response{{match: "kubectl*get configmap nullify-operator*", out: operator}, {match: "helm*get values*", out: "{}"}, {match: "kubectl*get pods*", out: `{"items":[]}`}},
			wantOK:    true,
			wantCalls: []string{
				kubectlProd + "get deployment --selector app.kubernetes.io/instance=nullify -o json",
				"helm --kube-context prod --namespace nullify list --deployed --failed --pending --superseded --uninstalling --uninstalled --filter ^nullify$ --output json",
				getValues,
				kubectlProd + "get configmap nullify-operator -o json",
				kubectlProd + "get configmap nullify-maintenance --ignore-not-found -o json",
				kubectlProd + "get pods --selector app.kubernetes.io/instance=nullify -o json",
				"kubectl --context prod --namespace nullify-jobs get jobs -o json",
				getLease, getValues, kubectlProd + "get configmap nullify-maintenance --ignore-not-found -o json",
			}},
		{name: "a failed maintenance on", args: []string{"maintenance", "on", "--apply", "--yes"},
			responses: []response{
				{match: "helm*get values*", out: "{}"},
				{match: "kubectl*get configmap nullify-operator*", out: operator},
				{match: "kubectl*get lease*", out: leaseJSON(t, "other@laptop", time.Now())},
				{match: "kubectl*get pods*", out: `{"items":[]}`},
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
	calls := fakeToolsWithInput(t, []response{{match: "helm*list*", out: installed},
		{match: "helm * get values *", out: "{}"},
		{match: "kubectl * get configmap *", out: `{"data":{"facts.json":"{}"}}`}})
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

// TestUnlockEndsARunningJournalWithoutALease checks that maintenance unlock
// marks a journal that says running as failed when its Lease is gone, so a
// resume can continue it.
func TestUnlockEndsARunningJournalWithoutALease(t *testing.T) {
	c := newUpgradeCluster(t, "", "")
	c.set(t, "journal", journalConfigMap(t, journal{Operation: operationUpgrade, Holder: "other@laptop/run-0", State: journalRunning}))

	c.unlock(t)

	require.Equal(t, journalFailed, c.journal(t).State)
	_, locked := c.state(t)
	require.False(t, locked)
}

// TestDoctorDoesNotCallAStoppedReleaseUnchanged reads the journal of an upgrade
// that was killed before it started the workloads again.
func TestDoctorDoesNotCallAStoppedReleaseUnchanged(t *testing.T) {
	stopped := journal{Operation: operationUpgrade, Holder: "me@host/run-1", State: journalAborted, To: "1.3.0", Error: "boom", UpdatedAt: time.Now()}
	for _, tt := range []struct {
		name, replicas, lease string
		want                  []string
		unchanged             bool
	}{
		{name: "the workloads run", replicas: "1", want: []string{statusPass, statusWarn}, unchanged: true},
		{name: "a workload is stopped", replicas: "0", want: []string{statusFail, statusWarn}},
		{name: "the killed run left its lock", replicas: "0", lease: leaseJSON(t, "me@host/run-1", time.Now()), want: []string{statusWarn, statusWarn}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			fakeTools(t, []response{{match: "kubectl*get configmap nullify-maintenance*", out: journalConfigMap(t, stopped)},
				{match: "kubectl*get lease *", out: tt.lease},
				{match: "kubectl*get deployment*", out: `{"items":[{"metadata":{"name":"nullify-api","annotations":{"` + replicasAnnotation + `":"1"}},"spec":{"replicas":` + tt.replicas + `}}]}`},
				{match: "kubectl*get cronjob*", out: `{"items":[]}`}})
			var out bytes.Buffer
			r := &report{out: &out}

			checkLastUpgrade(t.Context(), testKube(), r)

			require.Len(t, r.results, 2)
			require.Equal(t, tt.want, []string{r.results[0].status, r.results[1].status})
			require.Equal(t, tt.unchanged, strings.Contains(out.String(), "the release runs as before"))
		})
	}
}
