package operator

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

// clusterTool stands in for helm and kubectl of a cluster that keeps its state:
// the journal, the Lease, one Deployment, the helm revision, which stays pending
// when helm is killed, and the database. A rollback from an upgrade that was
// killed first fails over an object that only the old chart has: that object
// exists, and the one of the new chart does not. It
// logs each change to the file events. After event number $(<kill), the run
// that uses the cluster is dead: each later call fails with the text of the file
// death and changes nothing. With an empty death, only the call of that event
// fails. A call that the state does not answer goes to the responses of fakeTools.
// Tests make tens of thousands of calls, so value reads a file into REPLY without
// the new process of $(<file).
const clusterTool = `#!/bin/bash
cd "$FAKE_DIR" || exit 1
call="${0##*/} $*"
value() { IFS= read -r -d '' REPLY <"$1"; while [[ "$REPLY" == *$'\n' ]]; do REPLY="${REPLY%$'\n'}"; done; }
REPLY=; if [[ -e dead ]]; then value dead 2>/dev/null; fi
if [[ -n "$REPLY" ]]; then printf '%s\n' "$REPLY" >&2; exit 1; fi
printf '%s\n' "$call" >>calls.log
IFS= read -r -d '' input
if [[ -n "$input" ]]; then printf '%s\n---\n' "$input" >>"stdin.all.$$"; fi
event() {
  printf '%s\n' "$*" >>events
  events=0
  while read -r _; do events=$((events + 1)); done <events
  value kill
  if (( events == REPLY )); then if [[ -s death ]]; then cp death dead.new; mv dead.new dead; cat death >&2; else echo 'error: the answer was lost' >&2; fi; exit 1; fi
}
begin() { echo "$((revision + 1))" >revision; date -u +%Y-%m-%dT%H:%M:%SZ >made; echo "$1" >pending; }
show() { value "$1"; printf '%s' "$REPLY"; }
refuse() { echo "error: $1" >&2; exit 1; }
value revision; revision="$REPLY"
value broken; broken="$REPLY"
if [[ -n "$broken" && "$call" == *"$broken"* ]]; then refuse 'no space left on device'; fi
case "$call" in
  *" get configmap nullify-maintenance "*) show journal; exit ;;
  *" apply --field-manager=nullify-maintenance "*)
    value rejected; rejected="$REPLY"
    if [[ -n "$rejected" && "$input" == *"$rejected"* ]]; then refuse 'etcdserver: request timed out'; fi
    printf '%s' "$input" >journal
    record=journal
    if [[ "$input" =~ .*\\\"name\\\":\\\"([a-z]+)\\\",\\\"state\\\":\\\"([a-z]+) ]]; then record="journal ${BASH_REMATCH[1]} ${BASH_REMATCH[2]}"; fi
    if [[ "$input" == *'\"state\":\"aborted\"'* ]]; then record='journal aborted'; fi
    event "$record"; exit ;;
  *" get lease "*) show lease; exit ;;
  *" create --field-manager=nullify-maintenance "* | *" replace --field-manager=nullify-maintenance "*) printf '%s' "$input" >lease; event lock; exit ;;
  *" delete lease "*) : >lease; event unlock; exit ;;
  *" get deployments "*) value workloads; show "deployments.$REPLY"; exit ;;
  *" patch deployment/nullify-api "*'"replicas":0'*) echo stopped >workloads; event stop; exit ;;
  *" patch deployment/nullify-api "*) echo running >workloads; event start; exit ;;
  *" rollout status "*) event wait; exit ;;
  *" apply -f -"*)
    if [[ "$input" == *'"kind":"Pod"'* ]]; then printf '%s' "$input" >toolbox; exit; fi ;;
  *" create -f -") if [[ "$input" == *'"up"'* ]]; then event 'migrate up'; exit; fi ;;
  *" get pods "*"component=toolbox "*) value toolbox; printf '{"items":[%s]}' "$REPLY"; exit ;;
  *" delete pod "*) : >toolbox; exit ;;
  *" get cronjobs "*component=* | *" get cronjob "*component=*) echo '{"items":[]}'; exit ;;
  *" get cronjobs "* | *" get cronjob "*) if [[ -s cronjobs ]]; then value cronjobs; show "cronjobs.$REPLY"; exit; fi ;;
  *" patch cronjob/nullify-tenant-retention "*'"suspend":true'*) echo suspended >cronjobs; event suspend; exit ;;
  *" patch cronjob/nullify-tenant-retention "*) echo active >cronjobs; event resume; exit ;;
  *"pg-tool dump"*) value workloads; event "backup $REPLY"; printf 'dump %s' "$events"; exit ;;
  *" -v databases="*)
    if [[ "$input" == 'SELECT d, EXISTS '* ]]; then echo 'nullify|t|owner'; elif [[ "$input" != *pg_stat_activity* ]]; then echo 0; fi
    exit ;;
  *"--single-transaction"*) if [[ "$input" == 'dump '* ]]; then event "restore ${input#dump }"; printf '\nnullify-status:0\n'; exit; fi ;;
  "helm "*" status "*)
    value pending
    if [[ -n "$REPLY" ]]; then
      status="$REPLY"; value made
      printf '{"version":%s,"info":{"status":"%s","last_deployed":"%s","description":"Rollback \\"nullify\\" failed: no CronJob with the name \\"nullify-backfill-1\\" found"}}' "$revision" "$status" "$REPLY"; exit
    fi
    printf '{"version":%s,"info":{"status":"deployed","last_deployed":"%s"}}' "$revision" "$revision"; exit ;;
  *" get secret sh.helm.release.v1."*) value pending; if [[ -n "$REPLY" && -s "record.$REPLY" ]]; then show "record.$REPLY"; else show record; fi; [[ -n "$REPLY" ]] || refuse 'Error from server (NotFound): secrets not found'; exit ;;
  *" replace -f -"*)
    if [[ "$input" == *'"name":"sh.helm.release.v1.'* && "$input" == *'"status":"failed"'* ]]; then : >pending; event 'revision failed'; exit; fi ;;
  "helm "*" get manifest "*" --revision 3") printf 'apiVersion: batch/v1\nkind: CronJob\nmetadata:\n  name: nullify-backfill-1\n'; exit ;;
  "helm "*" get manifest "*) printf 'apiVersion: batch/v1\nkind: CronJob\nmetadata:\n  name: nullify-backfill-2\n'; exit ;;
  *" get -f - "*) exit ;;
  *" delete -f - "*) event 'delete objects'; exit ;;
  "helm "*" history "*) printf '[{"revision":3,"status":"superseded","chart":"nullify-1.2.0"},{"revision":%s,"status":"failed","chart":"nullify-1.3.0"}]' "$revision"; exit ;;
  "helm "*" rollback "*)
    value pending
    if [[ "$REPLY" == pending-upgrade ]]; then begin failed; event 'helm rollback refused'; refuse 'no CronJob with the name "nullify-backfill-1" found'; fi
    begin pending-rollback; event 'helm rollback'; : >pending; exit ;;
  "helm "*" upgrade nullify "*)
    value pending
    if [[ "$REPLY" == pending-* ]]; then refuse 'UPGRADE FAILED: another operation (install/upgrade/rollback) is in progress'; fi
    if [[ "$call" != *" --dry-run"* ]]; then
      value result; result="$REPLY"
      if [[ "$result" == 'changes nothing' ]]; then event helm; refuse 'the chart does not fit the cluster'; fi
      begin pending-upgrade
      event helm
      if [[ "$result" == 'fails in the migration' ]]; then : >pending; refuse 'pre-upgrade hooks failed'; fi
      echo running >workloads
      event start; : >pending; exit
    fi ;;
esac
i=0
while IFS=$'\t' read -r pattern code; do
  if [[ "$call" == $pattern ]]; then show "out.$i"; exit "$code"; fi
  i=$((i + 1))
done <responses
`

// The results of helm upgrade in the cluster of clusterTool.
const (
	helmWorks          = "works"
	helmChangesNothing = "changes nothing"
	helmFails          = "fails in the migration"
)

// upgradeCluster is a cluster of clusterTool with the inputs of its upgrade.
type upgradeCluster struct {
	dir       string
	chart     string
	recipient string
	backups   string
	// skipDatabases gives --backup-skip-databases to the upgrade.
	skipDatabases bool
	// noRollback gives --no-rollback to the upgrade.
	noRollback bool
}

// newUpgradeCluster makes a cluster whose workloads run. The answers of extra win
// over the others.
func newUpgradeCluster(t *testing.T, chart, recipient string, extra ...response) *upgradeCluster {
	t.Helper()
	const facts = `{"metadata":{"name":"nullify-operator"},"data":{"facts.json":"{\"version\":\"1.2.0\",\"factsSchema\":3,\"databases\":[\"nullify\"]}"}}`
	calls := fakeTools(t, append(extra, upgradeResponses(t, "",
		response{match: "kubectl*get configmap nullify-operator*", out: facts},
		response{match: "helm*get values*", out: `{"postgresql":{"mode":"external"}}`},
		response{match: "kubectl*get deployment nullify-api*", out: strings.Replace(apiDeployment, `"containers":`, `"initContainers":[{"name":"wait-for-schema","image":"schema-runner"}],"containers":`, 1)},
		response{match: "kubectl*exec * pg_restore --list *", out: tocAnswer(";\n215; 1259 16390 TABLE public findings owner\n", 0)},
		response{match: "kubectl*exec * psql -XAtq -v ON_ERROR_STOP=1 -v creators=*", out: "16\n"},
		response{match: "kubectl*get job *-o json", out: `{"status":{"conditions":[{"type":"Complete","status":"True"}]}}`},
		response{match: "kubectl*logs job/* -c job *", out: `nullify-result: {"recorded":true}` + "\n"},
	)...))
	c := &upgradeCluster{dir: filepath.Dir(calls), chart: chart, recipient: recipient, backups: filepath.Join(t.TempDir(), "backup")}
	const deployment = `{"items":[{"metadata":{"name":"nullify-api"%s},"spec":{"replicas":%d,"template":{"metadata":{"labels":{"nullify.io/workload":"true"}}}}}]}`
	c.set(t, "deployments.running", fmt.Sprintf(deployment, "", 2))
	c.set(t, "deployments.stopped", fmt.Sprintf(deployment, `,"annotations":{"`+replicasAnnotation+`":"2"}`, 0))
	c.set(t, "workloads", "running")
	c.set(t, "revision", "3")
	c.set(t, "cronjobs.active", `{"items":[{"metadata":{"name":"nullify-tenant-retention"},"spec":{"suspend":false}}]}`)
	c.set(t, "cronjobs.suspended", `{"items":[{"metadata":{"name":"nullify-tenant-retention","annotations":{"`+suspendAnnotation+`":"false"}},"spec":{"suspend":true}}]}`)
	c.set(t, "kill", "0")
	c.set(t, "death", "error: the run was killed\n")
	for _, name := range []string{"journal", "lease", "events", "broken", "rejected", "result", "cronjobs", "toolbox", "pending", "made"} {
		c.set(t, name, "")
	}
	c.set(t, "record", helmSecret(t, "1.3.0"))
	c.set(t, "record.pending-rollback", helmSecretWithStatus(t, "1.2.0", "pending-rollback"))
	for _, tool := range []string{"helm", "kubectl"} {
		require.NoError(t, os.WriteFile(filepath.Join(c.dir, tool), []byte(clusterTool), 0o700))
	}
	saved, runs := newHolder, 0
	newHolder = func() string { runs++; return fmt.Sprintf("me@host/run-%d", runs) }
	t.Cleanup(func() { newHolder = saved })
	return c
}

// helmSecret is the Secret of a pending helm revision of chart version.
func helmSecret(t *testing.T, version string) string {
	t.Helper()
	return helmSecretWithStatus(t, version, pendingUpgrade)
}

func helmSecretWithStatus(t *testing.T, version, status string) string {
	t.Helper()
	release, err := encodeHelmRelease([]byte(`{"name":"nullify","version":4,"info":{"status":"` + status + `","description":"Preparing upgrade","notes":"a <b>"},"chart":{"metadata":{"name":"nullify","version":"` + version + `"}}}`))
	require.NoError(t, err)
	return `{"apiVersion":"v1","kind":"Secret","type":"helm.sh/release.v1","metadata":{"name":"sh.helm.release.v1.nullify.v4","resourceVersion":"77","labels":{"owner":"helm","name":"nullify","status":"` + status + `","version":"4"}},"data":{"release":"` + release + `"}}`
}

func (c *upgradeCluster) set(t *testing.T, name, value string) {
	t.Helper()
	require.NoError(t, os.WriteFile(filepath.Join(c.dir, name), []byte(value), 0o600))
}

func (c *upgradeCluster) events(t *testing.T) []string {
	t.Helper()
	return strings.Split(strings.TrimSpace(string(mustRead(t, filepath.Join(c.dir, "events")))), "\n")
}

// journal returns the journal that the cluster holds.
func (c *upgradeCluster) journal(t *testing.T) *journal {
	t.Helper()
	j, err := readJournal(t.Context(), testKube())
	require.NoError(t, err)
	return j
}

// stopWriter cancels a run when the run prints text, as a signal does.
type stopWriter struct {
	bytes.Buffer
	text   string
	cancel context.CancelFunc
}

func (w *stopWriter) Write(p []byte) (int, error) {
	if strings.Contains(string(p), w.text) {
		w.cancel()
	}
	return w.Buffer.Write(p)
}

// upgrade runs upgrade --apply, with helm upgrade that ends as helm says. A
// signal stops the run at the start of the step stopAt. It returns what the run
// printed on stderr.
func (c *upgradeCluster) upgrade(t *testing.T, helm, stopAt string, resume bool) (string, error) {
	t.Helper()
	c.set(t, "result", helm)
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	stderr := &stopWriter{text: "nullify selfhosted: step " + stopAt + "\n", cancel: cancel}
	k := testKube()
	k.stderr = stderr
	o := upgradeOptions{release: releaseOptions{chart: chartSource{ref: c.chart}, timeout: "45m", skipPreflight: true, backupDir: c.backups},
		backup: backupOptions{recipient: c.recipient, timeout: "45m", skipDatabases: c.skipDatabases}, skipVerify: true, noRollback: c.noRollback, apply: true, yes: true, resume: resume, cliVersion: "0.44.0"}
	err := runUpgrade(ctx, k, strings.NewReader(""), o, nil)
	return stderr.String(), err
}

// revive ends the kill of the run, so a next run can use the cluster.
func (c *upgradeCluster) revive(t *testing.T) {
	t.Helper()
	require.NoError(t, os.RemoveAll(filepath.Join(c.dir, "dead")))
	c.set(t, "kill", "0")
}

// unlock runs maintenance unlock --force --apply.
func (c *upgradeCluster) unlock(t *testing.T) {
	t.Helper()
	require.NoError(t, maintenanceUnlock(t.Context(), testKube(), strings.NewReader(""), true, true, testConfirmation))
}

// oldRestores returns the restores of events that deleted what the workloads
// wrote: they ran while the backup was made, or started after it.
func oldRestores(events []string) []string {
	var old []string
	for i, event := range events {
		taken, found := strings.CutPrefix(event, "restore ")
		n, _ := strconv.Atoi(taken)
		if found && (events[n-1] != "backup stopped" || slices.Contains(events[n:i], "start")) {
			old = append(old, fmt.Sprintf("%s after %v", event, events[n-1:i]))
		}
	}
	return old
}

func TestOldRestores(t *testing.T) {
	tests := []struct {
		name   string
		events []string
		want   []string
	}{
		{name: "the backup of stopped workloads", events: []string{"start", "stop", "backup stopped", "helm", "restore 3", "start"}},
		{name: "a start after the backup", events: []string{"stop", "backup stopped", "start", "stop", "restore 2"}, want: []string{"restore 2 after [backup stopped start stop]"}},
		{name: "a backup of workloads that run", events: []string{"start", "backup running", "restore 2"}, want: []string{"restore 2 after [backup running]"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			require.Equal(t, tt.want, oldRestores(tt.events))
		})
	}
}

// upgradeKill is a first run of an upgrade that is killed after event kill of
// its events. It ends without a kill when kill is 0.
type upgradeKill struct {
	name   string
	helm   string
	stopAt string
	kill   int
}

// upgradeKills runs the upgrade once for each result of helm upgrade and once
// with a signal at each step that the pipeline prints, and returns a kill after
// each change that these runs make to the cluster. It leaves out the changes
// that a run has in common with the first one.
func upgradeKills(t *testing.T, chart, recipient string) []upgradeKill {
	t.Helper()
	whole := newUpgradeCluster(t, chart, recipient)
	printed, err := whole.upgrade(t, helmWorks, "", false)
	require.NoError(t, err, "%s", printed)
	runs := []upgradeKill{{name: "helm changes nothing", helm: helmChangesNothing}, {name: "helm fails", helm: helmFails}}
	for line := range strings.Lines(printed) {
		if step, found := strings.CutPrefix(strings.TrimSpace(line), "nullify selfhosted: step "); found {
			runs = append(runs, upgradeKill{name: "a signal at step " + step, helm: helmWorks, stopAt: step})
		}
	}

	common := whole.events(t)
	kills := killsOf(upgradeKill{name: "helm works", helm: helmWorks}, common, 0)
	for _, run := range runs {
		c := newUpgradeCluster(t, chart, recipient)
		_, err := c.upgrade(t, run.helm, run.stopAt, false)
		require.Error(t, err)
		events, same := c.events(t), 0
		for same < min(len(events), len(common)) && events[same] == common[same] {
			same++
		}
		kills = append(kills, killsOf(run, events, same)...)
	}
	return kills
}

func killsOf(run upgradeKill, events []string, from int) []upgradeKill {
	kills := []upgradeKill{{name: run.name + ", no kill", helm: run.helm, stopAt: run.stopAt}}
	for i := from; i < len(events); i++ {
		kills = append(kills, upgradeKill{name: fmt.Sprintf("%s, killed after %d %s", run.name, i+1, events[i]), helm: run.helm, stopAt: run.stopAt, kill: i + 1})
	}
	return kills
}

// TestNoResumeRestoresOverNewerData kills an upgrade after each change that it
// makes to the cluster, also in its cleanup. No restore can use a backup that is
// older than the last start of the workloads, or that was made while they ran.
//
// A plain resume proves a refusal: while the journal says that the killed run
// is running, the resume changes nothing. After maintenance unlock the resume
// goes on: it fails in helm upgrade, which starts an automatic restore.
func TestNoResumeRestoresOverNewerData(t *testing.T) {
	setForTest(t, &dumpRetryDelay, 0)
	chart := chartArchive(t, map[string]string{"export-secrets.sh": exportScript})
	fixture, _ := backupFixture(t)
	recipient := filepath.Join(fixture, "cert.pem")
	followUps := []struct {
		name  string
		start func(*upgradeCluster, *testing.T)
	}{
		{name: "resume", start: (*upgradeCluster).revive},
		{name: "unlock and resume", start: func(c *upgradeCluster, t *testing.T) {
			c.revive(t)
			c.unlock(t)
		}},
	}
	restores := map[string]int{}
	for _, first := range upgradeKills(t, chart, recipient) {
		for _, next := range followUps {
			t.Run(first.name+"/"+next.name, func(t *testing.T) {
				c := newUpgradeCluster(t, chart, recipient)
				c.set(t, "kill", strconv.Itoa(first.kill))
				_, _ = c.upgrade(t, first.helm, first.stopAt, false)

				next.start(c, t)
				before, running := c.events(t), c.journal(t) != nil && c.journal(t).State == journalRunning
				_, err := c.upgrade(t, helmFails, "", true)

				events := c.events(t)
				resumed := events[len(before):]
				require.Empty(t, oldRestores(events), "%v: %v", events, err)
				refused := errors.Is(err, ErrMaintenanceLocked) || errors.Is(err, ErrNoJournal) || errors.Is(err, ErrUnfinishedJournal)
				require.True(t, refused || !running, "a resume of a run that the journal shows as running: %v: %v", resumed, err)
				require.True(t, !refused || len(resumed) == 0, "a refused resume changes nothing: %v: %v", resumed, err)
				restores[next.name] += strings.Count(strings.Join(resumed, "\n"), "restore ")
			})
		}
	}
	require.Positive(t, restores["unlock and resume"], "a resume after the unlock restores its backup")
}

// TestResumeOfAnUpgradeThatClosedItsJournal kills the cleanup of an upgrade
// before and after it starts the workloads. The journal is closed in both.
func TestResumeOfAnUpgradeThatClosedItsJournal(t *testing.T) {
	chart := chartArchive(t, map[string]string{"export-secrets.sh": exportScript})
	fixture, _ := backupFixture(t)
	tests := []struct {
		name          string
		killAfter     string
		wantWorkloads string
	}{
		{name: "the workloads are still stopped", killAfter: "journal aborted", wantWorkloads: "stopped"},
		{name: "the workloads started", killAfter: "start", wantWorkloads: "running"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			c := newUpgradeCluster(t, chart, filepath.Join(fixture, "cert.pem"))
			_, err := c.upgrade(t, helmWorks, stepSecrets, false)
			require.ErrorIs(t, err, ErrInterrupted)
			kill := slices.Index(c.events(t), tt.killAfter) + 1
			c = newUpgradeCluster(t, chart, filepath.Join(fixture, "cert.pem"))
			c.set(t, "kill", strconv.Itoa(kill))
			_, err = c.upgrade(t, helmWorks, stepSecrets, false)
			require.Error(t, err)
			c.revive(t)

			_, err = c.upgrade(t, helmWorks, "", true)

			require.ErrorIs(t, err, ErrNoJournal)
			require.ErrorContains(t, err, "Its workloads can still be stopped: run nullify selfhosted maintenance off --apply, which starts them, then run the upgrade again without --resume")
			require.Equal(t, tt.wantWorkloads, strings.TrimSpace(string(mustRead(t, filepath.Join(c.dir, "workloads")))))
		})
	}
}

// edit changes the journal that the cluster holds.
func (c *upgradeCluster) edit(t *testing.T, change func(*journal)) {
	t.Helper()
	j := c.journal(t)
	change(j)
	c.set(t, "journal", journalConfigMap(t, *j))
}

// migrationDeletes counts the calls that delete the migration Jobs.
func (c *upgradeCluster) migrationDeletes(t *testing.T) int {
	t.Helper()
	return strings.Count(string(mustRead(t, filepath.Join(c.dir, "calls.log"))), "delete jobs --selector "+releaseSelector("nullify")+","+migrationKeyLabel+" ")
}

// TestResumeAfterMaintenanceOnRunsHelmAgain stops the workloads of an upgrade
// that failed after helm upgrade, as maintenance on tells the operator to do
// before a resume. Without another helm upgrade, the checks find no workloads.
// The checks of the earlier run are done, and a run that repeats them skips
// them, because the cluster has no health checks.
func TestResumeAfterMaintenanceOnRunsHelmAgain(t *testing.T) {
	chart := chartArchive(t, map[string]string{"export-secrets.sh": exportScript})
	fixture, _ := backupFixture(t)
	stop := func(t *testing.T) {
		require.NoError(t, maintenanceOn(t.Context(), testKube(), "45m", windowOptions{}))
	}
	tests := []struct {
		name           string
		set            []string
		stop           func(*testing.T)
		wantErr        error
		want           []string
		wantCheck      string
		wantMigrations int
		wantWorkloads  string
		wantState      string
	}{
		{name: "the workloads run", stop: func(*testing.T) {}, wantCheck: stepDone, wantWorkloads: "running", wantState: journalDone},
		{name: "maintenance on stopped them", stop: stop, want: []string{"helm", "start"}, wantCheck: stepSkipped, wantMigrations: 1, wantWorkloads: "running", wantState: journalDone},
		{name: "maintenance on stopped them, and the values hold the mask", set: []string{"a.password=" + redacted}, stop: stop,
			wantErr: ErrInvalidOption, wantCheck: stepDone, wantWorkloads: "stopped", wantState: journalInterrupted},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			c := newUpgradeCluster(t, chart, filepath.Join(fixture, "cert.pem"))
			_, err := c.upgrade(t, helmWorks, stepResume, false)
			require.ErrorIs(t, err, ErrInterrupted)
			c.edit(t, func(j *journal) {
				j.Set = tt.set
				j.record(stepCheck, stepDone, "", time.Now())
			})
			tt.stop(t)
			before := len(c.events(t))

			_, err = c.upgrade(t, helmWorks, "", true)

			require.ErrorIs(t, err, tt.wantErr)
			changes := slices.DeleteFunc(c.events(t)[before:], func(event string) bool { return event != "helm" && event != "start" })
			require.Equal(t, tt.want, append([]string(nil), changes...))
			require.Equal(t, tt.wantCheck, c.journal(t).step(stepCheck).State)
			require.Equal(t, tt.wantMigrations, c.migrationDeletes(t))
			require.Equal(t, tt.wantWorkloads, strings.TrimSpace(string(mustRead(t, filepath.Join(c.dir, "workloads")))))
			require.Equal(t, tt.wantState, c.journal(t).State)
		})
	}
}

// TestRollbackWithoutANewRevision runs the rollback that the journal names after
// a run that was killed before helm made a revision.
func TestRollbackWithoutANewRevision(t *testing.T) {
	chart := chartArchive(t, map[string]string{"export-secrets.sh": exportScript})
	fixture, _ := backupFixture(t)
	tests := []struct {
		name           string
		killAfter      string
		change         func(*journal)
		wantNamed      bool
		wantErr        error
		want           []string
		wantMigrations int
	}{
		{name: "nothing changed", killAfter: "journal backup done", change: func(*journal) {}, wantErr: ErrInvalidOption},
		{name: "migrate up ran", killAfter: "journal backup done", change: func(j *journal) { j.record(stepMigrate, stepDone, "", time.Now()) },
			wantNamed: true, want: []string{"restore", "helm rollback", "start"}, wantMigrations: 1},
		{name: "helm upgrade started", killAfter: "journal upgrade started", change: func(*journal) {},
			wantNamed: true, want: []string{"restore", "helm rollback", "start"}, wantMigrations: 1},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			c := newUpgradeCluster(t, chart, filepath.Join(fixture, "cert.pem"))
			_, err := c.upgrade(t, helmWorks, "", false)
			require.NoError(t, err)
			kill := slices.Index(c.events(t), tt.killAfter) + 1
			require.Positive(t, kill)
			c = newUpgradeCluster(t, chart, filepath.Join(fixture, "cert.pem"))
			c.set(t, "kill", strconv.Itoa(kill))
			_, err = c.upgrade(t, helmWorks, "", false)
			require.Error(t, err)
			c.revive(t)
			c.unlock(t)
			c.edit(t, tt.change)
			require.Equal(t, tt.wantNamed, strings.Contains(c.journal(t).nextStep(testKube()), "nullify selfhosted rollback --backup "+c.backups))
			before := len(c.events(t))

			err = rollback(t.Context(), testKube(), strings.NewReader(""), rollbackOptions{backupDir: c.backups, timeout: "45m", apply: true, yes: true, confirmed: true})

			require.ErrorIs(t, err, tt.wantErr)
			changes := regexp.MustCompile(`(?m)^(restore|helm rollback|start)\b`).FindAllString(strings.Join(c.events(t)[before:], "\n"), -1)
			require.Equal(t, tt.want, changes)
			require.Equal(t, tt.wantMigrations, c.migrationDeletes(t))
		})
	}
}

// TestMigrateUpBeforeHelmIsRefused kills an upgrade before helm upgrade: its
// resume makes a new backup, which must not hold migrated databases.
func TestMigrateUpBeforeHelmIsRefused(t *testing.T) {
	chart := chartArchive(t, map[string]string{"export-secrets.sh": exportScript})
	fixture, _ := backupFixture(t)
	for _, last := range []string{"stop", "backup stopped", "journal backup done"} {
		t.Run(last, func(t *testing.T) {
			c := newUpgradeCluster(t, chart, filepath.Join(fixture, "cert.pem"))
			_, err := c.upgrade(t, helmWorks, "", false)
			require.NoError(t, err)
			kill := slices.Index(c.events(t), last) + 1
			require.Positive(t, kill)
			c = newUpgradeCluster(t, chart, filepath.Join(fixture, "cert.pem"))
			c.set(t, "kill", strconv.Itoa(kill))
			_, err = c.upgrade(t, helmWorks, "", false)
			require.Error(t, err)
			c.revive(t)
			c.unlock(t)
			before := c.events(t)

			err = migrateUpApply(t.Context(), testKube(), releaseOptions{chart: chartSource{ref: chart}, timeout: "45m"}, true)

			require.ErrorIs(t, err, ErrUnfinishedJournal)
			require.ErrorContains(t, err, "upgrade --resume --apply")
			require.ErrorContains(t, err, "a backup of the databases that was made before that migrate up")
			require.Equal(t, before, c.events(t))
		})
	}
}

// TestUnlockBeforeHelmNamesOnlyCommandsThatWork kills an upgrade before helm
// upgrade and runs the command that maintenance unlock names to end it.
func TestUnlockBeforeHelmNamesOnlyCommandsThatWork(t *testing.T) {
	chart := chartArchive(t, map[string]string{"export-secrets.sh": exportScript})
	fixture, _ := backupFixture(t)
	for _, last := range []string{"stop", "backup stopped", "journal backup done"} {
		t.Run(last, func(t *testing.T) {
			c := newUpgradeCluster(t, chart, filepath.Join(fixture, "cert.pem"))
			_, err := c.upgrade(t, helmWorks, "", false)
			require.NoError(t, err)
			kill := slices.Index(c.events(t), last) + 1
			require.Positive(t, kill)
			c = newUpgradeCluster(t, chart, filepath.Join(fixture, "cert.pem"))
			c.set(t, "kill", strconv.Itoa(kill))
			_, err = c.upgrade(t, helmWorks, "", false)
			require.Error(t, err)
			c.revive(t)
			var out strings.Builder
			k := testKube()
			k.stdout = &out

			require.NoError(t, maintenanceUnlock(t.Context(), k, strings.NewReader(""), true, true, testConfirmation))

			require.Contains(t, out.String(), "next: continue it with nullify selfhosted upgrade --resume --apply --chart "+chart+" (it asks for the release name; without a terminal, add --yes), or end it with "+startAndUnlock+": it did not change the release yet\n")
			require.NoError(t, maintenanceOff(t.Context(), testKube(), "45m", true))
			require.Equal(t, "running", strings.TrimSpace(string(mustRead(t, filepath.Join(c.dir, "workloads")))))
		})
	}
}

// TestABackupAfterTheMigrationsIsNoWayBack resumes twice after migrate up. The
// first resume makes a backup and stops while it verifies it.
func TestABackupAfterTheMigrationsIsNoWayBack(t *testing.T) {
	chart := chartArchive(t, map[string]string{"export-secrets.sh": exportScript})
	fixture, _ := backupFixture(t)
	c := newUpgradeCluster(t, chart, filepath.Join(fixture, "cert.pem"))
	_, err := c.upgrade(t, helmWorks, "", false)
	require.NoError(t, err)
	kill := slices.Index(c.events(t), "journal quiesce done") + 1
	require.Positive(t, kill)
	c = newUpgradeCluster(t, chart, filepath.Join(fixture, "cert.pem"))
	c.set(t, "kill", strconv.Itoa(kill))
	_, err = c.upgrade(t, helmWorks, "", false)
	require.Error(t, err)
	c.revive(t)
	c.unlock(t)
	c.edit(t, func(j *journal) { j.record(stepMigrate, stepDone, "", time.Now().Add(-time.Hour)) })
	c.set(t, "broken", "creators=")
	_, err = c.upgrade(t, helmWorks, "", true)
	require.ErrorIs(t, err, ErrBackupUnverified)
	c.set(t, "broken", "")

	_, err = c.upgrade(t, helmWorks, stepSecrets, true)

	require.ErrorIs(t, err, ErrInterrupted)
	require.True(t, c.journal(t).stepDone(stepBackup))
	require.NotContains(t, err.Error(), "rollback --backup")

	c.edit(t, func(j *journal) { j.BackupTooLate = false })
	err = rollback(t.Context(), testKube(), strings.NewReader(""), rollbackOptions{backupDir: c.backups, timeout: "45m", apply: true, yes: true, confirmed: true})
	require.ErrorIs(t, err, ErrInvalidOption)
	require.ErrorContains(t, err, "was made after the migrations")
	require.NotContains(t, err.Error(), "rollback --backup")
}

// TestMadeTooLate compares the time of a backup with the first migrate up.
func TestMadeTooLate(t *testing.T) {
	first := time.Date(2026, 12, 25, 3, 0, 0, 0, time.UTC)
	migrated := []journalStep{{Name: stepMigrate, State: stepDone, At: first.Add(2 * time.Hour)}}
	for _, tt := range []struct {
		name    string
		j       journal
		created time.Time
		want    bool
	}{
		{name: "before migrate up", j: journal{MigrateUpAt: &first, Steps: migrated}, created: first.Add(-time.Minute)},
		{name: "between two runs of migrate up", j: journal{MigrateUpAt: &first, Steps: migrated}, created: first.Add(time.Hour), want: true},
		{name: "after migrate up, without the time of the first run", j: journal{Steps: migrated}, created: first.Add(3 * time.Hour), want: true},
		{name: "migrate up did not run", j: journal{}, created: first},
	} {
		t.Run(tt.name, func(t *testing.T) {
			tt.j.Operation, tt.j.State = operationUpgrade, journalFailed

			require.Equal(t, tt.want, tt.j.madeTooLate(tt.created))
		})
	}
}

// TestStartMigrateUpKeepsTheFirstTime runs migrate up again.
func TestStartMigrateUpKeepsTheFirstTime(t *testing.T) {
	first := time.Date(2026, 12, 25, 3, 0, 0, 0, time.UTC)
	now := first.Add(2 * time.Hour)
	for _, tt := range []struct {
		name string
		j    journal
		want time.Time
	}{
		{name: "the first run", want: now},
		{name: "a second run", j: journal{MigrateUpAt: &first, Steps: []journalStep{{Name: stepMigrate, State: stepDone, At: first.Add(time.Hour)}}}, want: first},
		{name: "a second run, and the journal has only the step", j: journal{Steps: []journalStep{{Name: stepMigrate, State: stepDone, At: first}}}, want: first},
	} {
		t.Run(tt.name, func(t *testing.T) {
			tt.j.startMigrateUp(now)

			require.Equal(t, tt.want, *tt.j.MigrateUpAt)
			require.Equal(t, journalStep{Name: stepMigrate, State: stepStarted, At: now}, tt.j.step(stepMigrate))
		})
	}
}

// TestResumeWithoutTheDatabasesAfterTheMigrations resumes an upgrade after
// migrate up with a backup that fails, then with the command that the error names.
func TestResumeWithoutTheDatabasesAfterTheMigrations(t *testing.T) {
	setForTest(t, &dumpRetryDelay, 0)
	chart := chartArchive(t, map[string]string{"export-secrets.sh": exportScript})
	fixture, _ := backupFixture(t)
	c := newUpgradeCluster(t, chart, filepath.Join(fixture, "cert.pem"))
	_, err := c.upgrade(t, helmWorks, "", false)
	require.NoError(t, err)
	kill := slices.Index(c.events(t), "journal quiesce done") + 1
	require.Positive(t, kill)
	c = newUpgradeCluster(t, chart, filepath.Join(fixture, "cert.pem"))
	c.set(t, "kill", strconv.Itoa(kill))
	_, err = c.upgrade(t, helmWorks, "", false)
	require.Error(t, err)
	c.revive(t)
	c.unlock(t)
	c.edit(t, func(j *journal) { j.record(stepMigrate, stepDone, "", time.Now()) })
	c.set(t, "broken", "pg-tool dump")
	_, err = c.upgrade(t, helmWorks, "", true)
	require.ErrorIs(t, err, ErrCommand)
	require.ErrorContains(t, err, "upgrade --resume --apply --chart "+chart+" --backup-skip-databases")

	c.skipDatabases = true
	printed, err := c.upgrade(t, helmWorks, "", true)

	require.NoError(t, err, "%s", printed)
	require.Equal(t, journalDone, c.journal(t).State)
	workloads, locked := c.state(t)
	require.Equal(t, "running", workloads)
	require.False(t, locked)
}

// TestResumeBeforeTheMigrationsKeepsTheDatabasesInTheBackup refuses to leave the databases
// out of the backup of an upgrade that was killed before its migrations, and
// changes nothing.
func TestResumeBeforeTheMigrationsKeepsTheDatabasesInTheBackup(t *testing.T) {
	chart := chartArchive(t, map[string]string{"export-secrets.sh": exportScript})
	fixture, _ := backupFixture(t)
	c := newUpgradeCluster(t, chart, filepath.Join(fixture, "cert.pem"))
	_, err := c.upgrade(t, helmWorks, "", false)
	require.NoError(t, err)
	kill := slices.Index(c.events(t), "journal quiesce done") + 1
	require.Positive(t, kill)
	c = newUpgradeCluster(t, chart, filepath.Join(fixture, "cert.pem"))
	c.set(t, "kill", strconv.Itoa(kill))
	_, err = c.upgrade(t, helmWorks, "", false)
	require.Error(t, err)
	c.revive(t)
	c.unlock(t)
	events, saved := c.events(t), c.journal(t)
	require.False(t, saved.migrationsStarted())

	c.skipDatabases = true
	_, err = c.upgrade(t, helmWorks, "", true)

	require.ErrorIs(t, err, ErrInvalidOption)
	require.ErrorContains(t, err, "only after the migrations started")
	require.Equal(t, events, c.events(t))
	require.Equal(t, saved, c.journal(t))
}

// TestCheckMigratedRelease checks what maintenance off does after migrate up for
// each answer of helm.
func TestCheckMigratedRelease(t *testing.T) {
	const at = "2026-12-01T00:00:00Z"
	status := func(revision int, state, deployed string) response {
		return response{match: "helm*status nullify*", out: fmt.Sprintf(`{"version":%d,"info":{"status":%q,"last_deployed":%q}}`, revision, state, deployed)}
	}
	for _, tt := range []struct {
		name        string
		from        int
		releases    string
		status      response
		wantErr     error
		wantWarning bool
	}{
		{name: "the earlier release", from: 3, releases: installed, status: status(3, "deployed", at), wantErr: ErrUnfinishedJournal},
		{name: "a helm rollback", from: 3, releases: installed, status: status(4, "deployed", "2026-12-02T00:00:00Z")},
		{name: "a helm upgrade that failed", from: 3, releases: installed, status: status(4, "failed", "2026-12-02T00:00:00Z"), wantWarning: true},
		{name: "a release that was installed again", from: 3, releases: installed, status: status(3, "deployed", "2026-12-02T00:00:00Z")},
		{name: "an unknown revision before the upgrade", releases: installed, status: status(3, "deployed", at), wantWarning: true},
		{name: "a release that is gone", from: 3, releases: "[]", status: response{match: "helm*status nullify*", exit: 1, stderr: "Error: release: not found"}},
		{name: "helm does not answer", from: 3, releases: installed, status: response{match: "helm*status nullify*", exit: 1, stderr: "Error: timeout"}, wantErr: ErrCommand},
	} {
		t.Run(tt.name, func(t *testing.T) {
			fakeTools(t, []response{tt.status, {match: "helm*list*", out: tt.releases}})
			var stderr bytes.Buffer
			k := testKube()
			k.stderr = &stderr
			j := &journal{Operation: operationUpgrade, State: journalFailed, FromRevision: tt.from, FromDeployed: at, Steps: []journalStep{{Name: stepMigrate, State: stepDone}}}

			err := checkMigratedRelease(t.Context(), k, j)

			require.ErrorIs(t, err, tt.wantErr)
			require.Equal(t, tt.wantWarning, strings.Contains(stderr.String(), "WARNING: this starts the workloads"))
		})
	}
}

// TestResumeBeforeHelmTakesItsOwnBackup resumes an upgrade that was killed after
// its backup, before helm upgrade.
func TestResumeBeforeHelmTakesItsOwnBackup(t *testing.T) {
	chart := chartArchive(t, map[string]string{"export-secrets.sh": exportScript})
	fixture, _ := backupFixture(t)
	tests := []struct {
		name       string
		broken     string
		wantErr    error
		wantState  string
		wantEvents []string
	}{
		{name: "the resume uses a new backup", wantState: journalDone,
			wantEvents: []string{"stop", "backup stopped", "journal backup done", "journal secrets done", "journal upgrade started", "helm", "start"}},
		{name: "the new backup fails", broken: "pg-tool dump", wantErr: ErrCommand, wantState: journalAborted,
			wantEvents: []string{"stop", "journal quiesce done", "journal backup failed", "journal aborted", "start", "wait", "unlock"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			c := newUpgradeCluster(t, chart, filepath.Join(fixture, "cert.pem"))
			_, err := c.upgrade(t, helmWorks, stepSecrets, false)
			require.ErrorIs(t, err, ErrInterrupted)
			taken := slices.Index(c.events(t), "journal backup done") + 1
			c = newUpgradeCluster(t, chart, filepath.Join(fixture, "cert.pem"))
			c.set(t, "kill", strconv.Itoa(taken))
			_, err = c.upgrade(t, helmWorks, "", false)
			require.Error(t, err)
			c.revive(t)
			c.unlock(t)
			earlier := mustRead(t, filepath.Join(c.backups, checksumsFile))
			manifest, err := readBackup(c.backups, false)
			require.NoError(t, err)
			c.set(t, "broken", tt.broken)

			printed, err := c.upgrade(t, helmWorks, "", true)

			require.ErrorIs(t, err, tt.wantErr, "%s", printed)
			require.Subset(t, c.events(t)[taken:], tt.wantEvents)
			require.Equal(t, tt.wantErr != nil, !slices.Contains(c.events(t), "helm"))
			require.Equal(t, tt.wantState, c.journal(t).State)
			require.NoError(t, verifyChecksums(c.backups))
			require.Equal(t, earlier, mustRead(t, filepath.Join(c.backups, checksumsFile)), "the earlier backup stays")
			require.Contains(t, printed, c.backups+" holds the backup of "+manifest.CreatedAt.UTC().Format(time.RFC3339))
			require.Regexp(t, `the new backup of \S+Z goes to `+c.backups+`/resume-\d{8}T\d{6}Z\n`, printed)
		})
	}
}

// TestUpgradeStopsWhenTheJournalCannotBeWritten rejects one write of the journal
// that a later resume needs.
func TestUpgradeStopsWhenTheJournalCannotBeWritten(t *testing.T) {
	chart := chartArchive(t, map[string]string{"export-secrets.sh": exportScript})
	fixture, _ := backupFixture(t)
	const stays = "Run nullify selfhosted maintenance off --apply --force to start them and free the lock"
	tests := []struct {
		name     string
		rejected string
		helm     string
		stopAt   string
		notWant  string
		wantErr  error
		wantText string
	}{
		{name: "the start of helm", rejected: `\"state\":\"started\"`, helm: helmWorks, notWant: "helm", wantErr: ErrCommand, wantText: "record the start of helm upgrade, which did not run"},
		{name: "the end of a run before helm", rejected: `\"state\":\"aborted\"`, helm: helmWorks, stopAt: stepSecrets, notWant: "start", wantErr: ErrMaintenanceKept, wantText: stays},
		{name: "the end of a run in which helm changed nothing", rejected: `\"state\":\"aborted\"`, helm: helmChangesNothing, notWant: "start", wantErr: ErrMaintenanceKept, wantText: stays},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			c := newUpgradeCluster(t, chart, filepath.Join(fixture, "cert.pem"))
			c.set(t, "rejected", tt.rejected)

			_, err := c.upgrade(t, tt.helm, tt.stopAt, false)

			require.ErrorIs(t, err, ErrCommand)
			require.ErrorIs(t, err, tt.wantErr)
			require.ErrorContains(t, err, tt.wantText)
			require.NotContains(t, c.events(t), tt.notWant)
		})
	}
}

func TestNextBackupDir(t *testing.T) {
	now := time.Date(2026, 12, 22, 15, 4, 5, 0, time.UTC)
	tests := []struct {
		name  string
		files []string
		from  string
		want  string
	}{
		{name: "no directory", want: "."},
		{name: "a backup that stopped in its staging directory", files: []string{".nullify-backup/values.yaml"}, want: "."},
		{name: "a complete backup", files: []string{"release.json"}, want: "resume-20261222T150405Z"},
		{name: "an incomplete backup", files: []string{"values.yaml"}, want: "resume-20261222T150405Z"},
		{name: "a second resume", files: []string{"release.json", "resume-20261222T140000Z/release.json"}, from: "resume-20261222T140000Z", want: "resume-20261222T150405Z"},
		{name: "a second resume in the same second", files: []string{"release.json", "resume-20261222T150405Z/release.json"}, from: "resume-20261222T150405Z", want: "resume-20261222T150405Z-2"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			dir := filepath.Join(t.TempDir(), "backup")
			for _, file := range tt.files {
				require.NoError(t, os.MkdirAll(filepath.Dir(filepath.Join(dir, file)), 0o700))
				require.NoError(t, os.WriteFile(filepath.Join(dir, file), []byte("{}"), 0o600))
			}

			got, err := nextBackupDir(&kube{stderr: io.Discard}, filepath.Join(dir, tt.from), now)

			require.NoError(t, err)
			require.Equal(t, filepath.Join(dir, tt.want), got)
		})
	}
}

// TestResumeAfterTheMigrationsKeepsTheWorkloadsStopped resumes an upgrade whose
// migrations ran after a run that was killed before helm upgrade. The earlier
// release must not start on the migrated databases.
func TestResumeAfterTheMigrationsKeepsTheWorkloadsStopped(t *testing.T) {
	setForTest(t, &dumpRetryDelay, 0)
	chart := chartArchive(t, map[string]string{"export-secrets.sh": exportScript})
	fixture, _ := backupFixture(t)
	recipient := filepath.Join(fixture, "cert.pem")
	migrated := func(j *journal) { j.record(stepMigrate, stepDone, "", time.Now()) }
	halfMigrated := func(j *journal) { j.record(stepMigrate, stepFailed, "lock timeout", time.Now()) }
	unknownRevision := func(j *journal) {
		migrated(j)
		j.FromRevision, j.FromDeployed = 0, ""
	}
	for _, tt := range []struct {
		name      string
		killAfter string
		change    func(*journal)
		helm      string
		stopAt    string
		broken    string
		wantErr   error
		// wantBackup tells that the error names the backup from before the migrations.
		wantBackup bool
	}{
		{name: "a signal in the secrets step", killAfter: "journal backup done", change: migrated, helm: helmWorks, stopAt: stepSecrets, wantErr: ErrInterrupted, wantBackup: true},
		{name: "a signal in the secrets step, revision unknown", killAfter: "journal backup done", change: unknownRevision, helm: helmWorks, stopAt: stepSecrets, wantErr: ErrInterrupted, wantBackup: true},
		{name: "a signal in the secrets step after failed migrations", killAfter: "journal backup done", change: halfMigrated, helm: helmWorks, stopAt: stepSecrets, wantErr: ErrInterrupted, wantBackup: true},
		{name: "helm upgrade fails before its revision", killAfter: "journal backup done", change: migrated, helm: helmChangesNothing, wantErr: ErrNoAutoRollback, wantBackup: true},
		{name: "the backup fails", killAfter: "journal quiesce done", change: migrated, helm: helmWorks, broken: "pg-tool dump", wantErr: ErrCommand},
		{name: "the backup fails, revision unknown", killAfter: "journal quiesce done", change: unknownRevision, helm: helmWorks, broken: "pg-tool dump", wantErr: ErrCommand},
		{name: "a signal after a backup of the migrated databases", killAfter: "journal quiesce done", change: migrated, helm: helmWorks, stopAt: stepSecrets, wantErr: ErrInterrupted},
	} {
		t.Run(tt.name, func(t *testing.T) {
			c := newUpgradeCluster(t, chart, recipient)
			_, err := c.upgrade(t, helmWorks, "", false)
			require.NoError(t, err)
			kill := slices.Index(c.events(t), tt.killAfter) + 1
			require.Positive(t, kill)
			c = newUpgradeCluster(t, chart, recipient)
			c.set(t, "kill", strconv.Itoa(kill))
			_, err = c.upgrade(t, helmWorks, "", false)
			require.Error(t, err)
			c.revive(t)
			c.unlock(t)
			c.edit(t, tt.change)
			c.set(t, "broken", tt.broken)

			_, err = c.upgrade(t, tt.helm, tt.stopAt, true)

			require.ErrorIs(t, err, tt.wantErr)
			require.ErrorIs(t, err, ErrMaintenanceKept)
			require.Equal(t, tt.wantBackup, strings.Contains(err.Error(), "rollback --backup"))
			require.Equal(t, "stopped", strings.TrimSpace(string(mustRead(t, filepath.Join(c.dir, "workloads")))), "%v\n%v", err, c.events(t))
			require.True(t, c.journal(t).unfinished())
		})
	}
}

// TestLaterResumeKeepsNoRollback resumes with --no-rollback, then with the
// command that the error prints. helm upgrade fails before its revision each time.
func TestLaterResumeKeepsNoRollback(t *testing.T) {
	setForTest(t, &dumpRetryDelay, 0)
	chart := chartArchive(t, map[string]string{"export-secrets.sh": exportScript})
	fixture, _ := backupFixture(t)
	c := newUpgradeCluster(t, chart, filepath.Join(fixture, "cert.pem"))
	_, err := c.upgrade(t, helmWorks, "", false)
	require.NoError(t, err)
	kill := slices.Index(c.events(t), "journal backup done") + 1
	require.Positive(t, kill)
	c = newUpgradeCluster(t, chart, filepath.Join(fixture, "cert.pem"))
	c.set(t, "kill", strconv.Itoa(kill))
	_, err = c.upgrade(t, helmWorks, "", false)
	require.Error(t, err)
	c.revive(t)
	c.unlock(t)
	c.noRollback = true
	_, err = c.upgrade(t, helmChangesNothing, "", true)
	require.ErrorIs(t, err, ErrCommand)
	c.noRollback = false

	_, err = c.upgrade(t, helmChangesNothing, "", true)

	require.ErrorIs(t, err, ErrCommand)
	require.True(t, c.journal(t).NoRollback)
	workloads, _ := c.state(t)
	require.Equal(t, "stopped", workloads, "%v", c.events(t))
}

// TestMigrateUpKilledDuringItsJob kills migrate up --resume while its Job runs.
// An earlier migrate up of the same upgrade failed.
// Neither a resume nor maintenance off --force starts the earlier release on the
// migrated databases, until a helm rollback after a restore of the snapshot.
func TestMigrateUpKilledDuringItsJob(t *testing.T) {
	setForTest(t, &dumpRetryDelay, 0)
	t.Setenv("K8S_CONTEXT", "prod")
	chart := chartArchive(t, map[string]string{"export-secrets.sh": exportScript})
	fixture, _ := backupFixture(t)
	off := func(t *testing.T, _ *upgradeCluster) error {
		return maintenanceOff(t.Context(), testKube(), "45m", true)
	}
	for _, tt := range []struct {
		name          string
		next          func(*testing.T, *upgradeCluster) error
		wantErr       error
		wantWorkloads string
	}{
		{name: "maintenance off --force", next: off, wantErr: ErrUnfinishedJournal, wantWorkloads: "stopped"},
		{name: "maintenance off --force after the unlock", wantErr: ErrUnfinishedJournal, wantWorkloads: "stopped",
			next: func(t *testing.T, c *upgradeCluster) error {
				c.unlock(t)
				require.NotContains(t, c.journal(t).nextStep(testKube()), "or end it with")
				return off(t, c)
			}},
		{name: "upgrade --resume that stops before helm upgrade", wantErr: ErrInterrupted, wantWorkloads: "stopped",
			next: func(t *testing.T, c *upgradeCluster) error {
				c.unlock(t)
				_, err := c.upgrade(t, helmWorks, stepSecrets, true)
				return err
			}},
		{name: "maintenance off --force after a helm rollback", wantWorkloads: "running",
			next: func(t *testing.T, c *upgradeCluster) error {
				c.unlock(t)
				c.set(t, "revision", "4")
				return off(t, c)
			}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			stoppedUpgrade := func() *upgradeCluster {
				rendered := response{match: "helm*--set advanced.migrations.command=up --dry-run=client*", out: strings.Replace(migrationManifest, "COMMAND", "up", 1)}
				c := newUpgradeCluster(t, chart, filepath.Join(fixture, "cert.pem"), rendered)
				_, err := c.upgrade(t, helmWorks, "", false)
				require.NoError(t, err)
				kill := slices.Index(c.events(t), "journal backup done") + 1
				require.Positive(t, kill)
				c = newUpgradeCluster(t, chart, filepath.Join(fixture, "cert.pem"), rendered)
				c.set(t, "kill", strconv.Itoa(kill))
				_, err = c.upgrade(t, helmWorks, "", false)
				require.Error(t, err)
				c.revive(t)
				c.unlock(t)
				c.edit(t, func(j *journal) { j.record(stepMigrate, stepFailed, "lock timeout", time.Now()) })
				return c
			}
			migrate := "selfhosted migrate up --resume --apply --chart " + chart
			c := stoppedUpgrade()
			printed, err := runCommand(t, migrate)
			require.NoError(t, err, "%s", printed)
			kill := slices.Index(c.events(t), "migrate up") + 1
			require.Positive(t, kill)
			c = stoppedUpgrade()
			c.set(t, "kill", strconv.Itoa(kill))
			_, err = runCommand(t, migrate)
			require.Error(t, err)
			c.revive(t)

			err = tt.next(t, c)

			require.ErrorIs(t, err, tt.wantErr)
			workloads, _ := c.state(t)
			require.Equal(t, tt.wantWorkloads, workloads, "%v", c.events(t))
		})
	}
}
