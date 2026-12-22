package operator

import (
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

const (
	startAgain   = "selfhosted maintenance off --apply --force"
	endWindow    = "selfhosted maintenance off --apply"
	removeLock   = "selfhosted maintenance unlock --force"
	restoreAgain = "selfhosted restore again"
)

// outcome is the state of a release after a run that did not finish: said is the
// command that the error of the run names first, and next the one that the next
// command names, or "" when nothing is open.
type outcome struct {
	workloads string
	locked    bool
	said      string
	next      string
}

// boundary has the outcome of an operation that ends after event: killed, with
// an error of the call that made the event, or without a connection to the
// cluster from there on.
type boundary struct {
	event                   string
	killed, failed, offline outcome
}

// endings are the ways in which a run ends early: the text of the calls that
// fail after the event, and the command that the error of the run names. A
// killed run prints nothing.
var endings = []struct {
	name  string
	death string
	said  *regexp.Regexp
	want  func(boundary) outcome
}{
	{name: "killed", death: "error: the run was killed\n", said: regexp.MustCompile("^$"), want: func(b boundary) outcome { return b.killed }},
	{name: "failed", said: printedCommand, want: func(b boundary) outcome { return b.failed }},
	{name: "offline", death: noConnection, said: printedCommand, want: func(b boundary) outcome { return b.offline }},
}

const noConnection = "Unable to connect to the server: dial tcp: lookup api.test: no such host\n"

// printedCommand finds a command that continues or ends an operation in the text
// of the CLI.
var printedCommand = regexp.MustCompile(`selfhosted (?:maintenance (?:off|unlock)(?: --[a-z]+)+|(?:restore|rollback) again|upgrade --resume --apply)`)

// state returns whether the workloads run or are stopped, and whether a Lease
// holds the release.
func (c *upgradeCluster) state(t *testing.T) (workloads string, locked bool) {
	t.Helper()
	workloads = strings.TrimSpace(string(mustRead(t, filepath.Join(c.dir, "workloads"))))
	return workloads, len(mustRead(t, filepath.Join(c.dir, "lease"))) > 0
}

// requireRuns checks that the release runs, with its CronJobs, and is free.
func (c *upgradeCluster) requireRuns(t *testing.T) {
	t.Helper()
	workloads, locked := c.state(t)
	require.Equal(t, "running", workloads)
	require.False(t, locked)
	require.Equal(t, "active", strings.TrimSpace(string(mustRead(t, filepath.Join(c.dir, "cronjobs")))))
}

// runCommand runs a command of the CLI as an operator types it. DIR stands for a
// new folder.
func runCommand(t *testing.T, command string) (string, error) {
	t.Helper()
	args := strings.Fields(strings.ReplaceAll(command, "DIR", filepath.Join(t.TempDir(), "backup")))
	out, printed, err := runSelfhosted(t, Options{}, args[1:]...)
	return out + printed, err
}

// noReconnect ends an operation at the first call that does not reach the
// cluster.
func noReconnect(t *testing.T) {
	t.Helper()
	saved := reconnectLimit
	reconnectLimit = 0
	t.Cleanup(func() { reconnectLimit = saved })
}

// TestAnUnfinishedRunNamesTheWayOut ends each operation after each change that
// it makes to the cluster. The status and a command that is refused then name
// the same command. It works as printed, and in the end the workloads and the
// CronJobs run and the lock is free.
func TestAnUnfinishedRunNamesTheWayOut(t *testing.T) {
	noReconnect(t)
	chart := chartArchive(t, map[string]string{"export-secrets.sh": exportScript})
	fixture, key := backupFixture(t)
	require.NoError(t, os.WriteFile(filepath.Join(fixture, "databases", "nullify.dump"), []byte("dump 0"), 0o600))
	backupArgs := "selfhosted backup --dir DIR --recipient " + filepath.Join(fixture, "cert.pem") + " --chart " + chart + " --apply"
	restoreArgs := "selfhosted restore --from " + fixture + " --secrets-key " + key + " --chart " + chart + " --apply --yes --confirm-release " + testConfirmation
	// ways has the commands that follow each printed command. With nothing
	// open, the maintenance on of the test opened a window.
	ways := map[string][]string{
		"":           {endWindow},
		endWindow:    {endWindow},
		startAgain:   {startAgain},
		restoreAgain: {restoreArgs},
		removeLock:   {removeLock, removeLock + " --apply --yes --confirm-release " + testConfirmation, restoreArgs},
	}
	free := outcome{workloads: "running"}
	tests := []struct {
		name       string
		args       string
		boundaries []boundary
	}{
		{name: "backup --quiesce", args: backupArgs + " --quiesce", boundaries: []boundary{
			{event: "lock",
				killed:  outcome{workloads: "running", locked: true, next: startAgain},
				failed:  free,
				offline: outcome{workloads: "running", locked: true, next: startAgain}},
			{event: "journal",
				killed:  outcome{workloads: "running", locked: true, next: startAgain},
				failed:  free,
				offline: outcome{workloads: "running", locked: true, said: startAgain, next: startAgain}},
			{event: "suspend",
				killed:  outcome{workloads: "running", locked: true, next: startAgain},
				failed:  free,
				offline: outcome{workloads: "running", locked: true, said: startAgain, next: startAgain}},
			{event: "stop",
				killed:  outcome{workloads: "stopped", locked: true, next: startAgain},
				failed:  free,
				offline: outcome{workloads: "stopped", locked: true, said: startAgain, next: startAgain}},
			{event: "journal quiesce done",
				killed:  outcome{workloads: "stopped", locked: true, next: startAgain},
				failed:  free,
				offline: outcome{workloads: "stopped", locked: true, said: startAgain, next: startAgain}},
			{event: "backup stopped",
				killed:  outcome{workloads: "stopped", locked: true, next: startAgain},
				failed:  free,
				offline: outcome{workloads: "stopped", locked: true, said: startAgain, next: startAgain}},
			{event: "journal backup done",
				killed:  outcome{workloads: "stopped", locked: true, next: startAgain},
				failed:  free,
				offline: outcome{workloads: "stopped", locked: true, said: startAgain, next: startAgain}},
			{event: "start",
				killed:  outcome{workloads: "running", locked: true, next: startAgain},
				failed:  outcome{workloads: "running", locked: true, said: startAgain, next: startAgain},
				offline: outcome{workloads: "running", locked: true, said: startAgain, next: startAgain}},
			{event: "wait",
				killed:  outcome{workloads: "running", locked: true, next: startAgain},
				failed:  outcome{workloads: "running", locked: true, said: startAgain, next: startAgain},
				offline: outcome{workloads: "running", locked: true, said: startAgain, next: startAgain}},
			{event: "resume",
				killed:  outcome{workloads: "running", locked: true, next: startAgain},
				failed:  outcome{workloads: "running", locked: true, said: startAgain, next: startAgain},
				offline: outcome{workloads: "running", locked: true, said: startAgain, next: startAgain}},
			{event: "journal resume done",
				killed:  outcome{workloads: "running", locked: true, next: startAgain},
				failed:  outcome{workloads: "running", said: startAgain},
				offline: outcome{workloads: "running", locked: true, said: startAgain, next: startAgain}},
			{event: "unlock",
				killed:  free,
				failed:  outcome{workloads: "running", said: startAgain},
				offline: outcome{workloads: "running", said: startAgain}},
		}},
		{name: "backup", args: backupArgs, boundaries: []boundary{
			{event: "backup running",
				killed:  free,
				failed:  free,
				offline: free},
		}},
		{name: "maintenance on", args: "selfhosted maintenance on --apply", boundaries: []boundary{
			{event: "lock",
				killed:  outcome{workloads: "running", locked: true, next: startAgain},
				failed:  outcome{workloads: "stopped", locked: true, next: endWindow},
				offline: outcome{workloads: "running", locked: true, next: startAgain}},
			{event: "journal",
				killed:  outcome{workloads: "running", locked: true, next: startAgain},
				failed:  free,
				offline: outcome{workloads: "running", locked: true, said: startAgain, next: startAgain}},
			{event: "suspend",
				killed:  outcome{workloads: "running", locked: true, next: startAgain},
				failed:  free,
				offline: outcome{workloads: "running", locked: true, said: startAgain, next: startAgain}},
			{event: "stop",
				killed:  outcome{workloads: "stopped", locked: true, next: startAgain},
				failed:  free,
				offline: outcome{workloads: "stopped", locked: true, said: startAgain, next: startAgain}},
			{event: "journal quiesce done",
				killed:  outcome{workloads: "stopped", locked: true, next: endWindow},
				failed:  outcome{workloads: "stopped", locked: true, said: startAgain, next: endWindow},
				offline: outcome{workloads: "stopped", locked: true, said: startAgain, next: endWindow}},
		}},
		{name: "restore", args: restoreArgs, boundaries: []boundary{
			{event: "lock",
				killed:  outcome{workloads: "running", locked: true, next: removeLock},
				failed:  free,
				offline: outcome{workloads: "running", locked: true, next: removeLock}},
			{event: "journal",
				killed:  outcome{workloads: "running", locked: true, next: removeLock},
				failed:  free,
				offline: outcome{workloads: "running", locked: true, said: removeLock, next: removeLock}},
			{event: "journal secrets done",
				killed:  outcome{workloads: "running", locked: true, next: removeLock},
				failed:  outcome{workloads: "running", locked: true, said: restoreAgain, next: restoreAgain},
				offline: outcome{workloads: "running", locked: true, said: removeLock, next: removeLock}},
			{event: "suspend",
				killed:  outcome{workloads: "running", locked: true, next: removeLock},
				failed:  outcome{workloads: "running", locked: true, said: restoreAgain, next: restoreAgain},
				offline: outcome{workloads: "running", locked: true, said: removeLock, next: removeLock}},
			{event: "stop",
				killed:  outcome{workloads: "stopped", locked: true, next: removeLock},
				failed:  outcome{workloads: "stopped", locked: true, said: restoreAgain, next: restoreAgain},
				offline: outcome{workloads: "stopped", locked: true, said: removeLock, next: removeLock}},
			{event: "journal quiesce done",
				killed:  outcome{workloads: "stopped", locked: true, next: removeLock},
				failed:  outcome{workloads: "stopped", locked: true, said: restoreAgain, next: restoreAgain},
				offline: outcome{workloads: "stopped", locked: true, said: removeLock, next: removeLock}},
			{event: "journal quiesce done",
				killed:  outcome{workloads: "stopped", locked: true, next: removeLock},
				failed:  outcome{workloads: "stopped", locked: true, said: restoreAgain, next: restoreAgain},
				offline: outcome{workloads: "stopped", locked: true, said: removeLock, next: removeLock}},
			{event: "restore 0",
				killed:  outcome{workloads: "stopped", locked: true, next: removeLock},
				failed:  outcome{workloads: "stopped", locked: true, said: restoreAgain, next: restoreAgain},
				offline: outcome{workloads: "stopped", locked: true, said: removeLock, next: removeLock}},
			{event: "journal restore done",
				killed:  outcome{workloads: "stopped", locked: true, next: removeLock},
				failed:  outcome{workloads: "stopped", locked: true, said: restoreAgain, next: restoreAgain},
				offline: outcome{workloads: "stopped", locked: true, said: removeLock, next: removeLock}},
			{event: "helm",
				killed:  outcome{workloads: "stopped", locked: true, next: removeLock},
				failed:  outcome{workloads: "stopped", locked: true, said: restoreAgain, next: restoreAgain},
				offline: outcome{workloads: "stopped", locked: true, said: removeLock, next: removeLock}},
			{event: "start",
				killed:  outcome{workloads: "running", locked: true, next: removeLock},
				failed:  outcome{workloads: "running", locked: true, said: restoreAgain, next: restoreAgain},
				offline: outcome{workloads: "running", locked: true, said: removeLock, next: removeLock}},
			{event: "journal upgrade done",
				killed:  outcome{workloads: "running", locked: true, next: removeLock},
				failed:  outcome{workloads: "running", locked: true, said: restoreAgain, next: restoreAgain},
				offline: outcome{workloads: "running", locked: true, said: removeLock, next: removeLock}},
			{event: "resume",
				killed:  outcome{workloads: "running", locked: true, next: removeLock},
				failed:  outcome{workloads: "running", locked: true, said: restoreAgain, next: restoreAgain},
				offline: outcome{workloads: "running", locked: true, said: removeLock, next: removeLock}},
			{event: "journal resume done",
				killed:  outcome{workloads: "running", locked: true, next: removeLock},
				failed:  outcome{workloads: "running", locked: true, said: restoreAgain, next: restoreAgain},
				offline: outcome{workloads: "running", locked: true, said: removeLock, next: removeLock}},
			{event: "journal resume done",
				killed:  outcome{workloads: "running", locked: true, next: startAgain},
				failed:  outcome{workloads: "running", locked: true, said: removeLock, next: startAgain},
				offline: outcome{workloads: "running", locked: true, said: removeLock, next: startAgain}},
			{event: "unlock",
				killed:  free,
				failed:  outcome{workloads: "running", said: startAgain},
				offline: outcome{workloads: "running", said: startAgain}},
		}},
	}
	for _, tt := range tests {
		cluster := func(t *testing.T, kill int, death string) *upgradeCluster {
			c := newUpgradeCluster(t, chart, "", response{match: "helm*show chart*", out: "version: 1.2.0\n"},
				response{match: "kubectl*get secret nullify-generated*", out: `{"metadata":{"name":"nullify-generated","labels":{"app.kubernetes.io/instance":"nullify"}},"data":{"k":"eA=="}}`},
				response{match: "kubectl*exec*-v databases=nullify*", out: "0\n"})
			testHome(t)
			t.Setenv("K8S_CONTEXT", "prod")
			c.set(t, "result", helmWorks)
			c.set(t, "cronjobs", "active")
			c.set(t, "death", death)
			c.set(t, "kill", strconv.Itoa(kill))
			return c
		}

		t.Run(tt.name, func(t *testing.T) {
			c := cluster(t, 0, "")
			printed, err := runCommand(t, tt.args)
			require.NoError(t, err, printed)
			events := make([]string, 0, len(tt.boundaries))
			for _, b := range tt.boundaries {
				events = append(events, b.event)
			}
			require.Equal(t, events, c.events(t), "the table has each change of the operation")
		})
		for i, b := range tt.boundaries {
			for _, ending := range endings {
				t.Run(fmt.Sprintf("%s, %s after %d %s", tt.name, ending.name, i+1, b.event), func(t *testing.T) {
					c := cluster(t, i+1, ending.death)
					_, runErr := runCommand(t, tt.args)
					c.revive(t)

					workloads, locked := c.state(t)
					status, err := runCommand(t, "selfhosted maintenance status")
					require.NoError(t, err)
					got := outcome{workloads: workloads, locked: locked, said: ending.said.FindString(fmt.Sprint(runErr)), next: printedCommand.FindString(status)}
					want := ending.want(b)
					require.Equal(t, want, got, "%v\n%s", runErr, status)

					_, err = runCommand(t, "selfhosted maintenance on --apply")
					require.Equal(t, want.next, printedCommand.FindString(fmt.Sprint(err)), "%v", err)
					for _, command := range ways[want.next] {
						printed, err := runCommand(t, command)
						require.NoError(t, err, "%s: %s", command, printed)
					}
					c.requireRuns(t)
				})
			}
		}
	}
}

// TestAnUpgradeOrRollbackThatEndsEarlyNamesTheWayOut ends an upgrade, and the
// rollback that a failed upgrade starts, after a change to the cluster.
func TestAnUpgradeOrRollbackThatEndsEarlyNamesTheWayOut(t *testing.T) {
	noReconnect(t)
	chart := chartArchive(t, map[string]string{"export-secrets.sh": exportScript})
	fixture, _ := backupFixture(t)
	resume := func(c *upgradeCluster) error {
		_, err := c.upgrade(t, helmWorks, "", true)
		return err
	}
	rollbackAgain := func(c *upgradeCluster) error {
		_, err := runCommand(t, "selfhosted rollback --backup "+c.backups+" --apply --yes --confirm-release "+testConfirmation)
		return err
	}
	unlock := []string{removeLock, removeLock + " --apply --yes --confirm-release " + testConfirmation}
	tests := []struct {
		name  string
		helm  string
		event string
		death string
		want  outcome
		// commands follow the printed command, and then continues.
		commands []string
		then     func(*upgradeCluster) error
	}{
		{name: "an upgrade that lost the connection in helm upgrade", helm: helmWorks, event: "helm", death: noConnection,
			want: outcome{workloads: "stopped", locked: true, said: removeLock, next: removeLock}, commands: unlock, then: resume},
		{name: "an upgrade that lost the connection when it ended", helm: helmWorks, event: "journal resume done", death: noConnection,
			want: outcome{workloads: "running", locked: true, said: removeLock, next: removeLock}, commands: unlock, then: resume},
		{name: "a rollback that lost the connection in helm rollback", helm: helmFails, event: "helm rollback", death: noConnection,
			want: outcome{workloads: "stopped", locked: true, said: removeLock, next: removeLock}, commands: unlock, then: rollbackAgain},
		{name: "a rollback that failed in helm rollback", helm: helmFails, event: "helm rollback",
			want: outcome{workloads: "stopped", locked: true, said: "selfhosted rollback again", next: "selfhosted rollback again"}, then: rollbackAgain},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			testHome(t)
			t.Setenv("K8S_CONTEXT", "prod")
			c := newUpgradeCluster(t, chart, filepath.Join(fixture, "cert.pem"))
			_, _ = c.upgrade(t, tt.helm, "", false)
			kill := slices.Index(c.events(t), tt.event) + 1
			require.Positive(t, kill, "%v", c.events(t))
			c = newUpgradeCluster(t, chart, filepath.Join(fixture, "cert.pem"))
			c.set(t, "cronjobs", "active")
			c.set(t, "death", tt.death)
			c.set(t, "kill", strconv.Itoa(kill))

			_, runErr := c.upgrade(t, tt.helm, "", false)

			c.revive(t)
			workloads, locked := c.state(t)
			status, err := runCommand(t, "selfhosted maintenance status")
			require.NoError(t, err)
			require.Equal(t, tt.want, outcome{workloads: workloads, locked: locked, said: printedCommand.FindString(fmt.Sprint(runErr)), next: printedCommand.FindString(status)}, "%v\n%s", runErr, status)
			for _, command := range tt.commands {
				printed, err := runCommand(t, command)
				require.NoError(t, err, printed)
			}
			require.NoError(t, tt.then(c))
			c.requireRuns(t)
		})
	}
}

// TestAShortLossOfTheConnection loses the connection in an operation that holds
// the lock, and gets it back.
func TestAShortLossOfTheConnection(t *testing.T) {
	delay := reconnectDelay
	reconnectDelay = 10 * time.Millisecond
	t.Cleanup(func() { reconnectDelay = delay })
	c := newUpgradeCluster(t, "", "")
	c.set(t, "cronjobs", "active")
	c.set(t, "death", noConnection)
	c.set(t, "kill", "4")
	k := testKube()
	k.stderr = &stopWriter{text: "stopped nullify-api", cancel: func() {}}
	go func() {
		for os.Remove(filepath.Join(c.dir, "dead")) != nil {
			time.Sleep(50 * time.Millisecond)
		}
	}()

	require.NoError(t, maintenanceOn(t.Context(), k, "45m", false))

	require.Equal(t, journalHeld, c.journal(t).State)
}

// TestThePreviewOfAWayOutRefusesLikeTheChange compares each preview with its
// change.
func TestThePreviewOfAWayOutRefusesLikeTheChange(t *testing.T) {
	const other = "other@laptop/run-0"
	tests := []struct {
		name    string
		journal journal
		args    string
		wantErr error
		want    string
	}{
		{name: "off, a backup that runs", journal: journal{Operation: operationBackup, Holder: other, State: journalRunning}, args: endWindow, wantErr: ErrMaintenanceLocked, want: startAgain},
		{name: "off, a failed restore", journal: journal{Operation: operationRestore, Holder: other, State: journalFailed}, args: endWindow, wantErr: ErrUnfinishedJournal, want: "--force"},
		{name: "off --force, a backup that runs", journal: journal{Operation: operationBackup, Holder: other, State: journalRunning}, args: startAgain, want: "WARNING: " + other + " holds it"},
		{name: "off --force, a half restored database", journal: journal{Operation: operationRestore, Holder: other, State: journalFailed, LoadStarted: true}, args: startAgain, want: "WARNING: this starts the workloads. That is not safe here"},
		{name: "unlock without the confirmation", journal: journal{Operation: operationRestore, Holder: other, State: journalRunning}, args: removeLock + " --apply --yes", wantErr: ErrNotConfirmable, want: "--confirm-release " + testConfirmation},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var last error
			for _, args := range []string{strings.Replace(tt.args, " --apply", "", 1), tt.args} {
				testHome(t)
				t.Setenv("K8S_CONTEXT", "prod")
				c := newUpgradeCluster(t, "", "")
				c.set(t, "journal", journalConfigMap(t, tt.journal))
				c.set(t, "lease", leaseJSON(t, other, time.Now()))

				printed, err := runCommand(t, args)

				require.Contains(t, printed+fmt.Sprint(err), tt.want, args)
				last = err
			}
			require.ErrorIs(t, last, tt.wantErr)
		})
	}
}

// TestAnInterruptedBackupStartsTheWorkloads sends a signal to backup --quiesce,
// or lets a step of it fail.
func TestAnInterruptedBackupStartsTheWorkloads(t *testing.T) {
	chart := chartArchive(t, map[string]string{"export-secrets.sh": exportScript})
	fixture, _ := backupFixture(t)
	tests := []struct {
		name          string
		signalAt      string
		broken        string
		wantErr       error
		wantText      string
		wantWorkloads string
		wantLocked    bool
		wantState     string
	}{
		{name: "no signal", signalAt: "no such text", wantWorkloads: "running", wantState: journalDone},
		{name: "a signal before the workloads stop", signalAt: "step quiesce", wantErr: ErrInterrupted, wantText: "release nullify runs again", wantWorkloads: "running", wantState: journalAborted},
		{name: "a signal while they stop", signalAt: "stopped nullify-api", wantErr: ErrInterrupted, wantText: "release nullify runs again", wantWorkloads: "running", wantState: journalAborted},
		{name: "a signal in the backup", signalAt: "step backup", wantErr: ErrInterrupted, wantText: "release nullify runs again", wantWorkloads: "running", wantState: journalAborted},
		{name: "a signal while they start", signalAt: "waiting for deployment/nullify-api", wantWorkloads: "running", wantState: journalDone},
		{name: "the dump fails", signalAt: "no such text", broken: "pg-tool dump", wantErr: ErrCommand, wantText: "release nullify runs again", wantWorkloads: "running", wantState: journalAborted},
		{name: "the workloads do not start", signalAt: "no such text", broken: `"replicas":2`, wantErr: ErrCommand, wantText: "keeps the maintenance lock: run nullify " + startAgain, wantWorkloads: "stopped", wantLocked: true, wantState: journalHeld},
		{name: "the workloads do not start after a signal", signalAt: "step backup", broken: `"replicas":2`, wantErr: ErrInterrupted, wantText: "keeps the maintenance lock: run nullify " + startAgain, wantWorkloads: "stopped", wantLocked: true, wantState: journalHeld},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			c := newUpgradeCluster(t, chart, "")
			c.set(t, "broken", tt.broken)
			signals := make(chan os.Signal, 8)
			replaceSignals(t, signals)
			k := testKube()
			k.stderr = &stopWriter{text: tt.signalAt, cancel: func() {
				signals <- syscall.SIGTERM
				time.Sleep(200 * time.Millisecond)
			}}

			err := quiescedBackup(t.Context(), k, backupOptions{chart: chartSource{ref: chart}, recipient: filepath.Join(fixture, "cert.pem"),
				output: filepath.Join(t.TempDir(), "backup"), timeout: "45m", quiesce: true})

			require.ErrorIs(t, err, tt.wantErr)
			require.Contains(t, fmt.Sprint(err), tt.wantText)
			workloads, locked := c.state(t)
			require.Equal(t, tt.wantWorkloads, workloads)
			require.Equal(t, tt.wantLocked, locked)
			require.Equal(t, tt.wantState, c.journal(t).State)
		})
	}
}

// TestABackupThatLostTheLockChangesNothingMore gives the lock to another run
// when the backup starts.
func TestABackupThatLostTheLockChangesNothingMore(t *testing.T) {
	chart := chartArchive(t, map[string]string{"export-secrets.sh": exportScript})
	fixture, _ := backupFixture(t)
	for name, broken := range map[string]string{"the backup is written": "", "the backup fails": "pg-tool dump"} {
		t.Run(name, func(t *testing.T) {
			c := newUpgradeCluster(t, chart, "")
			c.set(t, "broken", broken)
			k := testKube()
			k.stderr = &stopWriter{text: "step backup", cancel: func() { c.set(t, "lease", leaseJSON(t, "other@laptop/run-0", time.Now())) }}

			err := quiescedBackup(t.Context(), k, backupOptions{chart: chartSource{ref: chart}, recipient: filepath.Join(fixture, "cert.pem"),
				output: filepath.Join(t.TempDir(), "backup"), timeout: "45m", quiesce: true})

			require.ErrorIs(t, err, ErrLeaseLost)
			require.ErrorContains(t, err, "Do not use a backup in ")
			require.NotContains(t, c.events(t), "start")
			require.NotContains(t, c.events(t), "unlock")
		})
	}
}

func TestAHeldOperationCatchesAClosedTerminal(t *testing.T) {
	signals, stop := notifySignals()
	defer stop()
	self, err := os.FindProcess(os.Getpid())
	require.NoError(t, err)

	require.NoError(t, self.Signal(syscall.SIGHUP))

	require.Equal(t, syscall.SIGHUP, <-signals)
}
