package operator

import (
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

const (
	startAgain = "selfhosted maintenance off --apply --force"
	endWindow  = "selfhosted maintenance off --apply"
	removeLock = "selfhosted maintenance unlock --force"
)

// boundary is the state of a release whose run was killed after event, and the
// command that the next command prints. next is empty when nothing is open.
type boundary struct {
	event     string
	workloads string
	locked    bool
	next      string
}

// printedCommand finds a command that ends an operation in the text of the CLI.
var printedCommand = regexp.MustCompile(`selfhosted maintenance (?:off|unlock)(?: --[a-z]+)+`)

// workloads returns whether the workloads run or are stopped, and locked
// whether a run or an ended run holds the maintenance lock.
func (c *upgradeCluster) workloads(t *testing.T) (state string, locked bool) {
	t.Helper()
	state = strings.TrimSpace(string(mustRead(t, filepath.Join(c.dir, "workloads"))))
	return state, len(mustRead(t, filepath.Join(c.dir, "lease"))) > 0
}

// TestAKilledRunNamesTheWayOut kills each operation after each change that it
// makes to the cluster. The status and a command that the lock refuses then name
// the same command. It works as printed, and in the end the workloads run and
// the lock is free.
func TestAKilledRunNamesTheWayOut(t *testing.T) {
	chart := chartArchive(t, map[string]string{"export-secrets.sh": exportScript})
	fixture, key := backupFixture(t)
	require.NoError(t, os.WriteFile(filepath.Join(fixture, "databases", "nullify.dump"), []byte("dump 0"), 0o600))
	backupArgs := "selfhosted backup --dir DIR --recipient " + filepath.Join(fixture, "cert.pem") + " --chart " + chart + " --apply"
	restoreArgs := "selfhosted restore --from " + fixture + " --secrets-key " + key + " --chart " + chart + " --apply --yes --confirm-release " + testConfirmation
	// ways has the commands that follow each printed command. With nothing
	// open, the maintenance on of the test opened a window.
	ways := map[string][]string{
		"":         {endWindow},
		endWindow:  {endWindow},
		startAgain: {startAgain},
		removeLock: {removeLock, removeLock + " --apply --yes --confirm-release " + testConfirmation, restoreArgs},
	}
	tests := []struct {
		name       string
		args       string
		boundaries []boundary
	}{
		{name: "backup --quiesce", args: backupArgs + " --quiesce", boundaries: []boundary{
			{event: "lock", workloads: "running", locked: true, next: startAgain},
			{event: "journal", workloads: "running", locked: true, next: startAgain},
			{event: "stop", workloads: "stopped", locked: true, next: startAgain},
			{event: "journal quiesce done", workloads: "stopped", locked: true, next: startAgain},
			{event: "backup stopped", workloads: "stopped", locked: true, next: startAgain},
			{event: "journal backup done", workloads: "stopped", locked: true, next: startAgain},
			{event: "start", workloads: "running", locked: true, next: startAgain},
			{event: "wait", workloads: "running", locked: true, next: startAgain},
			{event: "journal resume done", workloads: "running", locked: true, next: startAgain},
			{event: "unlock", workloads: "running"},
		}},
		{name: "backup", args: backupArgs, boundaries: []boundary{
			{event: "backup running", workloads: "running"},
		}},
		{name: "maintenance on", args: "selfhosted maintenance on --apply", boundaries: []boundary{
			{event: "lock", workloads: "running", locked: true, next: startAgain},
			{event: "journal", workloads: "running", locked: true, next: startAgain},
			{event: "stop", workloads: "stopped", locked: true, next: startAgain},
			{event: "journal quiesce done", workloads: "stopped", locked: true, next: endWindow},
		}},
		{name: "restore", args: restoreArgs, boundaries: []boundary{
			{event: "lock", workloads: "running", locked: true, next: removeLock},
			{event: "journal", workloads: "running", locked: true, next: removeLock},
			{event: "journal secrets done", workloads: "running", locked: true, next: removeLock},
			{event: "stop", workloads: "stopped", locked: true, next: removeLock},
			{event: "journal quiesce done", workloads: "stopped", locked: true, next: removeLock},
			{event: "journal quiesce done", workloads: "stopped", locked: true, next: removeLock},
			{event: "restore 0", workloads: "stopped", locked: true, next: removeLock},
			{event: "journal restore done", workloads: "stopped", locked: true, next: removeLock},
			{event: "helm", workloads: "stopped", locked: true, next: removeLock},
			{event: "start", workloads: "running", locked: true, next: removeLock},
			{event: "journal upgrade done", workloads: "running", locked: true, next: removeLock},
			{event: "journal resume done", workloads: "running", locked: true, next: startAgain},
			{event: "unlock", workloads: "running"},
		}},
	}
	for _, tt := range tests {
		cluster := func(t *testing.T, kill int) (*upgradeCluster, func(string) (string, error)) {
			c := newUpgradeCluster(t, chart, "", response{match: "helm*show chart*", out: "version: 1.2.0\n"},
				response{match: "kubectl*exec*-v databases=nullify*", out: "0\n"})
			testHome(t)
			t.Setenv("K8S_CONTEXT", "prod")
			c.set(t, "result", helmWorks)
			c.set(t, "kill", strconv.Itoa(kill))
			return c, func(command string) (string, error) {
				args := strings.Fields(strings.ReplaceAll(command, "DIR", filepath.Join(t.TempDir(), "backup")))
				out, printed, err := runSelfhosted(t, Options{}, args[1:]...)
				return out + printed, err
			}
		}

		t.Run(tt.name, func(t *testing.T) {
			c, run := cluster(t, 0)
			printed, err := run(tt.args)
			require.NoError(t, err, printed)
			events := make([]string, 0, len(tt.boundaries))
			for _, b := range tt.boundaries {
				events = append(events, b.event)
			}
			require.Equal(t, events, c.events(t), "the table has each change of the operation")
		})
		for i, b := range tt.boundaries {
			t.Run(fmt.Sprintf("%s, killed after %d %s", tt.name, i+1, b.event), func(t *testing.T) {
				c, run := cluster(t, i+1)
				_, _ = run(tt.args)
				c.revive(t)

				workloads, locked := c.workloads(t)
				require.Equal(t, b.workloads, workloads)
				require.Equal(t, b.locked, locked)
				status, err := run("selfhosted maintenance status")
				require.NoError(t, err)
				require.Equal(t, b.next, printedCommand.FindString(status), status)
				_, err = run("selfhosted maintenance on --apply")
				require.Equal(t, b.locked, err != nil)
				require.Equal(t, b.next, printedCommand.FindString(fmt.Sprint(err)), "%v", err)

				for _, command := range ways[b.next] {
					printed, err := run(command)
					require.NoError(t, err, "%s: %s", command, printed)
				}
				workloads, locked = c.workloads(t)
				require.Equal(t, "running", workloads)
				require.False(t, locked)
			})
		}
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
			workloads, locked := c.workloads(t)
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
	c := newUpgradeCluster(t, chart, "")
	k := testKube()
	k.stderr = &stopWriter{text: "step backup", cancel: func() { c.set(t, "lease", leaseJSON(t, "other@laptop/run-0", time.Now())) }}

	err := quiescedBackup(t.Context(), k, backupOptions{chart: chartSource{ref: chart}, recipient: filepath.Join(fixture, "cert.pem"),
		output: filepath.Join(t.TempDir(), "backup"), timeout: "45m", quiesce: true})

	require.ErrorIs(t, err, ErrLeaseLost)
	require.ErrorContains(t, err, "Do not use a backup in ")
	require.NotContains(t, c.events(t), "start")
	require.NotContains(t, c.events(t), "unlock")
}

func TestAHeldOperationCatchesAClosedTerminal(t *testing.T) {
	signals, stop := notifySignals()
	defer stop()
	self, err := os.FindProcess(os.Getpid())
	require.NoError(t, err)

	require.NoError(t, self.Signal(syscall.SIGHUP))

	require.Equal(t, syscall.SIGHUP, <-signals)
}
