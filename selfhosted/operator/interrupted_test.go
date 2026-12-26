package operator

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"os/signal"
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
	startAgain    = "selfhosted maintenance off --apply --force"
	endWindow     = "selfhosted maintenance off --apply"
	removeLock    = "selfhosted maintenance unlock --force"
	restoreAgain  = "selfhosted restore --from"
	rollbackAgain = "selfhosted rollback --backup"
)

// outcome is the state of a release after a run that did not finish: said is the
// command that the error of the run names first, next the one that the next
// command names, or "" when nothing is open, and health the maintenance row of
// health, which exits with an error for a FAIL.
type outcome struct {
	workloads string
	locked    bool
	said      string
	next      string
	health    string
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
	{name: "failed", said: printedStep, want: func(b boundary) outcome { return b.failed }},
	{name: "offline", death: noConnection, said: printedStep, want: func(b boundary) outcome { return b.offline }},
}

const noConnection = "Unable to connect to the server: dial tcp: lookup api.test: no such host\n"

// printedStep finds a command that continues or ends an operation in the text
// of the CLI.
var printedStep = regexp.MustCompile(`selfhosted (?:maintenance (?:off|unlock)(?: --[a-z]+)+|restore --from|rollback --backup|upgrade --resume --apply)`)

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
	require.NotContains(t, string(mustRead(t, filepath.Join(c.dir, "toolbox"))), runAnnotation, "the toolbox Pod of the ended run")
}

// maintenanceHealth returns the status of the maintenance row of health.
func maintenanceHealth(t *testing.T) string {
	t.Helper()
	r := &report{out: io.Discard}
	checkMaintenance(t.Context(), testKube(), r)
	return r.results[0].status
}

// targetOfTests are the flags that the CLI adds to each command that it prints
// when K8S_CONTEXT is prod.
const targetOfTests = " --kube-context prod"

// withoutTarget is an error without targetOfTests in its text.
type withoutTarget struct{ error }

func (e withoutTarget) Error() string { return strings.ReplaceAll(e.error.Error(), targetOfTests, "") }

func (e withoutTarget) Unwrap() error { return e.error }

// runCommand runs a command of the CLI as an operator types it. DIR stands for a
// new folder. The result has no targetOfTests, so that the tests compare only the
// commands.
func runCommand(t *testing.T, command string) (string, error) {
	t.Helper()
	args := strings.Fields(strings.ReplaceAll(command, "DIR", filepath.Join(t.TempDir(), "backup")))
	out, printed, err := runSelfhosted(t, Options{}, args[1:]...)
	if err != nil {
		err = withoutTarget{err}
	}
	return strings.ReplaceAll(out+printed, targetOfTests, ""), err
}

// printedNext returns the first next command of maintenance status with all its
// flags, or "".
func printedNext(t *testing.T) string {
	t.Helper()
	status, err := runCommand(t, "selfhosted maintenance status")
	require.NoError(t, err)
	_, next, _ := strings.Cut(status, "next: ")
	return strings.TrimPrefix(printedCommands.FindString(next), "nullify ")
}

// nextOf returns the command of the next line of a status, or "". The lines
// above it can name the commands of the past.
func nextOf(status string) string {
	_, next, _ := strings.Cut(status, "next: ")
	return printedStep.FindString(next)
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
	setForTest(t, &dumpRetryDelay, 0)
	noReconnect(t)
	chart := chartArchive(t, map[string]string{"export-secrets.sh": exportScript})
	fixture, key := backupFixture(t)
	require.NoError(t, os.WriteFile(filepath.Join(fixture, "databases", "nullify.dump"), []byte("dump 0"), 0o600))
	const confirmed = " --apply --yes --confirm-release " + testConfirmation
	backupArgs := "selfhosted backup --dir DIR --recipient " + filepath.Join(fixture, "cert.pem") + " --chart " + chart + " --apply"
	installed := func(*testing.T) (map[string]string, string) { return nil, "" }
	upgraded := func(t *testing.T) (map[string]string, string) {
		c := newUpgradeCluster(t, chart, filepath.Join(fixture, "cert.pem"))
		c.set(t, "cronjobs", "active")
		_, err := c.upgrade(t, helmWorks, "", false)
		require.NoError(t, err)
		journal := strings.ReplaceAll(string(mustRead(t, filepath.Join(c.dir, "journal"))), "me@host/run-", "me@host/upgrade-")
		return map[string]string{"journal": journal, "revision": string(mustRead(t, filepath.Join(c.dir, "revision")))}, c.backups
	}
	free := outcome{workloads: "running", health: statusPass}
	tests := []struct {
		name string
		args string
		// before returns the state of the cluster before the operation, and the
		// backup BACKUP of args.
		before     func(*testing.T) (map[string]string, string)
		boundaries []boundary
	}{
		{name: "backup --quiesce", args: backupArgs + " --quiesce", before: installed, boundaries: []boundary{
			{event: "lock",
				killed:  outcome{workloads: "running", locked: true, next: startAgain, health: statusWarn},
				failed:  free,
				offline: outcome{workloads: "running", locked: true, next: startAgain, health: statusWarn}},
			{event: "journal",
				killed:  outcome{workloads: "running", locked: true, next: startAgain, health: statusWarn},
				failed:  free,
				offline: outcome{workloads: "running", locked: true, said: startAgain, next: startAgain, health: statusWarn}},
			{event: "suspend",
				killed:  outcome{workloads: "running", locked: true, next: startAgain, health: statusFail},
				failed:  free,
				offline: outcome{workloads: "running", locked: true, said: startAgain, next: startAgain, health: statusFail}},
			{event: "stop",
				killed:  outcome{workloads: "stopped", locked: true, next: startAgain, health: statusFail},
				failed:  free,
				offline: outcome{workloads: "stopped", locked: true, said: startAgain, next: startAgain, health: statusFail}},
			{event: "journal quiesce done",
				killed:  outcome{workloads: "stopped", locked: true, next: startAgain, health: statusFail},
				failed:  free,
				offline: outcome{workloads: "stopped", locked: true, said: startAgain, next: startAgain, health: statusFail}},
			{event: "backup stopped",
				killed:  outcome{workloads: "stopped", locked: true, next: startAgain, health: statusFail},
				failed:  free,
				offline: outcome{workloads: "stopped", locked: true, said: startAgain, next: startAgain, health: statusFail}},
			{event: "journal backup done",
				killed:  outcome{workloads: "stopped", locked: true, next: startAgain, health: statusFail},
				failed:  free,
				offline: outcome{workloads: "stopped", locked: true, said: startAgain, next: startAgain, health: statusFail}},
			{event: "start",
				killed:  outcome{workloads: "running", locked: true, next: startAgain, health: statusFail},
				failed:  outcome{workloads: "running", locked: true, said: startAgain, next: startAgain, health: statusFail},
				offline: outcome{workloads: "running", locked: true, said: startAgain, next: startAgain, health: statusFail}},
			{event: "wait",
				killed:  outcome{workloads: "running", locked: true, next: startAgain, health: statusFail},
				failed:  outcome{workloads: "running", locked: true, said: startAgain, next: startAgain, health: statusFail},
				offline: outcome{workloads: "running", locked: true, said: startAgain, next: startAgain, health: statusFail}},
			{event: "resume",
				killed:  outcome{workloads: "running", locked: true, next: startAgain, health: statusWarn},
				failed:  outcome{workloads: "running", locked: true, said: startAgain, next: startAgain, health: statusFail},
				offline: outcome{workloads: "running", locked: true, said: startAgain, next: startAgain, health: statusWarn}},
			{event: "journal resume done",
				killed:  outcome{workloads: "running", locked: true, next: startAgain, health: statusWarn},
				failed:  outcome{workloads: "running", said: startAgain, health: statusPass},
				offline: outcome{workloads: "running", locked: true, said: startAgain, next: startAgain, health: statusWarn}},
			{event: "unlock",
				killed:  free,
				failed:  outcome{workloads: "running", said: startAgain, health: statusPass},
				offline: outcome{workloads: "running", said: startAgain, health: statusPass}},
		}},
		{name: "backup", args: backupArgs, before: installed, boundaries: []boundary{
			{event: "backup running",
				killed:  free,
				failed:  free,
				offline: free},
		}},
		{name: "maintenance on", args: "selfhosted maintenance on --apply", before: installed, boundaries: []boundary{
			{event: "lock",
				killed:  outcome{workloads: "running", locked: true, next: startAgain, health: statusWarn},
				failed:  outcome{workloads: "stopped", locked: true, next: endWindow, health: statusWarn},
				offline: outcome{workloads: "running", locked: true, next: startAgain, health: statusWarn}},
			{event: "journal",
				killed:  outcome{workloads: "running", locked: true, next: startAgain, health: statusWarn},
				failed:  free,
				offline: outcome{workloads: "running", locked: true, said: startAgain, next: startAgain, health: statusWarn}},
			{event: "suspend",
				killed:  outcome{workloads: "running", locked: true, next: startAgain, health: statusFail},
				failed:  free,
				offline: outcome{workloads: "running", locked: true, said: startAgain, next: startAgain, health: statusFail}},
			{event: "stop",
				killed:  outcome{workloads: "stopped", locked: true, next: startAgain, health: statusFail},
				failed:  free,
				offline: outcome{workloads: "stopped", locked: true, said: startAgain, next: startAgain, health: statusFail}},
			{event: "journal quiesce done",
				killed:  outcome{workloads: "stopped", locked: true, next: endWindow, health: statusWarn},
				failed:  outcome{workloads: "stopped", locked: true, said: startAgain, next: endWindow, health: statusWarn},
				offline: outcome{workloads: "stopped", locked: true, said: startAgain, next: endWindow, health: statusWarn}},
		}},
		{name: "restore", args: "selfhosted restore --from " + fixture + " --secrets-key " + key + " --chart " + chart + confirmed, before: installed, boundaries: []boundary{
			{event: "lock",
				killed:  outcome{workloads: "running", locked: true, next: removeLock, health: statusWarn},
				failed:  free,
				offline: outcome{workloads: "running", locked: true, next: removeLock, health: statusWarn}},
			{event: "journal",
				killed:  outcome{workloads: "running", locked: true, next: removeLock, health: statusWarn},
				failed:  free,
				offline: outcome{workloads: "running", locked: true, said: removeLock, next: removeLock, health: statusWarn}},
			{event: "journal secrets done",
				killed:  outcome{workloads: "running", locked: true, next: removeLock, health: statusWarn},
				failed:  outcome{workloads: "running", locked: true, said: restoreAgain, next: restoreAgain, health: statusFail},
				offline: outcome{workloads: "running", locked: true, said: removeLock, next: removeLock, health: statusWarn}},
			{event: "suspend",
				killed:  outcome{workloads: "running", locked: true, next: removeLock, health: statusFail},
				failed:  outcome{workloads: "running", locked: true, said: restoreAgain, next: restoreAgain, health: statusFail},
				offline: outcome{workloads: "running", locked: true, said: removeLock, next: removeLock, health: statusFail}},
			{event: "stop",
				killed:  outcome{workloads: "stopped", locked: true, next: removeLock, health: statusFail},
				failed:  outcome{workloads: "stopped", locked: true, said: restoreAgain, next: restoreAgain, health: statusFail},
				offline: outcome{workloads: "stopped", locked: true, said: removeLock, next: removeLock, health: statusFail}},
			{event: "journal quiesce done",
				killed:  outcome{workloads: "stopped", locked: true, next: removeLock, health: statusFail},
				failed:  outcome{workloads: "stopped", locked: true, said: restoreAgain, next: restoreAgain, health: statusFail},
				offline: outcome{workloads: "stopped", locked: true, said: removeLock, next: removeLock, health: statusFail}},
			{event: "journal quiesce done",
				killed:  outcome{workloads: "stopped", locked: true, next: removeLock, health: statusFail},
				failed:  outcome{workloads: "stopped", locked: true, said: restoreAgain, next: restoreAgain, health: statusFail},
				offline: outcome{workloads: "stopped", locked: true, said: removeLock, next: removeLock, health: statusFail}},
			{event: "restore 0",
				killed:  outcome{workloads: "stopped", locked: true, next: removeLock, health: statusFail},
				failed:  outcome{workloads: "stopped", locked: true, said: restoreAgain, next: restoreAgain, health: statusFail},
				offline: outcome{workloads: "stopped", locked: true, said: removeLock, next: removeLock, health: statusFail}},
			{event: "journal restore done",
				killed:  outcome{workloads: "stopped", locked: true, next: removeLock, health: statusFail},
				failed:  outcome{workloads: "stopped", locked: true, said: restoreAgain, next: restoreAgain, health: statusFail},
				offline: outcome{workloads: "stopped", locked: true, said: removeLock, next: removeLock, health: statusFail}},
			{event: "helm",
				killed:  outcome{workloads: "stopped", locked: true, next: removeLock, health: statusFail},
				failed:  outcome{workloads: "stopped", locked: true, said: restoreAgain, next: restoreAgain, health: statusFail},
				offline: outcome{workloads: "stopped", locked: true, said: removeLock, next: removeLock, health: statusFail}},
			{event: "start",
				killed:  outcome{workloads: "running", locked: true, next: removeLock, health: statusFail},
				failed:  outcome{workloads: "running", locked: true, said: restoreAgain, next: restoreAgain, health: statusFail},
				offline: outcome{workloads: "running", locked: true, said: removeLock, next: removeLock, health: statusFail}},
			{event: "journal upgrade done",
				killed:  outcome{workloads: "running", locked: true, next: removeLock, health: statusFail},
				failed:  outcome{workloads: "running", locked: true, said: restoreAgain, next: restoreAgain, health: statusFail},
				offline: outcome{workloads: "running", locked: true, said: removeLock, next: removeLock, health: statusFail}},
			{event: "resume",
				killed:  outcome{workloads: "running", locked: true, next: removeLock, health: statusWarn},
				failed:  outcome{workloads: "running", locked: true, said: restoreAgain, next: restoreAgain, health: statusFail},
				offline: outcome{workloads: "running", locked: true, said: removeLock, next: removeLock, health: statusWarn}},
			{event: "journal resume done",
				killed:  outcome{workloads: "running", locked: true, next: removeLock, health: statusWarn},
				failed:  outcome{workloads: "running", locked: true, said: restoreAgain, next: restoreAgain, health: statusFail},
				offline: outcome{workloads: "running", locked: true, said: removeLock, next: removeLock, health: statusWarn}},
			{event: "journal resume done",
				killed:  outcome{workloads: "running", locked: true, next: removeLock, health: statusWarn},
				failed:  outcome{workloads: "running", locked: true, said: removeLock, next: removeLock, health: statusWarn},
				offline: outcome{workloads: "running", locked: true, said: removeLock, next: removeLock, health: statusWarn}},
			{event: "unlock",
				killed:  free,
				failed:  outcome{workloads: "running", said: removeLock, health: statusPass},
				offline: outcome{workloads: "running", said: removeLock, health: statusPass}},
		}},
		{name: "rollback", args: "selfhosted rollback --backup BACKUP" + confirmed, before: upgraded, boundaries: []boundary{
			{event: "lock",
				killed:  outcome{workloads: "running", locked: true, next: removeLock, health: statusWarn},
				failed:  free,
				offline: outcome{workloads: "running", locked: true, next: removeLock, health: statusWarn}},
			{event: "journal",
				killed:  outcome{workloads: "running", locked: true, next: removeLock, health: statusWarn},
				failed:  free,
				offline: outcome{workloads: "running", locked: true, said: removeLock, next: removeLock, health: statusWarn}},
			{event: "suspend",
				killed:  outcome{workloads: "running", locked: true, next: removeLock, health: statusFail},
				failed:  free,
				offline: outcome{workloads: "running", locked: true, said: removeLock, next: removeLock, health: statusFail}},
			{event: "stop",
				killed:  outcome{workloads: "stopped", locked: true, next: removeLock, health: statusFail},
				failed:  free,
				offline: outcome{workloads: "stopped", locked: true, said: removeLock, next: removeLock, health: statusFail}},
			{event: "journal quiesce done",
				killed:  outcome{workloads: "stopped", locked: true, next: removeLock, health: statusFail},
				failed:  outcome{workloads: "stopped", locked: true, said: rollbackAgain, next: rollbackAgain, health: statusFail},
				offline: outcome{workloads: "stopped", locked: true, said: removeLock, next: removeLock, health: statusFail}},
			{event: "journal quiesce done",
				killed:  outcome{workloads: "stopped", locked: true, next: removeLock, health: statusFail},
				failed:  outcome{workloads: "stopped", locked: true, said: rollbackAgain, next: rollbackAgain, health: statusFail},
				offline: outcome{workloads: "stopped", locked: true, said: removeLock, next: removeLock, health: statusFail}},
			{event: "restore 7",
				killed:  outcome{workloads: "stopped", locked: true, next: removeLock, health: statusFail},
				failed:  outcome{workloads: "stopped", locked: true, said: rollbackAgain, next: rollbackAgain, health: statusFail},
				offline: outcome{workloads: "stopped", locked: true, said: removeLock, next: removeLock, health: statusFail}},
			{event: "journal restore done",
				killed:  outcome{workloads: "stopped", locked: true, next: removeLock, health: statusFail},
				failed:  outcome{workloads: "stopped", locked: true, said: rollbackAgain, next: rollbackAgain, health: statusFail},
				offline: outcome{workloads: "stopped", locked: true, said: removeLock, next: removeLock, health: statusFail}},
			{event: "helm rollback",
				killed:  outcome{workloads: "stopped", locked: true, next: removeLock, health: statusFail},
				failed:  outcome{workloads: "stopped", locked: true, said: rollbackAgain, next: rollbackAgain, health: statusFail},
				offline: outcome{workloads: "stopped", locked: true, said: removeLock, next: removeLock, health: statusFail}},
			{event: "journal rollback done",
				killed:  outcome{workloads: "stopped", locked: true, next: removeLock, health: statusFail},
				failed:  outcome{workloads: "stopped", locked: true, said: rollbackAgain, next: rollbackAgain, health: statusFail},
				offline: outcome{workloads: "stopped", locked: true, said: removeLock, next: removeLock, health: statusFail}},
			{event: "start",
				killed:  outcome{workloads: "running", locked: true, next: removeLock, health: statusFail},
				failed:  outcome{workloads: "running", locked: true, said: rollbackAgain, next: rollbackAgain, health: statusFail},
				offline: outcome{workloads: "running", locked: true, said: removeLock, next: removeLock, health: statusFail}},
			{event: "wait",
				killed:  outcome{workloads: "running", locked: true, next: removeLock, health: statusFail},
				failed:  outcome{workloads: "running", locked: true, said: rollbackAgain, next: rollbackAgain, health: statusFail},
				offline: outcome{workloads: "running", locked: true, said: removeLock, next: removeLock, health: statusFail}},
			{event: "resume",
				killed:  outcome{workloads: "running", locked: true, next: removeLock, health: statusWarn},
				failed:  outcome{workloads: "running", locked: true, said: rollbackAgain, next: rollbackAgain, health: statusFail},
				offline: outcome{workloads: "running", locked: true, said: removeLock, next: removeLock, health: statusWarn}},
			{event: "journal resume done",
				killed:  outcome{workloads: "running", locked: true, next: removeLock, health: statusWarn},
				failed:  outcome{workloads: "running", locked: true, said: rollbackAgain, next: rollbackAgain, health: statusFail},
				offline: outcome{workloads: "running", locked: true, said: removeLock, next: removeLock, health: statusWarn}},
			{event: "journal resume done",
				killed:  outcome{workloads: "running", locked: true, next: removeLock, health: statusWarn},
				failed:  outcome{workloads: "running", locked: true, said: removeLock, next: removeLock, health: statusWarn},
				offline: outcome{workloads: "running", locked: true, said: removeLock, next: removeLock, health: statusWarn}},
			{event: "unlock",
				killed:  free,
				failed:  outcome{workloads: "running", said: removeLock, health: statusPass},
				offline: outcome{workloads: "running", said: removeLock, health: statusPass}},
		}},
	}
	for _, tt := range tests {
		before, backups := tt.before(t)
		args := strings.ReplaceAll(tt.args, "BACKUP", backups)
		cluster := func(t *testing.T, kill int, death string) *upgradeCluster {
			c := newUpgradeCluster(t, chart, filepath.Join(fixture, "cert.pem"), response{match: "helm*show chart*", out: "version: 1.2.0\n"},
				response{match: "kubectl*get secret nullify-generated*", out: `{"metadata":{"name":"nullify-generated","labels":{"app.kubernetes.io/instance":"nullify"}},"data":{"k":"eA=="}}`})
			testHome(t)
			t.Setenv("K8S_CONTEXT", "prod")
			c.set(t, "result", helmWorks)
			c.set(t, "cronjobs", "active")
			for name, data := range before {
				c.set(t, name, data)
			}
			c.set(t, "death", death)
			c.set(t, "kill", strconv.Itoa(kill))
			return c
		}

		t.Run(tt.name, func(t *testing.T) {
			c := cluster(t, 0, "")
			printed, err := runCommand(t, args)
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
					_, runErr := runCommand(t, args)
					c.revive(t)

					workloads, locked := c.state(t)
					status, err := runCommand(t, "selfhosted maintenance status")
					require.NoError(t, err)
					got := outcome{workloads: workloads, locked: locked, said: ending.said.FindString(fmt.Sprint(runErr)), next: nextOf(status), health: maintenanceHealth(t)}
					want := ending.want(b)
					require.Equal(t, want, got, "%v\n%s", runErr, status)

					_, err = runCommand(t, "selfhosted maintenance on --apply")
					require.Equal(t, want.next, printedStep.FindString(fmt.Sprint(err)), "%v", err)
					// Each next command is run as the status prints it, with the
					// confirmation, until nothing is open.
					confirmations := map[string][]string{
						endWindow:     {""},
						startAgain:    {""},
						restoreAgain:  {confirmed},
						rollbackAgain: {confirmed},
						removeLock:    {"", confirmed},
					}
					for last, next := "", printedNext(t); next != ""; last, next = next, printedNext(t) {
						require.NotEqual(t, last, next, "the command does not end the state")
						for _, confirmation := range confirmations[printedStep.FindString(next)] {
							printed, err := runCommand(t, next+confirmation)
							require.NoError(t, err, "%s: %s", next, printed)
						}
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
	runRollback := func(c *upgradeCluster) error {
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
			want: outcome{workloads: "stopped", locked: true, said: removeLock, next: removeLock, health: statusFail}, commands: unlock, then: resume},
		{name: "an upgrade that lost the connection when it ended", helm: helmWorks, event: "journal resume done", death: noConnection,
			want: outcome{workloads: "running", locked: true, said: removeLock, next: removeLock, health: statusWarn}, commands: unlock, then: resume},
		{name: "a rollback that lost the connection in helm rollback", helm: helmFails, event: "helm rollback", death: noConnection,
			want: outcome{workloads: "stopped", locked: true, said: removeLock, next: removeLock, health: statusFail}, commands: unlock, then: runRollback},
		{name: "a rollback that failed in helm rollback", helm: helmFails, event: "helm rollback",
			want: outcome{workloads: "stopped", locked: true, said: rollbackAgain, next: rollbackAgain, health: statusFail}, then: runRollback},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			testHome(t)
			t.Setenv("K8S_CONTEXT", "prod")
			c := newUpgradeCluster(t, chart, filepath.Join(fixture, "cert.pem"))
			c.set(t, "cronjobs", "active")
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
			require.Equal(t, tt.want, outcome{workloads: workloads, locked: locked, said: printedStep.FindString(fmt.Sprint(runErr)), next: nextOf(status), health: maintenanceHealth(t)}, "%v\n%s", runErr, status)
			for _, command := range tt.commands {
				printed, err := runCommand(t, command)
				require.NoError(t, err, printed)
			}
			require.NoError(t, tt.then(c))
			c.requireRuns(t)
		})
	}
}

// printedCommands finds each command with its flags in the text of the CLI.
var printedCommands = regexp.MustCompile(`nullify (selfhosted(?: [a-z]+)+(?: --[a-z-]+(?: /[^\s,;:()]+)?)+)`)

// printedConfirmation finds the flags that a preview prints to make the change.
var printedConfirmation = regexp.MustCompile(`--confirm-release \S+ --apply`)

// clusterState is what a command can change in the cluster of clusterTool.
type clusterState map[string]string

func (c *upgradeCluster) save(t *testing.T) clusterState {
	t.Helper()
	state := clusterState{}
	for _, name := range []string{"journal", "lease", "workloads", "revision", "cronjobs", "toolbox", "pending", "made"} {
		state[name] = string(mustRead(t, filepath.Join(c.dir, name)))
	}
	return state
}

func (c *upgradeCluster) load(t *testing.T, state clusterState) {
	t.Helper()
	for name, data := range state {
		c.set(t, name, data)
	}
}

// key names the state of the release without the times and the holder of a run.
func (c *upgradeCluster) key(t *testing.T) string {
	t.Helper()
	workloads, locked := c.state(t)
	j := c.journal(t)
	return fmt.Sprint(workloads, locked, string(mustRead(t, filepath.Join(c.dir, "revision"))), string(mustRead(t, filepath.Join(c.dir, "pending"))), string(mustRead(t, filepath.Join(c.dir, "cronjobs"))), j.Operation, j.State, j.Killed, j.LoadStarted, j.RolledBack, stepStates(j))
}

// TestEachPrintedCommandOfAStoppedUpgradeWorks ends an upgrade after each change
// that it makes to the cluster, and runs each command that maintenance status
// prints then, as it is printed, with the confirmation that the CLI tells to
// give. The preflight is left out: the cluster has no answers for it. It goes on
// with the commands of the new state, also after maintenance on, until the
// release runs and nothing is open.
func TestEachPrintedCommandOfAStoppedUpgradeWorks(t *testing.T) {
	setForTest(t, &dumpRetryDelay, 0)
	chart := chartArchive(t, map[string]string{"export-secrets.sh": exportScript})
	fixture, _ := backupFixture(t)
	recipient := filepath.Join(fixture, "cert.pem")
	seen := map[string]bool{}
	ran := map[string]int{}
	for _, first := range upgradeKills(t, chart, recipient) {
		t.Run(strings.ReplaceAll(first.name, ",", ""), func(t *testing.T) {
			testHome(t)
			t.Setenv("K8S_CONTEXT", "prod")
			c := newUpgradeCluster(t, chart, recipient)
			c.set(t, "cronjobs", "active")
			c.set(t, "kill", strconv.Itoa(first.kill))
			_, _ = c.upgrade(t, first.helm, first.stopAt, false)
			c.revive(t)
			c.set(t, "result", helmWorks)

			var follow func(path string)
			follow = func(path string) {
				if len(mustRead(t, filepath.Join(c.dir, "journal"))) == 0 || seen[c.key(t)] {
					return
				}
				seen[c.key(t)] = true
				status, err := runCommand(t, "selfhosted maintenance status")
				require.NoError(t, err, path)
				_, next, open := strings.Cut(status, "next: ")
				if !open {
					c.requireRuns(t)
					return
				}
				commands := printedCommands.FindAllStringSubmatch(next, -1)
				require.NotEmpty(t, commands, "%s: %s", path, status)
				before := c.save(t)
				for _, printed := range commands {
					c.load(t, before)
					command := printed[1]
					yes := strings.Contains(next, "without a terminal, add --yes")
					out, err := runCommand(t, strings.Replace(command, "upgrade ", fmt.Sprintf("upgrade --yes=%t --skip-preflight ", yes), 1))
					require.NoError(t, err, "%s > %s\n%s\n%s", path, command, status, out)
					if !strings.Contains(command, " --apply") {
						require.Contains(t, status, "preview prints how to confirm it")
						out, err = runCommand(t, command+" "+printedConfirmation.FindString(out))
						require.NoError(t, err, "%s > %s\n%s\n%s", path, command, status, out)
					}
					ran[strings.Join(strings.Fields(command)[1:3], " ")]++
					follow(path + " > " + command)
				}
				c.load(t, before)
				_, err = runCommand(t, "selfhosted maintenance on --apply")
				if err != nil {
					require.Regexp(t, printedCommands, err.Error(), path)
					return
				}
				follow(path + " > maintenance on")
			}
			follow(first.name)
		})
	}
	for _, command := range []string{"upgrade --resume", "rollback --backup", "maintenance off", "maintenance unlock"} {
		require.Positive(t, ran[command], "%s: %v", command, ran)
	}
	t.Logf("%d states, commands %v", len(seen), ran)
}

// TestAKilledRunIsNotEndedByAStart checks that no message after the kill of a run
// that can leave the databases or the release half changed names the command that
// starts the workloads.
func TestAKilledRunIsNotEndedByAStart(t *testing.T) {
	tests := []struct {
		operation string
		backup    string
		// fix is the command of doctor --fix after the unlock.
		fix string
	}{
		{operation: operationUpgrade, backup: "/backup", fix: "nullify selfhosted upgrade --resume --apply"},
		{operation: operationRollback, backup: "/my backup", fix: "nullify selfhosted rollback --backup '/my backup'"},
		{operation: operationRestore, backup: "/backup", fix: "nullify selfhosted restore --from /backup"},
		{operation: operationRestore, backup: "20261201T000000Z", fix: "nullify selfhosted restore --stamp 20261201T000000Z"},
	}
	for _, tt := range tests {
		t.Run(tt.operation+" of "+tt.backup, func(t *testing.T) {
			testHome(t)
			t.Setenv("K8S_CONTEXT", "prod")
			c := newUpgradeCluster(t, "", "")
			c.set(t, "journal", journalConfigMap(t, journal{Operation: tt.operation, Holder: "other@laptop/run-0", BackupDir: tt.backup, State: journalRunning, LoadStarted: true}))
			c.set(t, "lease", leaseJSON(t, "other@laptop/run-0", time.Now()))

			for _, command := range []string{"maintenance status", "maintenance on --apply", "maintenance unlock --force --apply --yes --confirm-release " + testConfirmation, "maintenance status"} {
				printed, err := runCommand(t, "selfhosted "+command)

				require.NotContains(t, printed+fmt.Sprint(err), startAgain, command)
			}
			for _, command := range []string{endWindow, strings.TrimSuffix(endWindow, " --apply")} {
				_, err := runCommand(t, command)
				require.ErrorIs(t, err, ErrUnfinishedJournal, command)
				require.NotContains(t, err.Error(), "--force", command)
			}
			state, err := readMaintenanceState(t.Context(), testKube())
			require.NoError(t, err)
			require.Equal(t, tt.fix, state.endCommand())
		})
	}
}

// TestAnEndedRunThatCannotFreeItsLock checks that a script learns that the lock
// stays, whatever stopped the delete.
func TestAnEndedRunThatCannotFreeItsLock(t *testing.T) {
	const holder = "me@host/run-1"
	c := newUpgradeCluster(t, "", "")
	c.set(t, "lease", leaseJSON(t, holder, time.Now()))
	c.set(t, "broken", "delete lease")

	err := freeLock(t.Context(), testKube(), holder, operationBackup)

	require.ErrorIs(t, err, ErrCommand)
	require.ErrorIs(t, err, ErrMaintenanceKept)
}

// TestHealthOfARunThatHoldsTheLock tells a run that renews its lock from one that
// stopped to do so. Health says to wait for a run that still runs, and
// maintenance off refuses to end it without --force.
func TestHealthOfARunThatHoldsTheLock(t *testing.T) {
	const holder = "other@laptop/run-0"
	tests := []struct {
		name     string
		cronJobs string
		renewed  time.Duration
		want     string
		command  string
	}{
		{name: "a live run", cronJobs: "active", renewed: 2 * leaseHeartbeat, want: statusWarn, command: "nullify selfhosted maintenance status"},
		{name: "a live run with suspended CronJobs", cronJobs: "suspended", renewed: 2 * leaseHeartbeat, want: statusFail, command: "nullify selfhosted maintenance status"},
		{name: "three renewals missed", cronJobs: "active", renewed: 4 * leaseHeartbeat, want: statusFail, command: "nullify " + removeLock},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			testHome(t)
			t.Setenv("K8S_CONTEXT", "prod")
			c := newUpgradeCluster(t, "", "")
			c.set(t, "cronjobs", tt.cronJobs)
			c.set(t, "journal", journalConfigMap(t, journal{Operation: operationUpgrade, Holder: holder, State: journalRunning}))
			c.set(t, "lease", leaseJSON(t, holder, time.Now().Add(-tt.renewed)))

			state, err := readMaintenanceState(t.Context(), testKube())
			require.NoError(t, err)
			got := state.judge(t.Context(), testKube())
			_, offErr := runCommand(t, endWindow)

			require.Equal(t, tt.want, got.status)
			require.Contains(t, got.detail, holder+" holds it for upgrade since "+state.Lease.Spec.AcquireTime+"; it renewed the lock at ")
			require.Regexp(t, "^wait for it if it still runs; .* When that run no longer runs, .*"+removeLock, got.fix)
			require.Equal(t, tt.command, state.endCommand())
			require.ErrorIs(t, offErr, ErrMaintenanceLocked)
		})
	}
}

// TestDeleteEndedToolboxes keeps the Pod of the run that has the lock, and a Pod
// of a command without the lock, which can still run.
func TestDeleteEndedToolboxes(t *testing.T) {
	const pods = `{"items":[{"metadata":{"name":"mine","annotations":{"` + runAnnotation + `":"me@host/run-2"}}},` +
		`{"metadata":{"name":"ended","annotations":{"` + runAnnotation + `":"me@host/run-1"}}},{"metadata":{"name":"doctor"}}]}`
	const list = "kubectl --context prod --namespace nullify get pods --selector app.kubernetes.io/instance=nullify,app.kubernetes.io/component=toolbox -o json"
	tests := []struct {
		name string
		pods string
		want []string
	}{
		{name: "no Pod", pods: `{"items":[]}`, want: []string{list}},
		{name: "a Pod of an ended run", pods: pods, want: []string{list, "kubectl --context prod --namespace nullify delete pod ended --ignore-not-found --wait=false"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			calls := fakeTools(t, []response{{match: "kubectl*get pods*", out: tt.pods}})

			deleteEndedToolboxes(t.Context(), testKube(), "me@host/run-2")

			require.Equal(t, tt.want, loggedCalls(t, calls))
		})
	}
}

// TestAPurgeNamesThePodsThatItWaitsFor runs a purge script that waits for a Pod.
func TestAPurgeNamesThePodsThatItWaitsFor(t *testing.T) {
	interval := purgeNoteInterval
	purgeNoteInterval = 10 * time.Millisecond
	t.Cleanup(func() { purgeNoteInterval = interval })
	testHome(t)
	chart := chartFixture(t)
	calls := fakeTools(t, []response{{match: "helm*list*", out: "[]"}, {match: "kubectl*config view*", out: "kind: Config\n"},
		{match: "kubectl*component=toolbox -o json", out: `{"items":[]}`},
		{match: "kubectl*nullify get pods*--output=name", out: "pod/nullify-toolbox-a1b2c3\n"}})
	script := "until grep -q 'recipe-sandbox get pods' '" + calls + "'; do sleep 0.05; done\n"
	require.NoError(t, os.WriteFile(filepath.Join(chart, "scripts", "uninstall-purge.sh"), []byte(script), 0o700))

	stderr := &lockedBuffer{}
	cmd := New(Options{})
	cmd.SetErr(stderr)
	cmd.SetArgs([]string{"uninstall", "--purge", "--apply", "--jobs-namespace", "scan-jobs", "--kube-context", "prod", "--confirm-release", testConfirmation, "--chart", chart})

	err := cmd.ExecuteContext(t.Context())

	printed := stderr.String()
	require.NoError(t, err, printed)
	require.Contains(t, printed, "the purge waits until these Pods in namespace nullify end: pod/nullify-toolbox-a1b2c3")
	require.Contains(t, printed, "kubectl --context prod --namespace nullify delete pod <name>")
	require.NotContains(t, printed, "in namespace scan-jobs end")
}

// TestAShortLossOfTheConnection loses the connection in an operation that holds
// the lock, and gets it back.
func TestAShortLossOfTheConnection(t *testing.T) {
	delay := reconnectDelay
	reconnectDelay = 10 * time.Millisecond
	t.Cleanup(func() { reconnectDelay = delay })
	tests := []struct {
		name  string
		death string
	}{
		{name: "no name for the API server", death: noConnection},
		{name: "kubectl apply on a refused connection", death: `error: error validating "STDIN": error validating data: failed to download openapi: Get "https://127.0.0.1:6443/openapi/v2?timeout=32s": ` +
			"dial tcp 127.0.0.1:6443: connect: connection refused; if you choose to ignore these errors, turn validation off with --validate=false\n"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			c := newUpgradeCluster(t, "", "")
			c.set(t, "cronjobs", "active")
			c.set(t, "death", tt.death)
			c.set(t, "kill", "4")
			k := testKube()
			k.stderr = &stopWriter{text: "stopped nullify-api", cancel: func() {}}
			go func() {
				for os.Remove(filepath.Join(c.dir, "dead")) != nil {
					time.Sleep(50 * time.Millisecond)
				}
			}()

			require.NoError(t, maintenanceOn(t.Context(), k, "45m", windowOptions{}))

			require.Equal(t, journalHeld, c.journal(t).State)
		})
	}
}

// TestARepeatedCallRepeatsNoCallInside checks that a call which reconnect repeats
// does not spend the time limit once more in each try.
func TestARepeatedCallRepeatsNoCallInside(t *testing.T) {
	limit, delay := reconnectLimit, reconnectDelay
	reconnectLimit, reconnectDelay = 100*time.Millisecond, time.Millisecond
	t.Cleanup(func() { reconnectLimit, reconnectDelay = limit, delay })
	lost := errors.New("dial tcp: lookup api.example: no such host")
	tries, calls := 0, 0

	_, err := reconnect(context.WithValue(t.Context(), reconnectKey{}, true), func(ctx context.Context) ([]byte, error) {
		tries++
		return reconnect(ctx, func(context.Context) ([]byte, error) {
			calls++
			return nil, lost
		})
	})

	require.ErrorIs(t, err, lost)
	require.Greater(t, tries, 1)
	require.Equal(t, tries, calls)
}

// TestARollbackAfterAHalfRestoreKeepsTheWorkloadsStopped kills a rollback while
// it restores the databases, unlocks the release, and lets the next rollback fail
// while it stops the workloads.
func TestARollbackAfterAHalfRestoreKeepsTheWorkloadsStopped(t *testing.T) {
	noReconnect(t)
	testHome(t)
	t.Setenv("K8S_CONTEXT", "prod")
	chart := chartArchive(t, map[string]string{"export-secrets.sh": exportScript})
	fixture, _ := backupFixture(t)
	c := newUpgradeCluster(t, chart, filepath.Join(fixture, "cert.pem"))
	c.set(t, "cronjobs", "active")
	_, err := c.upgrade(t, helmWorks, "", false)
	require.NoError(t, err)
	rollback := "selfhosted rollback --backup " + c.backups + " --apply --yes --confirm-release " + testConfirmation
	c.set(t, "events", "")
	c.set(t, "kill", "7")

	_, err = runCommand(t, rollback)

	require.Error(t, err)
	require.Contains(t, c.events(t)[6], "restore ")
	c.revive(t)
	c.unlock(t)
	c.set(t, "broken", "get jobs")
	_, err = runCommand(t, rollback)
	require.ErrorIs(t, err, ErrCommand)
	require.ErrorContains(t, err, "an earlier run stopped while it loaded the databases")
	workloads, locked := c.state(t)
	require.Equal(t, "stopped", workloads)
	require.True(t, locked)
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
		{name: "unlock without the confirmation", journal: journal{Operation: operationRestore, Holder: other, State: journalRunning}, args: removeLock + " --apply --yes", wantErr: ErrNotConfirmable, want: "--confirm-release"},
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

// printedAll finds each command of a message, with the flags of that command.
var printedAll = regexp.MustCompile(`nullify (selfhosted maintenance [a-z]+(?: --[a-z][a-z-]*)*)`)

// TestTheCommandsOfASecondSignalWork runs each command that a second signal
// prints as it is printed, with no terminal. The preview of a command that needs
// a confirmation prints that command complete.
func TestTheCommandsOfASecondSignalWork(t *testing.T) {
	const status = "selfhosted maintenance status"
	const value = " --confirm-release " + testConfirmation + " --apply"
	tests := []struct {
		operation string
		want      []string
		confirm   string
	}{
		{operation: operationBackup, want: []string{status, startAgain}, confirm: status},
		{operation: operationMaintenance, want: []string{status, startAgain}, confirm: status},
		{operation: operationUpgrade, want: []string{status, removeLock}, confirm: removeLock + value},
		{operation: operationRollback, want: []string{status, removeLock}, confirm: removeLock + value},
		{operation: operationRestore, want: []string{status, removeLock}, confirm: removeLock + value},
		{operation: operationMigrate, want: []string{status, removeLock}, confirm: removeLock + value},
		{operation: operationUninstall, want: []string{status, removeLock}, confirm: removeLock + value},
		{operation: operationRotate, want: []string{status, removeLock}, confirm: removeLock + value},
		{operation: operationConfig, want: []string{status, removeLock}, confirm: removeLock + value},
	}
	for _, tt := range tests {
		t.Run(tt.operation, func(t *testing.T) {
			testHome(t)
			t.Setenv("K8S_CONTEXT", "prod")
			c := newUpgradeCluster(t, "", "")
			c.set(t, "journal", journalConfigMap(t, journal{Operation: tt.operation, Holder: "me@laptop/run-0", State: journalRunning}))
			c.set(t, "lease", leaseJSON(t, "me@laptop/run-0", time.Now()))
			signals := make(chan os.Signal, 2)
			replaceSignals(t, signals)
			stderr := &lockedBuffer{}
			sig := catchSignals(t.Context(), stderr, tt.operation)
			signals <- os.Interrupt
			signals <- os.Interrupt
			<-sig.cleanup.Done()
			sig.stop()

			var commands []string
			for _, match := range printedAll.FindAllStringSubmatch(stderr.String(), -1) {
				commands = append(commands, match[1])
			}
			require.Equal(t, tt.want, commands, stderr.String())
			for _, command := range append(commands, tt.confirm) {
				printed, err := runCommand(t, command)
				require.NoError(t, err, "%s: %s", command, printed)
			}
			_, locked := c.state(t)
			require.False(t, locked)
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
		signals       []os.Signal
		signalAt      string
		broken        string
		wantErr       error
		wantText      string
		wantWorkloads string
		wantLocked    bool
		wantState     string
	}{
		{name: "no signal", signalAt: "no such text", wantWorkloads: "running", wantState: journalDone},
		{name: "a signal before the workloads stop", signals: []os.Signal{syscall.SIGTERM}, signalAt: "step quiesce", wantErr: ErrInterrupted, wantText: "release nullify runs again", wantWorkloads: "running", wantState: journalAborted},
		{name: "a signal while they stop", signals: []os.Signal{syscall.SIGTERM}, signalAt: "stopped nullify-api", wantErr: ErrInterrupted, wantText: "release nullify runs again", wantWorkloads: "running", wantState: journalAborted},
		{name: "a signal in the backup", signals: []os.Signal{syscall.SIGTERM}, signalAt: "step backup", wantErr: ErrInterrupted, wantText: "release nullify runs again", wantWorkloads: "running", wantState: journalAborted},
		{name: "a terminal that closes in the backup", signals: []os.Signal{syscall.SIGHUP, syscall.SIGHUP}, signalAt: "step backup", wantErr: ErrInterrupted, wantText: "release nullify runs again", wantWorkloads: "running", wantState: journalAborted},
		{name: "a signal while they start", signals: []os.Signal{syscall.SIGTERM}, signalAt: "waiting for deployment/nullify-api", wantWorkloads: "running", wantState: journalDone},
		{name: "the dump fails", signalAt: "no such text", broken: "pg-tool dump", wantErr: ErrCommand, wantText: "release nullify runs again", wantWorkloads: "running", wantState: journalAborted},
		{name: "the workloads do not start", signalAt: "no such text", broken: `"replicas":2`, wantErr: ErrCommand, wantText: "keeps the maintenance lock: run nullify " + startAgain, wantWorkloads: "stopped", wantLocked: true, wantState: journalHeld},
		{name: "the workloads do not start after a signal", signals: []os.Signal{syscall.SIGTERM}, signalAt: "step backup", broken: `"replicas":2`, wantErr: ErrInterrupted, wantText: "keeps the maintenance lock: run nullify " + startAgain, wantWorkloads: "stopped", wantLocked: true, wantState: journalHeld},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			c := newUpgradeCluster(t, chart, "")
			c.set(t, "broken", tt.broken)
			signals := make(chan os.Signal, 8)
			replaceSignals(t, signals)
			k := testKube()
			k.stderr = &stopWriter{text: tt.signalAt, cancel: func() {
				for _, sig := range tt.signals {
					signals <- sig
				}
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

// TestARunWithoutTheLockStopsOnASignal sends a signal to a command that holds no
// maintenance Lease, when it prints signalAt.
func TestARunWithoutTheLockStopsOnASignal(t *testing.T) {
	testHome(t)
	install := "install --apply --chart /chart --skip-preflight"
	tests := []struct {
		name     string
		args     string
		list     string
		signalAt string
		want     string
		wantNext string
	}{
		{name: "install, before helm", args: install + " -f /tmp/values.yaml", list: "[]", signalAt: "context prod", want: "helm did not start", wantNext: "Next: nullify selfhosted install"},
		{name: "install, while helm runs", args: install + " -f /tmp/values.yaml", list: "[]", signalAt: "installing release nullify", want: "release nullify can be partly installed", wantNext: "Next: nullify selfhosted status"},
		{name: "upgrade --no-maintenance", args: "upgrade --apply --yes --confirm-release " + testConfirmation + " --no-backup --no-maintenance --skip-verify --chart /chart -f /tmp/values.yaml --skip-preflight",
			list: installed, signalAt: "upgrading release nullify", want: "release nullify can be partly upgraded", wantNext: "Next: nullify selfhosted status"},
		{name: "upgrade --no-maintenance, before helm", args: "upgrade --apply --yes --confirm-release " + testConfirmation + " --no-backup --no-maintenance --skip-verify --chart /chart -f /tmp/values.yaml",
			list: installed, signalAt: "step preflight", want: "release nullify was not upgraded", wantNext: "Next: nullify selfhosted upgrade"},
		{name: "backup", args: "backup --apply --skip-databases --dir DIR --recipient CERT --chart CHART",
			list: installed, signalAt: "exporting", want: "No backup was written", wantNext: "Next: nullify selfhosted backup"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			fakeToolsWithInput(t, []response{
				{match: "helm*upgrade*--timeout*", exit: 1},
				{match: "helm*list*", out: tt.list},
				{match: "helm*get metadata*", out: deployed},
				{match: "helm*--dry-run=client*", out: plannedExternal},
				{match: "helm*get values*", out: "{}"},
				{match: "kubectl*get configmap nullify-operator*", out: operator},
				{match: "kubectl*get secret nullify-generated*", out: generatedSecret(t, secretLabels("nullify"))},
			})
			fixture, _ := backupFixture(t)
			dir := filepath.Join(t.TempDir(), "backup")
			chart := chartArchive(t, map[string]string{"export-secrets.sh": "#!/bin/bash\necho exporting >&2\nsleep 1\nexit 1\n"})
			signals := make(chan os.Signal, 1)
			replaceSignals(t, signals)
			output := &stopWriter{text: tt.signalAt, cancel: func() {
				signals <- syscall.SIGTERM
				time.Sleep(200 * time.Millisecond)
			}}
			args := strings.NewReplacer("DIR", dir, "CERT", filepath.Join(fixture, "cert.pem"), "CHART", chart).Replace(tt.args)
			root, _ := commandRoot(t, append([]string{"--kube-context", "prod"}, strings.Fields(args)...)...)
			root.SetOut(output)
			root.SetErr(output)

			err := root.Execute()

			require.ErrorIs(t, err, ErrInterrupted, output.String())
			require.ErrorContains(t, err, tt.want)
			require.ErrorContains(t, err, tt.wantNext)
			require.NoDirExists(t, dir)
		})
	}
}

// TestAStoppedInstallRepeatsWithForce checks the next command of an install
// that already wrote the values file of the wizard.
func TestAStoppedInstallRepeatsWithForce(t *testing.T) {
	ctx, cancel := context.WithCancelCause(t.Context())
	cancel(ErrInterrupted)
	s := &settings{}
	cmd := installCommand(s)

	err := s.failed(cmd, nil, stoppedRun(ctx, errors.New("exit -1"), "helm did not start", "", "force"))

	require.ErrorContains(t, err, "--force")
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

// withoutNohup lets SIGHUP work in a test that nohup started.
func withoutNohup(t *testing.T) {
	t.Helper()
	caught := make(chan os.Signal, 1)
	signal.Notify(caught, syscall.SIGHUP)
	t.Cleanup(func() { signal.Stop(caught) })
}

func TestAHeldOperationCatchesAClosedTerminal(t *testing.T) {
	withoutNohup(t)
	signals, stop := notifySignals()
	defer stop()
	self, err := os.FindProcess(os.Getpid())
	require.NoError(t, err)

	require.NoError(t, self.Signal(syscall.SIGHUP))

	require.Equal(t, syscall.SIGHUP, <-signals)
}

// TestARunOutlivesItsTerminal checks a run whose terminal, or the reader of its
// output, is gone.
func TestARunOutlivesItsTerminal(t *testing.T) {
	t.Run("the kubectl calls of the cleanup ignore SIGHUP", func(t *testing.T) {
		withoutNohup(t)
		ignoreHangup, stop := outliveTerminal()
		defer stop()
		ignoreHangup()

		out, err := exec.CommandContext(t.Context(), "sh", "-c", "kill -HUP $$; echo alive").Output()

		require.NoError(t, err)
		require.Equal(t, "alive\n", string(out))
	})
	t.Run("a write to a closed pipe does not end the run", func(t *testing.T) {
		marker := filepath.Join(t.TempDir(), "alive")
		reader, writer, err := os.Pipe()
		require.NoError(t, err)
		require.NoError(t, reader.Close())
		defer func() { _ = writer.Close() }()
		run := exec.CommandContext(t.Context(), os.Args[0], "-test.run=^TestWriteToAClosedPipe$")
		run.Env, run.Stderr = append(os.Environ(), "ALIVE="+marker), writer

		_ = run.Run()

		require.FileExists(t, marker)
	})
}

// TestWriteToAClosedPipe is the process of TestARunOutlivesItsTerminal.
func TestWriteToAClosedPipe(t *testing.T) {
	marker := os.Getenv("ALIVE")
	if marker == "" {
		t.Skip("TestARunOutlivesItsTerminal starts it")
	}
	sig := catchSignals(t.Context(), os.Stderr, operationBackup)
	defer sig.stop()

	_, _ = fmt.Fprintln(os.Stderr, "interrupted")

	require.NoError(t, os.WriteFile(marker, nil, 0o600))
}
