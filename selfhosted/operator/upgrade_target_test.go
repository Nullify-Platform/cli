package operator

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/nullify-platform/cli/selfhosted/release"
)

func TestConfirmActions(t *testing.T) {
	actions := []RequiredAction{{Version: "1.3.0", Action: "set ai.providers"}}
	for _, tt := range []struct {
		name     string
		actions  []RequiredAction
		accepted string
		yes      bool
		answer   string
		wantErr  error
	}{
		{name: "no actions", yes: true},
		{name: "--yes alone", actions: actions, yes: true, wantErr: ErrPersonNeeded},
		{name: "the target is accepted", actions: actions, accepted: "1.3.0", yes: true},
		{name: "another release is accepted", actions: actions, accepted: "1.2.0", yes: true, wantErr: ErrPersonNeeded},
		{name: "a person types the target", actions: actions, answer: "1.3.0\n"},
		{name: "a person refuses", actions: actions, answer: "no\n", wantErr: ErrNotConfirmed},
	} {
		t.Run(tt.name, func(t *testing.T) {
			require.ErrorIs(t, confirmActions(t.Context(), testKube(), strings.NewReader(tt.answer), "1.3.0", tt.accepted, tt.yes, tt.actions), tt.wantErr)
		})
	}
}

// TestUpgradeStopsNothingBeforeItsChecksPass runs upgrade --apply for a release that is not ready for it.
func TestUpgradeStopsNothingBeforeItsChecksPass(t *testing.T) {
	const running = `{"items":[{"metadata":{"name":"a","labels":{"nullify.io/job-owner":"nullify"},"annotations":{"nullify.io/runs":"sast-review"}},"status":{"active":1}}]}`
	for _, tt := range []struct {
		name      string
		responses []response
		actions   []string
		wantErr   error
		wantExit  int
	}{
		{name: "running scans", responses: []response{{match: "kubectl*--namespace nullify-jobs get jobs -o json", out: running}}, wantErr: ErrWorkRuns, wantExit: ExitBusy},
		{name: "a required action", actions: []string{"set ai.providers"}, wantErr: ErrPersonNeeded, wantExit: ExitNeedsPerson},
	} {
		t.Run(tt.name, func(t *testing.T) {
			src := testSource(chartArchive(t, nil), release.IndexEntry{Version: "1.2.0"}, release.IndexEntry{Version: "1.3.0"})
			src.manifests["1.3.0"].Upgrade.RequiredActions = tt.actions
			calls := fakeToolsWithInput(t, append(tt.responses, upgradeResponses(t, runHolder(t, "me@host/run-1"))...))
			o := upgradeOptions{release: releaseOptions{timeout: "45m", skipPreflight: true}, to: "1.3.0", apply: true, yes: true, noBackup: true, confirmRelease: testConfirmation, cliVersion: "0.44.0"}

			err := runUpgrade(t.Context(), testKube(), strings.NewReader(""), o, src)

			require.ErrorIs(t, err, tt.wantErr)
			require.Equal(t, tt.wantExit, failureClasses[slices.IndexFunc(failureClasses, func(c failureClass) bool { return errors.Is(err, c.err) })].exit)
			requireNoWrites(t, calls)
		})
	}
}

func TestBackupCronJobNamesItsFolder(t *testing.T) {
	for _, tt := range []struct {
		name string
		log  string
		want clusterBackup
		text string
	}{
		{name: "the last line of the log", log: `{"level":"info","msg":"backup 20261223T023000Z complete","stamp":"20261223T023000Z","bucket":"other"}`,
			want: clusterBackup{Bucket: "other", Stamp: "20261223T023000Z"}, text: "restore --stamp 20261223T023000Z"},
		{name: "a log that cannot be read", log: "bye", want: clusterBackup{Bucket: "nullify-backups"}, text: "cannot read its stamp"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			fakeTools(t, []response{
				{match: "kubectl*get job *", out: `{"status":{"conditions":[{"type":"Complete","status":"True"}]}}`},
				{match: "kubectl*logs job/* --container=upload --tail=1", out: tt.log},
			})
			values := &chartValues{}
			values.Advanced.Backup.Bucket = "nullify-backups"
			k := testKube()

			got, err := runBackupCronJob(t.Context(), k, values, time.Minute)

			require.NoError(t, err)
			require.Equal(t, tt.want, got)
			require.Contains(t, k.stdout.(*bytes.Buffer).String(), tt.text)
		})
	}
}

func TestNoteOldBackups(t *testing.T) {
	for _, tt := range []struct {
		name     string
		remove   bool
		wantLeft []string
		want     string
	}{
		{name: "names them", wantLeft: []string{"new", "old", "other"}, want: "backups of earlier upgrades on this machine: 1"},
		{name: "deletes them", remove: true, wantLeft: []string{"new", "other"}, want: "deleted backups of earlier upgrades: 1"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			testHome(t)
			fakeTools(t, nil)
			k := testKube()
			id, err := clusterID(t.Context(), k)
			require.NoError(t, err)
			dir, err := installDir(k, id)
			require.NoError(t, err)
			folder := filepath.Join(dir, "backups")
			for name, release := range map[string]string{"new": "nullify", "old": "nullify", "other": "staging"} {
				require.NoError(t, os.MkdirAll(filepath.Join(folder, name), 0o700))
				require.NoError(t, os.WriteFile(filepath.Join(folder, name, "release.json"), fmt.Appendf(nil, `{"release":%q}`, release), 0o600))
			}

			require.NoError(t, noteOldBackups(t.Context(), k, filepath.Join(folder, "new", "resume-20261223T023000Z"), tt.remove))

			entries, err := os.ReadDir(folder)
			require.NoError(t, err)
			var left []string
			for _, entry := range entries {
				left = append(left, entry.Name())
			}
			require.Equal(t, tt.wantLeft, left)
			require.Contains(t, k.stderr.(*bytes.Buffer).String(), tt.want)
		})
	}
}
