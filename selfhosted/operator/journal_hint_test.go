package operator

import (
	"context"
	"os"
	"strings"
	"testing"

	"github.com/spf13/pflag"
	"github.com/stretchr/testify/require"

	"github.com/nullify-platform/cli/selfhosted/release"
)

// TestRevertHint checks that a failed upgrade offers rollback only for a
// backup that holds the databases, and the provider snapshot path otherwise.
func TestRevertHint(t *testing.T) {
	tests := []struct {
		name string
		j    journal
		want string
	}{
		{name: "a backup with databases", j: journal{BackupDir: "/my b", FromRevision: 3, Steps: []journalStep{{Name: stepBackup, State: stepDone}}},
			want: ", or revert data and chart with nullify selfhosted rollback --backup '/my b' (the preview prints how to confirm it; it replaces the databases with the backup, and the data written since the backup is lost)"},
		{name: "a backup without databases", j: journal{BackupDir: "/b", SkipDatabases: true, FromRevision: 3},
			want: ", or revert it: stop the workloads with nullify selfhosted maintenance on --apply, restore the provider snapshot of the databases taken before the upgrade, run nullify selfhosted migrate reset-runtime --apply, " +
				"and only when the databases are back, because the earlier release cannot use the new schema, helm rollback nullify 3 --namespace nullify --kube-context prod (with Helm 4, add --server-side=false) (when helm answers that it did not find an object with the name of an old one, run it a second time), then nullify selfhosted maintenance off --apply --force"},
		{name: "no backup and no revision", j: journal{NoBackup: true}, want: ""},
		{name: "an incomplete backup, before helm upgrade", want: "",
			j: journal{Operation: operationUpgrade, BackupDir: "/b", FromRevision: 3, FromDeployed: "2026-12-01T00:00:00Z", Steps: []journalStep{{Name: stepBackup, State: stepFailed}}}},
		{name: "a complete backup, before helm upgrade", want: "",
			j: journal{Operation: operationUpgrade, BackupDir: "/b", FromRevision: 3, FromDeployed: "2026-12-01T00:00:00Z", Steps: []journalStep{{Name: stepBackup, State: stepDone}}}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			require.Equal(t, tt.want, tt.j.revertHint(testKube()))
		})
	}
}

// TestHalfMigratedNote warns only when the last change of the databases did not
// finish.
func TestHalfMigratedNote(t *testing.T) {
	const note = ". That is not safe here: it starts the workloads, and the databases can be half migrated"
	for _, tt := range []struct {
		name  string
		steps []journalStep
		want  string
	}{
		{name: "no change"},
		{name: "migrate up failed", steps: []journalStep{{Name: stepMigrate, State: stepFailed}}, want: note},
		{name: "helm upgrade failed after migrate up", steps: []journalStep{{Name: stepMigrate, State: stepDone}, {Name: stepUpgrade, State: stepFailed}}, want: note},
		{name: "helm upgrade finished after migrate up failed", steps: []journalStep{{Name: stepMigrate, State: stepFailed}, {Name: stepUpgrade, State: stepDone}, {Name: stepCheck, State: stepFailed}}},
		{name: "migrate up finished after helm upgrade failed", steps: []journalStep{{Name: stepUpgrade, State: stepFailed}, {Name: stepMigrate, State: stepDone}}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			require.Equal(t, tt.want, (&journal{Steps: tt.steps}).halfMigratedNote())
		})
	}
}

// TestResumeCommandConfirmsTheChart checks that the printed command gives the
// chart again when the CLI did not verify it, because the resume refuses without.
func TestResumeCommandConfirmsTheChart(t *testing.T) {
	const resume = "nullify selfhosted upgrade --resume --apply"
	for _, tt := range []struct {
		name string
		j    journal
		want string
	}{
		{name: "a verified release", j: journal{Chart: "/cache/nullify-1.3.0.tgz", ChartVerified: true}, want: resume},
		{name: "a chart that the CLI did not verify", j: journal{Chart: "/my charts/nullify"}, want: resume + " --chart '/my charts/nullify'"},
		{name: "a verified release of another distribution service", j: journal{Chart: "/cache/nullify-1.3.0.tgz", ChartVerified: true, RepeatFlags: " --dist-url https://releases.example.com"},
			want: resume + " --dist-url https://releases.example.com"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			tt.j.Operation, tt.j.State = operationUpgrade, journalFailed

			require.Equal(t, tt.want, tt.j.continueCommand())
			require.Contains(t, tt.j.nextStep(testKube()), "continue it with "+tt.want)
		})
	}
}

// TestResumeCommandRepeatsTheReleaseSource checks that maintenance status prints
// the source of the release that the upgrade was started with, also when a resume
// fails. A resume that names another source replaces it.
func TestResumeCommandRepeatsTheReleaseSource(t *testing.T) {
	const first, second = " --dist-url https://releases.example.com --release-cache /my-cache", " --dist-url https://mirror.example.com"
	chart := chartArchive(t, nil)
	tests := []struct {
		name          string
		start, resume string
		want          string
	}{
		{name: "the default source", want: ""},
		{name: "the resume names no source", start: first, want: first},
		{name: "the resume names another source", start: first, resume: second, want: second},
		{name: "only the resume names a source", resume: second, want: second},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			testHome(t)
			t.Setenv("K8S_CONTEXT", "prod")
			c := newUpgradeCluster(t, chart, "")
			c.set(t, "result", helmFails)
			options := " --apply --yes --skip-preflight --skip-verify --no-rollback --chart " + chart

			_, err := runCommand(t, "selfhosted upgrade --no-backup --confirm-release "+testConfirmation+options+tt.start)
			require.ErrorIs(t, err, ErrCommand)
			require.ErrorContains(t, err, "upgrade --resume --apply --chart "+chart+tt.start+" (")

			_, err = runCommand(t, "selfhosted upgrade --resume"+options+tt.resume)
			require.ErrorIs(t, err, ErrCommand)

			status, err := runCommand(t, "selfhosted maintenance status")
			require.NoError(t, err)
			require.Contains(t, status, "upgrade --resume --apply --chart "+chart+tt.want+" (")
		})
	}
}

// TestAStoppedReleaseUpgradePrintsItsSource upgrades to a verified release, which
// needs its source again on a resume.
func TestAStoppedReleaseUpgradePrintsItsSource(t *testing.T) {
	const source = " --dist-url https://releases.example.com"
	chart := chartArchive(t, nil)
	src := testSource(chart, release.IndexEntry{Version: "1.2.0"}, release.IndexEntry{Version: "1.3.0", MinUpgradeFrom: "1.2.0"})
	c := newUpgradeCluster(t, chart, "")
	c.set(t, "result", helmFails)
	o := upgradeOptions{release: releaseOptions{timeout: "45m", skipPreflight: true}, to: "1.3.0", apply: true, yes: true, noBackup: true, noRollback: true, skipVerify: true,
		confirmRelease: testConfirmation, cliVersion: "0.44.0", repeatFlags: source}

	err := runUpgrade(t.Context(), testKube(), strings.NewReader(""), o, src)

	require.ErrorIs(t, err, ErrCommand)
	require.ErrorContains(t, err, "upgrade --resume --apply"+source+" (")
	require.True(t, c.journal(t).ChartVerified)
}

// TestSourceFlagsToRepeat checks that the printed paths work in another folder,
// and that a licence that cannot be read again is left out.
func TestSourceFlagsToRepeat(t *testing.T) {
	t.Chdir(t.TempDir())
	folder, err := os.Getwd()
	require.NoError(t, err)
	require.NoError(t, os.WriteFile("license.json", nil, 0o600))
	tests := []struct {
		name  string
		args  []string
		want  string
		given bool
	}{
		{name: "no source"},
		{name: "a cache that does not exist yet", args: []string{"--release-cache", "cache"}, want: " --release-cache " + folder + "/cache", given: true},
		{name: "a licence file", args: []string{"--license", folder + "/license.json"}, want: " --license " + folder + "/license.json", given: true},
		{name: "a licence that is not a file", args: []string{"--license", os.DevNull, "--dist-url", "https://releases.example.com"}, want: " --dist-url https://releases.example.com", given: true},
		{name: "only a licence that is not a file", args: []string{"--license", os.DevNull}, given: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var source sourceFlags
			var license string
			flags := pflag.NewFlagSet("upgrade", pflag.ContinueOnError)
			source.add(flags)
			flags.StringVar(&license, "license", "", "")
			flags.String("dist-url", "", "")
			require.NoError(t, flags.Parse(tt.args))

			got, err := source.repeatFlags(flags, license)

			require.NoError(t, err)
			require.Equal(t, tt.want, got)
			require.Equal(t, tt.given, source.given)
		})
	}
}

// TestRepeatFlags checks the flags that a stopped restore prints: those of names,
// with full paths, and no confirmation.
func TestRepeatFlags(t *testing.T) {
	t.Chdir(t.TempDir())
	folder, err := os.Getwd()
	require.NoError(t, err)
	for _, file := range []string{"key.pem", "copy.yaml"} {
		require.NoError(t, os.WriteFile(file, nil, 0o600))
	}
	s := &settings{}
	cmd := restoreCommand(s)
	cmd.Flags().StringVar(&s.chart, "chart", "", "")
	cmd.Flags().StringArrayVarP(&s.values, "values", "f", nil, "")
	require.NoError(t, cmd.ParseFlags([]string{"--from", "b", "--apply", "--rehearsal", "--force", "--secrets-key", "key.pem", "--chart", "oci://registry.example.com/nullify", "-f", "copy.yaml", "--confirm-release", "x"}))

	require.NoError(t, fullPaths(cmd.Flags(), "chart", "secrets-key", "values"))

	installed := " --chart oci://registry.example.com/nullify --force --rehearsal --secrets-key " + folder + "/key.pem"
	require.Equal(t, installed, repeatFlags(cmd.Flags(), restoreRepeatFlags...))
	require.Equal(t, installed+" --values "+folder+"/copy.yaml", repeatFlags(cmd.Flags(), append(restoreRepeatFlags, "values")...))
}

// TestAStoppedInstallOfARestoreDropsTheValuesFiles checks that the repeat has
// the values files of a rehearsal only while the release does not exist, also
// after an interruption.
func TestAStoppedInstallOfARestoreDropsTheValuesFiles(t *testing.T) {
	const first, installed = " --rehearsal --values /copy.yaml", " --rehearsal"
	for _, tt := range []struct {
		name string
		list string
		want string
	}{
		{name: "helm did not make the release", list: "[]", want: first},
		{name: "helm made the release and then failed", list: `[{"name":"nullify"}]`, want: installed},
	} {
		t.Run(tt.name, func(t *testing.T) {
			fakeTools(t, []response{{match: "helm*list*", out: tt.list}, {match: "*", exit: 1, stderr: "error: refused"}})
			j := &journal{Operation: operationRestore, State: journalFailed, BackupDir: "/backup", RepeatFlags: first}
			ctx, interrupt := context.WithCancel(t.Context())
			run := func(_ string, step func() error) error {
				interrupt()
				return step()
			}

			err := restoreData(ctx, testKube(), restoreOptions{stamp: "x", repeatFlags: first, installedFlags: installed, timeout: "1s"}, j, false, nil, &chartValues{}, nil, nil, nil, run)

			require.Error(t, err)
			require.Equal(t, "nullify selfhosted restore --from /backup"+tt.want, j.continueCommand())
		})
	}
}

// TestResumeKeepsTheChoicesOfTheOperator checks the flags that the resume command
// does not name.
func TestResumeKeepsTheChoicesOfTheOperator(t *testing.T) {
	j := journal{Operation: operationUpgrade, State: journalFailed, Chart: "/chart", AllowDowngrade: true, AllowDataStoreChange: true}
	fakeTools(t, []response{{match: "kubectl*get configmap nullify-maintenance*", out: journalConfigMap(t, j)}})
	saved, err := resumableJournal(t.Context(), testKube(), operationUpgrade)
	require.NoError(t, err)

	chart, err := resumeChart(t.Context(), testKube(), saved, nil, "", "/chart", false)
	require.NoError(t, err)

	require.True(t, chart.downgrade)
	require.True(t, upgradeOptions{}.fromJournal(saved).allowDataStoreChange)
}

// TestResumeRefusesARunThatCanStillRun checks that a resume does not start next
// to a run that did not record its end, also when the lock of that run is gone.
func TestResumeRefusesARunThatCanStillRun(t *testing.T) {
	fakeTools(t, []response{{match: "kubectl*get configmap nullify-maintenance*", out: journalConfigMap(t, journal{Operation: operationUpgrade, Holder: "me@host/run-1", State: journalRunning})}})

	_, err := resumableJournal(t.Context(), testKube(), operationUpgrade)

	require.ErrorIs(t, err, ErrMaintenanceLocked)
	require.ErrorContains(t, err, "maintenance unlock --force")
}

// TestResumeNamesTheCommandOfAnotherOperation checks that upgrade --resume on
// the unfinished run of another operation prints the command that continues it.
func TestResumeNamesTheCommandOfAnotherOperation(t *testing.T) {
	for _, tt := range []struct {
		name    string
		j       journal
		wantErr error
		want    string
	}{
		{name: "a failed rollback", j: journal{Operation: operationRollback, State: journalFailed, BackupDir: "/my backup"},
			wantErr: ErrUnfinishedJournal, want: "is rollback, not upgrade; run nullify selfhosted rollback --backup '/my backup' (the preview prints how to confirm it"},
		{name: "an interrupted rollback", j: journal{Operation: operationRollback, State: journalInterrupted, BackupDir: "/backup"},
			wantErr: ErrUnfinishedJournal, want: "is rollback, not upgrade; run nullify selfhosted rollback --backup /backup (the preview prints how to confirm it"},
		{name: "a failed restore keeps its options", j: journal{Operation: operationRestore, State: journalFailed, BackupDir: "/backup", RepeatFlags: " --rehearsal"},
			wantErr: ErrUnfinishedJournal, want: "is restore, not upgrade; run nullify selfhosted restore --from /backup --rehearsal (the preview prints how to confirm it"},
		{name: "a rollback that can still run", j: journal{Operation: operationRollback, State: journalRunning, Holder: "me@host/run-1", BackupDir: "/backup"},
			wantErr: ErrMaintenanceLocked, want: "is rollback, not upgrade; wait until it ends. When that run no longer runs, for example because it was killed, run nullify selfhosted maintenance unlock --force"},
		{name: "a rollback that changed nothing and whose workloads did not start", j: journal{Operation: operationRollback, State: journalHeld, BackupDir: "/backup"},
			wantErr: ErrUnfinishedJournal, want: "is rollback, not upgrade; start the workloads and free the lock with nullify selfhosted maintenance off --apply --force"},
		{name: "a failed backup", j: journal{Operation: operationBackup, State: journalFailed},
			wantErr: ErrUnfinishedJournal, want: "is backup, not upgrade; start the workloads and free the lock with nullify selfhosted maintenance off --apply --force"},
		{name: "a maintenance window", j: journal{Operation: operationMaintenance, State: journalHeld},
			wantErr: ErrUnfinishedJournal, want: "is maintenance, not upgrade; end the maintenance window with nullify selfhosted maintenance off --apply first"},
		{name: "an upgrade that changed nothing and whose workloads did not start", j: journal{Operation: operationUpgrade, State: journalHeld},
			wantErr: ErrUnfinishedJournal, want: "the upgrade of release nullify is held; start the workloads and free the lock with nullify selfhosted maintenance off --apply --force"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			fakeTools(t, []response{{match: "kubectl*get configmap nullify-maintenance*", out: journalConfigMap(t, tt.j)}})

			_, err := resumableJournal(t.Context(), testKube(), operationUpgrade)

			require.ErrorIs(t, err, tt.wantErr)
			require.ErrorContains(t, err, tt.want)
		})
	}
}

// TestHintsNameTheCluster checks that a printed command cannot act on the
// current context of the operator, and that it can be pasted in a shell.
func TestHintsNameTheCluster(t *testing.T) {
	k := &kube{context: "arn:aws:eks:eu-west-1:1:cluster/a", kubeconfig: "/home/o'neil/kube config", namespace: "security", release: "scanner"}

	require.Equal(t, `helm rollback scanner 3 --namespace security --kube-context arn:aws:eks:eu-west-1:1:cluster/a --kubeconfig '/home/o'\''neil/kube config' (with Helm 4, add --server-side=false)`,
		k.helmHint("rollback scanner 3"))
	require.Equal(t, `kubectl --context arn:aws:eks:eu-west-1:1:cluster/a --kubeconfig '/home/o'\''neil/kube config' --namespace security delete secret x`,
		k.kubectlHint("delete secret x"))
}
