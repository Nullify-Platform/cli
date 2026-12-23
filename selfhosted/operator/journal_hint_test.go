package operator

import (
	"testing"

	"github.com/stretchr/testify/require"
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
				"then helm rollback nullify 3 --namespace nullify --kube-context prod, then nullify selfhosted maintenance off --apply --force"},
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
	} {
		t.Run(tt.name, func(t *testing.T) {
			tt.j.Operation, tt.j.State = operationUpgrade, journalFailed

			require.Equal(t, tt.want, tt.j.continueCommand())
			require.Contains(t, tt.j.nextStep(testKube()), "continue it with "+tt.want)
		})
	}
}

// TestHintsNameTheCluster checks that a printed command cannot act on the
// current context of the operator, and that it can be pasted in a shell.
func TestHintsNameTheCluster(t *testing.T) {
	k := &kube{context: "arn:aws:eks:eu-west-1:1:cluster/a", kubeconfig: "/home/o'neil/kube config", namespace: "security", release: "scanner"}

	require.Equal(t, `helm rollback scanner 3 --namespace security --kube-context arn:aws:eks:eu-west-1:1:cluster/a --kubeconfig '/home/o'\''neil/kube config'`,
		k.helmHint("rollback scanner 3"))
	require.Equal(t, `kubectl --context arn:aws:eks:eu-west-1:1:cluster/a --kubeconfig '/home/o'\''neil/kube config' --namespace security delete secret x`,
		k.kubectlHint("delete secret x"))
}
