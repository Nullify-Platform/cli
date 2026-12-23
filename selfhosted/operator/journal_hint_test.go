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
		{name: "a backup with databases", j: journal{BackupDir: "/b", FromRevision: 3, Steps: []journalStep{{Name: stepBackup, State: stepDone}}},
			want: ", or revert data and chart with nullify selfhosted rollback --backup /b (the preview prints how to confirm it; it replaces the databases with the backup, and the data written since the backup is lost)"},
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

// TestHintsNameTheCluster checks that a printed command cannot act on the
// current context of the operator, and that it can be pasted in a shell.
func TestHintsNameTheCluster(t *testing.T) {
	k := &kube{context: "arn:aws:eks:eu-west-1:1:cluster/a", kubeconfig: "/home/o'neil/kube config", namespace: "security", release: "scanner"}

	require.Equal(t, `helm rollback scanner 3 --namespace security --kube-context arn:aws:eks:eu-west-1:1:cluster/a --kubeconfig '/home/o'\''neil/kube config'`,
		k.helmHint("rollback scanner 3"))
	require.Equal(t, `kubectl --context arn:aws:eks:eu-west-1:1:cluster/a --kubeconfig '/home/o'\''neil/kube config' --namespace security delete secret x`,
		k.kubectlHint("delete secret x"))
}
