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
		{name: "a backup with databases", j: journal{BackupDir: "/b", FromRevision: 3},
			want: ", or revert data and chart with nullify selfhosted rollback --backup /b --confirm-release nullify --apply (it replaces the databases with the backup, and the data written since the backup is lost)"},
		{name: "a backup without databases", j: journal{BackupDir: "/b", SkipDatabases: true, FromRevision: 3},
			want: ", or revert it: restore the provider snapshot of the databases taken before the upgrade, run helm rollback nullify 3 --namespace nullify, " +
				"then nullify selfhosted maintenance off --apply --force"},
		{name: "no backup and no revision", j: journal{NoBackup: true}, want: ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			require.Equal(t, tt.want, tt.j.revertHint(testKube()))
		})
	}
}
