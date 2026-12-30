package operator

import (
	"context"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

func TestUpgradeResumeRefusesTheChoicesOfTheJournal(t *testing.T) {
	tests := []struct {
		name    string
		options upgradeOptions
		wantErr error
	}{
		{name: "resume"},
		{name: "--no-rollback adds to the journal", options: upgradeOptions{noRollback: true}},
		{name: "--allow-data-store-change adds to the journal", options: upgradeOptions{allowDataStoreChange: true}},
		{name: "--no-backup", options: upgradeOptions{noBackup: true}, wantErr: ErrInvalidOption},
		{name: "--backup-skip-databases depends on the steps of the journal", options: upgradeOptions{backup: backupOptions{skipDatabases: true}}},
		{name: "--backup-include-vuln-database", options: upgradeOptions{backupVulnDatabase: true}, wantErr: ErrInvalidOption},
		{name: "--backup-skip-vuln-database", options: upgradeOptions{backupSkipVulnDatabase: true}, wantErr: ErrInvalidOption},
		{name: "--backup-recipient", options: upgradeOptions{backup: backupOptions{recipient: "cert.pem"}}, wantErr: ErrInvalidOption},
		{name: "--skip-verify", options: upgradeOptions{skipVerify: true}, wantErr: ErrInvalidOption},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			tt.options.apply, tt.options.resume = true, true

			require.ErrorIs(t, tt.options.validate(&settings{}), tt.wantErr)
		})
	}
}

func TestMaintenanceOperationStep(t *testing.T) {
	const holder = "me@host/run-1"
	stopped, cancel := context.WithCancelCause(t.Context())
	cancel(ErrInterrupted)
	tests := []struct {
		name      string
		ctx       context.Context
		result    error
		wantErr   error
		wantRuns  int
		wantState string
	}{
		{name: "a step that works", ctx: t.Context(), wantRuns: 1, wantState: stepDone},
		{name: "a step that fails", ctx: t.Context(), result: ErrCommand, wantErr: ErrCommand, wantRuns: 1, wantState: stepFailed},
		{name: "a run that was stopped starts no step", ctx: stopped, wantErr: ErrInterrupted, wantState: stepFailed},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			calls := fakeToolsWithInput(t, []response{{match: "kubectl*get lease*", out: leaseJSON(t, holder, time.Now())}})
			operation := maintenanceOperation{k: testKube(), cleanup: t.Context(), now: time.Now,
				journal: &journal{Operation: operationRestore, Holder: holder, State: journalRunning}}
			runs := 0

			err := operation.step(tt.ctx, stepRestore, false, func(context.Context) error { runs++; return tt.result })

			require.ErrorIs(t, err, tt.wantErr)
			require.Equal(t, tt.wantRuns, runs)
			saved, _ := lastJournal(t, calls)
			require.Equal(t, tt.wantState, saved.step(stepRestore).State)
		})
	}
}
