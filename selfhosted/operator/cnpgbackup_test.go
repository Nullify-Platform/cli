package operator

import (
	"encoding/base64"
	"encoding/json"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

func TestCNPGBackupResult(t *testing.T) {
	const (
		completed = `{"metadata":{"name":"nullify-pg-1","creationTimestamp":"2026-12-16T02:00:00Z"},"spec":{"cluster":{"name":"nullify-pg"}},"status":{"phase":"completed","stoppedAt":"2026-12-16T02:10:00Z"}}`
		failed    = `{"metadata":{"name":"nullify-pg-2","creationTimestamp":"2026-12-17T02:00:00Z"},"spec":{"cluster":{"name":"nullify-pg"}},"status":{"phase":"failed","error":"exit status 2"}}`
		recovered = `{"metadata":{"name":"nullify-pg-3","creationTimestamp":"2026-12-17T03:00:00Z"},"spec":{"cluster":{"name":"nullify-pg"}},"status":{"phase":"completed","stoppedAt":"2026-12-17T03:10:00Z"}}`
		other     = `{"metadata":{"name":"x","creationTimestamp":"2026-12-17T02:00:00Z"},"spec":{"cluster":{"name":"other"}},"status":{"phase":"completed"}}`
		running   = `{"metadata":{"name":"nullify-pg-4","creationTimestamp":"2026-12-17T11:59:00Z"},"spec":{"cluster":{"name":"nullify-pg"}},"status":{"phase":"running"}}`
	)
	tests := []struct {
		name       string
		backups    []string
		schedule   string
		wantStatus string
		wantDetail string
	}{
		{name: "a recent backup", backups: []string{completed}, schedule: `{"status":{"lastScheduleTime":"2026-12-16T02:00:00Z"}}`,
			wantStatus: statusPass, wantDetail: "the last completed base backup is from 2026-12-16T02:10:00Z"},
		{name: "a newer backup failed", backups: []string{failed, completed}, schedule: `{}`,
			wantStatus: statusWarn, wantDetail: "base backup nullify-pg-2 failed: exit status 2; the last completed base backup is from 2026-12-16T02:10:00Z"},
		{name: "a backup after the failure", backups: []string{failed, completed, recovered}, schedule: `{}`,
			wantStatus: statusPass, wantDetail: "the last completed base backup is from 2026-12-17T03:10:00Z"},
		{name: "only a backup of another cluster", backups: []string{other}, schedule: `{"metadata":{"creationTimestamp":"2026-12-01T00:00:00Z"}}`,
			wantStatus: statusWarn, wantDetail: "no base backup completed"},
		{name: "a new cluster", schedule: `{"metadata":{"creationTimestamp":"2026-12-17T10:00:00Z"}}`,
			wantStatus: statusWarn, wantDetail: "no base backup completed yet; the cluster is new and waits for its first scheduled backup"},
		{name: "suspended", backups: []string{completed}, schedule: `{"spec":{"suspend":true}}`,
			wantStatus: statusWarn, wantDetail: "the ScheduledBackup is suspended; the last completed base backup is from 2026-12-16T02:10:00Z"},
		{name: "a run in progress", backups: []string{completed, running}, schedule: `{"status":{"lastScheduleTime":"2026-12-17T11:59:00Z"}}`,
			wantStatus: statusPass, wantDetail: "the last completed base backup is from 2026-12-16T02:10:00Z"},
		{name: "a run that never ended", backups: []string{completed}, schedule: `{"status":{"lastScheduleTime":"2026-12-16T03:00:00Z"}}`,
			wantStatus: statusWarn, wantDetail: "the base backup scheduled at 2026-12-16T03:00:00Z did not complete; the last completed base backup is from 2026-12-16T02:10:00Z"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var list cnpgBackupList
			require.NoError(t, json.Unmarshal([]byte(`{"items":[`+strings.Join(tt.backups, ",")+`]}`), &list))
			var schedule cnpgScheduledBackup
			require.NoError(t, json.Unmarshal([]byte(tt.schedule), &schedule))

			got := cnpgBackupResult("nullify-pg", list.Items, schedule, time.Date(2026, 12, 17, 12, 0, 0, 0, time.UTC))

			require.Equal(t, tt.wantStatus, got.status)
			require.Equal(t, tt.wantDetail, got.detail)
			require.Equal(t, tt.wantStatus == statusWarn, got.fix != "")
		})
	}
}

func TestAnUpgradeWithoutDumpsNeedsAGoodCNPGBackup(t *testing.T) {
	fakeTools(t, []response{
		{match: "kubectl*get clusters.postgresql.cnpg.io *", out: `{"metadata":{"name":"nullify-pg"},"status":{"conditions":[{"type":"ContinuousArchiving","status":"False","message":"access denied"}]}}`},
		{match: "kubectl*get backups.postgresql.cnpg.io *", out: `{"items":[]}`},
		{match: "kubectl*get scheduledbackups.postgresql.cnpg.io *", out: `{}`},
	})
	values := &chartValues{}
	values.PostgreSQL.Mode = "cloudnativepg"
	for _, onlyRecovery := range []bool{true, false} {
		r := &report{out: new(strings.Builder), table: true}

		checkBackups(t.Context(), testKube(), values, onlyRecovery, time.Now(), r)

		r.results = slices.DeleteFunc(r.results, func(result checkResult) bool { return result.check == scheduledBackupCheck })
		require.Len(t, r.results, 2)
		if onlyRecovery {
			require.Error(t, r.result())
			require.Contains(t, r.results[0].fix, "without --backup-skip-databases")
		} else {
			require.NoError(t, r.result())
		}
	}
}

func TestBackupInClusterTakesACNPGBaseBackup(t *testing.T) {
	values := &chartValues{}
	values.PostgreSQL.Mode = "cloudnativepg"
	for _, tt := range []struct{ name, status, wantErr string }{
		{name: "completed", status: `{"phase":"completed"}`},
		{name: "failed", status: `{"phase":"failed","error":"access denied"}`, wantErr: "failed: access denied"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			calls := fakeTools(t, []response{
				{match: "kubectl*get backups.postgresql.cnpg.io nullify-pg-manual-*", out: `{"status":` + tt.status + `}`},
			})

			_, err := backupInCluster(t.Context(), testKube(), values, "1m")

			if tt.wantErr != "" {
				require.ErrorContains(t, err, tt.wantErr)
			} else {
				require.NoError(t, err)
			}
			require.Contains(t, strings.Join(loggedCalls(t, calls), "\n"), " create -f -")
			manifest, err := os.ReadFile(filepath.Join(os.Getenv("FAKE_DIR"), "stdin.last"))
			require.NoError(t, err)
			require.Contains(t, string(manifest), `"method":"plugin"`)
			require.Contains(t, string(manifest), `"cluster":{"name":"nullify-pg"}`)
		})
	}
}

func TestNameBlockedArchive(t *testing.T) {
	stuck := checkResult{check: "postgres cluster nullify-pg base backup", status: statusWarn, fix: cnpgBackupFix}
	tests := []struct {
		name     string
		endpoint string
		cidrs    []string
		result   checkResult
		want     string
	}{
		{name: "a name outside the cluster", endpoint: "https://minio.example.com:9000", result: stuck, want: "when minio.example.com has a private address"},
		{name: "declared addresses", endpoint: "https://minio.example.com:9000", cidrs: []string{"10.0.0.5/32"}, result: stuck},
		{name: "an address", endpoint: "https://10.0.0.5:9000", result: stuck},
		{name: "a Service", endpoint: "http://minio.storage.svc:9000", result: stuck},
		{name: "a cloud store", result: stuck},
		{name: "a passing check", endpoint: "https://minio.example.com:9000", result: checkResult{status: statusPass}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			values := &chartValues{}
			values.PostgreSQL.CloudNativePG.Backup.EndpointURL = tt.endpoint
			values.PostgreSQL.CloudNativePG.Backup.EndpointCIDRs = tt.cidrs

			got := nameBlockedArchive(tt.result, values)

			if tt.want == "" {
				require.Equal(t, tt.result, got)
				return
			}
			require.Contains(t, got.fix, tt.want)
		})
	}
}

func TestAnUpgradeWithoutDumpsNeedsAReadableCNPGCluster(t *testing.T) {
	fakeTools(t, []response{{match: "kubectl*get clusters.postgresql.cnpg.io *", exit: 1, stderr: "forbidden"}})
	values := &chartValues{}
	values.PostgreSQL.Mode = "cloudnativepg"
	tests := []struct {
		name         string
		onlyRecovery bool
		wantErr      error
	}{
		{name: "an upgrade without database dumps", onlyRecovery: true, wantErr: ErrChecksFailed},
		{name: "an upgrade with database dumps", onlyRecovery: false, wantErr: nil},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			r := &report{out: new(strings.Builder), table: true}

			checkBackups(t.Context(), testKube(), values, tt.onlyRecovery, time.Now(), r)

			require.ErrorIs(t, r.result(), tt.wantErr)
		})
	}
}

func TestCheckBackupsNamesABackupThatCannotRestoreALostCluster(t *testing.T) {
	const completed = `{"items":[{"metadata":{"name":"nullify-backup"},"status":{"lastSuccessfulTime":"2026-12-20T02:30:00Z"}}]}`
	const completedWithKeySecrets = `{"items":[{"metadata":{"name":"nullify-backup","annotations":{"nullify.io/backup-key-secrets":"true"}},"status":{"lastSuccessfulTime":"2026-12-20T02:30:00Z"}}]}`
	setup := func(key string) string {
		return `{"data":{"state.json":"` + base64.StdEncoding.EncodeToString([]byte(`{"schema":1}`)) + `","` + key + `":"cGVt"}}`
	}
	for _, tt := range []struct {
		name         string
		values       string
		cronJob      string
		setup        string
		want         []string
		wantNotInFix string
	}{
		{name: "no backup of a database in the cluster", values: `{"postgresql":{"mode":"internal"}}`, want: []string{"scheduled backup WARN"}},
		{name: "no backup of an external database", values: `{"postgresql":{"mode":"external"}}`},
		{name: "another store and setup cert when CronJob does not export key Secrets", values: `{"advanced":{"backup":{"enabled":true,"target":{"endpoint":"https://s3.example"}}}}`, cronJob: completed, setup: setup(setupRecipientKey), want: []string{"backup key Secrets WARN", "scheduled backup PASS"}, wantNotInFix: "advanced.backup.recipient"},
		{name: "another store and setup cert when CronJob exports key Secrets", values: `{"advanced":{"backup":{"enabled":true,"target":{"endpoint":"https://s3.example"}}}}`, cronJob: completedWithKeySecrets, setup: setup(setupRecipientKey), want: []string{"scheduled backup PASS"}},
		{name: "another store and a certificate in the values when CronJob does not export key Secrets", values: `{"advanced":{"backup":{"enabled":true,"recipient":"PEM","target":{"endpoint":"https://s3.example"}}}}`, cronJob: completed, want: []string{"backup key Secrets WARN", "scheduled backup PASS"}, wantNotInFix: "advanced.backup.recipient"},
		{name: "another store and a certificate in the values when CronJob exports key Secrets", values: `{"advanced":{"backup":{"enabled":true,"recipient":"PEM","target":{"endpoint":"https://s3.example"}}}}`, cronJob: completedWithKeySecrets, want: []string{"scheduled backup PASS"}},
		{name: "the store of the release and no certificate", values: `{"advanced":{"backup":{"enabled":true}}}`, cronJob: completed, setup: setup("other"), want: []string{"backup store WARN", "backup key Secrets WARN", "scheduled backup PASS"}, wantNotInFix: "advanced.backup.recipient"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			cron := firstNonEmpty(tt.cronJob, completed)
			fakeTools(t, []response{{match: "kubectl*get cronjob*", out: cron}, {match: "kubectl*get secret nullify-setup*", out: tt.setup}})
			values := &chartValues{}
			require.NoError(t, json.Unmarshal([]byte(tt.values), values))
			r := &report{out: new(strings.Builder), table: true}

			checkBackups(t.Context(), testKube(), values, false, time.Date(2026, 12, 20, 3, 0, 0, 0, time.UTC), r)

			var got []string
			for _, result := range r.results {
				got = append(got, result.check+" "+result.status)
				if tt.wantNotInFix != "" {
					require.NotContains(t, result.fix, tt.wantNotInFix)
				}
				if result.check == scheduledBackupCheck && result.status == statusPass {
					if strings.Contains(tt.cronJob, backupKeySecretsSupported) {
						require.Contains(t, result.detail, "and holds the key Secrets")
					} else {
						require.NotContains(t, result.detail, "and holds the key Secrets")
					}
				}
			}
			require.Equal(t, tt.want, got)
		})
	}
}
