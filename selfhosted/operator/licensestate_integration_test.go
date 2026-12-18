package operator

import (
	"context"
	"os/exec"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

// licenseStateDDL is the billing_license_state table of the app database.
const licenseStateDDL = `CREATE TABLE public.billing_license_state (
    id TEXT PRIMARY KEY,
    install_id TEXT NOT NULL UNIQUE,
    newest_license_id TEXT NOT NULL,
    newest_license_serial BIGINT NOT NULL DEFAULT 0 CHECK (newest_license_serial >= 0),
    newest_license_issued_at TIMESTAMPTZ NOT NULL,
    time_high_water TIMESTAMPTZ NOT NULL,
    revocations TEXT NOT NULL DEFAULT '',
    revocations_issued_at TIMESTAMPTZ,
    admitted_tenants TEXT[] NOT NULL DEFAULT '{}',
    cloud_revoked_at TIMESTAMPTZ,
    cloud_revoked_reason TEXT NOT NULL DEFAULT '',
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
`

// licenseStateRow inserts one row of the install into billing_license_state.
func licenseStateRow(license string, serial, issued, highWater, revocations, revocationsIssued, tenants, cloudRevoked, reason string) string {
	return "INSERT INTO public.billing_license_state (id, install_id, newest_license_id, newest_license_serial, newest_license_issued_at, time_high_water, " +
		"revocations, revocations_issued_at, admitted_tenants, cloud_revoked_at, cloud_revoked_reason) VALUES ('s1', 'install-1', '" + license + "', " + serial +
		", '" + issued + "', '" + highWater + "', '" + revocations + "', " + revocationsIssued + ", '" + tenants + "', " + cloudRevoked + ", '" + reason + "');\n"
}

// licenseStateResult prints the row of the install, or "no table".
const licenseStateResult = `SELECT to_regclass('billing_license_state') IS NULL AS missing \gset
\if :missing
\echo no table
\else
SELECT concat_ws('|', install_id, newest_license_id, newest_license_serial, newest_license_issued_at, time_high_water, revocations,
    coalesce(revocations_issued_at::text, '-'), coalesce(cloud_revoked_at::text, '-'), cloud_revoked_reason, admitted_tenants)
FROM billing_license_state ORDER BY install_id;
\endif
`

// TestIntegrationLicenseStateMerge runs the SQL that a restore of the app
// database runs before and after the dump, on PostgreSQL in Docker. The
// restored rows stand in for the dump, which sets an empty search_path.
func TestIntegrationLicenseStateMerge(t *testing.T) {
	older := licenseStateRow("lic-1", "1", "2026-11-01Z", "2026-12-01Z", "", "NULL", "{t1}", "NULL", "")
	newer := licenseStateRow("lic-2", "2", "2026-12-10Z", "2026-12-18Z", "list-2", "'2026-12-17Z'", "{t1,t2,t3}", "'2026-12-16Z'", "refused")
	const (
		olderResult = "install-1|lic-1|1|2026-11-01 00:00:00+00|2026-12-01 00:00:00+00||-|-||{t1}"
		newerResult = "install-1|lic-2|2|2026-12-10 00:00:00+00|2026-12-18 00:00:00+00|list-2|2026-12-17 00:00:00+00|2026-12-16 00:00:00+00|refused|{t1,t2,t3}"
	)
	tests := []struct {
		name     string
		current  string
		restored string
		want     string
	}{
		{name: "a newer state in the database is kept", current: licenseStateDDL + newer, restored: licenseStateDDL + older, want: newerResult},
		{name: "a newer state in the backup is kept", current: licenseStateDDL + older, restored: licenseStateDDL + newer, want: newerResult},
		{name: "each part moves forward on its own", current: licenseStateDDL +
			licenseStateRow("lic-1", "1", "2026-11-01Z", "2026-12-18Z", "list-2", "'2026-12-17Z'", "{t1,t2}", "NULL", ""),
			restored: licenseStateDDL + licenseStateRow("lic-2", "2", "2026-12-10Z", "2026-12-01Z", "", "NULL", "{t1,t4}", "'2026-12-05Z'", "refused"),
			want:     "install-1|lic-2|2|2026-12-10 00:00:00+00|2026-12-18 00:00:00+00|list-2|2026-12-17 00:00:00+00|2026-12-05 00:00:00+00|refused|{t1,t4,t2}"},
		{name: "a newer revocation list in the database is kept",
			current:  licenseStateDDL + licenseStateRow("lic-1", "1", "2026-11-01Z", "2026-12-01Z", "list-a", "'2026-12-17Z'", "{t1}", "NULL", ""),
			restored: licenseStateDDL + licenseStateRow("lic-1", "1", "2026-11-01Z", "2026-12-01Z", "list-b", "'2026-12-10Z'", "{t1}", "NULL", ""),
			want:     "install-1|lic-1|1|2026-11-01 00:00:00+00|2026-12-01 00:00:00+00|list-a|2026-12-17 00:00:00+00|-||{t1}"},
		{name: "a newer revocation list in the backup is kept",
			current:  licenseStateDDL + licenseStateRow("lic-1", "1", "2026-11-01Z", "2026-12-01Z", "list-b", "'2026-12-10Z'", "{t1}", "NULL", ""),
			restored: licenseStateDDL + licenseStateRow("lic-1", "1", "2026-11-01Z", "2026-12-01Z", "list-a", "'2026-12-17Z'", "{t1}", "NULL", ""),
			want:     "install-1|lic-1|1|2026-11-01 00:00:00+00|2026-12-01 00:00:00+00|list-a|2026-12-17 00:00:00+00|-||{t1}"},
		{name: "a later issue time wins between licences with the same serial",
			current:  licenseStateDDL + licenseStateRow("lic-2a", "2", "2026-12-12Z", "2026-12-12Z", "", "NULL", "{t1}", "NULL", ""),
			restored: licenseStateDDL + licenseStateRow("lic-2b", "2", "2026-12-10Z", "2026-12-12Z", "", "NULL", "{t1}", "NULL", ""),
			want:     "install-1|lic-2a|2|2026-12-12 00:00:00+00|2026-12-12 00:00:00+00||-|-||{t1}"},
		{name: "the greater licence id in the database wins between licences with the same serial and issue time",
			current:  licenseStateDDL + licenseStateRow("lic-3", "2", "2026-12-10Z", "2026-12-12Z", "", "NULL", "{t1}", "NULL", ""),
			restored: licenseStateDDL + licenseStateRow("lic-2", "2", "2026-12-10Z", "2026-12-12Z", "", "NULL", "{t1}", "NULL", ""),
			want:     "install-1|lic-3|2|2026-12-10 00:00:00+00|2026-12-12 00:00:00+00||-|-||{t1}"},
		{name: "the greater licence id in the backup wins between licences with the same serial and issue time",
			current:  licenseStateDDL + licenseStateRow("lic-2", "2", "2026-12-10Z", "2026-12-12Z", "", "NULL", "{t1}", "NULL", ""),
			restored: licenseStateDDL + licenseStateRow("lic-3", "2", "2026-12-10Z", "2026-12-12Z", "", "NULL", "{t1}", "NULL", ""),
			want:     "install-1|lic-3|2|2026-12-10 00:00:00+00|2026-12-12 00:00:00+00||-|-||{t1}"},
		{name: "tenants admitted after the backup are appended in their order",
			current:  licenseStateDDL + licenseStateRow("lic-1", "1", "2026-11-01Z", "2026-12-01Z", "", "NULL", "{t1,t3,t2,t5}", "NULL", ""),
			restored: licenseStateDDL + licenseStateRow("lic-1", "1", "2026-11-01Z", "2026-12-01Z", "", "NULL", "{t1,t4}", "NULL", ""),
			want:     "install-1|lic-1|1|2026-11-01 00:00:00+00|2026-12-01 00:00:00+00||-|-||{t1,t4,t3,t2,t5}"},
		{name: "a backup without the row", current: licenseStateDDL + newer, restored: licenseStateDDL, want: newerResult},
		{name: "a backup without the table", current: licenseStateDDL + newer, restored: "CREATE TABLE public.findings (id int);\n", want: "no table"},
		{name: "a database without the table", current: "", restored: licenseStateDDL + older, want: olderResult},
	}

	docker, err := exec.LookPath("docker")
	require.NoError(t, err)
	out, err := exec.CommandContext(t.Context(), docker, "run", "-d", "--rm", "-e", "POSTGRES_HOST_AUTH_METHOD=trust", "postgres:16-alpine").Output()
	require.NoError(t, err)
	container := strings.TrimSpace(string(out))
	t.Cleanup(func() { _ = exec.CommandContext(context.Background(), docker, "rm", "-f", container).Run() })
	psql := func(database, script string) (string, error) {
		command := exec.CommandContext(t.Context(), docker, "exec", "-i", "-e", "PGTZ=UTC", container,
			"psql", "-h", "127.0.0.1", "-U", "postgres", "-X", "-At", "-q", "-v", "ON_ERROR_STOP=1", "--single-transaction", "--file=-", "--dbname="+database)
		command.Stdin = strings.NewReader(script)
		out, err := command.CombinedOutput()
		return strings.TrimSpace(string(out)), err
	}
	require.Eventually(t, func() bool { _, err := psql("postgres", "SELECT 1"); return err == nil }, 2*time.Minute, time.Second)

	for i, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			database := "restore_" + string(rune('a'+i))
			_, err := exec.CommandContext(t.Context(), docker, "exec", container, "createdb", "-h", "127.0.0.1", "-U", "postgres", database).CombinedOutput()
			require.NoError(t, err)
			out, err := psql(database, "CREATE TABLE public.findings (id int);\n"+tt.current)
			require.NoError(t, err, out)

			restore := keepLicenseStateSQL + "\nDROP TABLE IF EXISTS public.billing_license_state, public.findings;\n" +
				"SELECT pg_catalog.set_config('search_path', '', false);\n" + tt.restored + mergeLicenseStateSQL + "\n"
			out, err = psql(database, restore)
			require.NoError(t, err, out)

			got, err := psql(database, licenseStateResult)
			require.NoError(t, err, got)
			require.Equal(t, tt.want, got)
		})
	}
}
