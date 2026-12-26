package operator

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

const (
	cnpgRelease = `{"postgresql":{"mode":"cloudnativepg","cloudnativepg":{"backup":{"destinationPath":"s3://wal/nullify/"}}},"advanced":{"postgresql":{"databases":{"app":"nullify"}}}}`
	cnpgFacts   = `{"data":{"facts.json":"{\"factsSchema\":3,\"databases\":[\"nullify\"],\"postgresHost\":\"nullify-pg-rw\",\"licenseStateSQL\":{\"keep\":\"-- keep\",\"merge\":\"-- merge\"}}"}}`
	runningCNPG = `{"metadata":{"name":"nullify-pg","creationTimestamp":"2026-11-01T00:00:00Z"},"spec":{"instances":3},"status":{"phase":"Cluster in healthy state","readyInstances":3}}`
	baseBackups = `{"items":[
		{"metadata":{"name":"b1","creationTimestamp":"2026-11-02T02:00:00Z"},"spec":{"cluster":{"name":"nullify-pg"}},"status":{"phase":"completed","stoppedAt":"2026-11-02T02:10:00Z"}},
		{"metadata":{"name":"b2","creationTimestamp":"2026-11-30T02:00:00Z"},"spec":{"cluster":{"name":"nullify-pg"}},"status":{"phase":"completed","stoppedAt":"2026-11-30T02:10:00Z"}}]}`
)

func TestParsePoint(t *testing.T) {
	now := time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)
	for _, tt := range []struct {
		name, text, want string
		wantErr          error
	}{
		{name: "the end of the archive", text: "latest", want: "latest"},
		{name: "a time with an offset", text: "2026-11-30T12:00:00+02:00", want: "2026-11-30T10:00:00Z"},
		{name: "a time without an offset", text: "2026-11-30T12:00:00", wantErr: ErrInvalidOption},
		{name: "a time in the future", text: "2026-12-01T00:00:01Z", wantErr: ErrInvalidOption},
	} {
		t.Run(tt.name, func(t *testing.T) {
			got, err := parsePoint(tt.text, now)

			require.ErrorIs(t, err, tt.wantErr)
			require.Equal(t, tt.want, got)
		})
	}
}

// archiveOf answers for a release with CloudNativePG, its cluster and its archive.
// An empty field has the answer of a running release.
type archiveOf struct {
	list, values, backups, store string
	cluster                      response
}

func (a archiveOf) responses() []response {
	a.cluster.match, a.cluster.out = "kubectl*get clusters.postgresql.cnpg.io nullify-pg*", firstNonEmpty(a.cluster.out, runningCNPG)
	return []response{
		{match: "helm*list*", out: firstNonEmpty(a.list, installed)},
		{match: "helm*get values*", out: firstNonEmpty(a.values, cnpgRelease)},
		{match: factsCall, out: cnpgFacts},
		a.cluster,
		{match: "kubectl*get backups.postgresql.cnpg.io*", out: firstNonEmpty(a.backups, baseBackups)},
		{match: "kubectl*get objectstores.barmancloud.cnpg.io nullify-pg-archive*", out: firstNonEmpty(a.store, "{}")},
	}
}

func TestPlanPointInTime(t *testing.T) {
	first := time.Date(2026, 11, 2, 2, 10, 0, 0, time.UTC)
	const server = "nullify-pg-20261202t000000z"
	lost := response{exit: 1, stderr: "Error from server (NotFound): not found"}
	interrupted := &journal{Operation: operationRestore, State: journalFailed, LoadStarted: true,
		Archive: &archiveRestore{Target: "2026-11-20T10:00:00Z", Source: "nullify-pg-1", Server: "nullify-pg-2", First: first, LicenseState: "/state.sql"}}
	for _, tt := range []struct {
		name         string
		target       string
		archive      archiveOf
		prior        *journal
		want         archiveRestore
		wantDead     bool
		wantReplaced bool
	}{
		{name: "the end of the archive", target: latestPoint, want: archiveRestore{Target: latestPoint, Source: "nullify-pg", Server: server, First: first}},
		{name: "a time after the first base backup", target: "2026-11-20T10:00:00Z", want: archiveRestore{Target: "2026-11-20T10:00:00Z", Source: "nullify-pg", Server: server, First: first}},
		{name: "a restored cluster", target: latestPoint, archive: archiveOf{values: strings.Replace(cnpgRelease, `"destinationPath"`, `"serverName":"nullify-pg-1","destinationPath"`, 1)},
			want: archiveRestore{Target: latestPoint, Source: "nullify-pg-1", Server: server, First: first}},
		{name: "a lost cluster", target: latestPoint, archive: archiveOf{cluster: lost}, want: archiveRestore{Target: latestPoint, Source: "nullify-pg", Server: server, First: first}, wantDead: true},
		{name: "a repeat after the cluster is deleted", target: latestPoint, archive: archiveOf{cluster: lost, backups: `{"items":[]}`}, prior: interrupted,
			want: archiveRestore{Target: latestPoint, Source: "nullify-pg-1", Server: server, First: first, LicenseState: "/state.sql"}, wantDead: true, wantReplaced: true},
	} {
		t.Run(tt.name, func(t *testing.T) {
			calls := fakeTools(t, tt.archive.responses())

			got, err := planPointInTime(t.Context(), testKube(), restoreOptions{pointInTime: tt.target}, tt.prior, time.Date(2026, 12, 2, 0, 0, 0, 0, time.UTC))

			require.NoError(t, err)
			require.Equal(t, tt.want, got.archive)
			require.Equal(t, tt.wantDead, got.dead)
			require.Equal(t, tt.wantReplaced, got.replaced)
			requireNoWrites(t, calls)
		})
	}
}

func TestPointInTimeRefusesWhatTheArchiveCannotRestore(t *testing.T) {
	for _, tt := range []struct {
		name     string
		target   string
		archive  archiveOf
		wantErr  error
		wantText string
	}{
		{name: "a time before the first base backup", target: "2026-11-02T02:00:00Z", wantErr: ErrInvalidOption, wantText: "goes back to 2026-11-02T02:10:00Z"},
		{name: "a time before the retention of the archive", target: "2026-11-20T10:00:00Z", archive: archiveOf{store: `{"status":{"serverRecoveryWindow":{"nullify-pg":{"firstRecoverabilityPoint":"2026-11-25T00:00:00Z"}}}}`},
			wantErr: ErrInvalidOption, wantText: "goes back to 2026-11-25T00:00:00Z"},
		{name: "no base backup", target: latestPoint, archive: archiveOf{backups: `{"items":[]}`}, wantErr: ErrInvalidBackup, wantText: "no completed base backup"},
		{name: "only base backups of an earlier cluster", target: latestPoint, archive: archiveOf{cluster: response{out: strings.Replace(runningCNPG, "2026-11-01", "2026-12-01", 1)}},
			wantErr: ErrInvalidBackup, wantText: "no completed base backup"},
		{name: "another database", target: latestPoint, archive: archiveOf{values: `{"postgresql":{"mode":"external"}}`}, wantErr: ErrInvalidOption, wantText: "needs postgresql.mode cloudnativepg"},
		{name: "no release", target: latestPoint, archive: archiveOf{list: "[]"}, wantErr: ErrReleaseMissing, wantText: "restore --from"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			calls := fakeTools(t, tt.archive.responses())

			_, err := planPointInTime(t.Context(), testKube(), restoreOptions{pointInTime: tt.target}, nil, time.Now())

			require.ErrorIs(t, err, tt.wantErr)
			require.ErrorContains(t, err, tt.wantText)
			requireNoWrites(t, calls)
		})
	}
}

// TestPointInTimeDeletesTheClusterOnlyAfterTheArchiveIsComplete runs the load of
// the restore, with the state of an earlier run or without it.
func TestPointInTimeDeletesTheClusterOnlyAfterTheArchiveIsComplete(t *testing.T) {
	const (
		save    = "psql -XAtq -v ON_ERROR_STOP=1 --dbname=nullify"
		archive = "-v roles="
		remove  = "delete clusters.postgresql.cnpg.io nullify-pg"
		wait    = "get clusters.postgresql.cnpg.io nullify-pg"
		merge   = "--single-transaction --file=- --dbname=nullify"
	)
	complete := "CREATE TEMP TABLE kept_billing_license_state (id text) ON COMMIT DROP;\n" + licenseStateEnd + "\n"
	for _, tt := range []struct {
		name           string
		saved          string
		archived       string
		dead, replaced bool
		earlier        bool
		wantOrder      []string
		wantNone       []string
		wantErr        error
	}{
		{name: "a running cluster", saved: complete, archived: "t", wantOrder: []string{save, archive, remove, wait, merge}},
		{name: "the licence state is cut off", saved: "CREATE TEMP TABLE", archived: "t", wantNone: []string{" delete clusters", " delete persistentvolumeclaims"}, wantErr: ErrCommand},
		{name: "a cluster that does not answer", dead: true, wantOrder: []string{remove, wait}, wantNone: []string{save, archive, merge}},
		{name: "a repeat with the saved licence state", dead: true, replaced: true, earlier: true, wantOrder: []string{remove, wait, merge}, wantNone: []string{save, archive}},
		{name: "a repeat after the restored cluster ran", replaced: true, earlier: true, wantOrder: []string{remove, wait, merge}, wantNone: []string{save, archive}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			home := testHome(t)
			holder := runHolder(t, "me@host/run-1")
			calls := fakeTools(t, []response{
				{match: "kubectl*get lease*", out: leaseJSON(t, holder, time.Now())},
				{match: "kubectl*get deployment nullify-api*", out: `{"spec":{"template":{"spec":{"initContainers":[{"name":"wait-for-schema","image":"schema-runner"}]}}}}`},
				{match: "kubectl*exec*" + save + "*", out: tt.saved},
				{match: "kubectl*exec*-v databases=nullify*", out: "00000001000000000000002A", next: tt.archived},
				{match: "kubectl*get clusters.postgresql.cnpg.io nullify-pg*", out: runningCNPG},
			})
			values := &chartValues{}
			values.PostgreSQL.Mode = string(PostgresModeCNPG)
			values.Advanced.PostgreSQL.Databases.App, values.facts.Databases = "nullify", []string{"nullify"}
			p := &pointInTimePlan{values: values, cluster: "nullify-pg", dead: tt.dead, replaced: tt.replaced, manifest: []byte("kind: Cluster"),
				archive: archiveRestore{Target: latestPoint, Source: "nullify-pg", Server: "nullify-pg-2"}}
			earlier := filepath.Join(home, "earlier.sql")
			require.NoError(t, os.WriteFile(earlier, []byte(complete), 0o600))
			p.archive.LicenseState = map[bool]string{true: earlier}[tt.earlier]
			j := &journal{Operation: operationRestore, Holder: holder, State: journalRunning, Archive: &p.archive}

			err := p.load(t.Context(), testKube(), j, "1m")

			require.ErrorIs(t, err, tt.wantErr)
			log := loggedCalls(t, calls)
			at := -1
			for _, call := range tt.wantOrder {
				next := indexOf(t, log[at+1:], call)
				at += next + 1
			}
			for _, call := range tt.wantNone {
				require.Empty(t, callsWith(t, calls, call))
			}
			require.Empty(t, p.archive.LicenseState, "a loaded state is not loaded again")
		})
	}
}

func TestContinueCommandOfARestoreToAPointInTime(t *testing.T) {
	j := &journal{Operation: operationRestore, State: journalFailed, BackupDir: "point in time latest", RepeatFlags: " --sync-off", Archive: &archiveRestore{Target: latestPoint}}

	require.Equal(t, "nullify selfhosted restore --point-in-time latest --sync-off", j.continueCommand())
}

func TestANewClusterStartsItsOwnArchive(t *testing.T) {
	values := &chartValues{}
	values.PostgreSQL.Mode = string(PostgresModeCNPG)
	recovered := *values
	recovered.PostgreSQL.CloudNativePG.Recovery.SourceDestinationPath = "s3://wal/old"
	for _, tt := range []struct {
		name   string
		values *chartValues
		want   []string
	}{
		{name: "a first cluster", values: values, want: []string{"--set-string", "postgresql.cloudnativepg.backup.serverName=nullify-pg-2"}},
		{name: "values that recover from another archive", values: &recovered, want: []string{"--set-string", "postgresql.cloudnativepg.backup.serverName=nullify-pg-2",
			"--set-string", "postgresql.cloudnativepg.recovery.sourceDestinationPath=", "--set-string", "postgresql.cloudnativepg.recovery.sourceServerName=", "--set-string", "postgresql.cloudnativepg.recovery.targetTime="}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			require.Equal(t, tt.want, tt.values.newArchiveArgs("nullify-pg-2"))
		})
	}
}
