package operator

import (
	"bytes"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

func tokenAuthValues(auth string) *chartValues {
	values := &chartValues{}
	values.PostgreSQL.Mode, values.PostgreSQL.External.Auth = "external", auth
	values.PostgreSQL.External.OwnerUser = "nullify_owner"
	return values
}

func TestNewPostgresBootstrap(t *testing.T) {
	t.Setenv("MASTER_PASSWORD", "s3cret")
	change := func(auth string, edit func(*chartValues)) *chartValues {
		values := tokenAuthValues(auth)
		edit(values)
		return values
	}

	for _, tt := range []struct {
		name, user, password string
		values               *chartValues
		want                 *postgresBootstrap
		wantErr              error
		wantText             string
	}{
		{name: "no password: no bootstrap", values: tokenAuthValues("rdsIam")},
		{name: "IAM sign-in", password: "env:MASTER_PASSWORD", values: tokenAuthValues("rdsIam"), want: &postgresBootstrap{user: "postgres", password: "s3cret"}},
		{name: "IAM sign-in with a named master", user: "admin", password: "env:MASTER_PASSWORD", values: tokenAuthValues("rdsIam"), want: &postgresBootstrap{user: "admin", password: "s3cret"}},
		{name: "password sign-in", user: "nullifyadmin", password: "env:MASTER_PASSWORD", values: tokenAuthValues("password"), want: &postgresBootstrap{user: "nullifyadmin", password: "s3cret"}},
		{name: "password sign-in where the owner role provisions", password: "env:MASTER_PASSWORD",
			values:  change("password", func(v *chartValues) { v.PostgreSQL.External.Provision = true }),
			wantErr: ErrInvalidOption, wantText: "postgresql.external.provision"},
		{name: "IAM sign-in with the master as the owner role", password: "env:MASTER_PASSWORD",
			values:  change("rdsIam", func(v *chartValues) { v.PostgreSQL.External.OwnerUser = "" }),
			wantErr: ErrInvalidOption, wantText: "rds_iam"},
		{name: "password sign-in with the master as the owner role", password: "env:MASTER_PASSWORD",
			values:  change("password", func(v *chartValues) { v.PostgreSQL.External.OwnerUser = "postgres" }),
			wantErr: ErrInvalidOption, wantText: "would keep the password of the master user"},
		{name: "a database in the cluster", password: "env:MASTER_PASSWORD",
			values:  change("password", func(v *chartValues) { v.PostgreSQL.Mode = "internal" }),
			wantErr: ErrInvalidOption, wantText: "postgresql.mode external"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			got, err := newPostgresBootstrap(tt.user, tt.password, tt.values)

			require.ErrorIs(t, err, tt.wantErr)
			require.Contains(t, fmt.Sprint(err), tt.wantText)
			require.Equal(t, tt.want, got)
		})
	}
}

// plannedDatabase is an external database with the roles and the databases of
// the default values, as the chart publishes them for a planned release.
func plannedDatabase(auth string) *chartValues {
	values := tokenAuthValues(auth)
	external, adv := &values.PostgreSQL.External, &values.Advanced
	external.Host, external.Bootstrap.Database = "db.example.com", "postgres"
	adv.PostgreSQL.Databases.App, adv.PostgreSQL.Databases.VulnDatabase = "nullify", "vuln_database"
	adv.PostgreSQL.Databases.Temporal, adv.PostgreSQL.Databases.TemporalVisibility, adv.PostgreSQL.Databases.Dex = "temporal", "temporal_visibility", "nullify_dex"
	adv.PostgreSQL.Roles.App, adv.PostgreSQL.Roles.Temporal, adv.PostgreSQL.Roles.Dex = "nullify_app", "temporal", "nullify_dex"
	adv.PostgreSQL.Roles.PkgfirewallGateway, adv.PostgreSQL.Roles.RuntimeParamWriter = "nullify_pkgfirewall_gateway", "nullify_params_writer"
	adv.Temporal.Mode = "bundled"
	values.facts.PostgresPasswords.Items = map[string]string{
		"owner-password": "nullify_owner", "app-password": "nullify_app", "readonly-password": "nullify_readonly",
		"vulndb-app-password": "vulndb_app", "vulndb-readonly-password": "vulndb_readonly",
	}
	return values
}

func TestDatabaseSteps(t *testing.T) {
	password := func(edit func(*chartValues)) *chartValues {
		values := plannedDatabase("password")
		values.PostgreSQL.External.ExistingSecret = "nullify-postgres"
		edit(values)
		return values
	}
	iam := plannedDatabase("rdsIam")
	iam.Advanced.Temporal.PostgreSQL.User, iam.Advanced.Temporal.PostgreSQL.ExistingSecret = "nullify_temporal", "nullify-temporal-postgres"

	for _, tt := range []struct {
		name    string
		answers answers
		values  *chartValues
		want    []string
		notWant []string
	}{
		{name: "password sign-in", values: password(func(*chartValues) {}),
			want: []string{
				`1. As the administrator of db.example.com, in psql on the database postgres:`,
				`CREATE ROLE "nullify_owner" LOGIN CREATEDB CREATEROLE PASSWORD '<password of nullify_owner>';`,
				`CREATE ROLE "vulndb_readonly" LOGIN PASSWORD '<password of vulndb_readonly>';`,
				`GRANT "nullify_app", "nullify_readonly" TO "nullify_owner" WITH ADMIN OPTION;`,
				`CREATE EXTENSION IF NOT EXISTS vector;`,
				`ALTER DATABASE "vuln_database" OWNER TO "nullify_owner";`,
				`CREATE DATABASE "temporal_visibility" OWNER "temporal";`,
				`make Secret nullify-postgres with these keys:`,
				`temporal-password: the password of temporal`,
			},
			notWant: []string{"rds_iam", "nullify_dex", "nullify_pkgfirewall_gateway", "nullify_params_writer"}},
		{name: "password sign-in with Dex, the package firewall and the git mirror",
			values: password(func(v *chartValues) {
				v.Identity.Mode, v.Features.PackageFirewall, v.Advanced.Gitmirror.Enabled = "dex", true, true
				v.facts.PostgresPasswords.Items["nullify_pkgfirewall_gateway-password"] = "nullify_pkgfirewall_gateway"
				v.facts.PostgresPasswords.Items["nullify_params_writer-password"] = "nullify_params_writer"
			}),
			want: []string{
				`CREATE ROLE "nullify_pkgfirewall_gateway" LOGIN PASSWORD`,
				`GRANT "nullify_app" TO "nullify_params_writer";`,
				`CREATE ROLE "nullify_dex" LOGIN NOINHERIT PASSWORD`,
				`REVOKE ALL ON DATABASE "nullify_dex" FROM PUBLIC;`,
				`nullify_dex-password: the password of nullify_dex`,
				`nullify_params_writer-password: the password of nullify_params_writer`,
			},
			notWant: []string{`GRANT "nullify_app" TO "nullify_pkgfirewall_gateway"`, `GRANT "nullify_app" TO "nullify_dex"`}},
		{name: "a server of its own for the vulnerability database",
			values: password(func(v *chartValues) { v.PostgreSQL.External.Hosts.VulnDatabase = "vulndb.example.com" }),
			want:   []string{"1. As the administrator of db.example.com", "2. As the administrator of vulndb.example.com"}},
		{name: "IAM sign-in", values: iam,
			want: []string{
				`CREATE ROLE "nullify_app" LOGIN;`,
				`GRANT rds_iam TO "nullify_owner", "nullify_app", "nullify_readonly", "vulndb_app", "vulndb_readonly";`,
				`CREATE ROLE "nullify_temporal" LOGIN PASSWORD '<password of nullify_temporal>';`,
				`create secret generic nullify-temporal-postgres --from-file=temporal-password=`,
			},
			notWant: []string{"<password of nullify_app>"}},
		{name: "setup has the master user", answers: answers{postgresMaster: true}, values: password(func(*chartValues) {}), notWant: []string{"CREATE"}},
		{name: "the owner role provisions", values: password(func(v *chartValues) { v.PostgreSQL.External.Provision = true }), notWant: []string{"CREATE"}},
		{name: "a database in the cluster", values: password(func(v *chartValues) { v.PostgreSQL.Mode = "internal" }), notWant: []string{"CREATE"}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			steps := strings.Join(databaseSteps(&kube{context: "c", namespace: "nullify"}, &tt.answers, tt.values), "\n")

			for _, want := range tt.want {
				require.Contains(t, steps, want)
			}
			for _, notWant := range tt.notWant {
				require.NotContains(t, steps, notWant)
			}
		})
	}
}

func TestPostgresBootstrapSecretKeepsThePasswordOutOfArguments(t *testing.T) {
	calls := fakeToolsWithInput(t, []response{{match: "kubectl *"}})
	k := &kube{namespace: "nullify", release: "nullify", stdout: &bytes.Buffer{}, stderr: &bytes.Buffer{}}
	b := &postgresBootstrap{user: "postgres", password: "s3cret-value"}

	args, err := b.create(t.Context(), k)
	require.NoError(t, err)
	require.Equal(t, []string{"--set", "postgresql.external.bootstrap.masterSecret=nullify-postgres-bootstrap"}, args)
	require.NoError(t, b.remove(t.Context(), k))

	logged := loggedCalls(t, calls)
	require.Len(t, logged, 2)
	require.Contains(t, logged[0], "apply -f -")
	input := string(callInput(t, calls, 1))
	require.Contains(t, input, `"password":"s3cret-value"`)
	require.Contains(t, input, `"username":"postgres"`)
	require.Contains(t, logged[1], "delete secret nullify-postgres-bootstrap --ignore-not-found")
	for _, call := range logged {
		require.False(t, strings.Contains(call, "s3cret-value"), "the password is never in an argument: %s", call)
	}
}

func TestMasterFromAWS(t *testing.T) {
	const arn = "arn:aws:secretsmanager:eu-west-1:123456789012:secret:rds-cluster-a1b2c3"
	aws := func(t *testing.T, script string) {
		t.Helper()
		dir := t.TempDir()
		require.NoError(t, os.WriteFile(filepath.Join(dir, "aws"), []byte("#!/bin/sh\n"+script), 0o700))
		t.Setenv("PATH", dir+string(os.PathListSeparator)+os.Getenv("PATH"))
	}
	values := tokenAuthValues("rdsIam")
	values.PostgreSQL.External.Bootstrap.MasterPasswordSecretARN = arn

	aws(t, `echo "$@" | grep -q -- "--region eu-west-1 --secret-id `+arn+`" && echo '{"username":"root","password":"env:literal"}'`)
	master, err := masterFromAWS(t.Context(), values)
	require.NoError(t, err)
	require.Equal(t, &postgresBootstrap{user: "root", password: "env:literal"}, master)

	aws(t, "echo AccessDeniedException >&2; exit 254")
	_, err = masterFromAWS(t.Context(), values)
	require.ErrorIs(t, err, ErrCommand)
	require.ErrorContains(t, err, "AccessDeniedException")

	values.PostgreSQL.External.Bootstrap.MasterPasswordSecretARN = "rds-cluster"
	_, err = masterFromAWS(t.Context(), values)
	require.ErrorIs(t, err, ErrInvalidOption)
}
