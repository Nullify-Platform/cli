package operator

import (
	"bytes"
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

// dockerKubectl runs the command of a kubectl exec in the PostgreSQL container
// as owner_role, which is a superuser only in the cases that say so.
const dockerKubectl = `#!/usr/bin/env bash
while [ "$1" != -- ]; do shift; done
shift
exec docker exec -i -e PGHOST=127.0.0.1 -e PGUSER=owner_role "$POSTGRES_CONTAINER" "$@"
`

// TestIntegrationDumpTarget compares the check of a dump with the restore of
// the same dump, on each PostgreSQL version that a release supports.
func TestIntegrationDumpTarget(t *testing.T) {
	const roles = "CREATE ROLE owner_role LOGIN; CREATE ROLE app; CREATE ROLE stranger; CREATE ROLE full_member; CREATE ROLE no_set; CREATE ROLE no_inherit;\n" +
		"GRANT full_member TO owner_role; GRANT no_set TO owner_role WITH INHERIT TRUE, SET FALSE; GRANT no_inherit TO owner_role WITH INHERIT FALSE, SET TRUE;\n"
	const tables = "CREATE TABLE public.findings (id int PRIMARY KEY); INSERT INTO public.findings VALUES (1); ALTER TABLE public.findings OWNER TO owner_role;\n" +
		"GRANT USAGE ON SCHEMA public TO app; GRANT SELECT ON public.findings TO app;\n"
	const stateSQL = `SELECT format('%s %s %s %s', t.tableowner, (SELECT count(*) FROM pg_default_acl WHERE pg_get_userbyid(defaclrole) = t.tableowner), (SELECT count(*) FROM pg_default_acl WHERE pg_get_userbyid(defaclrole) = 'owner_role'), (SELECT count(*) FROM pg_roles WHERE rolname = 'gone')) FROM pg_tables t WHERE t.tablename = 'findings'`
	const create = "GRANT CREATE ON SCHEMA public TO full_member, no_set, no_inherit, stranger;"
	tests := []struct {
		name string
		// source changes the database that is dumped.
		source string
		// after runs when the dump is made and its database is gone.
		after  string
		target string
		grants string
		// attribute is SUPERUSER for a server in the cluster.
		attribute string
		want      []string
		wantErr   error
		// wantText is what PostgreSQL says to the restore.
		wantText string
		// wantState is the owner of the table, the number of default privileges of
		// that owner and of owner_role, and whether the missing role is left, after
		// the restore.
		wantState string
	}{
		{name: "a normal database", target: "owner_role", want: []string{}},
		{name: "tables of a role that the owner is a full member of", source: "ALTER TABLE public.findings OWNER TO full_member;", target: "owner_role", want: []string{}},
		{name: "a role that is missing", source: "CREATE ROLE gone; ALTER TABLE public.findings OWNER TO gone;", after: "DROP ROLE gone;", target: "owner_role",
			want: []string{"role gone (missing) owns objects of the dump, and owner_role cannot act as it"}, wantErr: ErrCommand, wantText: `role "gone" does not exist`},
		{name: "a role that is missing on a server where the owner is a superuser", attribute: "SUPERUSER",
			source: "CREATE ROLE gone; CREATE SCHEMA extra AUTHORIZATION gone; ALTER TABLE public.findings OWNER TO gone; ALTER DEFAULT PRIVILEGES FOR ROLE gone IN SCHEMA public GRANT SELECT ON TABLES TO app; ALTER DEFAULT PRIVILEGES FOR ROLE gone GRANT USAGE ON SEQUENCES TO app;",
			after:  "DROP ROLE gone;", target: "owner_role", want: []string{}, wantText: "role gone owns objects of the backup and does not exist on this server: role owner_role owns them now", wantState: "owner_role 2 2 0"},
		{name: "a missing role in a database of another role", attribute: "SUPERUSER",
			source: "CREATE ROLE gone; ALTER TABLE public.findings OWNER TO gone; ALTER DEFAULT PRIVILEGES FOR ROLE gone IN SCHEMA public GRANT SELECT ON TABLES TO PUBLIC;",
			after:  "DROP ROLE gone;", target: "app", want: []string{}, wantText: "role app owns them now", wantState: "app 1 1 0"},
		{name: "a role without membership", source: "ALTER TABLE public.findings OWNER TO stranger;", target: "owner_role",
			want: []string{"role stranger owns objects of the dump, and owner_role cannot act as it"}, wantErr: ErrCommand, wantText: `must be able to SET ROLE "stranger"`},
		{name: "a membership without SET", source: "ALTER TABLE public.findings OWNER TO no_set;", target: "owner_role",
			want: []string{"role no_set owns objects of the dump, and owner_role cannot act as it"}, wantErr: ErrCommand, wantText: `must be able to SET ROLE "no_set"`},
		{name: "a membership without INHERIT", source: "ALTER TABLE public.findings OWNER TO no_inherit;", target: "owner_role",
			want: []string{"role no_inherit owns objects of the dump, and owner_role cannot act as it"}, wantErr: ErrCommand, wantText: "permission denied for table findings"},
		{name: "a database with a schema that the dump does not have", target: "owner_role", grants: "SET ROLE owner_role; CREATE SCHEMA later; CREATE TABLE later.a (id int); CREATE TABLE later.b (id int);", want: []string{}},
		{name: "a database of another owner", target: "postgres", want: []string{}},
		{name: "a database of another owner without the CREATE right", target: "postgres", grants: "REVOKE CREATE ON SCHEMA public FROM full_member, no_set;",
			want: []string{"role owner_role makes or owns tables of the dump, and it has no CREATE right on schema public"}, wantErr: ErrCommand, wantText: "permission denied for schema public"},
		{name: "a schema of the dump", source: "CREATE SCHEMA extra AUTHORIZATION owner_role;", target: "owner_role", want: []string{}},
		{name: "a schema of the dump in a database of another owner", source: "CREATE SCHEMA extra AUTHORIZATION owner_role;", target: "postgres",
			want: []string{"the dump has schema extra, and owner_role has no CREATE right on database nullify"}, wantErr: ErrCommand, wantText: "permission denied for database nullify"},
	}

	docker, err := exec.LookPath("docker")
	require.NoError(t, err)
	for _, image := range []string{"postgres:16-alpine", "postgres:17-alpine", "postgres:18-alpine"} {
		t.Run(image, func(t *testing.T) {
			out, err := exec.CommandContext(t.Context(), docker, "run", "-d", "--rm", "-e", "POSTGRES_HOST_AUTH_METHOD=trust", image).Output()
			require.NoError(t, err)
			container := strings.TrimSpace(string(out))
			t.Cleanup(func() { _ = exec.CommandContext(context.Background(), docker, "rm", "-f", container).Run() })
			admin := func(database, input string) (string, error) {
				command := exec.CommandContext(t.Context(), docker, "exec", "-i", container, "psql", "-h", "127.0.0.1", "-U", "postgres", "-Xq", "-v", "ON_ERROR_STOP=1", "-d", database)
				command.Stdin = strings.NewReader(input)
				out, err := command.CombinedOutput()
				return string(out), err
			}
			require.Eventually(t, func() bool { _, err := admin("postgres", "SELECT 1"); return err == nil }, 2*time.Minute, time.Second)
			printed, err := admin("postgres", roles)
			require.NoError(t, err, printed)

			bin := t.TempDir()
			require.NoError(t, os.WriteFile(filepath.Join(bin, "kubectl"), []byte(dockerKubectl), 0o700))
			t.Setenv("PATH", bin+string(os.PathListSeparator)+os.Getenv("PATH"))
			t.Setenv("POSTGRES_CONTAINER", container)

			for _, tt := range tests {
				t.Run(tt.name, func(t *testing.T) {
					printed, err := admin("postgres", "DROP DATABASE IF EXISTS nullify; CREATE DATABASE nullify OWNER owner_role; ALTER ROLE owner_role "+firstNonEmpty(tt.attribute, "NOSUPERUSER")+";")
					require.NoError(t, err, printed)
					printed, err = admin("nullify", tables+tt.source)
					require.NoError(t, err, printed)
					dir := t.TempDir()
					require.NoError(t, os.Mkdir(filepath.Join(dir, "databases"), 0o700))
					dump, err := exec.CommandContext(t.Context(), docker, "exec", container, "pg_dump", "-h", "127.0.0.1", "-U", "postgres", "--format=custom", "nullify").Output()
					require.NoError(t, err)
					path := filepath.Join(dir, "databases", "nullify.dump")
					require.NoError(t, os.WriteFile(path, dump, 0o600))
					printed, err = admin("postgres", "DROP DATABASE nullify; CREATE DATABASE nullify OWNER "+tt.target+";"+tt.after)
					require.NoError(t, err, printed)
					printed, err = admin("nullify", create+tt.grants)
					require.NoError(t, err, printed)
					k := testKube()
					var stderr bytes.Buffer
					k.stderr = &stderr
					box, values := &toolbox{k: k, pod: "box"}, &chartValues{}

					toc, err := box.dumpTOC(t.Context(), path)
					require.NoError(t, err)
					got, err := checkDumpTarget(t.Context(), box, values, "nullify", toc)
					require.NoError(t, err)
					restoreErr := restoreDatabase(t.Context(), k, box, values, dir, "nullify")

					require.Equal(t, tt.want, got)
					require.ErrorIs(t, restoreErr, tt.wantErr)
					require.Contains(t, stderr.String()+fmt.Sprint(restoreErr), tt.wantText)
					require.NotContains(t, stderr.String(), "NOTICE")
					state, err := admin("nullify", stateSQL)
					require.NoError(t, err, state)
					require.Contains(t, state, tt.wantState)
				})
			}
		})
	}
}
