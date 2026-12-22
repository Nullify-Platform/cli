package operator

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
)

// missingDatabase is a database of the release that its server does not have.
// A restore makes it before it loads the backup.
type missingDatabase struct {
	server databaseServer
	name   string
	owner  string
}

// existingDatabasesSQL prints each database of the list, whether the server
// has it, and the signed-in role. It prints a line for a database that does
// not exist too, so no answer is never read as a missing database.
const existingDatabasesSQL = `SELECT d, EXISTS (SELECT FROM pg_database WHERE datname = d), current_user
FROM unnest(string_to_array(:'databases', ',')) AS d;
`

// createRightsSQL prints t when the signed-in role can make a database that
// the role %[1]s owns, with the extensions of the list %[2]s. A role that is
// not a superuser makes only trusted extensions.
const createRightsSQL = `SELECT coalesce((SELECT r.rolsuper OR r.rolcreatedb
  AND (o.oid = r.oid OR pg_has_role(r.oid, o.oid, 'MEMBER WITH ADMIN OPTION') OR r.rolcreaterole AND current_setting('server_version_num')::int < 160000)
  AND NOT EXISTS (SELECT FROM pg_available_extension_versions WHERE name = ANY (string_to_array(%[2]s, ',')) AND NOT trusted)
  FROM pg_roles r, pg_roles o WHERE r.rolname = current_user AND o.rolname = %[1]s), false);
`

// untrustedExtension is the extension of the release that only a superuser
// makes. A database without a dump in the backup gets it from the migrations.
const untrustedExtension = "vector"

// quoteIdentifier and quoteLiteral quote text for SQL.
func quoteIdentifier(text string) string { return `"` + strings.ReplaceAll(text, `"`, `""`) + `"` }

func quoteLiteral(text string) string { return "'" + strings.ReplaceAll(text, "'", "''") + "'" }

// missingDatabases returns the databases of an installed release that do not
// exist. It changes nothing, and fails with the command of an administrator
// when the roles of the release cannot make one of them.
func missingDatabases(ctx context.Context, k *kube, values *chartValues, dir string) ([]missingDatabase, error) {
	servers := databaseServers(values)
	if len(servers) == 0 {
		return nil, nil
	}
	box, err := startToolbox(ctx, k, values)
	if err != nil {
		return nil, err
	}
	defer box.stop(ctx)

	var missing []missingDatabase
	for _, server := range servers {
		host := firstNonEmpty(server.host, values.facts.PostgresHost, "the PostgreSQL of the release")
		out, err := box.serverQuery(ctx, values, server, "postgres", existingDatabasesSQL)
		if err != nil {
			return nil, fmt.Errorf("list the databases on %s: %w. Nothing changed", host, err)
		}
		absent, err := parseExistingDatabases(out, server)
		if err != nil {
			return nil, fmt.Errorf("list the databases on %s: %w. Nothing changed", host, err)
		}

		for _, database := range absent {
			if user, _ := values.temporalLogin(); user != "" && slices.Contains(temporalDatabases(values), database.name) {
				database.owner = user
			}
			extensions, err := databaseExtensions(ctx, box, values, dir, database.name)
			if err != nil {
				return nil, err
			}
			allowed, err := box.serverQuery(ctx, values, server, "postgres", fmt.Sprintf(createRightsSQL, quoteLiteral(database.owner), quoteLiteral(strings.Join(extensions, ","))))
			if err != nil {
				return nil, fmt.Errorf("read the rights of the release on %s: %w. Nothing changed", host, err)
			}
			if allowed != "t" || server.host != "" && server.host == values.runtimeServer() {
				return nil, fmt.Errorf("%w: %s on %s, and this restore cannot make it. Run this as an administrator of the server, then run the restore again:\n%s\nNothing changed",
					ErrDatabaseMissing, database.name, host, createCommands(k, values, database, host, extensions))
			}
			missing = append(missing, database)
		}
	}
	return missing, nil
}

// parseExistingDatabases reads the answer of existingDatabasesSQL and returns
// the databases that do not exist.
func parseExistingDatabases(out string, server databaseServer) ([]missingDatabase, error) {
	var missing []missingDatabase
	lines := strings.Split(out, "\n")
	if len(lines) != len(server.databases) {
		return nil, fmt.Errorf("%w: the server answered for %d of %d databases", ErrCommand, len(lines), len(server.databases))
	}
	for i, line := range lines {
		fields := strings.Split(line, "|")
		if len(fields) != 3 || fields[0] != server.databases[i] || fields[1] != "t" && fields[1] != "f" {
			return nil, fmt.Errorf("%w: unexpected answer for database %s", ErrCommand, server.databases[i])
		}
		if fields[1] == "f" {
			missing = append(missing, missingDatabase{server: server, name: fields[0], owner: fields[2]})
		}
	}
	return missing, nil
}

// databaseExtensions returns the extensions that the dump of database makes.
func databaseExtensions(ctx context.Context, box *toolbox, values *chartValues, dir, database string) ([]string, error) {
	path := filepath.Join(dir, "databases", database+".dump")
	if _, err := os.Stat(path); os.IsNotExist(err) {
		if slices.Contains(temporalDatabases(values), database) {
			return nil, nil
		}
		return []string{untrustedExtension}, nil
	}

	toc, err := box.dumpTOC(ctx, path)
	if err != nil {
		return nil, fmt.Errorf("read the table of contents of the dump of %s: %w. Nothing changed", database, err)
	}
	return tocExtensions(toc), nil
}

// tocExtensions reads the pg_restore --list lines
// "id; catalog oid EXTENSION - name owner".
func tocExtensions(toc string) []string {
	var extensions []string
	for _, line := range strings.Split(toc, "\n") {
		fields := strings.Fields(line)
		if len(fields) >= 6 && !strings.HasPrefix(fields[0], ";") && fields[3] == "EXTENSION" {
			extensions = append(extensions, fields[5])
		}
	}
	return extensions
}

// createCommands are the commands of an administrator that make database. An
// administrator who is not a superuser must be a member of the owner role. A
// server in the cluster has no address outside it, so its commands run in its
// Pod.
func createCommands(k *kube, values *chartValues, database missingDatabase, host string, extensions []string) string {
	psql := "  psql --host=" + shellWord(host) + " --port=" + shellWord(firstNonEmpty(string(values.PostgreSQL.External.Port), "5432")) + " '--username=<administrator>'"
	if !values.UsesExternalPostgres() {
		psql = "  " + k.kubectlHint("exec '<primary PostgreSQL Pod>' -- psql '--username=<administrator>'")
	}

	owner := quoteIdentifier(database.owner)
	commands := []string{psql + " --dbname=postgres --command=" + shellWord("GRANT "+owner+" TO CURRENT_USER") +
		" --command=" + shellWord("CREATE DATABASE "+quoteIdentifier(database.name)+" OWNER "+owner)}
	for _, extension := range extensions {
		commands = append(commands, psql+" --dbname="+shellWord(database.name)+" --command="+shellWord("CREATE EXTENSION IF NOT EXISTS "+quoteIdentifier(extension)))
	}
	return strings.Join(commands, "\n")
}

// withoutDatabases returns a copy of the values without the databases that do
// not exist, for the checks that read the databases before the restore makes
// them.
func (v *chartValues) withoutDatabases(missing []missingDatabase) *chartValues {
	present := *v
	present.facts.Databases = slices.DeleteFunc(slices.Clone(v.facts.Databases), func(database string) bool {
		return slices.ContainsFunc(missing, func(m missingDatabase) bool { return m.name == database })
	})
	return &present
}

// databaseNames joins the names of the databases for a sentence.
func databaseNames(missing []missingDatabase) string {
	names := make([]string, 0, len(missing))
	for _, database := range missing {
		names = append(names, database.name)
	}
	return strings.Join(names, ", ")
}

// createDatabases makes the missing databases, empty and with the owner that
// they have on a new install. A signed-in role that is no member of another
// owner is one only while it makes the database, as in the chart.
func createDatabases(ctx context.Context, k *kube, values *chartValues, missing []missingDatabase) error {
	if len(missing) == 0 {
		return nil
	}
	box, err := startToolbox(ctx, k, values)
	if err != nil {
		return err
	}
	defer box.stop(ctx)

	for _, database := range missing {
		_, _ = fmt.Fprintf(k.stderr, "nullify selfhosted: making database %s, which does not exist\n", database.name)
		if _, err := box.serverQuery(ctx, values, database.server, "postgres", createDatabaseSQL(database)); err != nil {
			return fmt.Errorf("make database %s: %w", database.name, err)
		}
	}
	return nil
}

// createDatabaseSQL makes the database, and gives the membership back also when
// that fails. From PostgreSQL 16 on, a member needs the SET option too, and
// REVOKE removes only the grant of this role.
func createDatabaseSQL(database missingDatabase) string {
	owner, literal := quoteIdentifier(database.owner), quoteLiteral(database.owner)
	return "SELECT current_setting('server_version_num')::int >= 160000 AS has_set_option \\gset\n" +
		"\\if :has_set_option\n" +
		"SELECT NOT pg_has_role(current_user, " + literal + ", 'SET') AS lend \\gset\n" +
		"\\else\n" +
		"SELECT NOT pg_has_role(current_user, " + literal + ", 'MEMBER') AS lend \\gset\n" +
		"\\endif\n" +
		"\\if :lend\n" +
		"GRANT " + owner + " TO CURRENT_USER;\n" +
		"\\endif\n" +
		"\\set ON_ERROR_STOP 0\n" +
		"CREATE DATABASE " + quoteIdentifier(database.name) + " OWNER " + owner + ";\n" +
		"\\set failed :ERROR\n" +
		"\\set ON_ERROR_STOP 1\n" +
		"\\if :lend\n" +
		"REVOKE " + owner + " FROM CURRENT_USER;\n" +
		"\\endif\n" +
		"\\if :failed\n" +
		"DO $$BEGIN RAISE EXCEPTION 'the database was not made'; END$$;\n" +
		"\\endif\n"
}
