package operator

import (
	"context"
	"errors"
	"fmt"
	"regexp"
	"slices"
	"strconv"
	"strings"
)

// dumpTargetSQL prints one line for each thing that stops a restore into this
// database: an owner that the restoring role cannot hand objects to, a role
// that may not make or own a table in schema public, a login that may not make
// the other schemas of the dump, and an extension that the server does not
// have. The first line is the version.
//
// A restore needs SET to give an object to its owner, and USAGE to fill and
// grant it after that. MEMBER says neither: a role can be granted WITH SET
// FALSE, and Aurora answers false for pg_database_owner, whose member is the
// owner of the database. A superuser makes a missing owner for the restore, see
// makeOwnersSQL.
const dumpTargetSQL = `SELECT current_setting('server_version_num')::int / 10000;
SELECT format('role %s owns objects of the dump, and %s cannot act as it', coalesce(r.rolname, o || ' (missing)'), current_user)
FROM unnest(string_to_array(:'owners', ',')) o LEFT JOIN pg_roles r ON r.rolname = o
WHERE (r.oid IS NULL AND NOT (SELECT rolsuper FROM pg_roles WHERE rolname = current_user)) OR NOT pg_has_role(current_user, r.oid, 'SET') OR NOT pg_has_role(current_user, r.oid, 'USAGE') ORDER BY 1;
SELECT format('role %s makes or owns tables of the dump, and it has no CREATE right on schema public', r.rolname)
FROM pg_roles r
WHERE :'creators' <> '' AND (r.rolname = current_user OR r.rolname = ANY (string_to_array(:'creators', ','))) AND NOT (SELECT rolsuper FROM pg_roles WHERE rolname = current_user)
  AND to_regnamespace('public') IS NOT NULL AND NOT has_schema_privilege(r.oid, to_regnamespace('public'), 'CREATE') ORDER BY 1;
SELECT format('the dump has schema %s, and %s has no CREATE right on database %s', s, current_user, current_database())
FROM unnest(string_to_array(:'schemas', ',')) s WHERE NOT has_database_privilege(current_database(), 'CREATE') ORDER BY 1;
SELECT format('the server does not have extension %s', e) FROM unnest(string_to_array(:'extensions', ',')) e
WHERE NOT EXISTS (SELECT FROM pg_available_extensions a WHERE a.name = e) ORDER BY 1;
`

var dumpServerVersion = regexp.MustCompile(`(?m)^; +Dumped from database version: (\d+)`)

// dumpNeeds is what a dump needs from the server that it is restored into.
type dumpNeeds struct {
	major  int
	owners []string
	// creators are the owners of the tables, sequences, views and other
	// objects of schema public.
	creators []string
	// schemas are the schemas that the restore makes, which is each one but public.
	schemas    []string
	extensions []string
}

// parseDumpNeeds reads the table of contents of a dump, whose lines are
// "id; catalog oid KIND schema name owner". An entry without an owner, such as
// an extension, ends with a space. The owner of an ACL entry does not count: a
// GRANT is only a warning for a role that has a right on the object and may not
// grant it, and the grants of schema public always name pg_database_owner.
func parseDumpNeeds(toc string) dumpNeeds {
	var needs dumpNeeds
	if version := dumpServerVersion.FindStringSubmatch(toc); version != nil {
		needs.major, _ = strconv.Atoi(version[1])
	}

	for _, line := range strings.Split(toc, "\n") {
		_, entry, ok := strings.Cut(line, "; ")
		fields := strings.Fields(entry)
		if !ok || strings.HasPrefix(line, ";") || len(fields) < 5 {
			continue
		}
		switch {
		case fields[2] == "EXTENSION" && fields[4] != "pg_stat_statements":
			needs.extensions = append(needs.extensions, fields[4])
		case !strings.HasSuffix(line, " ") && fields[2] != "EXTENSION" && fields[2] != "ACL":
			owner := fields[len(fields)-1]
			needs.owners = append(needs.owners, owner)
			if fields[2] == "SCHEMA" && fields[4] != "public" {
				needs.schemas = append(needs.schemas, fields[4])
			}
			if fields[3] == "public" {
				needs.creators = append(needs.creators, owner)
			}
		}
	}
	for _, names := range []*[]string{&needs.owners, &needs.creators, &needs.schemas, &needs.extensions} {
		slices.Sort(*names)
		*names = slices.Compact(*names)
	}
	return needs
}

// checkDumpTarget returns why the release could not restore a dump into its
// database, or nothing.
func checkDumpTarget(ctx context.Context, box *toolbox, values *chartValues, database, toc string) ([]string, error) {
	needs := parseDumpNeeds(toc)
	command := append([]string{"psql", "-XAtq", "-v", "ON_ERROR_STOP=1", "-v", "creators=" + strings.Join(needs.creators, ","), "-v", "owners=" + strings.Join(needs.owners, ","), "-v", "extensions=" + strings.Join(needs.extensions, ","), "-v", "schemas=" + strings.Join(needs.schemas, ",")},
		databaseArgs(values, database)...)

	answer, err := askDumpTarget(ctx, box, asDatabaseOwner(values, database, command))
	if err != nil {
		return nil, fmt.Errorf("ask database %s whether the dump fits: %w", database, err)
	}

	lines := strings.Split(strings.TrimSpace(answer), "\n")
	server, err := strconv.Atoi(lines[0])
	if err != nil {
		return nil, fmt.Errorf("%w: database %s did not answer its version", ErrCommand, database)
	}
	problems := lines[1:]
	if needs.major > server {
		problems = append(problems, fmt.Sprintf("the dump is from PostgreSQL %d and the server has version %d", needs.major, server))
	}
	return problems, nil
}

// askDumpTarget runs dumpTargetSQL, and again after a failure, because a
// dropped connection says nothing about the dump.
func askDumpTarget(ctx context.Context, box *toolbox, command []string) (string, error) {
	for attempt := 1; ; attempt++ {
		var out strings.Builder
		limited, cancel := context.WithTimeout(ctx, execLimit)
		err := execTimeout(ctx, limited, box.pod, box.exec(limited, strings.NewReader(dumpTargetSQL), &out, command...))
		cancel()
		if err == nil || attempt == tocAttempts {
			return out.String(), err
		}
		if sleepErr := sleep(ctx, dumpRetryDelay); sleepErr != nil {
			return "", errors.Join(err, sleepErr)
		}
	}
}
