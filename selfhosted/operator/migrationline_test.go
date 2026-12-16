package operator

import (
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

// TestReleaseNotesNameTheAddedMigrations checks that the notes of a release
// name the database migrations that its release.json (schema 4) adds.
func TestReleaseNotesNameTheAddedMigrations(t *testing.T) {
	require.Empty(t, migrationLine(nil, []string{}))
	require.Equal(t, "Database migrations: 2 for the tenant database (002.sql, 003.sql); 1 for the vulnerability database (010.sql). Migrations run forward only.",
		migrationLine([]string{"002.sql", "003.sql"}, []string{"010.sql"}))

	var out strings.Builder
	require.NoError(t, printNotes(&out, UpdateNotes{To: "1.4.0", Releases: []ReleaseNotes{{Version: "1.4.0", TenantMigrations: []string{"002.sql"}, Notes: "notes"}}}))
	require.Contains(t, out.String(), "Database migrations: 1 for the tenant database (002.sql).")
}
