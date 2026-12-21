package operator

import (
	"context"
	"os/exec"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

// TestIntegrationDatabaseContent reads what a database holds as the owner of
// its tables and as a master user that cannot read them, through the psql
// wrapper of the master user, on PostgreSQL in Docker.
func TestIntegrationDatabaseContent(t *testing.T) {
	const tables = "CREATE ROLE owner_role LOGIN; CREATE ROLE master_role LOGIN;\n" +
		"CREATE TABLE public.findings (id int); CREATE TABLE public.billing_license_state (install_id text, updated_at timestamptz);\n" +
		"INSERT INTO public.billing_license_state VALUES ('install-old', now());\n" +
		"ALTER TABLE public.findings OWNER TO owner_role; ALTER TABLE public.billing_license_state OWNER TO owner_role;\n"
	tests := []struct {
		name string
		user string
		want string
	}{
		{name: "the owner reads the install id", user: "owner_role", want: "2\ninstall-old"},
		{name: "a master user without the right to read the table counts the tables", user: "master_role", want: "2"},
	}

	docker, err := exec.LookPath("docker")
	require.NoError(t, err)
	out, err := exec.CommandContext(t.Context(), docker, "run", "-d", "--rm", "-e", "POSTGRES_HOST_AUTH_METHOD=trust", "postgres:16-alpine").Output()
	require.NoError(t, err)
	container := strings.TrimSpace(string(out))
	t.Cleanup(func() { _ = exec.CommandContext(context.Background(), docker, "rm", "-f", container).Run() })
	psql := func(user, input string) (string, error) {
		command := exec.CommandContext(t.Context(), docker, "exec", "-i", container, "sh", "-c", masterPsql, "sh",
			"--username="+user, "-h", "127.0.0.1", "-XAtq", "-v", "ON_ERROR_STOP=1", "--dbname=postgres")
		command.Stdin = strings.NewReader(input)
		out, err := command.CombinedOutput()
		return strings.TrimSpace(string(out)), err
	}
	require.Eventually(t, func() bool { _, err := psql("postgres", "unused\nSELECT 1"); return err == nil }, 2*time.Minute, time.Second)
	created, err := psql("postgres", "unused\n"+tables)
	require.NoError(t, err, created)

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := psql(tt.user, "password-line\n"+databaseContentSQL)

			require.NoError(t, err, got)
			require.Equal(t, tt.want, got)
		})
	}
}
