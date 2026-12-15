package operator

import (
	"bytes"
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

	b, err := newPostgresBootstrap("", "", tokenAuthValues("rdsIam"))
	require.NoError(t, err)
	require.Nil(t, b, "no password: no bootstrap")

	b, err = newPostgresBootstrap("", "env:MASTER_PASSWORD", tokenAuthValues("rdsIam"))
	require.NoError(t, err)
	require.Equal(t, &postgresBootstrap{user: "postgres", password: "s3cret"}, b)

	b, err = newPostgresBootstrap("admin", "env:MASTER_PASSWORD", tokenAuthValues("rdsIam"))
	require.NoError(t, err)
	require.Equal(t, "admin", b.user)

	_, err = newPostgresBootstrap("", "env:MASTER_PASSWORD", tokenAuthValues("cloudSqlIam"))
	require.ErrorIs(t, err, ErrInvalidOption, "the chart makes the roles only on RDS and Aurora")

	ownerIsMaster := tokenAuthValues("rdsIam")
	ownerIsMaster.PostgreSQL.External.OwnerUser = ""
	_, err = newPostgresBootstrap("", "env:MASTER_PASSWORD", ownerIsMaster)
	require.ErrorIs(t, err, ErrInvalidOption, "rds_iam on the master user stops its password sign-in")
	require.ErrorContains(t, err, "the master user postgres is also the owner role")

	_, err = newPostgresBootstrap("", "env:MASTER_PASSWORD", tokenAuthValues("password"))
	require.ErrorIs(t, err, ErrInvalidOption)

	internal := &chartValues{}
	internal.PostgreSQL.Mode = "internal"
	_, err = newPostgresBootstrap("", "env:MASTER_PASSWORD", internal)
	require.ErrorIs(t, err, ErrInvalidOption)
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
