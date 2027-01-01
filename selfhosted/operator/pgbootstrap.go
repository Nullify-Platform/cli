package operator

import (
	"context"
	"encoding/json"
	"fmt"
	"maps"
	"slices"
	"strings"
)

// postgresBootstrapValue is the chart value that names the Secret with the
// master user of the PostgreSQL server. With it, a hook Job of the chart
// makes the databases, the roles with their passwords or IAM grants, and the
// extensions before the migrations.
const postgresBootstrapValue = "postgresql.external.bootstrap.masterSecret"

// postgresBootstrap is the master user that setup gives to the bootstrap
// Job of the chart for one install.
type postgresBootstrap struct {
	user, password string
}

// postgresBootstrapSecret is the name of the Secret that holds the master
// user while the install runs.
func postgresBootstrapSecret(release string) string {
	return name(release, "postgres-bootstrap")
}

// newPostgresBootstrap reads the master user of the flags. It returns nil
// when no master password is given.
func newPostgresBootstrap(user, passwordInput string, values *chartValues) (*postgresBootstrap, error) {
	if passwordInput == "" {
		return nil, nil
	}
	if !values.UsesExternalPostgres() {
		return nil, fmt.Errorf("%w: --postgres-master-password is only for an external PostgreSQL (postgresql.mode external)", ErrInvalidOption)
	}
	if values.PostgreSQL.External.Provision {
		return nil, fmt.Errorf("%w: --postgres-master-password needs postgresql.external.provision false (--postgres-provision false): with true, the owner role makes the databases and the roles", ErrInvalidOption)
	}
	if !values.UsesRDSIAM() {
		return nil, fmt.Errorf("%w: --postgres-master-password is only for AWS RDS IAM sign-in (postgresql.external.auth rdsIam): with password sign-in, set postgresql.external.provision true (--postgres-provision true) or create the databases and roles beforehand and pass --postgres-databases-exist", ErrInvalidOption)
	}
	user = firstNonEmpty(user, "postgres")
	if err := refuseOwnerAsMaster(user, values); err != nil {
		return nil, err
	}
	password, err := resolveSecret(passwordInput, false)
	if err != nil {
		return nil, fmt.Errorf("--postgres-master-password: %w", err)
	}
	return &postgresBootstrap{user: user, password: password}, nil
}

// refuseOwnerAsMaster refuses a master user that is also the owner role of the
// planned release.
func refuseOwnerAsMaster(user string, values *chartValues) error {
	if user != firstNonEmpty(values.PostgreSQL.External.OwnerUser, "postgres") {
		return nil
	}
	reason := "The release would keep the password of the master user as the password of its owner role"
	if values.UsesRDSIAM() {
		reason = "The bootstrap Job grants rds_iam to the owner role, which would stop the password sign-in of the master user"
	}
	return fmt.Errorf("%w: the master user %s is also the owner role (postgresql.external.ownerUser). %s. Set postgresql.external.ownerUser to another role, for example nullify_owner, or give the master user with --postgres-master-user",
		ErrInvalidOption, user, reason)
}

// masterFromAWS reads the master user that the values of the Terraform module
// name, with the AWS identity of the person who runs setup. The password is
// in AWS Secrets Manager; it goes into no file and no argument.
func masterFromAWS(ctx context.Context, values *chartValues) (*postgresBootstrap, error) {
	arn := values.PostgreSQL.External.Bootstrap.MasterPasswordSecretARN
	parts := strings.Split(arn, ":")
	if len(parts) != 7 || parts[0] != "arn" || parts[2] != "secretsmanager" {
		return nil, fmt.Errorf("%w: postgresql.external.bootstrap.masterPasswordSecretArn %q is not the ARN of an AWS Secrets Manager secret", ErrInvalidOption, arn)
	}

	out, err := capture(ctx, nil, "aws secretsmanager get-secret-value", "aws", "secretsmanager", "get-secret-value",
		"--region", parts[3], "--secret-id", arn, "--query", "SecretString", "--output", "text")
	if err != nil {
		return nil, err
	}
	var secret struct {
		Username string `json:"username"`
		Password string `json:"password"`
	}
	if err := json.Unmarshal(out, &secret); err != nil || secret.Password == "" {
		return nil, fmt.Errorf("%w: the AWS secret %s has no key password", ErrInvalidOption, arn)
	}
	return &postgresBootstrap{user: firstNonEmpty(values.PostgreSQL.External.Bootstrap.MasterUser, secret.Username, "postgres"), password: secret.Password}, nil
}

// masterFromSecret reads the master user from the Secret that
// postgresql.external.bootstrap.masterSecret names. When it has no master
// user, it returns nil and why: the Secret does not exist, or it has no
// password.
func masterFromSecret(ctx context.Context, k *kube, values *chartValues) (*postgresBootstrap, string, error) {
	_, data, found, err := readSecret(ctx, k, values.PostgreSQL.External.Bootstrap.MasterSecret)
	switch {
	case err != nil:
		return nil, "", err
	case !found:
		return nil, "does not exist", nil
	case len(data["password"]) == 0:
		return nil, "has no key password", nil
	}
	user := firstNonEmpty(string(data["username"]), values.PostgreSQL.External.Bootstrap.MasterUser, "postgres")
	return &postgresBootstrap{user: user, password: string(data["password"])}, "", nil
}

// create writes the Secret of the master user and returns the helm
// argument that names it.
func (b *postgresBootstrap) create(ctx context.Context, k *kube) ([]string, error) {
	secret := postgresBootstrapSecret(k.release)
	manifest, err := json.Marshal(secretManifest(secretSpec{name: secret}, map[string]string{"username": b.user, "password": b.password}, k.release))
	if err != nil {
		return nil, fmt.Errorf("encode Secret %s: %w", secret, err)
	}
	if err := k.apply(ctx, manifest); err != nil {
		return nil, fmt.Errorf("create Secret %s: %w", secret, err)
	}
	return []string{"--set", postgresBootstrapValue + "=" + secret}, nil
}

// remove deletes the Secret of the master user, so that the release keeps
// no access as the master user after the install.
func (b *postgresBootstrap) remove(ctx context.Context, k *kube) error {
	secret := postgresBootstrapSecret(k.release)
	if _, err := k.kubectlIn(ctx, "delete", "secret", secret, "--ignore-not-found"); err != nil {
		return fmt.Errorf("delete Secret %s with the PostgreSQL master password: %w. Delete it by hand: %s", secret, err, k.kubectlHint("delete secret "+secret))
	}
	return nil
}

// postgresExtensions are the extensions of the app database and the
// vulnerability database (files/postgres-requirements.json of the chart).
var postgresExtensions = []string{"vector", "pg_trgm", "btree_gin", "btree_gist"}

// databaseSteps returns the SQL and the Secret steps that the operator runs
// before the install when nothing in the install makes the roles and the
// databases: postgresql.external.provision is false and setup has no master
// user. The SQL makes what the bootstrap Job of the chart makes.
func databaseSteps(k *kube, a *answers, values *chartValues) []string {
	external := values.PostgreSQL.External
	if !values.UsesExternalPostgres() || external.Provision || (values.UsesRDSIAM() && (external.Bootstrap.MasterSecret != "" || a.postgresMaster)) {
		return nil
	}

	var steps []string
	count := 0
	step := func(text string, lines ...string) {
		count++
		steps = append(steps, fmt.Sprintf("%d. %s", count, text))
		for _, line := range lines {
			steps = append(steps, "     "+line)
		}
	}

	maintenance := firstNonEmpty(external.Bootstrap.Database, "postgres")
	servers := []string{external.Host}
	for _, server := range []string{values.runtimeServer(), external.Hosts.VulnDatabase, external.Hosts.Temporal} {
		if server != "" && !slices.Contains(servers, server) {
			servers = append(servers, server)
		}
	}
	for _, server := range servers {
		if sql := serverSQL(values, server, maintenance); len(sql) > 0 {
			step("As the administrator of "+server+", in psql on the database "+maintenance+":", sql...)
		}
	}

	if !values.postgresTokenAuth() {
		step("Give setup the same passwords with its --postgres-<role>-password flags, or make Secret "+external.ExistingSecret+" with these keys:", passwordKeys(values)...)
	}
	if role, secret := values.temporalLogin(); values.temporalBundled() && secret != external.ExistingSecret {
		if a.createsTemporalSecret() {
			step("Give setup the password of " + role + ": --postgres-temporal-password file:<path>. Setup writes it to Secret " + secret + ".")
		} else {
			step("Put the password of "+role+" in the Secret that your values files name. With the Terraform module for EKS, it is in the AWS secret of output temporal_password_secret_arn:",
				fmt.Sprintf("kubectl --context %s --namespace %s create secret generic %s --from-file=%s=<file with the password>", k.context, k.namespace, secret, temporalPasswordKey))
		}
	}
	if values.UsesRDSIAM() {
		return append(steps, "Or pass --postgres-master-user and --postgres-master-password: then setup makes the roles, the databases and the extensions.")
	}
	return append(steps, "Or set postgresql.external.provision: true (--postgres-provision true) so the owner role creates the databases, the roles and the extensions.")
}

// serverSQL returns the statements for one PostgreSQL server of the release.
// maintenance is the database that the administrator signs in to.
func serverSQL(values *chartValues, server, maintenance string) []string {
	external, databases := values.PostgreSQL.External, values.Advanced.PostgreSQL.Databases

	var owned []string
	if server == external.Host || server == values.runtimeServer() {
		owned = append(owned, databases.App)
	}
	if server == firstNonEmpty(external.Hosts.VulnDatabase, external.Host) {
		owned = append(owned, databases.VulnDatabase)
	}

	var sql []string
	if len(owned) > 0 {
		sql = releaseSQL(values, owned, maintenance)
	}
	if role, _ := values.temporalLogin(); role != "" && values.temporalBundled() && server == firstNonEmpty(external.Hosts.Temporal, external.Host) {
		sql = append(sql, createRole(role, "", true),
			"GRANT "+quoteIdentifier(role)+" TO CURRENT_USER;",
			"CREATE DATABASE "+quoteIdentifier(databases.Temporal)+" OWNER "+quoteIdentifier(role)+";",
			"CREATE DATABASE "+quoteIdentifier(databases.TemporalVisibility)+" OWNER "+quoteIdentifier(role)+";",
			"REVOKE "+quoteIdentifier(role)+" FROM CURRENT_USER;")
	}
	if values.dexHasDatabase() && server == external.Host {
		role, database := quoteIdentifier(values.Advanced.PostgreSQL.Roles.Dex), quoteIdentifier(databases.Dex)
		sql = append(sql, createRole(values.Advanced.PostgreSQL.Roles.Dex, " NOINHERIT", true),
			"GRANT "+role+" TO CURRENT_USER;",
			"CREATE DATABASE "+database+" OWNER "+role+";",
			"REVOKE ALL ON DATABASE "+database+" FROM PUBLIC;",
			"REVOKE "+role+" FROM CURRENT_USER;")
	}
	return sql
}

// releaseSQL makes the roles of the release and the databases that its owner
// role has on one server. The administrator makes the databases first, because
// only it may create the extensions, and then gives them to the owner role.
// The administrator is never a member of a role with rds_iam: it would lose its
// password sign-in.
func releaseSQL(values *chartValues, databases []string, maintenance string) []string {
	passwords, token := values.facts.PostgresPasswords.Items, values.postgresTokenAuth()
	ownerRole := firstNonEmpty(values.PostgreSQL.External.OwnerUser, "postgres")
	owner, app := quoteIdentifier(ownerRole), quoteIdentifier(values.Advanced.PostgreSQL.Roles.App)

	ownerAttrs := ""
	if values.PostgreSQL.External.Provision {
		ownerAttrs = " CREATEDB CREATEROLE"
	}
	sql := []string{createRole(ownerRole, ownerAttrs, !token)}
	signIn := []string{owner}
	for _, role := range slices.Compact(slices.Sorted(maps.Values(passwords))) {
		if role != ownerRole {
			sql = append(sql, createRole(role, "", !token))
			signIn = append(signIn, quoteIdentifier(role))
		}
	}
	sql = append(sql, "GRANT "+app+", "+quoteIdentifier(passwords["readonly-password"])+" TO "+owner+" WITH ADMIN OPTION;")

	// The package firewall gateway faces the internet and the Dex role owns the sign-in keys: neither is a member.
	workloads := values.workloadRoles()
	delete(workloads, "pkgfirewall-gateway")
	delete(workloads, "dex")
	for _, role := range slices.Compact(slices.Sorted(maps.Values(workloads))) {
		if role != "" && role != values.Advanced.PostgreSQL.Roles.App {
			sql = append(sql, "GRANT "+app+" TO "+quoteIdentifier(role)+";")
		}
	}

	for _, database := range databases {
		sql = append(sql, "CREATE DATABASE "+quoteIdentifier(database)+";", `\connect `+quoteIdentifier(database))
		for _, extension := range postgresExtensions {
			sql = append(sql, "CREATE EXTENSION IF NOT EXISTS "+extension+";")
		}
	}

	sql = append(sql, `\connect `+quoteIdentifier(maintenance), "GRANT "+owner+" TO CURRENT_USER;")
	for _, database := range databases {
		sql = append(sql, "ALTER DATABASE "+quoteIdentifier(database)+" OWNER TO "+owner+";")
	}
	if appDB := values.Advanced.PostgreSQL.Databases.App; slices.Contains(databases, appDB) {
		readonly := quoteIdentifier(passwords["readonly-password"])
		sql = append(sql,
			`\connect `+quoteIdentifier(appDB),
			"SET ROLE "+owner+";",
			"CREATE SCHEMA IF NOT EXISTS nullify_release;",
			"CREATE TABLE IF NOT EXISTS nullify_release.backfill_sets (key text PRIMARY KEY, completed_at timestamptz NOT NULL DEFAULT now());",
			"GRANT USAGE ON SCHEMA nullify_release TO "+app+", "+readonly+";",
			"GRANT SELECT ON nullify_release.backfill_sets TO "+app+", "+readonly+";",
			"ALTER DEFAULT PRIVILEGES IN SCHEMA nullify_release GRANT SELECT ON TABLES TO "+app+", "+readonly+";",
			"RESET ROLE;",
			`\connect `+quoteIdentifier(maintenance),
		)
	}
	sql = append(sql, "REVOKE "+owner+" FROM CURRENT_USER;")
	if token {
		sql = append(sql, "GRANT rds_iam TO "+strings.Join(signIn, ", ")+";")
	}
	return sql
}

// createRole returns the statement that makes a role that signs in, with a
// password or with an IAM token.
func createRole(role, attributes string, password bool) string {
	statement := "CREATE ROLE " + quoteIdentifier(role) + " LOGIN" + attributes
	if password {
		statement += " PASSWORD " + quoteLiteral("<password of "+role+">")
	}
	return statement + ";"
}

// passwordKeys lists the keys of the database Secret with the role of each.
func passwordKeys(values *chartValues) []string {
	roles := map[string]string{}
	maps.Copy(roles, values.facts.PostgresPasswords.Items)
	if role, secret := values.temporalLogin(); values.temporalBundled() && secret == values.PostgreSQL.External.ExistingSecret {
		roles[temporalPasswordKey] = role
	}
	if values.dexHasDatabase() {
		roles[values.Advanced.PostgreSQL.Roles.Dex+"-password"] = values.Advanced.PostgreSQL.Roles.Dex
	}

	lines := make([]string, 0, len(roles))
	for _, key := range slices.Sorted(maps.Keys(roles)) {
		lines = append(lines, key+": the password of "+roles[key])
	}
	return lines
}
