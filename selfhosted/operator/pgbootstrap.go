package operator

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
)

// postgresBootstrapValue is the chart value that names the Secret with the
// master user of the PostgreSQL server. With it, a hook Job of the chart
// makes the databases, the roles, the IAM grants and the extensions before
// the migrations.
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
	if !values.UsesRDSIAM() {
		return nil, fmt.Errorf("%w: --postgres-master-password is only for an external RDS or Aurora PostgreSQL with IAM sign-in (postgresql.external.auth rdsIam); with password sign-in, the owner role provisions the databases",
			ErrInvalidOption)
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
	return fmt.Errorf("%w: the master user %s is also the owner role (postgresql.external.ownerUser). The bootstrap Job grants rds_iam to the owner role, which would stop the password sign-in of the master user. Set postgresql.external.ownerUser to another role, for example nullify_owner, or give the master user with --postgres-master-user",
		ErrInvalidOption, user)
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

// temporalDatabaseSteps returns the SQL and the Secret step that the operator
// runs before the install when the release signs in to PostgreSQL with an IAM
// token and setup has no master user: nothing in the install then creates the
// password role of the bundled Temporal.
func temporalDatabaseSteps(k *kube, a *answers, values *chartValues) []string {
	if !a.temporalPasswordRole() || a.postgresMaster {
		return nil
	}

	databases := values.Advanced.PostgreSQL.Databases
	role := a.temporalRole()
	steps := []string{
		"1. As the master user of " + a.postgresHost + ":",
		"     CREATE ROLE " + role + " LOGIN PASSWORD '<password>';",
		"     GRANT " + role + " TO CURRENT_USER;",
		"     CREATE DATABASE " + firstNonEmpty(databases.Temporal, "temporal") + " OWNER " + role + ";",
		"     CREATE DATABASE " + firstNonEmpty(databases.TemporalVisibility, "temporal_visibility") + " OWNER " + role + ";",
		"     REVOKE " + role + " FROM CURRENT_USER;",
	}
	if a.createsTemporalSecret() {
		return append(steps, "2. Give setup the same password: --postgres-temporal-password file:<path>. Setup writes it to Secret "+a.temporalSecretName()+".")
	}
	return append(steps,
		"2. Put the same password in the Secret that your values files name:",
		fmt.Sprintf("     kubectl --context %s --namespace %s create secret generic %s --from-file=%s=<file with the password>", k.context, k.namespace, a.temporalSecretName(), temporalPasswordKey),
		"   With the Terraform module for EKS, the password is in the AWS secret of output temporal_password_secret_arn.",
		"Or pass --postgres-master-password: then setup makes the role and the Secret.")
}
