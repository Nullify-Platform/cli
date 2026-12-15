package operator

import (
	"context"
	"encoding/json"
	"fmt"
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
	if values.PostgreSQL.Mode != "external" || values.PostgreSQL.External.Auth != "rdsIam" {
		return nil, fmt.Errorf("%w: --postgres-master-password is only for an external RDS or Aurora PostgreSQL with IAM sign-in (postgresql.external.auth rdsIam); with password sign-in, the owner role provisions the databases",
			ErrInvalidOption)
	}
	user = firstNonEmpty(user, "postgres")
	if owner := firstNonEmpty(values.PostgreSQL.External.OwnerUser, "postgres"); user == owner {
		return nil, fmt.Errorf("%w: the master user %s is also the owner role (postgresql.external.ownerUser). The bootstrap Job grants rds_iam to the owner role, which would stop the password sign-in of the master user. Set postgresql.external.ownerUser to another role, for example nullify_owner, or give the master user with --postgres-master-user",
			ErrInvalidOption, user)
	}
	password, err := resolveSecret(passwordInput, false)
	if err != nil {
		return nil, fmt.Errorf("--postgres-master-password: %w", err)
	}
	return &postgresBootstrap{user: user, password: password}, nil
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
		return fmt.Errorf("delete Secret %s with the PostgreSQL master password: %w. Delete it by hand: kubectl --namespace %s delete secret %s", secret, err, k.namespace, secret)
	}
	return nil
}
