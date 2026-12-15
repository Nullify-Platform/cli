package operator

import (
	"context"
	"fmt"
	"net/url"
)

// readonlyPostgresFact is the read-only database role of the release as the
// chart renders it (operator.yaml): the URL of the role with no password, the
// Secret and key of its password, and whether the role signs in with a cloud
// token instead of a password.
type readonlyPostgresFact struct {
	URL         string `json:"url"`
	Secret      string `json:"secret"`
	PasswordKey string `json:"passwordKey"`
	TokenAuth   bool   `json:"tokenAuth"`
}

// podFileParameters are the URL parameters that name files inside the Pods
// of the release. An operator machine does not have these files: it sets
// PGSSLROOTCERT, PGSSLCERT and PGSSLKEY instead.
var podFileParameters = []string{"sslrootcert", "sslcert", "sslkey"}

// readonlyURLKey is the key of the read-only URL in its Secret.
const readonlyURLKey = "url"

// readonlyPostgresURL is NULLIFY_POSTGRES_READONLY_URL, the URL of the
// read-only role that "nullify context" uses on an operator machine: the URL
// of the fact with password, unless the role signs in with a token, and
// without the parameters that name files in the Pods.
func readonlyPostgresURL(fact readonlyPostgresFact, password []byte) (string, error) {
	u, err := url.Parse(fact.URL)
	if err != nil || u.User == nil || u.User.Username() == "" {
		return "", fmt.Errorf("%w: the chart gives no read-only database URL with a role", ErrSecretIncomplete)
	}
	if !fact.TokenAuth {
		if len(password) == 0 {
			return "", fmt.Errorf("%w: Secret %s has no key %s", ErrSecretIncomplete, fact.Secret, fact.PasswordKey)
		}
		u.User = url.UserPassword(u.User.Username(), string(password))
	}
	query := u.Query()
	for _, parameter := range podFileParameters {
		query.Del(parameter)
	}
	u.RawQuery = query.Encode()
	return u.String(), nil
}

// readonlyURLChange is the write of the Secret <release>-postgres-readonly
// that secrets init makes. write is false when the Secret holds the URL.
type readonlyURLChange struct {
	name  string
	want  map[string][]byte
	found bool
	write bool
}

// planReadonlyURL returns the write that keeps the Secret
// <release>-postgres-readonly (key url) at the read-only URL of the release.
// It derives the URL from the values and the password, so it replaces a URL
// that differs. A chart with no fact of the read-only role writes nothing.
// It changes nothing.
func planReadonlyURL(ctx context.Context, k *kube, values *chartValues) (readonlyURLChange, error) {
	fact := values.facts.ReadonlyPostgres
	if fact.URL == "" {
		return readonlyURLChange{}, nil
	}
	var password []byte
	if !fact.TokenAuth {
		_, data, _, err := readSecret(ctx, k, fact.Secret)
		if err != nil {
			return readonlyURLChange{}, err
		}
		password = data[fact.PasswordKey]
	}
	readonlyURL, err := readonlyPostgresURL(fact, password)
	if err != nil {
		return readonlyURLChange{}, err
	}

	secretName := name(k.release, "postgres-readonly")
	_, existing, found, err := readSecret(ctx, k, secretName)
	if err != nil {
		return readonlyURLChange{}, err
	}
	return readonlyURLChange{
		name:  secretName,
		want:  map[string][]byte{readonlyURLKey: []byte(readonlyURL)},
		found: found,
		write: !found || string(existing[readonlyURLKey]) != readonlyURL,
	}, nil
}

// writeReadonlyURL makes the write of planReadonlyURL.
func writeReadonlyURL(ctx context.Context, k *kube, values *chartValues) error {
	change, err := planReadonlyURL(ctx, k, values)
	if err != nil || !change.write {
		return err
	}
	if !change.found {
		if err := createSecret(ctx, k, secretPlan{name: change.name, secretType: "Opaque"}, change.want); err != nil {
			return err
		}
		_, _ = fmt.Fprintf(k.stderr, "nullify selfhosted: created Secret %s with NULLIFY_POSTGRES_READONLY_URL (key %s)\n", change.name, readonlyURLKey)
		return nil
	}
	if err := patchSecret(ctx, k, change.name, change.want); err != nil {
		return err
	}
	_, _ = fmt.Fprintf(k.stderr, "nullify selfhosted: Secret %s now holds the read-only URL of the values\n", change.name)
	return nil
}
