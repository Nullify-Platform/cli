package operator

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"os"
	"strings"
)

// installIdentity is the install id and the install key (usage signing key)
// of a release, in its generated Secret.
type installIdentity struct {
	ID  string
	Key ed25519.PrivateKey
}

// keyFingerprint returns the SHA-256 of the install public key in hex, which
// identifies the key without its secret.
func keyFingerprint(public ed25519.PublicKey) string {
	sum := sha256.Sum256(public)
	return hex.EncodeToString(sum[:])
}

// readInstallKeyFile reads the install key that Nullify made for an
// air-gapped licence, and checks it against the licence: the licence must
// name an install and the public half of the key.
func readInstallKeyFile(path string, claims LicenseClaims) (installIdentity, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return installIdentity{}, fmt.Errorf("read the install key file: %w", err)
	}
	key, err := parsePrivateKeyPEM(raw)
	if err != nil {
		return installIdentity{}, fmt.Errorf("the install key file %s: %w", path, err)
	}
	if claims.InstallID == "" {
		return installIdentity{}, fmt.Errorf("%w: licence %s names no install, so it takes no install key", ErrInvalidOption, claims.ID)
	}
	public := key.Public().(ed25519.PublicKey)
	if claims.InstallPublicKey != encodePublicKey(public) {
		return installIdentity{}, fmt.Errorf("%w: licence %s names install key %s, and %s holds the key with fingerprint %s; use the key file that Nullify sent with this licence",
			ErrLicenseInstallKey, claims.ID, claims.InstallPublicKey, path, keyFingerprint(public))
	}
	return installIdentity{ID: claims.InstallID, Key: key}, nil
}

// seedInstallIdentity writes the install id and install key of identity into
// the generated Secret, when the Secret does not hold them yet. It refuses
// when the Secret holds another install id or key: an install keeps its
// identity. secrets init then adds the other keys.
func seedInstallIdentity(ctx context.Context, k *kube, secretName string, identity installIdentity) error {
	encoded, err := encodePrivateKeyPEM(identity.Key)
	if err != nil {
		return err
	}
	_, data, found, err := readSecret(ctx, k, secretName)
	if err != nil {
		return err
	}

	added := map[string][]byte{}
	switch current := strings.TrimSpace(string(data["install-id"])); {
	case current == "":
		added["install-id"] = []byte(identity.ID)
	case current != identity.ID:
		return fmt.Errorf("%w: Secret %s holds install id %s, and the licence names install %s; an install keeps its install id",
			ErrLicenseInstallKey, secretName, current, identity.ID)
	}
	switch current := data[usageSigningKeyName]; {
	case len(current) == 0:
		added[usageSigningKeyName] = encoded
	case !bytes.Equal(current, encoded):
		existing, err := parsePrivateKeyPEM(current)
		if err != nil || !existing.Equal(identity.Key) {
			return fmt.Errorf("%w: Secret %s holds another install key; an install keeps its install key", ErrLicenseInstallKey, secretName)
		}
	}
	if len(added) == 0 {
		return nil
	}

	if !found {
		return createSecret(ctx, k, secretPlan{name: secretName, owned: true, secretType: "Opaque"}, added)
	}
	return patchSecret(ctx, k, secretName, added)
}

// ensureInstallIdentity returns the install id and install key of the
// generated Secret, and makes the ones that it lacks. made is true when it
// made either.
func ensureInstallIdentity(ctx context.Context, k *kube, secretName string) (identity installIdentity, made bool, err error) {
	_, data, _, err := readSecret(ctx, k, secretName)
	if err != nil {
		return installIdentity{}, false, err
	}

	identity.ID = strings.TrimSpace(string(data["install-id"]))
	if identity.ID == "" {
		if identity.ID, err = installID(); err != nil {
			return installIdentity{}, false, err
		}
		made = true
	}
	if raw := data[usageSigningKeyName]; len(raw) > 0 {
		if identity.Key, err = parsePrivateKeyPEM(raw); err != nil {
			return installIdentity{}, false, fmt.Errorf("read the install key of Secret %s: %w", secretName, err)
		}
	} else {
		if _, identity.Key, err = ed25519.GenerateKey(rand.Reader); err != nil {
			return installIdentity{}, false, fmt.Errorf("generate the install key: %w", err)
		}
		made = true
	}
	if !made {
		return identity, false, nil
	}

	if err := ensureNamespace(ctx, k); err != nil {
		return installIdentity{}, false, err
	}
	return identity, true, seedInstallIdentity(ctx, k, secretName, identity)
}
