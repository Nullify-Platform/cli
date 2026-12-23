package operator

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"os"
	"path/filepath"
	"time"
)

// backupKeyBits is the size of the RSA key that backups encrypt the key
// Secrets to.
const backupKeyBits = 3072

// savedBackupRecipient returns the certificate and the key path of the backup
// key pair that an earlier setup wrote to dir. It returns no certificate when
// dir has no complete pair, or a certificate that is not of the key.
func savedBackupRecipient(dir string) ([]byte, string) {
	keyPath := filepath.Join(dir, "backup-key.pem")
	key, err := os.ReadFile(keyPath)
	if err != nil {
		return nil, ""
	}
	cert, err := os.ReadFile(filepath.Join(dir, "backup-recipient.pem"))
	if err != nil {
		return nil, ""
	}
	if _, err := tls.X509KeyPair(cert, key); err != nil {
		return nil, ""
	}
	return cert, keyPath
}

// errNoSavedKey is a backup that no private key of setup on this machine opens.
var errNoSavedKey = errors.New("no saved private key opens the key Secrets of the backup")

// errNotDecrypted is a private key that does not open the key Secrets.
var errNotDecrypted = errors.New("the private key does not open the key Secrets")

// openSecrets decrypts the key Secrets of the backup in dir with the private
// key file key. Without key it tries each private key that setup saved on this
// machine. It returns the file of the key that it used, and only reads it.
func openSecrets(ctx context.Context, dir, key string) ([]savedSecret, string, error) {
	path := filepath.Join(dir, secretsFile)
	if key != "" {
		secrets, err := decryptSecrets(ctx, path, key)
		return secrets, key, err
	}

	const give = "Give the private key of the --recipient of the backup with --secrets-key"
	home, err := selfhostedHome()
	if err != nil {
		return nil, "", fmt.Errorf("%w. %s: %w", errNoSavedKey, give, err)
	}
	installs := filepath.Join(home, "installs")
	entries, err := os.ReadDir(installs)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return nil, "", fmt.Errorf("%w. %s: %w", errNoSavedKey, give, err)
	}
	tried := ""
	for _, entry := range entries {
		file := filepath.Join(installs, entry.Name(), "backup-key.pem")
		if _, err := os.Stat(file); errors.Is(err, os.ErrNotExist) {
			continue
		}
		if err := requireTools("openssl"); err != nil {
			return nil, "", fmt.Errorf("%w: %w", errNoSavedKey, err)
		}
		secrets, err := decryptSecrets(ctx, path, file)
		if !errors.Is(err, errNotDecrypted) {
			return secrets, file, err
		}
		if ctx.Err() != nil {
			return nil, "", context.Cause(ctx)
		}
		tried += fmt.Sprintf("; %s does not: %v", file, err)
	}
	return nil, "", fmt.Errorf("%w. %s. Looked for backup-key.pem in the folders of %s%s", errNoSavedKey, give, installs, tried)
}

// newBackupRecipient makes the key pair that backups encrypt the key Secrets
// to: a private key file (0600) in dir, which restore needs, and a
// self-signed certificate, which backup reads. It returns the certificate
// (PEM) and the path of the private key. It refuses a dir that holds a key.
func newBackupRecipient(dir, release string, now time.Time) ([]byte, string, error) {
	keyPath := filepath.Join(dir, "backup-key.pem")
	if _, err := os.Stat(keyPath); err == nil {
		return nil, "", fmt.Errorf("%w: %s; keep it, and pass its certificate with --backup-recipient", ErrOutputExists, keyPath)
	}
	key, err := rsa.GenerateKey(rand.Reader, backupKeyBits)
	if err != nil {
		return nil, "", fmt.Errorf("generate the backup key: %w", err)
	}
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 127))
	if err != nil {
		return nil, "", fmt.Errorf("generate the backup certificate serial: %w", err)
	}
	template := &x509.Certificate{
		SerialNumber: serial,
		Subject:      pkix.Name{CommonName: "nullify backup " + release},
		NotBefore:    now.Add(-time.Hour),
		NotAfter:     now.AddDate(20, 0, 0),
		KeyUsage:     x509.KeyUsageKeyEncipherment | x509.KeyUsageDataEncipherment,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageEmailProtection},
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		return nil, "", fmt.Errorf("make the backup certificate: %w", err)
	}
	keyDER, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		return nil, "", fmt.Errorf("encode the backup key: %w", err)
	}

	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, "", fmt.Errorf("create %s: %w", dir, err)
	}
	if err := writePrivate(keyPath, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER})); err != nil {
		return nil, "", err
	}
	cert := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	if err := writePrivate(filepath.Join(dir, "backup-recipient.pem"), cert); err != nil {
		return nil, "", err
	}
	return cert, keyPath, nil
}

// selfhostedHome is ~/.nullify/selfhosted.
func selfhostedHome() (string, error) {
	home, err := os.UserHomeDir()
	if err != nil {
		return "", fmt.Errorf("find the home directory: %w", err)
	}
	return filepath.Join(home, ".nullify", "selfhosted"), nil
}

// installDir is the folder of this machine for the files of one install:
// the backup key and the backups before upgrades.
func installDir(k *kube, clusterID string) (string, error) {
	home, err := selfhostedHome()
	if err != nil {
		return "", err
	}
	short := clusterID
	if len(short) > 8 {
		short = short[:8]
	}
	return filepath.Join(home, "installs", fmt.Sprintf("%s.%s.%s", k.release, k.namespace, short)), nil
}
