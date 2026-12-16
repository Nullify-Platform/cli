package operator

import (
	"bytes"
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestUpgradeWithoutABackupRecipientSaysHowToMakeOne(t *testing.T) {
	testHome(t)
	fakeTools(t, []response{{match: "kubectl get namespace kube-system *", out: "cluster-uid-1234"}})
	k := &kube{namespace: "nullify", release: "acme", stdout: new(bytes.Buffer), stderr: new(bytes.Buffer)}
	o := upgradeOptions{apply: true}

	err := defaultBackup(t.Context(), k, &o, "1.2.0", "1.3.0")

	require.ErrorIs(t, err, ErrInvalidOption)
	require.ErrorContains(t, err, "--backup-recipient <cert.pem>")
	require.ErrorContains(t, err, "--backup-recipient-new <dir>")
	require.ErrorContains(t, err, "backup-key.pem")
	require.ErrorContains(t, err, "--no-backup --confirm-release acme")
}

func TestUpgradeBackupRecipientNewWritesAKeyPair(t *testing.T) {
	testHome(t)
	fakeTools(t, []response{{match: "kubectl get namespace kube-system *", out: "cluster-uid-1234"}})
	var stderr bytes.Buffer
	k := &kube{namespace: "nullify", release: "acme", stdout: new(bytes.Buffer), stderr: &stderr}
	dir := filepath.Join(t.TempDir(), "keys")
	o := upgradeOptions{apply: true, backupRecipientNew: dir}

	require.NoError(t, defaultBackup(t.Context(), k, &o, "1.2.0", "1.3.0"))

	keyPath := filepath.Join(dir, "backup-key.pem")
	certPath := filepath.Join(dir, "backup-recipient.pem")
	require.Equal(t, certPath, o.backup.recipient)
	info, err := os.Stat(keyPath)
	require.NoError(t, err)
	require.Equal(t, os.FileMode(0o600), info.Mode().Perm())
	cert, err := os.ReadFile(certPath)
	require.NoError(t, err)
	require.Contains(t, string(cert), "BEGIN CERTIFICATE")
	require.Contains(t, stderr.String(), keyPath)
	require.Contains(t, stderr.String(), "Keep the private key")
	require.Contains(t, stderr.String(), "--backup-recipient "+certPath)
	require.NotEmpty(t, o.release.backupDir)

	o = upgradeOptions{apply: true, backupRecipientNew: dir}
	err = defaultBackup(t.Context(), k, &o, "1.2.0", "1.3.0")
	require.ErrorIs(t, err, ErrOutputExists)
}

func TestUpgradeBackupRecipientNewNeedsABackup(t *testing.T) {
	for name, o := range map[string]upgradeOptions{
		"preview":          {backupRecipientNew: "keys"},
		"resume":           {apply: true, resume: true, backupRecipientNew: "keys"},
		"no backup":        {apply: true, noBackup: true, backupRecipientNew: "keys"},
		"backup recipient": {apply: true, backupRecipientNew: "keys", backup: backupOptions{recipient: "cert.pem"}},
	} {
		t.Run(name, func(t *testing.T) {
			err := o.validate(&settings{})
			require.ErrorIs(t, err, ErrInvalidOption)
			require.ErrorContains(t, err, "--backup-recipient-new")
		})
	}

	o := upgradeOptions{apply: true, backupRecipientNew: "keys"}
	require.NoError(t, o.validate(&settings{}))
}
