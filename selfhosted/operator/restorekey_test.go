package operator

import (
	"bytes"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

const wantIngress = `{"items":[` +
	`{"spec":{"rules":[{"host":"nullify.example.com"},{"host":"dex.nullify.example.com"}]},"status":{"loadBalancer":{"ingress":[{"hostname":"lb-new.example.com"}]}}},` +
	`{"spec":{"rules":[{"host":"blob.nullify.example.com"}]},"status":{"loadBalancer":{"ingress":[{"ip":"10.0.4.10"}]}}}]}`

// saveBackupKey copies a test key to the folder of an install, as setup saves
// it, and returns its path.
func saveBackupKey(t *testing.T, home, install, key string) string {
	t.Helper()
	path := filepath.Join(home, ".nullify", "selfhosted", "installs", install, "backup-key.pem")
	require.NoError(t, os.MkdirAll(filepath.Dir(path), 0o700))
	require.NoError(t, os.WriteFile(path, mustRead(t, key), 0o600))
	return path
}

func TestTheKeyOfSetupOpensTheBackup(t *testing.T) {
	home := testHome(t)
	dir, key := backupFixture(t)
	_, otherKey := backupFixture(t)
	saveBackupKey(t, home, "nullify.nullify.00000000", otherKey)
	saved := saveBackupKey(t, home, "nullify.nullify.3f2a9c1b", key)
	fakeTools(t, []response{{match: "helm*list*", out: "[]"}, {match: "helm*show chart*", out: "version: 1.2.0\n"}, {match: "helm*--dry-run=client*", out: plannedRestore}})

	out, _, err := runSelfhosted(t, Options{}, "backup", "verify", dir, "--offline")
	require.NoError(t, err)
	require.Contains(t, out, "PASS  key Secrets: the private key "+saved+" opens "+secretsFile)

	out, stderr, err := runSelfhosted(t, Options{}, "restore", "--from", dir, "--kube-context", "new", "--chart", "/chart", "--output", "json")
	require.NoError(t, err)
	require.Contains(t, stderr, "using the private key "+saved)
	var preview restorePreview
	dataOf(t, decodeEnvelope(t, out), &preview)
	require.True(t, preview.SecretsKeyChecked)
	require.Equal(t, saved, preview.SecretsKey)
}

func TestNoSavedKeyOpensTheBackup(t *testing.T) {
	home := testHome(t)
	dir, _ := backupFixture(t)
	_, otherKey := backupFixture(t)
	saved := saveBackupKey(t, home, "nullify.nullify.00000000", otherKey)
	calls := fakeTools(t, nil)

	out, _, err := runSelfhosted(t, Options{}, "backup", "verify", dir, "--offline")
	require.NoError(t, err)
	require.Contains(t, out, "WARN  key Secrets: "+secretsFile+" was not decrypted")
	require.Contains(t, out, saved+" does not: ")

	_, _, err = runSelfhosted(t, Options{}, "restore", "--from", dir, "--secrets-only", "--apply", "--yes", "--kube-context", "prod")
	require.ErrorIs(t, err, ErrInvalidOption)
	require.ErrorContains(t, err, "--secrets-key")
	require.Empty(t, callsWith(t, calls, "create"))
}

func TestRestoreStepsNameTheNewAddressAndTheBuckets(t *testing.T) {
	const (
		web   = "Point the DNS names dex.nullify.example.com, nullify.example.com at lb-new.example.com (the ingress load balancer), if they point at another address."
		blob  = "Point the DNS names blob.nullify.example.com at 10.0.4.10 (the ingress load balancer), if they point at another address."
		files = ", because the backup does not hold them. If the object store of this release is new or empty, copy them there from your copy of the buckets with the tools of the object store."
	)
	for _, tt := range []struct {
		name    string
		buckets string
		o       restoreOptions
		ingress string
		// newDatabases is true when no earlier database shows what ended since the backup.
		newDatabases bool
		want         string
		// wantWarning is on the standard error.
		wantWarning string
	}{
		{name: "a backup directory", buckets: `{"buckets":{"artifacts":"nullify-artifacts","sbom":"nullify-sbom","reports":"nullify-artifacts"}}`, ingress: wantIngress,
			want: "\nNext steps:\n  1. " + blob + "\n  2. " + web + "\n  3. The files of 2 buckets were not restored (nullify-artifacts, nullify-sbom)" + files + "\n"},
		{name: "a rehearsal keeps the DNS names", buckets: `{}`, o: restoreOptions{rehearsal: true}, ingress: wantIngress,
			want: "\nNext steps:\n  1. The files of the object store were not restored" + files + "\n"},
		{name: "a bucket list that cannot be read", buckets: `{`, o: restoreOptions{rehearsal: true}, ingress: wantIngress,
			want: "\nNext steps:\n  1. The files of the object store were not restored" + files + "\n", wantWarning: bucketsFile + " of the backup cannot be read"},
		{name: "one load balancer has no address yet", buckets: `{}`, ingress: strings.Replace(wantIngress, `"ip":"10.0.4.10"`, "", 1),
			want: "\nNext steps:\n  1. " + web + "\n  2. Point the DNS names blob.nullify.example.com at their load balancer when it has an address: kubectl --namespace nullify get ingress shows it.\n" +
				"  3. The files of the object store were not restored" + files + "\n"},
		{name: "databases that hold nothing yet", buckets: `{}`, ingress: `{"items":[]}`, newDatabases: true,
			want: "\nNext steps:\n  1. Check that the DNS names of the release point at the load balancer of this cluster.\n  2. The files of the object store were not restored" + files + "\n" +
				"  3. " + revokedTokensStep + "\n"},
		{name: "no address is known", buckets: `{}`, ingress: `{"items":[]}`,
			want: "\nNext steps:\n  1. Check that the DNS names of the release point at the load balancer of this cluster.\n  2. The files of the object store were not restored" + files + "\n"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			fakeTools(t, []response{{match: "kubectl*get ingress*", out: tt.ingress}})
			tt.o.from = t.TempDir()
			require.NoError(t, os.WriteFile(filepath.Join(tt.o.from, bucketsFile), []byte(tt.buckets), 0o600))
			var stdout, stderr bytes.Buffer

			printRestoreSteps(t.Context(), &kube{release: "nullify", namespace: "nullify", stdout: &stdout, stderr: &stderr}, tt.o, tt.newDatabases)

			require.Equal(t, tt.want, stdout.String())
			require.Contains(t, stderr.String(), tt.wantWarning)
		})
	}
}

func TestAnInClusterRestoreNamesOnlyTheAddress(t *testing.T) {
	fakeTools(t, []response{{match: "kubectl*get ingress*", out: wantIngress}})
	var stdout bytes.Buffer

	printRestoreSteps(t.Context(), &kube{release: "nullify", namespace: "nullify", stdout: &stdout, stderr: &bytes.Buffer{}}, restoreOptions{stamp: "20261130T023000Z"}, false)

	require.Contains(t, stdout.String(), "lb-new.example.com")
	require.NotContains(t, stdout.String(), "bucket")
}

// TestTheRightKeyDoesNotHideABadBackup has a key that opens the backup, whose
// content no restore accepts.
func TestTheRightKeyDoesNotHideABadBackup(t *testing.T) {
	home := testHome(t)
	dir, key := backupFixture(t)
	saved := saveBackupKey(t, home, "nullify.nullify.3f2a9c1b", key)
	encrypt := exec.CommandContext(t.Context(), "openssl", "cms", "-encrypt", "-binary", "-aes-256-cbc", "-outform", "DER", "-out", filepath.Join(dir, secretsFile), filepath.Join(dir, "cert.pem"))
	encrypt.Stdin = strings.NewReader(`{"items":[{"apiVersion":"v1","kind":"Secret","type":"kubernetes.io/service-account-token","metadata":{"name":"token"},"data":{"k":"eA=="}}]}`)
	output, err := encrypt.CombinedOutput()
	require.NoError(t, err, "%s", output)

	_, used, err := openSecrets(t.Context(), dir, "")

	require.ErrorIs(t, err, ErrInvalidBackup)
	require.NotErrorIs(t, err, errNoSavedKey)
	require.Equal(t, saved, used)
}

func TestVerifyWarnsWhenItCannotLookForAKey(t *testing.T) {
	home := testHome(t)
	dir, _ := backupFixture(t)
	require.NoError(t, os.MkdirAll(filepath.Join(home, ".nullify", "selfhosted"), 0o700))
	require.NoError(t, os.WriteFile(filepath.Join(home, ".nullify", "selfhosted", "installs"), nil, 0o600))

	out, _, err := runSelfhosted(t, Options{}, "backup", "verify", dir, "--offline")

	require.NoError(t, err)
	require.Contains(t, out, "WARN  key Secrets")
}
