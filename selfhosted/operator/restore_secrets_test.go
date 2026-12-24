package operator

import (
	"bytes"
	"encoding/base64"
	"fmt"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

func savedSecretOf(name, secretType string, data map[string]string) savedSecret {
	secret := savedSecret{APIVersion: "v1", Kind: "Secret", Type: secretType, Data: data}
	secret.Metadata.Name = name
	return secret
}

// TestKeepNewerSecrets checks that a restore keeps the licence and image
// pull Secrets of the cluster, which are newer than the backup, and restores
// them only when the cluster has none.
func TestKeepNewerSecrets(t *testing.T) {
	keys := savedSecretOf("nullify-generated", "Opaque", map[string]string{"k": "eA=="})
	pull := savedSecretOf("nullify-registry", "kubernetes.io/dockerconfigjson", map[string]string{".dockerconfigjson": "e30="})
	lic := savedSecretOf("nullify-license", "Opaque", map[string]string{licenseSecretKey: "e30="})
	tests := []struct {
		name      string
		responses []response
		want      []savedSecret
	}{
		{name: "the cluster has both: the backup copies are left out",
			responses: []response{{match: "kubectl*get secret nullify-registry*", out: "secret/nullify-registry"}, {match: "kubectl*get secret nullify-license*", out: "secret/nullify-license"}},
			want:      []savedSecret{keys}},
		{name: "a new cluster gets the backup copies",
			responses: []response{{match: "kubectl*get secret*", out: ""}},
			want:      []savedSecret{keys, pull, lic}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			fakeTools(t, tt.responses)

			got, err := keepNewerSecrets(t.Context(), testKube(), []savedSecret{keys, pull, lic})

			require.NoError(t, err)
			require.Equal(t, tt.want, got)
		})
	}
}

// TestARestoreLeavesOutTheCertificatesOfAnotherNamespace proves that a restore
// into another namespace does not bring certificates that its Services cannot
// use: secrets init makes the ones that are missing.
func TestARestoreLeavesOutTheCertificatesOfAnotherNamespace(t *testing.T) {
	saved := func(secret string, group keyGroup) savedSecret {
		made, err := group.make(map[string][]byte{})
		require.NoError(t, err)
		data := map[string]string{}
		for key, value := range made {
			data[key] = base64.StdEncoding.EncodeToString(value)
		}
		return savedSecretOf(secret, "kubernetes.io/tls", data)
	}
	temporal := func(secret, namespace string) savedSecret {
		return saved(secret, temporalCertificates(temporalNames(&chartValues{}, "nullify", namespace), "nullify-temporal-client"))
	}
	server := func(secret, host string) savedSecret { return saved(secret, serverCertificate("test", []string{host})) }
	tests := []struct {
		name   string
		secret savedSecret
		want   int
	}{
		{name: "Temporal of the same namespace", secret: temporal("nullify-temporal-tls", "nullify"), want: 1},
		{name: "Temporal of another namespace", secret: temporal("nullify-temporal-tls", "production")},
		{name: "Temporal of a namespace whose name ends the same", secret: temporal("nullify-temporal-tls", "old-nullify")},
		{name: "PostgreSQL of another namespace", secret: server("nullify-postgresql-tls", "nullify-postgresql.production.svc")},
		{name: "MinIO of another namespace", secret: server("nullify-minio-tls", "nullify-minio.production.svc")},
		{name: "a certificate without a Service name", secret: server("nullify-minio-tls", "blob.example.com"), want: 1},
		{name: "a Secret of the operator", secret: temporal("own-tls", "production"), want: 1},
		{name: "a Secret without a certificate", secret: savedSecretOf("nullify-temporal-tls", "kubernetes.io/tls", map[string]string{"tls.crt": "eA=="}), want: 1},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := keepNewerSecrets(t.Context(), testKube(), []savedSecret{tt.secret})

			require.NoError(t, err)
			require.Len(t, got, tt.want)
		})
	}
}

// TestKeepNewerSecretsOfTheSetupRecord checks that setup works after a
// restore: the record names the cluster of the restore, and the record of the
// cluster wins over the older one of the backup.
func TestKeepNewerSecretsOfTheSetupRecord(t *testing.T) {
	encode := func(record string) string { return base64.StdEncoding.EncodeToString([]byte(record)) }
	saved := savedSecretOf("nullify-setup", "Opaque", map[string]string{
		setupStateKey: encode(`{"clusterId":"old","context":"old","complete":true,"later":1}`), setupValuesKey: "eA=="})
	tests := []struct {
		name    string
		present string
		cluster string
		want    []savedSecret
	}{
		{name: "the cluster has a record", present: "secret/nullify-setup", cluster: "new"},
		{name: "the same cluster", cluster: "old", want: []savedSecret{saved}},
		{name: "another cluster", cluster: "new", want: []savedSecret{savedSecretOf("nullify-setup", "Opaque", map[string]string{
			setupStateKey: encode(`{"clusterId":"new","complete":true,"context":"prod","later":1}`), setupValuesKey: "eA=="})}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			fakeTools(t, []response{
				{match: "kubectl*get secret nullify-setup*", out: tt.present},
				{match: "kubectl*get namespace kube-system*", out: tt.cluster},
			})

			got, err := keepNewerSecrets(t.Context(), testKube(), []savedSecret{saved})

			require.NoError(t, err)
			require.Equal(t, tt.want, got)
		})
	}
}

// TestAddMissingSecrets proves that restore --secrets-only --only-missing puts
// the lost keys back, replaces no value of the cluster, and takes a backup only
// when the cluster or the operator says that it is of this install.
func TestAddMissingSecrets(t *testing.T) {
	saved := []savedSecret{
		savedSecretOf("nullify-generated", "Opaque", map[string]string{"install-id": "YQ==", "wrapping-key-k1": "b2xk", "integrations-encryption-key": "azE="}),
		savedSecretOf("nullify-postgresql", "Opaque", map[string]string{"password": "b2xk"}),
	}
	manifest := backupManifest{Release: "nullify", Namespace: "staging", Context: "test-cluster", CreatedAt: time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)}
	licenseOf := func(installID string) string {
		raw := mustRead(t, writeLicenseFile(t, LicenseClaims{ID: "lic-1", InstallID: installID}))
		return string(mustJSON(t, map[string]any{"data": map[string]string{licenseSecretKey: base64.StdEncoding.EncodeToString(raw)}}))
	}
	const (
		restored = "Secret nullify-generated restored in namespace nullify\n"
		origin   = "The backup says that it is of release nullify in namespace staging of cluster context test-cluster, made on 2026-12-01 00:00 UTC"
	)
	tests := []struct {
		name       string
		generated  string
		license    string
		confirm    string
		wantErr    error
		wantText   string
		wantOutput string
		wantWrites []string
	}{
		{name: "a Secret that lacks one key", generated: `{"data":{"install-id":"YQ==","integrations-encryption-key":"azE="}}`,
			wantOutput: "Secret nullify-generated in namespace nullify: added wrapping-key-k1; every other key stays\n", wantWrites: []string{"patch secret nullify-generated"}},
		{name: "nothing is missing", generated: `{"data":{"install-id":"YQ==","wrapping-key-k1":"b2xk","integrations-encryption-key":"azE="}}`,
			wantOutput: "namespace nullify has every Secret and key of the backup; nothing changed\n"},
		{name: "the backup of another installation", generated: `{"data":{"install-id":"Yg=="}}`, wantErr: ErrSecretConflict, wantText: "install-id of Secret nullify-generated than the cluster, so its keys can be those of another installation. " + otherInstallSteps},
		{name: "a backup with another encryption key", generated: `{"data":{"install-id":"YQ==","integrations-encryption-key":"azI="}}`, wantErr: ErrSecretConflict,
			wantText: "integrations-encryption-key of Secret nullify-generated"},
		{name: "no Secret, and the licence is for the install of the backup", license: licenseOf("a"), wantOutput: restored, wantWrites: []string{"create --filename"}},
		{name: "no Secret, and the licence is for another install", license: licenseOf("b"), confirm: testConfirmation, wantErr: ErrSecretConflict,
			wantText: "the backup is of install a, and the installed licence is for install b. " + otherInstallSteps},
		{name: "no Secret and a licence without an install", license: licenseOf(""), wantErr: ErrNotConfirmable, wantText: "the installed licence names no install id. " + origin},
		{name: "no Secret and no licence", wantErr: ErrNotConfirmable, wantText: origin},
		{name: "a Secret without an install id and encryption keys", generated: `{"data":{"other":"YQ=="}}`, wantErr: ErrNotConfirmable, wantText: origin},
		{name: "no Secret and only the release name", confirm: "nullify", wantErr: ErrInvalidOption, wantText: "is no longer enough"},
		{name: "no Secret, and the operator names the install", confirm: testConfirmation, wantOutput: restored, wantWrites: []string{"create --filename"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			calls := fakeTools(t, []response{
				{match: "kubectl*get secret nullify-generated *", out: tt.generated},
				{match: "kubectl*get secret nullify-postgresql *", out: `{"data":{"password":"bmV3"}}`},
				{match: "kubectl*get secret nullify-license *", out: tt.license},
				{match: "helm*get values*", out: "{}"},
			})
			k := testKube()

			err := addMissingSecrets(t.Context(), k, strings.NewReader(""), manifest, saved, restoreOptions{onlyMissing: true, secretsOnly: true, yes: true, confirmRelease: tt.confirm})

			require.ErrorIs(t, err, tt.wantErr)
			require.Contains(t, fmt.Sprint(err), tt.wantText)
			require.Equal(t, tt.wantOutput, k.stdout.(*bytes.Buffer).String())
			writes := regexp.MustCompile(`patch secret \S+|create --filename|replace `).FindAllString(strings.Join(loggedCalls(t, calls), "\n"), -1)
			require.Equal(t, tt.wantWrites, writes)
		})
	}
}

func TestReadChartErrorHidesTheLoginOfItsAddress(t *testing.T) {
	const address = "https://user:example-password@charts.example.com/nullify-1.3.0.tgz?sig=example-signature"
	fakeTools(t, []response{{match: "helm*show chart*", exit: 1, stderr: "Error: failed to fetch " + address + " : 403 Forbidden"}})

	_, err := restoreChart(t.Context(), testKube(), chartSource{ref: address}, "1.2.0", false)

	require.ErrorIs(t, err, ErrCommand)
	require.ErrorContains(t, err, "read chart https://charts.example.com/nullify-1.3.0.tgz: ")
	require.ErrorContains(t, err, "failed to fetch https://charts.example.com/nullify-1.3.0.tgz : 403 Forbidden")
	require.NotContains(t, err.Error(), "example-")
}

func TestPlanMissingSecretsOfAnIntegration(t *testing.T) {
	saved := []savedSecret{
		savedSecretOf("nullify-generated", "Opaque", map[string]string{"install-id": "YQ=="}),
		savedSecretOf("nullify-slack", "Opaque", map[string]string{"app-id": "b2xk", "client-secret": "b2xk", "next-slack": "b2xk"}),
	}
	tests := []struct {
		name  string
		slack string
		want  map[string]map[string]string
	}{
		{name: "an emptied id and used keys stay as they are", slack: `{"metadata":{"name":"nullify-slack"},"data":{"integration":"c2xhY2s=","app-id":"","client-secret":"bmV3"}}`, want: map[string]map[string]string{}},
		{name: "a lost key comes back", slack: `{"metadata":{"name":"nullify-slack"},"data":{"integration":"c2xhY2s=","app-id":"bmV3"}}`, want: map[string]map[string]string{"nullify-slack": {"client-secret": "b2xk"}}},
		{name: "an empty key of another Secret comes back", slack: `{"metadata":{"name":"nullify-slack"},"data":{"app-id":"","client-secret":"bmV3","next-slack":"bmV3"}}`, want: map[string]map[string]string{"nullify-slack": {"app-id": "b2xk"}}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			fakeTools(t, []response{
				{match: "kubectl*get secret nullify-generated *", out: `{"data":{"install-id":"YQ=="}}`},
				{match: "kubectl*get secret nullify-slack *", out: tt.slack},
			})

			plan, err := planMissingSecrets(t.Context(), testKube(), backupManifest{}, saved)

			require.NoError(t, err)
			require.Equal(t, tt.want, plan.added)
		})
	}
}
