package operator

import (
	"encoding/base64"
	"testing"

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
