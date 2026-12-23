package operator

import (
	"bytes"
	"testing"
	"text/template"
	"time"

	"github.com/stretchr/testify/require"
)

const (
	listedManifest = `kind: Deployment
metadata: {name: nullify-api, namespace: nullify}
spec:
  template:
    spec:
      imagePullSecrets: [{name: nullify-registry}]
      volumes:
        - {name: keys, secret: {secretName: nullify-generated}}
        - {name: ca, projected: {sources: [{secret: {name: nullify-ca}}, {configMap: {name: nullify-config}}]}}
      containers:
        - name: api
          envFrom: [{secretRef: {name: nullify-mail, optional: true}}, {configMapRef: {name: nullify-env}}]
          env:
            - {name: AI, valueFrom: {secretKeyRef: {name: nullify-ai, key: fireworks-api-key}}}
            - {name: AGAIN, valueFrom: {secretKeyRef: {name: nullify-ai, key: anthropic-api-key}}}
            - {name: MODE, valueFrom: {configMapKeyRef: {name: nullify-env, key: mode}}}
---
kind: Deployment
metadata: {name: nullify-runner, namespace: nullify-jobs}
spec: {template: {spec: {imagePullSecrets: [{name: other-registry}]}}}
---
kind: Secret
metadata: {name: nullify-rendered, namespace: nullify}
stringData: {secretName: a-secret-value}
---
kind: Ingress
metadata: {name: nullify}
spec: {tls: [{secretName: nullify-tls, hosts: [nullify.example.com]}]}
---
kind: Cluster
metadata: {name: nullify-pg}
spec:
  superuserSecret: {name: nullify-superuser}
  backup: {barmanObjectStore: {s3Credentials: {accessKeyId: {name: nullify-backup, key: id}}}}
`
	listedHooks = `kind: Job
metadata: {name: nullify-migrate}
spec: {template: {spec: {containers: [{env: [{name: KEY, valueFrom: {secretKeyRef: {name: nullify-ai, key: fireworks-api-key}}}]}]}}}
`
	listedSecrets = "nullify-ai\tnullify\t2026-12-01T10:00:00Z\t2026-12-01T10:00:00Z 2026-12-20T10:00:00Z \tanthropic-api-key fireworks-api-key \t\n" +
		"nullify-before\tnullify\t2026-12-02T10:00:00Z\t\tkey \t\n" +
		"nullify-generated\t<no value>\t2026-12-01T10:00:00Z\t<no value> \tinstall-id integrations-encryption-key job-token-key wrapping-key-k1 \t\n" +
		"nullify-pg-server\tnullify\t2026-12-01T10:00:00Z\t\ttls.crt \tCluster/nullify-pg \n" +
		"nullify-registry\t\t2026-12-01T10:00:00Z\t\t.dockerconfigjson \t\n" +
		"nullify-tls\t\t2026-12-01T10:00:00Z\t\ttls.crt tls.key \t\n" +
		"someone-else\tother\t2026-12-01T10:00:00Z\t\tpassword \t\n"
)

func TestSecretsList(t *testing.T) {
	calls := fakeTools(t, []response{
		{match: "helm*list*", out: installed},
		{match: "helm*get values*--revision 3*", out: `{"advanced":{"keys":{"existingSecret":"nullify-registry"}}}`},
		{match: "helm*get values*--revision 2*", out: `{"advanced":{"keys":{"existingSecret":"nullify-before"}}}`},
		{match: "helm*history*", out: `[{"revision":1,"status":"superseded"},{"revision":2,"status":"deployed"},{"revision":3,"status":"failed"}]`},
		{match: "helm*get manifest*--revision 3*", out: listedManifest},
		{match: "helm*get manifest*--revision 2*", out: "kind: Deployment\nmetadata: {name: nullify-api}\nspec: {template: {spec: {imagePullSecrets: [{name: nullify-before}]}}}\n"},
		{match: "helm*get hooks*", out: listedHooks},
		{match: "kubectl*--namespace nullify-jobs get secrets*"},
		{match: "kubectl*get secrets*", out: listedSecrets},
	})
	k := &kube{context: "prod", namespace: "nullify", release: "nullify", stdout: &bytes.Buffer{}, stderr: &bytes.Buffer{}}

	secrets, err := listSecrets(t.Context(), k)
	require.NoError(t, err)

	created, before, rotated := time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC), time.Date(2026, 12, 2, 10, 0, 0, 0, time.UTC), time.Date(2026, 12, 20, 10, 0, 0, 0, time.UTC)
	api, pg := []string{"Deployment/nullify-api"}, []string{"Cluster/nullify-pg"}
	require.Equal(t, []SecretUse{
		{Namespace: "nullify", Name: "nullify-ai", Keys: []string{"anthropic-api-key", "fireworks-api-key"}, Created: &created, Changed: &rotated, UsedBy: []string{"Deployment/nullify-api", "Job/nullify-migrate"}},
		{Namespace: "nullify", Name: "nullify-backup", Missing: true, UsedBy: pg},
		{Namespace: "nullify", Name: "nullify-before", Keys: []string{"key"}, EncryptionKeys: []string{"key"}, Created: &before, Changed: &before, UsedBy: api},
		{Namespace: "nullify", Name: "nullify-ca", Missing: true, UsedBy: api},
		{Namespace: "nullify", Name: "nullify-generated", Keys: []string{"install-id", "integrations-encryption-key", "job-token-key", "wrapping-key-k1"},
			EncryptionKeys: []string{"integrations-encryption-key", "wrapping-key-k1"}, Created: &created, Changed: &created, UsedBy: api},
		{Namespace: "nullify", Name: "nullify-mail", Missing: true, Optional: true, UsedBy: api},
		{Namespace: "nullify", Name: "nullify-pg-server", Keys: []string{"tls.crt"}, Created: &created, Changed: &created, UsedBy: pg},
		{Namespace: "nullify", Name: "nullify-registry", Keys: []string{".dockerconfigjson"}, EncryptionKeys: []string{".dockerconfigjson"}, Created: &created, Changed: &created, UsedBy: api},
		{Namespace: "nullify", Name: "nullify-superuser", Missing: true, UsedBy: pg},
		{Namespace: "nullify", Name: "nullify-tls", Keys: []string{"tls.crt", "tls.key"}, Created: &created, Changed: &created, UsedBy: []string{"Ingress/nullify"}},
		{Namespace: "nullify-jobs", Name: "other-registry", Missing: true, UsedBy: []string{"Deployment/nullify-runner"}},
	}, secrets)
	require.Len(t, callsWith(t, calls, "--field-selector type!=helm.sh/release.v1"), 2)

	var out bytes.Buffer
	require.NoError(t, printSecrets(&out, secrets, rotated.Add(72*time.Hour)))
	require.Regexp(t, `nullify-ai +2026-12-20 \(3 days\) +anthropic-api-key, fireworks-api-key +Deployment/nullify-api, Job/nullify-migrate\n`, out.String())
	require.Regexp(t, `nullify-mail +not in the namespace \(optional\) `, out.String())
	require.Contains(t, out.String(), "Encryption keys in nullify-generated: integrations-encryption-key, wrapping-key-k1. "+encryptionKeysNote)
	require.NotContains(t, out.String(), "a-secret-value")
	require.Regexp(t, `nullify-ca +not in the namespace +- +Deployment/nullify-api\n`, out.String())
	require.Regexp(t, `nullify-generated .* install-id, integrations-encryption-key, job-token-key and 1 more `, out.String())
}

func TestSecretsListOfAnAbsentRelease(t *testing.T) {
	testHome(t)
	fakeTools(t, []response{{match: "helm*list*", out: "[]"}})

	_, _, err := runSelfhosted(t, Options{}, "secrets", "list", "--kube-context", "prod")

	require.ErrorIs(t, err, ErrReleaseMissing)
}

func TestSecretsListOfAnUninstalledReleaseWithItsHistory(t *testing.T) {
	testHome(t)
	fakeTools(t, []response{{match: "helm*list*", out: installed}, {match: "helm*history*", out: `[{"revision":3,"status":"uninstalled"}]`}})

	_, _, err := runSelfhosted(t, Options{}, "secrets", "list", "--kube-context", "prod")

	require.ErrorIs(t, err, ErrReleaseMissing)
}

// TestSecretsTemplatePrintsNoValue runs the template of kubectl on a list as
// the Kubernetes API returns it.
func TestSecretsTemplatePrintsNoValue(t *testing.T) {
	list := map[string]any{"items": []any{
		map[string]any{
			"metadata": map[string]any{"name": "nullify-ai", "labels": map[string]any{"app.kubernetes.io/instance": "nullify"}, "creationTimestamp": "2026-12-01T10:00:00Z",
				"managedFields":   []any{map[string]any{"manager": "helm", "time": "2026-12-01T10:00:00Z"}, map[string]any{"manager": "nullify", "time": "2026-12-20T10:00:00Z"}},
				"ownerReferences": []any{map[string]any{"kind": "Cluster", "name": "nullify-pg"}}},
			"data": map[string]any{"fireworks-api-key": "c2VjcmV0LXZhbHVl", "anthropic-api-key": "c2VjcmV0LXZhbHVl"},
		},
		map[string]any{"metadata": map[string]any{"name": "empty", "creationTimestamp": "2026-12-01T10:00:00Z"}},
	}}
	var out bytes.Buffer

	require.NoError(t, template.Must(template.New("secrets").Parse(secretsTemplate)).Execute(&out, list))

	require.Equal(t, "nullify-ai\tnullify\t2026-12-01T10:00:00Z\t2026-12-01T10:00:00Z 2026-12-20T10:00:00Z \tanthropic-api-key fireworks-api-key \tCluster/nullify-pg \n"+
		"empty\t\t2026-12-01T10:00:00Z\t\t\t\n", out.String())
}
