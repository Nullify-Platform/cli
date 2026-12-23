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
	listedSecrets = "nullify-ai\tnullify\t2026-12-01T10:00:00Z\t2026-12-01T10:00:00Z 2026-12-20T10:00:00Z \tanthropic-api-key fireworks-api-key \n" +
		"nullify-before\tnullify\t2026-12-02T10:00:00Z\t\tkey \n" +
		"nullify-generated\t<no value>\t2026-12-01T10:00:00Z\t<no value> \ta b c d \n" +
		"nullify-registry\t\t2026-12-01T10:00:00Z\t\t.dockerconfigjson \n" +
		"nullify-tls\t\t2026-12-01T10:00:00Z\t\ttls.crt tls.key \n" +
		"someone-else\tother\t2026-12-01T10:00:00Z\t\tpassword \n"
)

func TestSecretsList(t *testing.T) {
	calls := fakeTools(t, []response{
		{match: "helm*list*", out: installed},
		{match: "helm*get manifest*", out: listedManifest},
		{match: "helm*get hooks*", out: listedHooks},
		{match: "kubectl*get secrets*", out: listedSecrets},
	})
	k := &kube{context: "prod", namespace: "nullify", release: "nullify", stdout: &bytes.Buffer{}, stderr: &bytes.Buffer{}}

	secrets, err := listSecrets(t.Context(), k)
	require.NoError(t, err)

	created, before, rotated := time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC), time.Date(2026, 12, 2, 10, 0, 0, 0, time.UTC), time.Date(2026, 12, 20, 10, 0, 0, 0, time.UTC)
	api := []string{"Deployment/nullify-api"}
	require.Equal(t, []SecretUse{
		{Name: "nullify-ai", Keys: []string{"anthropic-api-key", "fireworks-api-key"}, Created: &created, Changed: &rotated, UsedBy: []string{"Deployment/nullify-api", "Job/nullify-migrate"}},
		{Name: "nullify-backup", Missing: true, UsedBy: []string{"Cluster/nullify-pg"}},
		{Name: "nullify-before", Keys: []string{"key"}, Created: &before, Changed: &before, UsedBy: []string{}},
		{Name: "nullify-ca", Missing: true, UsedBy: api},
		{Name: "nullify-generated", Keys: []string{"a", "b", "c", "d"}, Created: &created, Changed: &created, UsedBy: api},
		{Name: "nullify-registry", Keys: []string{".dockerconfigjson"}, Created: &created, Changed: &created, UsedBy: api},
		{Name: "nullify-superuser", Missing: true, UsedBy: []string{"Cluster/nullify-pg"}},
		{Name: "nullify-tls", Keys: []string{"tls.crt", "tls.key"}, Created: &created, Changed: &created, UsedBy: []string{"Ingress/nullify"}},
	}, secrets)
	require.Len(t, callsWith(t, calls, "--field-selector type!=helm.sh/release.v1"), 1)

	var out bytes.Buffer
	require.NoError(t, printSecrets(&out, secrets, rotated.Add(72*time.Hour)))
	require.Regexp(t, `nullify-ai +2026-12-20 \(3 days\) +anthropic-api-key, fireworks-api-key +Deployment/nullify-api, Job/nullify-migrate\n`, out.String())
	require.Regexp(t, `nullify-before +2026-12-02 \(21 days\) +key +no object of the release\n`, out.String())
	require.Regexp(t, `nullify-ca +not in the namespace +- +Deployment/nullify-api\n`, out.String())
	require.Regexp(t, `nullify-generated .* a, b, c and 1 more `, out.String())
}

func TestSecretsListOfAnAbsentRelease(t *testing.T) {
	testHome(t)
	fakeTools(t, []response{{match: "helm*list*", out: "[]"}})

	_, _, err := runSelfhosted(t, Options{}, "secrets", "list", "--kube-context", "prod")

	require.ErrorIs(t, err, ErrReleaseMissing)
}

// TestSecretsTemplatePrintsNoValue runs the template of kubectl on a list as
// the Kubernetes API returns it.
func TestSecretsTemplatePrintsNoValue(t *testing.T) {
	list := map[string]any{"items": []any{
		map[string]any{
			"metadata": map[string]any{"name": "nullify-ai", "labels": map[string]any{"app.kubernetes.io/instance": "nullify"}, "creationTimestamp": "2026-12-01T10:00:00Z",
				"managedFields": []any{map[string]any{"manager": "helm", "time": "2026-12-01T10:00:00Z"}, map[string]any{"manager": "nullify", "time": "2026-12-20T10:00:00Z"}}},
			"data": map[string]any{"fireworks-api-key": "c2VjcmV0LXZhbHVl", "anthropic-api-key": "c2VjcmV0LXZhbHVl"},
		},
		map[string]any{"metadata": map[string]any{"name": "empty", "creationTimestamp": "2026-12-01T10:00:00Z"}},
	}}
	var out bytes.Buffer

	require.NoError(t, template.Must(template.New("secrets").Parse(secretsTemplate)).Execute(&out, list))

	require.Equal(t, "nullify-ai\tnullify\t2026-12-01T10:00:00Z\t2026-12-01T10:00:00Z 2026-12-20T10:00:00Z \tanthropic-api-key fireworks-api-key \n"+
		"empty\t\t2026-12-01T10:00:00Z\t\t\n", out.String())
}
