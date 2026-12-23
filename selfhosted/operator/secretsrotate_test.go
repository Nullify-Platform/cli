package operator

import (
	"encoding/json"
	"regexp"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

const rotatedManifest = `kind: Deployment
metadata: {name: nullify-api}
spec:
  template:
    spec:
      volumes:
        - {name: job-token, secret: {secretName: nullify-generated, items: [{key: job-token-key, path: key}]}}
        - {name: params, projected: {sources: [{secret: {name: nullify-generated, items: [{key: gitmirror-signing-key, path: a}]}}]}}
---
kind: Deployment
metadata: {name: nullify-pipelineworker}
spec: {template: {spec: {volumes: [{secret: {secretName: nullify-generated, items: [{key: job-token-key, path: key}]}}, {secret: {secretName: nullify-generated, items: [{key: sandbox-guest-key, path: key}]}}]}}}
---
kind: Deployment
metadata: {name: nullify-grafana}
spec: {template: {spec: {containers: [{env: [{name: P, valueFrom: {secretKeyRef: {name: nullify-grafana, key: admin-password}}}]}]}}}
---
kind: Deployment
metadata: {name: nullify-other}
spec: {template: {spec: {volumes: [{secret: {secretName: someone-else, items: [{key: job-token-key, path: key}]}}]}}}
---
kind: StatefulSet
metadata: {name: nullify-gitmirror-shard}
spec: {template: {spec: {volumes: [{projected: {sources: [{secret: {name: nullify-generated, items: [{key: gitmirror-signing-key, path: a}]}}]}}]}}}
---
kind: CronJob
metadata: {name: nullify-refresh}
spec: {jobTemplate: {spec: {template: {spec: {volumes: [{secret: {secretName: nullify-generated, items: [{key: job-token-key, path: key}]}}]}}}}}
`

func TestKeyReaders(t *testing.T) {
	const whole = "kind: Deployment\nmetadata: {name: all}\nspec: {template: {spec: {volumes: [{secret: {secretName: nullify-generated}}]}}}\n" +
		"---\nkind: Deployment\nmetadata: {name: env}\nspec: {template: {spec: {containers: [{envFrom: [{secretRef: {name: nullify-generated}}]}]}}}\n" +
		"---\nkind: Deployment\nmetadata: {name: pull}\nspec: {template: {spec: {imagePullSecrets: [{name: nullify-generated}]}}}\n"
	for _, tt := range []struct {
		name, manifest, secret, key string
		want                        []string
	}{
		{name: "Deployments that name the key", manifest: rotatedManifest, secret: "nullify-generated", key: "job-token-key", want: []string{"deployment/nullify-api", "deployment/nullify-pipelineworker"}},
		{name: "a StatefulSet too", manifest: rotatedManifest, secret: "nullify-generated", key: "gitmirror-signing-key", want: []string{"deployment/nullify-api", "statefulset/nullify-gitmirror-shard"}},
		{name: "an environment variable", manifest: rotatedManifest, secret: "nullify-grafana", key: "admin-password", want: []string{"deployment/nullify-grafana"}},
		{name: "a whole Secret", manifest: whole, secret: "nullify-generated", key: "job-token-key", want: []string{"deployment/all", "deployment/env"}},
		{name: "nobody", manifest: rotatedManifest, secret: "nullify-generated", key: "task-token-key"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			readers, err := keyReaders([]byte(tt.manifest), tt.secret, tt.key)
			require.NoError(t, err)
			require.Equal(t, tt.want, readers)
		})
	}
}

func TestSecretsRotate(t *testing.T) {
	const (
		dex    = `{"identity":{"mode":"dex"},"observability":{"mode":"bundled"}}`
		secret = `{"metadata":{"name":"nullify-generated"},"data":{"job-token-key":"b2xkLXZhbHVl","sandbox-guest-key":"b2xkLXZhbHVl","task-token-key":"b2xkLXZhbHVl","oidc-client-secret":"b2xkLXZhbHVl"}}`
	)
	for _, tt := range []struct {
		name      string
		args      []string
		values    string
		responses []response
		wantErr   error
		wantText  []string
		wantOrder []string
	}{
		{name: "the preview changes nothing", args: []string{"job-token-key"}, values: dex,
			wantText: []string{"key job-token-key of Secret nullify-generated", "deployment/nullify-api, deployment/nullify-pipelineworker", "Preview only: nothing changed"}},
		{name: "a new value and the restart of its readers", args: []string{"job-token-key", "--apply"}, values: dex,
			wantText:  []string{"has a new value"},
			wantOrder: []string{"patch secret nullify-generated", "rollout restart deployment/nullify-api deployment/nullify-pipelineworker", "rollout status deployment/nullify-api", "rollout status deployment/nullify-pipelineworker"}},
		{name: "a reader that does not start gets the earlier value", args: []string{"sandbox-guest-key", "--apply"}, values: dex, wantErr: ErrCommand,
			responses: []response{{match: "kubectl*rollout status*", exit: 1, stderr: "timed out"}},
			wantText:  []string{"Secret nullify-generated has its earlier keys again"},
			wantOrder: []string{"patch secret nullify-generated", "rollout restart deployment/nullify-pipelineworker", "rollout status deployment/nullify-pipelineworker",
				"patch secret nullify-generated", "rollout restart deployment/nullify-pipelineworker", "rollout status deployment/nullify-pipelineworker"}},
		{name: "a key that nobody reads", args: []string{"task-token-key", "--apply"}, values: dex, wantErr: ErrInvalidOption, wantText: []string{"a new value changes nothing"}},
		{name: "a key that the Secret does not have", args: []string{"gitmirror-signing-key", "--apply"}, values: dex, wantErr: ErrSecretIncomplete, wantText: []string{"secrets init --apply"}},
		{name: "a Secret of the operator", args: []string{"job-token-key", "--apply"}, values: `{"advanced":{"secrets":{"generatedSecret":"ours"}}}`, wantErr: ErrInvalidOption, wantText: []string{"Secret ours"}},
		{name: "the secret of an identity provider", args: []string{"oidc-client-secret", "--apply"}, values: `{"identity":{"mode":"oidc","clientSecretSecret":"idp"}}`, wantErr: ErrInvalidOption, wantText: []string{"Secret idp"}},
		{name: "no bundled Grafana", args: []string{"grafana-admin-password", "--apply"}, values: `{"observability":{"mode":"off"}}`, wantErr: ErrInvalidOption, wantText: []string{"no bundled Grafana"}},
		{name: "a key that encrypts stored data", args: []string{"wrapping-key-k1", "--apply"}, values: dex, wantErr: ErrInvalidOption, wantText: []string{encryptionKeysNote}},
		{name: "an unknown name", args: []string{"password", "--apply"}, values: dex, wantErr: ErrInvalidOption, wantText: []string{"sandbox-guest-key, task-token-key"}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			testHome(t)
			calls := fakeTools(t, append(tt.responses,
				response{match: "helm*list*", out: installed},
				response{match: "helm*history*", out: `[{"revision":1,"status":"deployed"}]`},
				response{match: "helm*get values*", out: tt.values},
				response{match: "helm*get manifest*", out: rotatedManifest},
				response{match: "kubectl*get secret nullify-generated*", out: secret},
			))

			stdout, stderr, err := runSelfhosted(t, Options{}, append([]string{"secrets", "rotate", "--kube-context", "prod", "--output", "table"}, tt.args...)...)

			require.ErrorIs(t, err, tt.wantErr)
			text := stdout + stderr + errorText(err)
			for _, want := range tt.wantText {
				require.Contains(t, text, want)
			}
			got := regexp.MustCompile(`patch secret nullify-generated|rollout restart .*|rollout status \S+`).FindAllString(strings.Join(loggedCalls(t, calls), "\n"), -1)
			require.Equal(t, tt.wantOrder, got)
			require.NotContains(t, text, "old-value")
		})
	}
}

// TestRotationsMakeTheKeysOfSecretsInit compares the new values with the ones
// that secrets init makes for the same keys.
func TestRotationsMakeTheKeysOfSecretsInit(t *testing.T) {
	lengths := map[string]int{"gitmirror-signing-key": 64, "admin-password": 32}
	for _, k := range generatedKeys {
		lengths[k.key] = k.length
	}
	for _, r := range rotations() {
		t.Run(r.name, func(t *testing.T) {
			made, err := r.group.make(nil)
			require.NoError(t, err)
			require.Len(t, made[r.key], lengths[r.key])
			require.NotContains(t, encryptionKeys, r.key)
			_, err = json.Marshal(r.interruption)
			require.NoError(t, err)
		})
	}
}
