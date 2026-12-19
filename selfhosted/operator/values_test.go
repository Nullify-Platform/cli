package operator

import (
	"slices"
	"testing"

	"github.com/stretchr/testify/require"
	"gopkg.in/yaml.v3"
)

func TestMergeValues(t *testing.T) {
	tests := []struct {
		name    string
		base    map[string]any
		overlay map[string]any
		want    map[string]any
	}{
		{name: "maps merge key by key",
			base:    map[string]any{"jobs": map[string]any{"namespace": "", "images": map[string]any{"SAST_IMAGE": "a"}}},
			overlay: map[string]any{"jobs": map[string]any{"images": map[string]any{"SCA_IMAGE": "b"}}},
			want:    map[string]any{"jobs": map[string]any{"namespace": "", "images": map[string]any{"SAST_IMAGE": "a", "SCA_IMAGE": "b"}}}},
		{name: "lists and scalars replace",
			base:    map[string]any{"scopes": []any{"openid", "email"}, "mode": "dex"},
			overlay: map[string]any{"scopes": []any{"openid"}, "mode": "external"},
			want:    map[string]any{"scopes": []any{"openid"}, "mode": "external"}},
		{name: "null deletes",
			base:    map[string]any{"ingress": map[string]any{"className": "nginx"}},
			overlay: map[string]any{"ingress": map[string]any{"className": nil}},
			want:    map[string]any{"ingress": map[string]any{}}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			mergeValues(tt.base, tt.overlay)
			require.Equal(t, tt.want, tt.base)
		})
	}
}

func TestRedactValues(t *testing.T) {
	tests := []struct {
		name   string
		values string
		want   string
	}{
		{name: "Secret names stay and credentials go",
			values: `{"postgresql":{"external":{"existingSecret":"nullify-postgres","password":"p"}},"identity":{"clientSecretSecret":"nullify-oidc","dex":{"connectors":[{"config":{"clientSecret":"inline"}}]}}}`,
			want:   "identity:\n    clientSecretSecret: nullify-oidc\n    dex:\n        connectors:\n            - config:\n                clientSecret: REDACTED\npostgresql:\n    external:\n        existingSecret: nullify-postgres\n        password: REDACTED\n"},
		{name: "inline secret parameters go",
			values: `{"advanced":{"secretParams":{"values":{"github/app-key":"k"}},"envSecrets":["extra"],"aiGateway":{"signingKeySecret":"nullify-gw"}}}`,
			want:   "advanced:\n    aiGateway:\n        signingKeySecret: nullify-gw\n    envSecrets:\n        - extra\n    secretParams:\n        values:\n            github/app-key: REDACTED\n"},
		{name: "static Dex user hashes and LDAP bind passwords go",
			values: `{"identity":{"dex":{"staticPasswords":[{"email":"a@example.com","hash":"$2a$10$example","username":"a"}],"connectors":[{"config":{"bindPW":"inline","host":"ldap.example.com"}}]}}}`,
			want:   "identity:\n    dex:\n        connectors:\n            - config:\n                bindPW: REDACTED\n                host: ldap.example.com\n        staticPasswords:\n            - email: a@example.com\n              hash: REDACTED\n              username: a\n"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			require.Equal(t, tt.want, string(redactValues([]byte(tt.values))))
		})
	}
}

func TestHostPort(t *testing.T) {
	tests := []struct {
		address  string
		wantHost string
		wantPort string
		wantErr  error
	}{
		{address: "https://api.anthropic.com", wantHost: "api.anthropic.com", wantPort: "443"},
		{address: "http://nullify-minio:9000", wantHost: "nullify-minio", wantPort: "9000"},
		{address: "temporal-frontend.temporal.svc:7233", wantHost: "temporal-frontend.temporal.svc", wantPort: "7233"},
		{address: "temporal-frontend", wantErr: ErrInvalidOption},
	}
	for _, tt := range tests {
		t.Run(tt.address, func(t *testing.T) {
			host, port, err := hostPort(tt.address)
			require.ErrorIs(t, err, tt.wantErr)
			require.Equal(t, tt.wantHost, host)
			require.Equal(t, tt.wantPort, port)
		})
	}
}

func TestDependencyTargetsUseConfiguredProviders(t *testing.T) {
	tests := []struct {
		name   string
		values string
		want   []dependencyTarget
	}{
		{
			name:   "anthropic and fireworks defaults",
			values: `{"ai":{"enabled":true,"providers":[{"type":"anthropic"},{"type":"fireworks"}]}}`,
			want:   []dependencyTarget{{"ai provider anthropic", "https://api.anthropic.com"}, {"ai provider fireworks", "https://api.fireworks.ai/inference"}},
		},
		{
			name:   "custom endpoint",
			values: `{"ai":{"enabled":true,"providers":[{"type":"fireworks","baseURL":"https://models.example/v1"}]}}`,
			want:   []dependencyTarget{{"ai provider fireworks", "https://models.example/v1"}},
		},
		{
			name:   "bedrock and vertex by region",
			values: `{"ai":{"enabled":true,"providers":[{"type":"bedrock","region":"us-east-1"},{"type":"vertex","region":"europe-west4"},{"type":"vertex-gemini","region":"global"}]}}`,
			want: []dependencyTarget{{"ai provider bedrock", "https://bedrock-runtime.us-east-1.amazonaws.com"},
				{"ai provider vertex", "https://europe-west4-aiplatform.googleapis.com"}, {"ai provider vertex-gemini", "https://aiplatform.googleapis.com"}},
		},
		{
			name:   "a provider with no fixed endpoint and no baseURL",
			values: `{"ai":{"enabled":true,"providers":[{"type":"azure-openai"}]}}`,
		},
		{
			name:   "disabled",
			values: `{"ai":{"enabled":false,"providers":[{"type":"anthropic"}]}}`,
		},
		{
			name:   "GitLab",
			values: `{"advanced":{"scm":{"gitlab":{"enabled":true,"baseURL":"https://gitlab.example.com"},"bitbucket":{"enabled":false,"baseURL":"https://bitbucket.org"}}}}`,
			want:   []dependencyTarget{{"advanced.scm.gitlab.baseURL", "https://gitlab.example.com"}},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			values, err := decodeValues(mustMap(t, tt.values))
			require.NoError(t, err)

			want := append([]dependencyTarget{{"object store", ""}}, tt.want...)
			require.Equal(t, want, dependencyTargets(values, DefaultCatalog()))
		})
	}
}

func TestHelmPlanValues(t *testing.T) {
	const manifest = "---\nkind: Service\nmetadata:\n  name: nullify-operator\n---\nkind: ConfigMap\nmetadata:\n  name: nullify-operator\ndata:\n  facts.json: '{\"migrationKey\":\"k\",\"blob\":{\"pathStyle\":true}}'\n"
	tests := []struct {
		name      string
		config    map[string]any
		wantClass string
	}{
		{name: "the values of the release win over the chart defaults", config: map[string]any{"ingress": map[string]any{"className": "nginx"}}, wantClass: "nginx"},
		{name: "the chart defaults fill the rest", config: map[string]any{}, wantClass: "traefik"},
		{name: "null removes a default", config: map[string]any{"ingress": map[string]any{"className": nil}}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			plan := helmPlan{Manifest: manifest, Config: tt.config}
			plan.Chart.Values = map[string]any{"ingress": map[string]any{"mode": "ingress", "className": "traefik"}}

			values, err := plan.values("nullify")
			require.NoError(t, err)
			require.Equal(t, tt.wantClass, values.Ingress.ClassName)
			require.Equal(t, "ingress", values.Ingress.Mode)
			require.Equal(t, "k", values.facts.MigrationKey)
			require.True(t, values.facts.Blob.PathStyle)

			_, err = plan.document("ConfigMap", "other")
			require.ErrorIs(t, err, ErrInvalidOption)
		})
	}
}

func TestToolboxManifest(t *testing.T) {
	template := podTemplate{}
	template.Metadata.Labels = map[string]string{
		"app.kubernetes.io/instance":  "nullify",
		"app.kubernetes.io/component": "api",
		"azure.workload.identity/use": "true",
		"nullify.io/workload":         "true",
	}
	caMount := map[string]any{"name": "postgres-ca", "mountPath": "/etc/nullify/postgres-ca"}
	blobMount := map[string]any{"name": "blob-credentials", "mountPath": "/etc/nullify/blob"}
	caVolume := map[string]any{"name": "postgres-ca", "configMap": map[string]any{"name": "corp-ca"}}
	blobVolume := map[string]any{"name": "blob-credentials", "secret": map[string]any{"secretName": "nullify-minio"}}
	pgMount := map[string]any{"name": "postgres-passwords", "mountPath": "/etc/nullify/postgres-passwords", "readOnly": true}
	appPassword := map[string]any{"key": "app-password", "path": "nullify_app"}
	ownerPassword := map[string]any{"key": "owner-password", "path": "postgres"}
	pgVolume := map[string]any{"name": "postgres-passwords", "secret": map[string]any{
		"secretName": "nullify-postgresql", "defaultMode": 0440, "items": []any{appPassword},
	}}
	pgVolumeWithOwner := map[string]any{"name": "postgres-passwords", "secret": map[string]any{
		"secretName": "nullify-postgresql", "defaultMode": 0440, "items": []any{appPassword, ownerPassword},
	}}
	envFrom := []any{map[string]any{"configMapRef": map[string]any{"name": "nullify-config"}}}
	template.Spec = map[string]any{
		"serviceAccountName":           "nullify-api",
		"automountServiceAccountToken": true,
		"imagePullSecrets":             []any{map[string]any{"name": "registry"}},
		"initContainers": []any{map[string]any{
			"name": "wait-for-schema", "image": "registry/nullify/schema-runner:1.2.0@sha256:ab", "volumeMounts": []any{caMount},
		}},
		"containers": []any{map[string]any{"name": "api", "envFrom": envFrom, "volumeMounts": []any{caMount, blobMount, pgMount}}},
		"volumes": []any{
			caVolume, blobVolume, pgVolume,
			map[string]any{"name": "params", "secret": map[string]any{"secretName": "nullify-secret-params"}},
		},
	}
	postgresEnv := []any{map[string]any{"name": "PGHOST", "value": "db.corp"}}
	preflightEnv := []any{map[string]any{"name": "PREFLIGHT_BUCKETS", "value": "acme-admin,acme-sast"}}
	values := &chartValues{facts: chartFacts{PostgresEnv: postgresEnv, PreflightEnv: preflightEnv}}
	values.facts.PostgresPasswords.Items = map[string]string{"owner-password": "postgres"}
	tests := []struct {
		name               string
		mode               toolboxMode
		wantEnv            []any
		wantEnvFrom        any
		wantVolumes        []any
		wantServiceAccount any
	}{
		{
			name:        "database toolbox uses the default ServiceAccount",
			mode:        toolboxDatabase,
			wantEnv:     postgresEnv,
			wantVolumes: []any{caVolume},
		},
		{
			name:               "health toolbox uses the API workload identity",
			mode:               toolboxWorkload,
			wantEnv:            []any{postgresEnv[0], preflightEnv[0]},
			wantEnvFrom:        envFrom,
			wantVolumes:        []any{caVolume, blobVolume, pgVolumeWithOwner},
			wantServiceAccount: "nullify-api",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			manifest, err := toolboxManifest("nullify", template, values, tt.mode)
			require.NoError(t, err)
			spec := manifest["spec"].(map[string]any)
			container := spec["containers"].([]any)[0].(map[string]any)
			require.Equal(t, tt.wantEnv, container["env"])
			require.Equal(t, tt.wantEnvFrom, container["envFrom"])
			require.Equal(t, "registry/nullify/schema-runner:1.2.0@sha256:ab", container["image"])
			metadata := manifest["metadata"].(map[string]any)
			require.NotContains(t, metadata, "annotations")
			require.Equal(t, map[string]string{
				"app.kubernetes.io/instance":  "nullify",
				"app.kubernetes.io/component": "toolbox",
				"azure.workload.identity/use": "true",
				"nullify.io/workload":         "true",
			}, metadata["labels"])
			require.Equal(t, tt.wantVolumes, spec["volumes"])
			require.Equal(t, false, spec["automountServiceAccountToken"])
			serviceAccount, ok := spec["serviceAccountName"]
			require.Equal(t, tt.wantServiceAccount != nil, ok)
			require.Equal(t, tt.wantServiceAccount, serviceAccount)
		})
	}
}

func TestToolboxFiltersAPIOnlyCredentials(t *testing.T) {
	template := podTemplate{Spec: mustMap(t, `
serviceAccountName: nullify-api
containers:
  - name: api
    envFrom:
      - configMapRef: {name: nullify-config}
    volumeMounts:
      - {name: cloud-aws-token, mountPath: /var/run/secrets/nullify/cloud-aws}
      - {name: cloud-aws-profile, mountPath: /etc/nullify/cloud/aws}
      - {name: cloud-federation-key, mountPath: /etc/nullify/cloud/federation}
      - {name: service-identity, mountPath: /var/run/secrets/nullify/service-identity}
      - {name: job-token, mountPath: /var/run/secrets/nullify/job-token}
      - {name: kube-api-access-example, mountPath: /custom-path}
      - {name: custom-api-token, mountPath: /var/run/secrets/kubernetes.io/serviceaccount}
      - {name: model-identity, mountPath: /var/run/secrets/provider}
      - {name: postgres-ca, mountPath: /etc/nullify/postgres-ca}
volumes:
  - name: cloud-aws-token
  - name: cloud-aws-profile
  - name: cloud-federation-key
  - name: service-identity
  - name: job-token
  - name: kube-api-access-example
  - name: custom-api-token
  - name: model-identity
    projected:
      sources:
        - serviceAccountToken: {path: token, audience: example-provider}
  - name: postgres-ca
    configMap: {name: postgres-ca}
`)}
	const skipContainers = "eks.amazonaws.com/skip-containers"
	template.Metadata.Annotations = map[string]string{
		skipContainers: "ca-bundle, api,wait-for-schema",
		"other":        "never copied",
	}
	preflightEnv := []any{map[string]any{"name": "PREFLIGHT_BUCKETS", "value": "nullify-admin"}}
	values := &chartValues{facts: chartFacts{
		SchemaRunnerImage: "registry/nullify/schema-runner:1.2.0@sha256:ab",
		PreflightEnv:      preflightEnv,
	}}

	manifest, err := toolboxManifest("nullify", template, values, toolboxWorkload)
	require.NoError(t, err)

	metadata := manifest["metadata"].(map[string]any)
	require.Equal(t, map[string]string{skipContainers: "toolbox"}, metadata["annotations"])
	spec := manifest["spec"].(map[string]any)
	container := spec["containers"].([]any)[0].(map[string]any)
	require.Equal(t, "nullify-api", spec["serviceAccountName"])
	require.Equal(t, false, spec["automountServiceAccountToken"])
	require.Equal(t, preflightEnv, container["env"])
	require.Equal(t, []any{
		map[string]any{"name": "model-identity", "mountPath": "/var/run/secrets/provider"},
		map[string]any{"name": "postgres-ca", "mountPath": "/etc/nullify/postgres-ca"},
	}, container["volumeMounts"])
	require.Equal(t, template.Spec["volumes"].([]any)[7:], spec["volumes"])
}

func TestTokenAuthToolboxManifest(t *testing.T) {
	template := podTemplate{Spec: mustMap(t, `
serviceAccountName: nullify-api
automountServiceAccountToken: true
containers:
  - name: api
    image: registry/nullify/api:1.2.0
    securityContext:
      allowPrivilegeEscalation: false
      readOnlyRootFilesystem: true
    envFrom:
      - configMapRef: {name: nullify-config}
      - secretRef: {name: runtime-extra}
    volumeMounts:
      - {name: postgres-ca-bundle, mountPath: /etc/nullify/postgres-ca-bundle, readOnly: true}
      - {name: llm-credentials, mountPath: /etc/nullify/llm-credentials, readOnly: true}
volumes:
  - name: postgres-ca-bundle
    configMap: {name: nullify-postgres-ca-bundle}
  - name: llm-credentials
    secret: {secretName: provider-key}
`)}
	preflightEnv := []any{
		map[string]any{"name": "NULLIFY_POSTGRES_AUTH", "value": "rdsIam"},
		map[string]any{"name": "NULLIFY_POSTGRES_AWS_REGION", "value": "us-east-1"},
		map[string]any{"name": "PGSSLROOTCERT", "value": "/etc/nullify/postgres-ca-bundle/ca.crt"},
		map[string]any{"name": "PREFLIGHT_POSTGRES_URL", "value": "postgres://nullify_owner@db.example:5432/postgres?sslmode=verify-full"},
	}
	postgresTarget := []any{
		map[string]any{"name": "PGHOST", "value": "db.example"},
		map[string]any{"name": "PGPORT", "value": "5432"},
		map[string]any{"name": "PGUSER", "value": "nullify_owner"},
		map[string]any{"name": "PGDATABASE", "value": "nullify"},
	}
	values := &chartValues{facts: chartFacts{
		SchemaRunnerImage:      "registry/nullify/schema-runner:1.2.0@sha256:ab",
		SchemaRunnerPullPolicy: "Never",
		PostgresEnv:            append([]any{preflightEnv[2]}, postgresTarget...),
		PreflightEnv:           preflightEnv,
		ReadonlyPostgres:       readonlyPostgresFact{TokenAuth: true},
	}}

	t.Run("health uses the release image, CA and owner token authentication", func(t *testing.T) {
		manifest, err := toolboxManifest("nullify", template, values, toolboxWorkload)
		require.NoError(t, err)
		spec := manifest["spec"].(map[string]any)
		container := spec["containers"].([]any)[0].(map[string]any)
		api := namedContainer(template.Spec, "containers", "api")

		require.Equal(t, "registry/nullify/schema-runner:1.2.0@sha256:ab", container["image"])
		require.Equal(t, "Never", container["imagePullPolicy"])
		require.Equal(t, api["securityContext"], container["securityContext"])
		require.Equal(t, api["volumeMounts"], container["volumeMounts"])
		require.Equal(t, api["envFrom"], container["envFrom"])
		require.Equal(t, append(slices.Clone(preflightEnv), postgresTarget...), container["env"])
		require.Equal(t, template.Spec["volumes"], spec["volumes"])
		require.Equal(t, "nullify-api", spec["serviceAccountName"])
		require.Equal(t, false, spec["automountServiceAccountToken"])
	})

	t.Run("operator queries carry database identity without API secrets", func(t *testing.T) {
		manifest, err := toolboxManifest("nullify", template, values, toolboxOperator)
		require.NoError(t, err)
		spec := manifest["spec"].(map[string]any)
		container := spec["containers"].([]any)[0].(map[string]any)
		api := namedContainer(template.Spec, "containers", "api")

		require.Equal(t, append(slices.Clone(preflightEnv), postgresTarget...), container["env"])
		require.Equal(t, api["volumeMounts"].([]any)[:1], container["volumeMounts"])
		require.Equal(t, api["envFrom"].([]any)[:1], container["envFrom"])
		require.Equal(t, template.Spec["volumes"].([]any)[:1], spec["volumes"])
		require.Equal(t, "nullify-api", spec["serviceAccountName"])
		require.Equal(t, false, spec["automountServiceAccountToken"])
	})

	t.Run("older releases without a waiter need the chart upgrade", func(t *testing.T) {
		older := *values
		older.facts.SchemaRunnerImage = ""

		_, err := toolboxManifest("nullify", template, &older, toolboxWorkload)
		require.ErrorIs(t, err, ErrReleaseMissing)
		require.ErrorContains(t, err, "upgrade the chart")
	})

	t.Run("password-only tools report the token authentication limit", func(t *testing.T) {
		_, err := toolboxManifest("nullify", template, values, toolboxDatabase)
		require.ErrorIs(t, err, ErrInvalidOption)
		require.ErrorContains(t, err, "cloud token authentication")
	})
}

func mustMap(t *testing.T, data string) map[string]any {
	t.Helper()
	var raw map[string]any
	require.NoError(t, yaml.Unmarshal([]byte(data), &raw))
	return raw
}

func TestReferencedObjectStoreSecret(t *testing.T) {
	tests := []struct {
		name   string
		values string
		want   map[string]string
	}{
		{name: "access keys name their Secret",
			values: `{"objectStore":{"mode":"external","external":{"auth":"accessKey","accessKey":{"existingSecret":"acme-store"}}}}`,
			want:   map[string]string{"objectStore.external.accessKey.existingSecret": "acme-store"}},
		{name: "workload identity needs no Secret",
			values: `{"objectStore":{"mode":"external","external":{"auth":"workloadIdentity","accessKey":{"existingSecret":"acme-store"}}}}`,
			want:   map[string]string{}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			values, err := decodeValues(mustMap(t, tt.values))
			require.NoError(t, err)

			require.Equal(t, tt.want, nonEmpty(values.referencedSecrets()))
		})
	}
}

func TestCheckKubeAPIEgress(t *testing.T) {
	tests := []struct {
		name  string
		cidrs []string
		want  string
	}{
		{name: "no range leaves every address open", want: statusWarn},
		{name: "service and endpoint in range", cidrs: []string{"10.0.0.0/24"}, want: statusPass},
		{name: "missing endpoint range", cidrs: []string{"10.0.0.10/32"}, want: statusFail},
		{name: "invalid range", cidrs: []string{"bad"}, want: statusFail},
		{name: "all addresses", cidrs: []string{"0.0.0.0/0"}, want: statusFail},
		{name: "all IPv6 addresses", cidrs: []string{"10.0.0.0/24", "::/0"}, want: statusFail},
		{name: "mapped IPv4 default route", cidrs: []string{"10.0.0.0/24", "::ffff:192.0.2.1/96"}, want: statusFail},
		{name: "dual stack peers", cidrs: []string{"10.0.0.0/24", "2001:db8::1/128"}, want: statusPass},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			values := &chartValues{}
			values.Advanced.NetworkPolicy.KubeAPICIDRs = tt.cidrs
			r := &report{table: true}

			fakeTools(t, []response{
				{match: "kubectl --namespace default get service kubernetes -o json", out: `{"spec":{"clusterIP":"10.0.0.10"}}`},
				{match: "kubectl --namespace default get endpointslices --selector kubernetes.io/service-name=kubernetes -o json", out: `{"items":[{"endpoints":[{"addresses":["10.0.0.12"]}]}]}`},
			})
			checkKubeAPIEgress(t.Context(), &kube{namespace: "nullify"}, values, r)
			require.Len(t, r.results, 1)
			require.Equal(t, tt.want, r.results[0].status)
		})
	}
}

// TestMountedSecretKeys checks that doctor checks the key of each OTLP and
// alert receiver Secret that the chart mounts, so a misnamed key does not
// stop every Pod with FailedMount.
func TestMountedSecretKeys(t *testing.T) {
	tests := []struct {
		name   string
		values string
		want   []sourceSecretKey
	}{
		{name: "otlp headers, signal headers and client certificate",
			values: `{"observability":{"mode":"otlp","otlp":{"headersSecret":"h","signals":{"logs":{"headersSecret":"l"}},"tls":{"clientSecret":"c"}}}}`,
			want: []sourceSecretKey{
				{"observability.otlp.headersSecret", secretRef{Name: "h", Key: "headers"}},
				{"observability.otlp.signals.logs.headersSecret", secretRef{Name: "l", Key: "headers"}},
				{"observability.otlp.tls.clientSecret", secretRef{Name: "c", Key: "tls.crt"}},
				{"observability.otlp.tls.clientSecret", secretRef{Name: "c", Key: "tls.key"}},
			}},
		{name: "otlp Secrets are not mounted in another mode",
			values: `{"observability":{"mode":"bundled","otlp":{"headersSecret":"h"}}}`},
		{name: "alert receivers",
			values: `{"observability":{"alerting":{"enabled":true,"receivers":{"critical":{"pagerdutySecret":"pd"},"warning":{"slackWebhookSecret":"s","webhookSecret":"w"}}}}}`,
			want: []sourceSecretKey{
				{"observability.alerting.receivers.critical.pagerdutySecret", secretRef{Name: "pd", Key: "integration-key"}},
				{"observability.alerting.receivers.warning.slackWebhookSecret", secretRef{Name: "s", Key: "url"}},
				{"observability.alerting.receivers.warning.webhookSecret", secretRef{Name: "w", Key: "url"}},
			}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			values, err := decodeValues(mustMap(t, tt.values))
			require.NoError(t, err)

			require.Equal(t, tt.want, values.mountedSecretKeys())
		})
	}
}

func postgresTestValues(mode, externalAuth string, internalTLS bool) *chartValues {
	v := &chartValues{}
	v.PostgreSQL.Mode = mode
	v.PostgreSQL.External.Auth = externalAuth
	v.PostgreSQL.Internal.TLS.Enabled = internalTLS
	return v
}

func TestPostgresModeHelpers(t *testing.T) {
	type want struct {
		mode       PostgresMode
		external   bool
		cnpg       bool
		bundled    bool
		inCluster  bool
		rdsIAM     bool
		bundledTLS bool
	}
	tests := []struct {
		name   string
		values *chartValues
		want   want
	}{
		{
			name:   "nil values",
			values: nil,
			want:   want{},
		},
		{
			name:   "empty mode",
			values: &chartValues{},
			want:   want{},
		},
		{
			name:   "internal mode",
			values: postgresTestValues("internal", "", false),
			want:   want{mode: PostgresModeInternal, bundled: true, inCluster: true},
		},
		{
			name:   "internal mode with TLS",
			values: postgresTestValues("internal", "", true),
			want:   want{mode: PostgresModeInternal, bundled: true, inCluster: true, bundledTLS: true},
		},
		{
			name:   "internal mode ignores external rdsIam auth",
			values: postgresTestValues("internal", "rdsIam", false),
			want:   want{mode: PostgresModeInternal, bundled: true, inCluster: true},
		},
		{
			name:   "cloudnativepg mode",
			values: postgresTestValues("cloudnativepg", "", false),
			want:   want{mode: PostgresModeCNPG, cnpg: true, inCluster: true},
		},
		{
			name:   "cloudnativepg mode ignores internal TLS and external rdsIam auth",
			values: postgresTestValues("cloudnativepg", "rdsIam", true),
			want:   want{mode: PostgresModeCNPG, cnpg: true, inCluster: true},
		},
		{
			name:   "external mode with password auth",
			values: postgresTestValues("external", "password", false),
			want:   want{mode: PostgresModeExternal, external: true},
		},
		{
			name:   "external mode with rdsIam auth",
			values: postgresTestValues("external", "rdsIam", false),
			want:   want{mode: PostgresModeExternal, external: true, rdsIAM: true},
		},
		{
			name:   "external mode ignores internal TLS",
			values: postgresTestValues("external", "password", true),
			want:   want{mode: PostgresModeExternal, external: true},
		},
		{
			name:   "unknown mode",
			values: postgresTestValues("custom", "rdsIam", true),
			want:   want{mode: PostgresMode("custom")},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := want{
				mode:       tt.values.PostgresMode(),
				external:   tt.values.UsesExternalPostgres(),
				cnpg:       tt.values.UsesCNPG(),
				bundled:    tt.values.UsesBundledPostgres(),
				inCluster:  tt.values.UsesInClusterPostgres(),
				rdsIAM:     tt.values.UsesRDSIAM(),
				bundledTLS: tt.values.bundledPostgresTLS(),
			}
			require.Equal(t, tt.want, got)
		})
	}
}

func TestNeedsPersistentVolumes(t *testing.T) {
	makeValues := func(pgMode, storeMode, obsMode string) *chartValues {
		v := &chartValues{}
		v.PostgreSQL.Mode = pgMode
		v.ObjectStore.Mode = storeMode
		v.Observability.Mode = obsMode
		return v
	}
	tests := []struct {
		name   string
		values *chartValues
		want   bool
	}{
		{name: "nil values", values: nil, want: false},
		{name: "all external", values: makeValues("external", "external", "otlp"), want: false},
		{name: "internal postgres", values: makeValues("internal", "external", "otlp"), want: true},
		{name: "cloudnativepg", values: makeValues("cloudnativepg", "external", "otlp"), want: true},
		{name: "empty postgres mode requires a volume", values: makeValues("", "external", "otlp"), want: true},
		{name: "unknown postgres mode requires a volume", values: makeValues("custom", "external", "otlp"), want: true},
		{name: "external postgres with internal object store", values: makeValues("external", "internal", "otlp"), want: true},
		{name: "external postgres with bundled observability", values: makeValues("external", "external", "bundled"), want: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			require.Equal(t, tt.want, tt.values.NeedsPersistentVolumes())
		})
	}
}

func TestReferencedPostgresSecretsAndConfigMaps(t *testing.T) {
	tests := []struct {
		name           string
		mode           string
		wantSecrets    map[string]string
		wantConfigMaps map[string]string
	}{
		{
			name: "internal",
			mode: "internal",
			wantSecrets: map[string]string{
				"postgresql.internal.existingSecret":     "pg-internal",
				"postgresql.internal.tls.existingSecret": "pg-internal-tls",
			},
			wantConfigMaps: map[string]string{},
		},
		{
			name: "cloudnativepg",
			mode: "cloudnativepg",
			wantSecrets: map[string]string{
				"postgresql.cloudnativepg.existingSecret": "pg-cnpg",
			},
			wantConfigMaps: map[string]string{},
		},
		{
			name: "external",
			mode: "external",
			wantSecrets: map[string]string{
				"postgresql.external.existingSecret":   "pg-external",
				"postgresql.external.clientCertSecret": "pg-external-cert",
			},
			wantConfigMaps: map[string]string{
				"postgresql.external.caConfigMap": "pg-external-ca",
			},
		},
		{
			name: "empty mode keeps external secret default without external configmap",
			mode: "",
			wantSecrets: map[string]string{
				"postgresql.external.existingSecret":   "pg-external",
				"postgresql.external.clientCertSecret": "pg-external-cert",
			},
			wantConfigMaps: map[string]string{},
		},
		{
			name: "unknown mode keeps external secret default without external configmap",
			mode: "custom",
			wantSecrets: map[string]string{
				"postgresql.external.existingSecret":   "pg-external",
				"postgresql.external.clientCertSecret": "pg-external-cert",
			},
			wantConfigMaps: map[string]string{},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			v := &chartValues{}
			v.PostgreSQL.Mode = tt.mode
			v.PostgreSQL.Internal.ExistingSecret = "pg-internal"
			v.PostgreSQL.Internal.TLS.ExistingSecret = "pg-internal-tls"
			v.PostgreSQL.CloudNativePG.ExistingSecret = "pg-cnpg"
			v.PostgreSQL.External.ExistingSecret = "pg-external"
			v.PostgreSQL.External.ClientCertSecret = "pg-external-cert"
			v.PostgreSQL.External.CAConfigMap = "pg-external-ca"

			require.Equal(t, tt.wantSecrets, nonEmpty(v.referencedSecrets()))
			require.Equal(t, tt.wantConfigMaps, nonEmpty(v.referencedConfigMaps()))
		})
	}
}
