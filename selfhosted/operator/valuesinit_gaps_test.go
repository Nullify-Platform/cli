package operator

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
	"gopkg.in/yaml.v3"
)

// initValues runs values init on a and returns the values file it wrote.
func initValues(t *testing.T, a answers) (map[string]any, error) {
	t.Helper()
	a.output = filepath.Join(t.TempDir(), "values.yaml")
	if err := valuesInit(testKube(), nil, &bytes.Buffer{}, &a); err != nil {
		return nil, err
	}
	written, err := os.ReadFile(a.output)
	require.NoError(t, err)
	var values map[string]any
	require.NoError(t, yaml.Unmarshal(written, &values))
	return values, nil
}

// TestDirectWebhooksNeedThePeersOfTheWebhookIngress checks that direct
// webhooks from GitHub.com write exposure.webhooks.allowFrom, which the chart
// needs to render a public webhook ingress, or refuse without
// --webhook-allow-from. The chart derives the peers only for gce and
// OpenShift.
func TestDirectWebhooksNeedThePeersOfTheWebhookIngress(t *testing.T) {
	tests := []struct {
		name     string
		platform string
		class    string
		from     string
		want     []any
		wantErr  string
	}{
		{name: "onprem with peers", platform: "onprem", class: "nginx-public", from: "10.0.8.0/24, 10.0.9.7/24",
			want: []any{map[string]any{"ipBlock": map[string]any{"cidr": "10.0.8.0/24"}}, map[string]any{"ipBlock": map[string]any{"cidr": "10.0.9.0/24"}}}},
		{name: "onprem without peers", platform: "onprem", class: "nginx-public", wantErr: "--webhook-allow-from"},
		{name: "eks without peers", platform: "eks", wantErr: "--webhook-allow-from"},
		{name: "aks without peers", platform: "aks", wantErr: "--webhook-allow-from"},
		{name: "gke derives the gce ranges", platform: "gke"},
		{name: "openshift derives the router Pods", platform: "openshift"},
		{name: "zero prefix", platform: "onprem", class: "nginx-public", from: "0.0.0.0/0", wantErr: "nonzero prefix"},
		{name: "not a CIDR", platform: "onprem", class: "nginx-public", from: "hooks.example.com", wantErr: "invalid CIDR"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			a := profileAnswers["minimal"]
			a.platform, a.webhookClass, a.webhookAllowFrom, a.webhooks = tt.platform, tt.class, tt.from, "direct"
			if tt.platform == "openshift" {
				a.ingressClass = "openshift-nullify-internal"
			}
			if tt.platform != "onprem" {
				a.ingressPeerCIDRs = "10.0.0.0/19"
			}

			values, err := initValues(t, a)

			if tt.wantErr != "" {
				require.ErrorIs(t, err, ErrInvalidOption)
				require.ErrorContains(t, err, tt.wantErr)
				return
			}
			require.NoError(t, err)
			require.Equal(t, "hooks.nullify.acme.example", valueAt(t, values, "exposure.webhooks.host"))
			if tt.want == nil {
				require.Nil(t, valueAt(t, values, "exposure.webhooks.allowFrom"))
				return
			}
			require.Equal(t, tt.want, valueAt(t, values, "exposure.webhooks.allowFrom"))
		})
	}

	t.Run("relay writes no webhook ingress", func(t *testing.T) {
		a := profileAnswers["minimal"]
		a.webhooks = "relay"

		values, err := initValues(t, a)

		require.NoError(t, err)
		require.Nil(t, values["exposure"])
	})
}

// TestBedrockProvider checks that --ai-providers bedrock writes a bedrock
// provider with workload identity, the region and the models with their
// wire ids and prices, and no key Secret.
func TestBedrockProvider(t *testing.T) {
	eks := func(providers, models string) answers {
		a := profileAnswers["production"]
		a.platform, a.tlsMode, a.ingressPeerCIDRs, a.webhookAllowFrom = "eks", "upstream", "10.0.0.0/19", "10.0.128.0/23"
		a.aiProviders, a.bedrockRegion, a.bedrockModelSpec = providers, "us-east-1", models
		a.postgresAWSRegion = "us-east-1"
		return a
	}

	t.Run("bedrock primary, fireworks second", func(t *testing.T) {
		values, err := initValues(t, eks("bedrock,fireworks", "sonnet-5.5=us.anthropic.claude-sonnet-5-5-v1:0:3:15, opus-5.5=us.anthropic.claude-opus-5-5-v1:0:5:25"))

		require.NoError(t, err)
		providers := valueAt(t, values, "ai.providers").([]any)
		require.Len(t, providers, 2)
		require.Equal(t, map[string]any{
			"type": "bedrock", "region": "us-east-1", "auth": map[string]any{"workloadIdentity": true},
			"models": []any{
				map[string]any{"id": "sonnet-5.5", "wire": "us.anthropic.claude-sonnet-5-5-v1:0", "pricing": map[string]any{"input": 3, "output": 15}},
				map[string]any{"id": "opus-5.5", "wire": "us.anthropic.claude-opus-5-5-v1:0", "pricing": map[string]any{"input": 5, "output": 25}},
			},
		}, providers[0])
		require.Equal(t, "fireworks", providers[1].(map[string]any)["type"])
	})

	t.Run("bedrock needs no key Secret", func(t *testing.T) {
		a := eks("bedrock", "sonnet-5.5=us.anthropic.claude-sonnet-5-5-v1:0:3:15")
		a.features = "autofix=false"
		require.NoError(t, a.collect(nil))
		for _, spec := range a.secrets() {
			require.NotEqual(t, aiSecret, spec.name)
		}
	})

	errs := []struct {
		name    string
		answers answers
		want    string
	}{
		{name: "not on eks", answers: func() answers {
			a := eks("bedrock", "sonnet-5.5=us.anthropic.claude-sonnet-5-5-v1:0:3:15")
			a.features = "autofix=false"
			a.platform = "aks"
			return a
		}(), want: "workload identity of eks"},
		{name: "no models", answers: eks("bedrock", ""), want: "--bedrock-models"},
		{name: "no region", answers: func() answers {
			a := eks("bedrock", "sonnet-5.5=us.anthropic.claude-sonnet-5-5-v1:0:3:15")
			a.features = "autofix=false"
			a.bedrockRegion = ""
			return a
		}(), want: "--bedrock-region"},
		{name: "unknown model id", answers: eks("bedrock", "kimi-9=us.moonshot.kimi:1:2"), want: "the id is one of"},
		{name: "negative price", answers: eks("bedrock", "sonnet-5.5=us.anthropic.claude-sonnet-5-5-v1:0:3:-15"), want: "positive prices"},
		{name: "no wire", answers: eks("bedrock", "sonnet-5.5=3:15"), want: "want id=wire"},
		{name: "twice", answers: eks("bedrock,bedrock", "sonnet-5.5=us.anthropic.claude-sonnet-5-5-v1:0:3:15"), want: "each once"},
		{name: "with the gateway", answers: eks("bedrock,openaiCompatible", "sonnet-5.5=us.anthropic.claude-sonnet-5-5-v1:0:3:15"), want: "openaiCompatible alone"},
	}
	for _, tt := range errs {
		t.Run(tt.name, func(t *testing.T) {
			_, err := initValues(t, tt.answers)

			require.ErrorIs(t, err, ErrInvalidOption)
			require.ErrorContains(t, err, tt.want)
		})
	}
}

// TestTLSDefaultsToUpstreamOnALB checks that the TLS question defaults to
// upstream with the ALB class of eks: an ALB ends TLS with an ACM
// certificate, and the cert-manager default would stop setup at a
// ClusterIssuer that an EKS cluster with an ALB does not need.
func TestTLSDefaultsToUpstreamOnALB(t *testing.T) {
	for _, tt := range []struct {
		platform string
		want     string
	}{
		{platform: "eks", want: "upstream"},
		{platform: "onprem", want: "certManager"},
	} {
		t.Run(tt.platform, func(t *testing.T) {
			a := profileAnswers["minimal"]
			a.platform = tt.platform
			if tt.platform == "eks" {
				a.ingressPeerCIDRs, a.webhookClass = "10.0.0.0/19", ""
			}

			values, err := initValues(t, a)

			require.NoError(t, err)
			require.Equal(t, tt.want, valueAt(t, values, "tls.mode"))
		})
	}
}

// TestTLSOnAnALB checks every way to give tls.mode on an install that has an
// ALB: the chart refuses each mode but upstream.
func TestTLSOnAnALB(t *testing.T) {
	answersOf := func(class, mode string) answers {
		a := profileAnswers["minimal"]
		a.platform, a.webhookClass, a.ingressClass, a.ingressPeerCIDRs, a.tlsMode = "eks", "", class, "10.0.0.0/19", mode
		if class == "nginx" {
			a.ingressPeerCIDRs = ""
		}
		return a
	}

	for _, class := range []string{"alb", "nginx"} {
		for _, mode := range []string{"certManager", "secret"} {
			t.Run(mode+" with the private class "+class, func(t *testing.T) {
				_, err := initValues(t, answersOf(class, mode))

				require.ErrorIs(t, err, ErrInvalidOption)
				require.ErrorContains(t, err, "Use --tls-mode upstream")
			})
		}

		t.Run("the question offers upstream only with the private class "+class, func(t *testing.T) {
			a := answersOf(class, "")
			for _, q := range a.questions() {
				if q.flag == "tls-mode" {
					require.Equal(t, []string{"upstream"}, q.choices)
					require.Equal(t, "upstream", q.fallback)
				}
			}

			values, err := initValues(t, a)

			require.NoError(t, err)
			require.Equal(t, "upstream", valueAt(t, values, "tls.mode"))
		})
	}

	t.Run("a private nginx class with relay webhooks has no ALB", func(t *testing.T) {
		a := answersOf("nginx", "certManager")
		a.webhooks = "relay"

		values, err := initValues(t, a)

		require.NoError(t, err)
		require.Equal(t, "certManager", valueAt(t, values, "tls.mode"))
	})
}

func TestSetupRefusesValuesFilesWithACertificateSecretOnAnALB(t *testing.T) {
	for _, mode := range []string{"certManager", "secret"} {
		r := setupWithFlags(t, nil, eksAnswerFlags...)

		_, err := r.answerValues(t.Context(), []string{writeOverlay(t, "platform: eks\ntls: {mode: "+mode+", certManagerIssuer: ca, secretName: web}\n")})

		require.ErrorIs(t, err, ErrInvalidOption)
	}
}

func TestPublicWebhookIngressAnswers(t *testing.T) {
	t.Run("nginx names the namespace of the private controller", func(t *testing.T) {
		values, err := initValues(t, profileAnswers["minimal"])

		require.NoError(t, err)
		require.Equal(t, []any{map[string]any{"namespaceSelector": map[string]any{"matchLabels": map[string]any{"kubernetes.io/metadata.name": "ingress-nginx"}}}},
			valueAt(t, values, "ingress.allowFrom"))
	})

	t.Run("a Gateway install names the public Gateway", func(t *testing.T) {
		a := profileAnswers["minimal"]
		a.ingressMode, a.gatewayParent, a.webhookGateway, a.tlsMode, a.tlsIssuer, a.webhookClass = "gateway", "gateways/private/https", "gateways/public/hooks", "upstream", "", ""

		values, err := initValues(t, a)

		require.NoError(t, err)
		require.Equal(t, []any{map[string]any{"namespace": "gateways", "name": "public", "sectionName": "hooks"}}, valueAt(t, values, "exposure.webhooks.gateway.parentRefs"))
	})

	for name, tt := range map[string]struct {
		change func(*answers)
		want   string
	}{
		"a Gateway install without the public Gateway": {func(a *answers) {
			a.ingressMode, a.gatewayParent, a.tlsMode, a.tlsIssuer = "gateway", "gateways/private", "upstream", ""
		}, "--webhook-gateway-parent"},
		"the private class":  {func(a *answers) { a.webhookClass = "nginx" }, "also the class of the private ingress"},
		"the private domain": {func(a *answers) { a.webhookHost = a.domain }, "is also --domain"},
	} {
		t.Run(name, func(t *testing.T) {
			a := profileAnswers["minimal"]
			tt.change(&a)

			_, err := initValues(t, a)

			require.ErrorIs(t, err, ErrInvalidOption)
			require.ErrorContains(t, err, tt.want)
		})
	}
}

func TestIAMDatabaseSignIn(t *testing.T) {
	iam := profileAnswers["production"]
	iam.platform, iam.tlsMode, iam.ingressPeerCIDRs, iam.webhookAllowFrom, iam.postgresAWSRegion = "eks", "upstream", "10.0.0.0/19", "10.0.128.0/23", "us-east-1"

	t.Run("the CA file makes the ConfigMap that the values name", func(t *testing.T) {
		a := iam
		values, err := initValues(t, a)
		require.NoError(t, err)
		require.Equal(t, postgresCAConfigMap, valueAt(t, values, "postgresql.external.caConfigMap"))

		require.NoError(t, a.collect(nil))
		var names []string
		for _, spec := range a.secrets() {
			names = append(names, spec.name)
		}
		require.Contains(t, names, postgresCAConfigMap)
		require.NotContains(t, names, postgresSecretName)
	})

	t.Run("the owner role cannot provision", func(t *testing.T) {
		a := iam
		a.postgresProvision = "true"

		_, err := initValues(t, a)

		require.ErrorIs(t, err, ErrInvalidOption)
		require.ErrorContains(t, err, "--postgres-master-password")
	})
}

func TestSetupWarnsWhenNothingCreatesTheDatabases(t *testing.T) {
	for _, tt := range []struct {
		name, auth, secret string
		bootstrap          bool
		want               string
	}{
		{name: "IAM sign-in", auth: "rdsIam", want: statusFail},
		{name: "IAM sign-in with the master password", auth: "rdsIam", bootstrap: true, want: statusSkip},
		{name: "IAM sign-in with a bootstrap Secret", auth: "rdsIam", secret: "master", want: statusSkip},
		{name: "password sign-in", auth: "password"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			values := &chartValues{}
			values.PostgreSQL.Mode, values.PostgreSQL.External.Auth, values.PostgreSQL.External.Bootstrap.MasterSecret = "external", tt.auth, tt.secret
			r := &report{table: true}

			(&setupCheck{values: values, bootstrap: tt.bootstrap}).checkPostgresDatabases(r)

			if tt.want == "" {
				require.Empty(t, r.results)
				return
			}
			require.Len(t, r.results, 1)
			require.Equal(t, tt.want, r.results[0].status)
			if tt.want == statusSkip {
				require.Contains(t, r.results[0].detail, "database_resource_id")
			}
		})
	}
}

// TestTemporalDatabasePassword checks who makes the password of the bundled
// Temporal for each way to sign in to an external PostgreSQL.
func TestTemporalDatabasePassword(t *testing.T) {
	const module = "advanced: {temporal: {postgresql: {user: module_temporal, existingSecret: module-temporal}}}\n"
	for _, tt := range []struct {
		name, auth, overlay string
		change              func(*answers)
		wantSecret          string
		wantKey             secretItem
		wantSteps           []string
	}{
		{name: "password sign-in", auth: "password", wantSecret: postgresSecretName, wantKey: secretItem{generate: true}},
		{name: "password sign-in and own roles", auth: "password", change: func(a *answers) { a.postgresProvision = "false" }, wantSecret: postgresSecretName},
		{name: "password sign-in and external Temporal", auth: "password", change: func(a *answers) { a.temporalAddress = "temporal:7233" }},
		{name: "IAM with the master user", auth: "rdsIam", change: func(a *answers) { a.postgresMaster = true },
			wantSecret: "nullify-temporal-postgres", wantKey: secretItem{generate: true}},
		{name: "IAM alone", auth: "rdsIam", wantSecret: "nullify-temporal-postgres",
			wantSteps: []string{"CREATE ROLE nullify_temporal LOGIN PASSWORD", "CREATE DATABASE temporal_visibility OWNER nullify_temporal", "--postgres-temporal-password"}},
		{name: "IAM with the Terraform values", auth: "rdsIam", overlay: module,
			wantSteps: []string{"CREATE ROLE module_temporal LOGIN PASSWORD", "create secret generic module-temporal --from-file=temporal-password=", "temporal_password_secret_arn"}},
		{name: "IAM with the Terraform values and the master user", auth: "rdsIam", overlay: module, change: func(a *answers) { a.postgresMaster = true },
			wantSecret: "module-temporal", wantKey: secretItem{generate: true}},
		{name: "IAM with external Temporal", auth: "rdsIam", change: func(a *answers) { a.temporalAddress = "temporal:7233" }},
	} {
		t.Run(tt.name, func(t *testing.T) {
			a := profileAnswers["production"]
			a.platform, a.postgresAuth, a.postgresMode, a.postgresProvider = "eks", tt.auth, "external", "aurora"
			if tt.overlay != "" {
				values, err := readValuesFiles([]string{writeOverlay(t, tt.overlay)})
				require.NoError(t, err)
				a.prefillFromValues(values)
			}
			if tt.change != nil {
				tt.change(&a)
			}

			var secret string
			var found secretItem
			for _, spec := range a.secrets() {
				for _, key := range spec.keys {
					if key.key == temporalPasswordKey {
						secret, found = spec.name, key
					}
				}
			}
			steps := temporalDatabaseSteps(&kube{context: "c", namespace: "nullify"}, &a, &chartValues{})

			require.Equal(t, tt.wantSecret, secret)
			require.Equal(t, tt.wantKey.generate, found.generate)
			if tt.wantSteps == nil {
				require.Empty(t, steps)
			}
			for _, want := range tt.wantSteps {
				require.Contains(t, strings.Join(steps, "\n"), want)
			}
		})
	}
}

func TestSetupRefusesWhatTheChartRefuses(t *testing.T) {
	for name, tt := range map[string]struct {
		change func(*answers)
		want   string
	}{
		"a public OpenShift class": {func(a *answers) { a.platform, a.ingressClass, a.webhookClass = "openshift", "openshift-default", "" }, "scope Internal"},
		"Bedrock alone with autofix": {func(a *answers) {
			a.platform, a.ingressPeerCIDRs, a.tlsMode, a.tlsIssuer, a.webhookClass = "eks", "10.0.0.0/19", "upstream", "", ""
			a.aiProviders, a.bedrockRegion, a.bedrockModelSpec = "bedrock", "us-east-1", "sonnet-5.5=us.anthropic.claude-sonnet-5-5-v1:0:3:15"
		}, "--features autofix=false"},
		"RDS without verify-full": {func(a *answers) {
			a.postgresMode, a.postgresProvider, a.postgresHost, a.postgresSSLMode = "external", "rds", "db.acme.example", "require"
		}, "use verify-full"},
		"a generic server without its CA": {func(a *answers) { a.postgresMode, a.postgresHost = "external", "db.acme.example" }, "--postgres-ca-file"},
	} {
		t.Run(name, func(t *testing.T) {
			a := profileAnswers["minimal"]
			tt.change(&a)

			_, err := initValues(t, a)

			require.ErrorIs(t, err, ErrInvalidOption)
			require.ErrorContains(t, err, tt.want)
		})
	}
}

func TestOpenShiftAsksForAPrivateClass(t *testing.T) {
	a := &answers{platform: "openshift"}
	require.Empty(t, a.ingressClassDefault())
	a.allowPublicApp = true
	require.Equal(t, "openshift-default", a.ingressClassDefault())
}

func TestSetupTellsHowToCreateTheGitHubAppBeforeItsIDs(t *testing.T) {
	a := &answers{platform: "onprem", profile: "minimal", domain: "nullify.acme.example", scm: scmGitHub}

	err := a.collect(nil)

	require.ErrorIs(t, err, ErrInvalidOption)
	require.ErrorContains(t, err, "webhook URL https://"+webhookHostDefault(a.domain)+githubWebhookPath)
	require.ErrorContains(t, err, "callback URL https://dex.nullify.acme.example/dex/callback")

	a.webhookHost, a.identityMode = "hooks.acme.example", "oidc"
	steps := a.githubAppSteps()

	require.Contains(t, steps, "webhook URL https://hooks.acme.example"+githubWebhookPath)
	require.NotContains(t, steps, "dex")

	a.webhooks = "relay"

	require.Contains(t, a.githubAppSteps(), "webhook active, URL https://nullify.acme.example"+githubWebhookPath)
}

func TestGatewayWithoutANamespaceIsInTheReleaseNamespace(t *testing.T) {
	files := map[string]any{"ingress": map[string]any{"mode": "gateway", "gateway": map[string]any{"parentRefs": []any{map[string]any{"name": "private"}}}}}
	a := &answers{}

	a.prefillFromValues(withGatewayNamespaces(files, "nullify"))

	require.Equal(t, "nullify/private", a.gatewayParent)
	for _, q := range a.questions() {
		if q.flag == "ingress-peer-namespace" {
			require.Equal(t, "nullify", q.fallback)
		}
	}
	require.NotContains(t, files["ingress"].(map[string]any)["gateway"].(map[string]any)["parentRefs"].([]any)[0], "namespace", "the files stay as the operator wrote them")
}

func TestManagedGatewayGivesItsAddressRanges(t *testing.T) {
	a := profileAnswers["minimal"]
	a.ingressMode, a.gatewayParent, a.webhookGateway, a.tlsMode, a.tlsIssuer, a.webhookClass = "gateway", "gateways/private", "gateways/public", "upstream", "", ""
	a.ingressPeerNamespace, a.ingressPeerCIDRs = "", "10.9.0.0/23, 35.191.0.0/16"

	values, err := initValues(t, a)

	require.NoError(t, err)
	require.Equal(t, []any{
		map[string]any{"ipBlock": map[string]any{"cidr": "10.9.0.0/23"}},
		map[string]any{"ipBlock": map[string]any{"cidr": "35.191.0.0/16"}},
	}, valueAt(t, values, "ingress.allowFrom"), "a Gateway with no Pods in the cluster admits no namespace")
}

func TestSetupWritesNoSenderRangesWithAGateway(t *testing.T) {
	for _, platform := range platforms {
		t.Run(platform, func(t *testing.T) {
			a := &answers{platform: platform, domain: "nullify.acme.example", scm: scmGitHub, webhooks: "direct", ingressMode: "gateway",
				gatewayParent: "gateways/private", webhookGateway: "gateways/public", webhookHost: "hooks.acme.example", webhookAllowFrom: "10.0.128.0/23"}

			webhooks := asMap(a.exposureValues()["webhooks"])

			require.Equal(t, "hooks.acme.example", webhooks["host"])
			require.NotContains(t, webhooks, "sourceRanges", "the chart refuses them with a Gateway")
			require.NotContains(t, webhooks, "providerRanges", "the chart refuses them with a Gateway")
		})
	}
}
