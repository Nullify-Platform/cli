package operator

import (
	"bytes"
	"cmp"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/spf13/cobra"
	"github.com/stretchr/testify/require"
	"gopkg.in/yaml.v3"
)

// profileAnswers are the flags of a non-interactive run for each profile.
var profileAnswers = map[string]answers{
	"minimal": {
		networkCoversNodes: "true", kubeAPICIDRs: "10.96.0.1/32, 10.0.0.10/32", platform: "onprem", sandboxDNSIP: "10.96.0.53", profile: "minimal", domain: "nullify.acme.example", tlsIssuer: "letsencrypt", dexGitHubOrg: "acme",
		githubAppID: "42", githubClientID: "Iv1.acme", githubOwnerID: "123", githubInstallationID: "987654", adminEmail: "admin@acme.example", webhookClass: "nginx-public",
		webhookAllowFrom: "10.0.128.0/23", postgresMode: "internal", storeMode: "internal",
	},
	"production": {
		networkCoversNodes: "true", kubeAPICIDRs: "10.96.0.1/32,10.0.0.10/32", platform: "iks", sandboxDNSIP: "10.0.0.53", profile: "production", domain: "nullify.acme.example", tlsMode: "secret", identityMode: "oidc", oidcIssuer: "https://sso.acme.example",
		githubAppID: "42", githubClientID: "Iv1.acme", githubOwnerID: "123", githubInstallationID: "987654", adminEmail: "admin@acme.example",
		storeProvider: "s3", postgresProvider: "rds", postgresHost: "db.acme.example", postgresCAFile: "/etc/acme/rds-ca.pem", bucketPrefix: "acme-nullify", modelSmall: "glm-5.3-flash", modelLarge: "opus-5.5",
		webhookAllowFrom: "10.0.128.0/23",
	},
	"gitlab": {
		kubeAPICIDRs: "10.96.0.1/32, 10.0.0.10/32", platform: "onprem", sandboxDNSIP: "10.96.0.53", profile: "minimal", domain: "nullify.acme.example", tlsIssuer: "letsencrypt", scm: "gitlab",
		gitlabBaseURL: "https://gitlab.acme.example", gitlabGroupID: "9", gitlabGroupName: "acme", gitlabOAuthClientID: "connect-app", gitlabSigninClientID: "signin-app",
		adminEmail: "admin@acme.example", postgresMode: "internal", storeMode: "internal",
	},
	"airgapped": {
		platform: "onprem", sandboxDNSIP: "10.96.0.53", profile: "airgapped", domain: "nullify.acme.internal", tlsMode: "upstream", identityMode: "oidc", oidcIssuer: "https://sso.acme.internal",
		scm: "github-enterprise", scmCIDRs: "10.20.0.20/32", githubBaseURL: "https://github.acme.internal", githubAppID: "42", githubClientID: "Iv1.acme", githubOwnerID: "123", githubInstallationID: "987654", adminEmail: "admin@acme.internal",
		postgresHost: "db.acme.internal", postgresCAFile: "/etc/acme/db-ca.pem", storeProvider: "s3Compatible", storeEndpoint: "https://ceph.acme.internal",
		bucketPrefix: "acme", ai: [aiKindCount]aiAnswer{aiOpenAICompatible: {url: "https://llm.acme.internal/v1", modelSpec: "sonnet-5.5:3:15"}}, modelStandard: "sonnet-5.5",
		kubeAPICIDRs: "10.96.0.1/32,10.0.0.10/32", vulndbBundleVersion: "2026-11-30", temporalAddress: "temporal-frontend.temporal.svc:7233",
		imageRegistry: "registry.acme.internal", objectStoreCIDRs: []string{"10.20.0.0/24"},
	},
	"github-enterprise": {
		kubeAPICIDRs: "10.96.0.1/32,10.0.0.10/32", platform: "onprem", sandboxDNSIP: "10.96.0.53", profile: "minimal", domain: "nullify.example.com", tlsIssuer: "corp-issuer",
		scm: "github-enterprise", githubBaseURL: "https://github.example.com", githubAppID: "12", githubAppSlug: "nullify", githubClientID: "Iv1.0000000000000000",
		githubOwnerID: "3", githubInstallationID: "987654", dexGitHubOrg: "example-org", scmCIDRs: "10.20.0.20/32", scmCAFile: "/etc/example/ghes-ca.pem",
		adminEmail: "admin@example.com",
	},
	"bitbucket-datacenter": {
		kubeAPICIDRs: "10.96.0.1/32,10.0.0.10/32", platform: "onprem", sandboxDNSIP: "10.96.0.53", profile: "minimal", domain: "nullify.example.com", tlsIssuer: "corp-issuer",
		scm: "bitbucket-datacenter", oidcIssuer: "https://sso.example.com", bitbucketWorkspaceID: "example-datacenter", bitbucketWorkspaceName: "Example", scmHosts: "bitbucket.example.com",
		scmCIDRs: "10.20.0.0/24", scmCAFile: "/etc/example/bitbucket-ca.pem", adminEmail: "admin@example.com",
	},
}

func writeProfile(t *testing.T, profile string) string {
	t.Helper()
	a := profileAnswers[profile]
	a.output = filepath.Join(t.TempDir(), profile+".yaml")
	require.NoError(t, valuesInit(testKube(), nil, &bytes.Buffer{}, &a))
	return a.output
}

func TestValuesInitProfiles(t *testing.T) {
	type essentials struct {
		Platform, AdminEmail, Tenant, SandboxRuntimeClass, PostgresMode, StoreMode, BackupBucket string
		AISecrets                                                                                map[string]string
		ReferencedSecrets                                                                        map[string]string
	}
	tests := []struct {
		profile string
		want    essentials
	}{
		{profile: "minimal", want: essentials{
			Platform: "onprem", AdminEmail: "admin@acme.example", Tenant: "GitHub-123", PostgresMode: "internal", StoreMode: "internal", BackupBucket: "nullify-backups",
			AISecrets: map[string]string{"anthropic": "nullify-ai/anthropic-api-key", "fireworks": "nullify-ai/fireworks-api-key"},
			ReferencedSecrets: map[string]string{"ai.providers[0].auth.apiKeySecret": "nullify-ai", "ai.providers[1].auth.apiKeySecret": "nullify-ai",
				"github.existingSecret": "nullify-github-app", "identity.dex.connectorSecret": "nullify-dex-connectors"},
		}},
		{profile: "production", want: essentials{
			Platform: "iks", AdminEmail: "admin@acme.example", Tenant: "GitHub-123", PostgresMode: "external", StoreMode: "external", BackupBucket: "acme-nullify-backups",
			AISecrets: map[string]string{"anthropic": "nullify-ai/anthropic-api-key", "fireworks": "nullify-ai/fireworks-api-key"},
			ReferencedSecrets: map[string]string{"ai.providers[0].auth.apiKeySecret": "nullify-ai", "ai.providers[1].auth.apiKeySecret": "nullify-ai",
				"github.existingSecret": "nullify-github-app", "identity.clientSecretSecret": "nullify-oidc",
				"objectStore.external.accessKey.existingSecret": "nullify-object-store",
				"postgresql.external.existingSecret":            "nullify-postgres", "tls.secretName": "nullify-tls"},
		}},
		{profile: "airgapped", want: essentials{
			Platform: "onprem", AdminEmail: "admin@acme.internal", Tenant: "GitHub-123", PostgresMode: "external", StoreMode: "external", BackupBucket: "acme-backups",
			AISecrets: map[string]string{"openai-compatible": "nullify-ai/openai-compatible-api-key"},
			ReferencedSecrets: map[string]string{"ai.providers[0].auth.apiKeySecret": "nullify-ai", "github.existingSecret": "nullify-github-app",
				"identity.clientSecretSecret": "nullify-oidc", "objectStore.external.accessKey.existingSecret": "nullify-object-store",
				"postgresql.external.existingSecret": "nullify-postgres"},
		}},
	}
	for _, tt := range tests {
		t.Run(tt.profile, func(t *testing.T) {
			data, err := os.ReadFile(writeProfile(t, tt.profile))
			require.NoError(t, err)
			defaults, err := os.ReadFile(filepath.Join(chartDir(t), "values.yaml"))
			require.NoError(t, err)
			merged, overlay := map[string]any{}, map[string]any{}
			require.NoError(t, yaml.Unmarshal(defaults, &merged))
			require.NoError(t, yaml.Unmarshal(data, &overlay))
			mergeValues(merged, overlay)
			values, err := decodeValues(merged)
			require.NoError(t, err)

			require.Equal(t, []string{"10.96.0.1/32", "10.0.0.10/32"}, values.Advanced.NetworkPolicy.KubeAPICIDRs)
			aiSecrets := map[string]string{}
			for _, provider := range values.AI.Providers {
				aiSecrets[provider.Type] = provider.Auth.APIKeySecret.Name + "/" + provider.Auth.APIKeySecret.Key
			}
			got := essentials{
				Platform: values.Platform, AdminEmail: values.Admin.Email, Tenant: values.tenants()[0].id, SandboxRuntimeClass: values.Advanced.Jobs.Sandbox.RuntimeClassName,
				PostgresMode: values.PostgreSQL.Mode, StoreMode: values.ObjectStore.Mode, BackupBucket: values.Advanced.Backup.Bucket,
				AISecrets: aiSecrets, ReferencedSecrets: nonEmpty(values.referencedSecrets()),
			}
			require.Equal(t, tt.want, got)
		})
	}
}

// nonEmpty drops the options that name no Secret.
func nonEmpty(refs map[string]string) map[string]string {
	kept := map[string]string{}
	for option, secret := range refs {
		if secret != "" {
			kept[option] = secret
		}
	}
	return kept
}

// TestValuesInitRender renders the values file of each profile, and of each
// main answer on a profile, with the chart and the image pins of a release.
// Any render that fails fails the test.
func TestValuesInitRender(t *testing.T) {
	helm, err := exec.LookPath("helm")
	if err != nil {
		t.Skip("helm is not on PATH")
	}
	chart := chartDir(t)
	overlay := os.Getenv("NULLIFY_CHART_RELEASE_OVERLAY")
	if overlay == "" {
		t.Skip("NULLIFY_CHART_RELEASE_OVERLAY names no release overlay of the chart")
	}

	tests := []struct {
		name    string
		profile string
		change  func(*answers)
	}{
		{name: "minimal", profile: "minimal", change: func(*answers) {}},
		{name: "production", profile: "production", change: func(*answers) {}},
		{name: "airgapped", profile: "airgapped", change: func(*answers) {}},
		{name: "gitlab", profile: "gitlab", change: func(*answers) {}},
		{name: "gitlab token path only", profile: "gitlab", change: func(a *answers) { a.gitlabOAuthClientID = "" }},
		{name: "gitlab with oidc sign-in", profile: "gitlab", change: func(a *answers) {
			a.identityMode, a.oidcIssuer, a.gitlabSigninClientID = "oidc", "https://sso.acme.example", ""
		}},
		{name: "gitlab with relay webhooks", profile: "gitlab", change: func(a *answers) { a.webhooks = "relay" }},
		{name: "gateway routes", profile: "minimal", change: func(a *answers) {
			a.ingressMode, a.gatewayParent, a.webhookGateway = "gateway", "gateways/private/https", "gateways/public/https"
		}},
		{name: "gateway routes with upstream tls", profile: "production", change: func(a *answers) {
			a.ingressMode, a.gatewayParent, a.webhookGateway, a.tlsMode = "gateway", "gateways/private", "gateways/public", "upstream"
		}},
		{name: "tls from a secret", profile: "minimal", change: func(a *answers) { a.tlsMode, a.tlsIssuer = "secret", "" }},
		{name: "tls upstream", profile: "minimal", change: func(a *answers) { a.tlsMode, a.tlsIssuer = "upstream", "" }},
		{name: "an ingress class the chart does not know", profile: "minimal", change: func(a *answers) {
			a.ingressClass, a.ingressPeerNamespace = "haproxy", "haproxy-controller"
		}},
		{name: "eks with the ranges of its load balancers", profile: "production", change: func(a *answers) {
			a.platform, a.ingressPeerCIDRs, a.tlsMode, a.postgresAWSRegion = "eks", "10.0.0.0/16", "upstream", "us-east-1"
		}},
		{name: "gke", profile: "minimal", change: func(a *answers) { a.platform, a.ingressPeerCIDRs = "gke", "35.191.0.0/16,130.211.0.0/22" }},
		{name: "tls from cert-manager", profile: "production", change: func(a *answers) { a.tlsMode, a.tlsIssuer = "certManager", "letsencrypt" }},
		{name: "oidc sign-in", profile: "minimal", change: func(a *answers) {
			a.identityMode, a.oidcIssuer, a.dexGitHubOrg = "oidc", "https://sso.acme.example", ""
		}},
		{name: "dex sign-in", profile: "production", change: func(a *answers) { a.identityMode, a.oidcIssuer, a.dexGitHubOrg = "dex", "", "acme" }},
		{name: "internal postgresql", profile: "production", change: func(a *answers) { a.postgresMode, a.postgresProvider, a.postgresHost = "internal", "", "" }},
		{name: "external generic postgresql", profile: "minimal", change: func(a *answers) {
			a.postgresMode, a.postgresHost, a.postgresSSLMode, a.postgresCAFile = "external", "db.acme.example", "require", ""
		}},
		{name: "external postgresql with a ca", profile: "production", change: func(a *answers) {
			a.postgresProvider, a.postgresCAFile = "generic", "/etc/acme/db-ca.pem"
		}},
		{name: "rds postgresql", profile: "minimal", change: func(a *answers) {
			a.postgresMode, a.postgresProvider, a.postgresHost, a.postgresCAFile = "external", "rds", "db.acme.example", "/etc/acme/rds-ca.pem"
		}},
		{name: "rds postgresql without provisioning", profile: "production", change: func(a *answers) { a.postgresProvision = "false" }},
		{name: "internal object store", profile: "production", change: func(a *answers) { a.storeMode = "internal" }},
		{name: "external s3", profile: "minimal", change: func(a *answers) { a.storeMode, a.bucketPrefix = "external", "acme-nullify" }},
		{name: "external s3 compatible store", profile: "production", change: func(a *answers) {
			a.storeProvider, a.storeEndpoint, a.storePathStyle = "s3Compatible", "https://ceph.acme.example", "true"
		}},
		{name: "byok anthropic and fireworks", profile: "production", change: func(a *answers) { a.aiProviders = "anthropic,fireworks" }},
		{name: "byok anthropic", profile: "minimal", change: func(a *answers) { a.aiProviders, a.modelStandard = "anthropic", "sonnet-5.5" }},
		{name: "byok fireworks", profile: "minimal", change: func(a *answers) { a.aiProviders, a.modelSmall = "fireworks", "glm-5.3-flash" }},
		{name: "byok openai compatible gateway", profile: "production", change: func(a *answers) {
			a.aiProviders, a.ai[aiOpenAICompatible] = "openai-compatible", aiAnswer{url: "https://llm.acme.example/v1", modelSpec: "sonnet-5.5:3:15"}
			a.modelSmall, a.modelStandard, a.modelLarge = "", "sonnet-5.5", "sonnet-5.5"
		}},
		{name: "ai off", profile: "minimal", change: func(a *answers) { a.aiProviders = "off" }},
		{name: "nullify ai gateway of the licence", profile: "minimal", change: func(a *answers) {
			a.aiProviders, a.licenseAIMode, a.modelLarge, a.modelSmall, a.modelStandard = aiProviderNullify, aiModeGateway, "opus-5.5", "", ""
		}},
		{name: "otlp observability", profile: "production", change: func(a *answers) {
			a.observabilityMode, a.otlpEndpoint = "otlp", "https://otlp.acme.example"
		}},
		{name: "alerts to slack", profile: "production", change: func(a *answers) { a.alertReceiver = "slack:alerts" }},
		{name: "alerts to pagerduty", profile: "production", change: func(a *answers) { a.alertReceiver = "pagerduty:alerts" }},
		{name: "alerts to a webhook", profile: "production", change: func(a *answers) { a.alertReceiver = "webhook:alerts" }},
		{name: "observability off", profile: "minimal", change: func(a *answers) { a.observabilityMode = "off" }},
		{name: "relay webhooks", profile: "production", change: func(a *answers) { a.webhooks = "relay" }},
		{name: "own registry with a pull secret", profile: "production", change: func(a *answers) {
			a.imageRegistry, a.imagePullSecret = "registry.corp.example", "corp-registry"
		}},
		{name: "airgapped with a container mirror", profile: "airgapped", change: func(a *answers) { a.sbomImageMirror = "mirror.acme.internal:5000" }},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			a := profileAnswers[tt.profile]
			a.output = filepath.Join(t.TempDir(), "values.yaml")
			tt.change(&a)
			require.NoError(t, valuesInit(testKube(), nil, &bytes.Buffer{}, &a))

			out, err := exec.CommandContext(t.Context(), helm, "template", "nullify", chart, "--namespace", "nullify",
				"--values", overlay, "--values", a.output).CombinedOutput()
			require.NoError(t, err, "%s", lastLines(out, 5))

			if tt.profile == "gitlab" {
				lint, err := exec.CommandContext(t.Context(), helm, "lint", "--strict", chart, "--namespace", "nullify", "--values", overlay, "--values", a.output).CombinedOutput()
				require.NoError(t, err, "%s", lastLines(lint, 8))
				require.Contains(t, string(lint), "0 chart(s) failed")
			}
		})
	}
}

func TestValuesInitRefuses(t *testing.T) {
	tests := []struct {
		name    string
		profile string
		change  func(*answers)
		wantErr error
	}{
		{name: "a Kubernetes TLS Secret on an ALB", profile: "production", change: func(a *answers) {
			a.platform, a.ingressPeerCIDRs = "eks", "10.0.0.0/16"
		}, wantErr: ErrInvalidOption},
		{name: "complete answers", profile: "minimal", change: func(*answers) {}},
		{name: "production needs its database host", profile: "production", change: func(a *answers) { a.postgresHost = "" }, wantErr: ErrInvalidOption},
		{name: "rds takes the bundled CA", profile: "production", change: func(a *answers) { a.postgresCAFile = "" }},
		{name: "cloudsql needs its server CA", profile: "production", change: func(a *answers) { a.postgresProvider, a.postgresCAFile = "cloudsql", "" }, wantErr: ErrInvalidOption},
		{name: "production needs API addresses", profile: "production", change: func(a *answers) { a.kubeAPICIDRs = "" }, wantErr: ErrInvalidOption},
		{name: "refuse any IPv4 peer", profile: "minimal", change: func(a *answers) { a.kubeAPICIDRs = "0.0.0.0/0" }, wantErr: ErrInvalidOption},
		{name: "refuse any IPv6 peer", profile: "minimal", change: func(a *answers) { a.kubeAPICIDRs = "::/0" }, wantErr: ErrInvalidOption},
		{name: "dual stack API peers", profile: "minimal", change: func(a *answers) { a.kubeAPICIDRs = "10.96.0.1/32,2001:db8::1/128" }},
		{name: "invalid IPv4 octet", profile: "minimal", change: func(a *answers) { a.kubeAPICIDRs = "10.96.0.256/32" }, wantErr: ErrInvalidOption},
		{name: "invalid IPv4 prefix", profile: "minimal", change: func(a *answers) { a.kubeAPICIDRs = "10.96.0.1/33" }, wantErr: ErrInvalidOption},
		{name: "invalid IPv6 prefix", profile: "minimal", change: func(a *answers) { a.kubeAPICIDRs = "fd00::1/129" }, wantErr: ErrInvalidOption},
		{name: "mapped IPv4 default route", profile: "minimal", change: func(a *answers) { a.kubeAPICIDRs = "::ffff:192.0.2.1/96" }, wantErr: ErrInvalidOption},
		{name: "mapped IPv4 in hex", profile: "minimal", change: func(a *answers) { a.kubeAPICIDRs = "0:0:0:0:0:ffff:c000:201/128" }, wantErr: ErrInvalidOption},
		{name: "invalid API CIDR", profile: "production", change: func(a *answers) { a.kubeAPICIDRs = "10.96.0.1/32,bad" }, wantErr: ErrInvalidOption},
		{name: "airgapped needs the API server addresses", profile: "airgapped", change: func(a *answers) { a.kubeAPICIDRs = "" }, wantErr: ErrInvalidOption},
		{name: "airgapped needs the object store CIDRs", profile: "airgapped", change: func(a *answers) { a.objectStoreCIDRs = nil }, wantErr: ErrInvalidOption},
		{name: "an s3Compatible store with public egress needs no CIDRs", profile: "production", change: func(a *answers) {
			a.storeProvider, a.storeEndpoint, a.storePathStyle = "s3Compatible", "https://ceph.acme.example", "true"
		}},
		{name: "airgapped s3 needs the object store CIDRs", profile: "airgapped", change: func(a *answers) {
			a.storeProvider, a.storeEndpoint, a.storeRegion, a.objectStoreCIDRs = "s3", "", "eu-west-1", nil
		}, wantErr: ErrInvalidOption},
		{name: "object store CIDRs are CIDRs", profile: "airgapped", change: func(a *answers) { a.objectStoreCIDRs = []string{"10.20.0.1"} }, wantErr: ErrInvalidOption},
		{name: "object store CIDRs need a nonzero prefix", profile: "airgapped", change: func(a *answers) { a.objectStoreCIDRs = []string{"0.0.0.0/0"} }, wantErr: ErrInvalidOption},
		{name: "an internal object store needs no CIDRs", profile: "airgapped", change: func(a *answers) { a.storeMode, a.objectStoreCIDRs = "internal", nil }},
		{name: "a model outside the catalog", profile: "minimal", change: func(a *answers) { a.modelLarge = "kimi-k3" }, wantErr: ErrInvalidOption},
		{name: "a gateway model needs prices", profile: "airgapped", change: func(a *answers) { a.ai[aiOpenAICompatible].modelSpec = "sonnet-5.5" }, wantErr: ErrInvalidOption},
		{name: "a gateway model that is not claude or glm", profile: "airgapped", change: func(a *answers) {
			a.ai[aiOpenAICompatible].modelSpec, a.modelStandard = "corp-large:3:15", "corp-large"
		}, wantErr: ErrInvalidOption},
		{name: "a tier model the gateway does not serve", profile: "airgapped", change: func(a *answers) { a.modelStandard = "opus-5.5" }, wantErr: ErrInvalidOption},
		{name: "airgapped reaches only a gateway", profile: "airgapped", change: func(a *answers) { a.aiProviders = "anthropic" }, wantErr: ErrInvalidOption},
		{name: "a gateway beside another provider", profile: "minimal", change: func(a *answers) {
			a.aiProviders, a.ai[aiOpenAICompatible] = "anthropic,openai-compatible", aiAnswer{url: "https://llm.acme.example/v1", modelSpec: "sonnet-5.5:3:15"}
		}},
		{name: "Cloud Storage needs the identity of gke", profile: "production", change: func(a *answers) { a.storeProvider = "gcs" }, wantErr: ErrInvalidOption},
		{name: "a nullify gateway licence takes the nullify gateway", profile: "minimal", change: func(a *answers) {
			a.aiProviders, a.licenseAIMode, a.modelSmall, a.modelStandard, a.modelLarge = aiProviderNullify, aiModeGateway, "", "", "sonnet-5.5"
		}},
		{name: "a nullify gateway licence refuses own providers", profile: "minimal", change: func(a *answers) {
			a.aiProviders, a.licenseAIMode = "anthropic,fireworks", aiModeGateway
		}, wantErr: ErrInvalidOption},
		{name: "a nullify gateway licence refuses ai off", profile: "minimal", change: func(a *answers) { a.aiProviders, a.licenseAIMode = "off", aiModeGateway }, wantErr: ErrInvalidOption},
		{name: "the nullify gateway needs its licence", profile: "minimal", change: func(a *answers) { a.aiProviders = aiProviderNullify }, wantErr: ErrInvalidOption},
		{name: "the nullify gateway stands alone", profile: "minimal", change: func(a *answers) {
			a.aiProviders, a.licenseAIMode = "nullify,fireworks", aiModeGateway
		}, wantErr: ErrInvalidOption},
		{name: "a model that the nullify gateway does not serve", profile: "minimal", change: func(a *answers) {
			a.aiProviders, a.licenseAIMode, a.modelSmall, a.modelStandard, a.modelLarge = aiProviderNullify, aiModeGateway, "haiku-5.5", "", ""
		}, wantErr: ErrInvalidOption},
		{name: "a customer gateway licence refuses provider keys", profile: "minimal", change: func(a *answers) {
			a.aiProviders, a.licenseAIMode = "anthropic", aiModeCustomerGateway
		}, wantErr: ErrInvalidOption},
		{name: "the platform is required", profile: "minimal", change: func(a *answers) { a.platform = "" }, wantErr: ErrInvalidOption},
		{name: "the sandbox resolver address is optional", profile: "minimal", change: func(a *answers) { a.sandboxDNSIP = "" }},
		{name: "the sandbox resolver address is an IP address", profile: "minimal", change: func(a *answers) { a.sandboxDNSIP = "10.96.0" }, wantErr: ErrInvalidOption},
		{name: "webhooks are direct or relay", profile: "minimal", change: func(a *answers) { a.webhooks = "poll" }, wantErr: ErrInvalidOption},
		{name: "an unknown platform", profile: "minimal", change: func(a *answers) { a.platform = "rancher" }, wantErr: ErrInvalidOption},
		{name: "a cloud load balancer needs its ranges", profile: "minimal", change: func(a *answers) { a.platform = "eks" }, wantErr: ErrInvalidOption},
		{name: "load balancer ranges are CIDRs", profile: "minimal", change: func(a *answers) {
			a.platform, a.ingressPeerCIDRs = "eks", "10.0.0.0"
		}, wantErr: ErrInvalidOption},
		{name: "unknown feature", profile: "minimal", change: func(a *answers) { a.features = "bogus=true" }, wantErr: ErrInvalidOption},
		{name: "cert-manager with gateway routes", profile: "minimal", change: func(a *answers) {
			a.ingressMode, a.gatewayParent, a.tlsMode = "gateway", "gateways/public", "certManager"
		}, wantErr: ErrInvalidOption},
		{name: "domain is not a URL", profile: "minimal", change: func(a *answers) { a.domain = "https://acme.example" }, wantErr: ErrInvalidOption},
		{name: "gitlab complete answers", profile: "gitlab", change: func(*answers) {}},
		{name: "gitlab refuses an http base URL", profile: "gitlab", change: func(a *answers) { a.gitlabBaseURL = "http://gitlab.acme.example" }, wantErr: ErrInvalidOption},
		{name: "gitlab refuses a base URL without a host", profile: "gitlab", change: func(a *answers) { a.gitlabBaseURL = "gitlab.acme.example" }, wantErr: ErrInvalidOption},
		{name: "gitlab needs its base URL", profile: "gitlab", change: func(a *answers) { a.gitlabBaseURL = "" }, wantErr: ErrInvalidOption},
		{name: "gitlab needs its group id", profile: "gitlab", change: func(a *answers) { a.gitlabGroupID = "" }, wantErr: ErrInvalidOption},
		{name: "gitlab group id is a number", profile: "gitlab", change: func(a *answers) { a.gitlabGroupID = "acme" }, wantErr: ErrInvalidOption},
		{name: "gitlab group id is not zero", profile: "gitlab", change: func(a *answers) { a.gitlabGroupID = "0" }, wantErr: ErrInvalidOption},
		{name: "gitlab needs its group name", profile: "gitlab", change: func(a *answers) { a.gitlabGroupName = "" }, wantErr: ErrInvalidOption},
		{name: "gitlab group is top level", profile: "gitlab", change: func(a *answers) { a.gitlabGroupName = "acme/team" }, wantErr: ErrInvalidOption},
		{name: "gitlab dex sign-in needs its application", profile: "gitlab", change: func(a *answers) { a.gitlabSigninClientID = "" }, wantErr: ErrInvalidOption},
		{name: "github and gitlab flags together", profile: "gitlab", change: func(a *answers) { a.githubAppID = "42" }, wantErr: ErrInvalidOption},
		{name: "gitlab flags with github", profile: "minimal", change: func(a *answers) { a.gitlabGroupID = "9" }, wantErr: ErrInvalidOption},
		{name: "unknown source control", profile: "gitlab", change: func(a *answers) { a.scm = "bitbucket" }, wantErr: ErrInvalidOption},
		{name: "unknown choice", profile: "minimal", change: func(a *answers) { a.tlsMode = "acme" }, wantErr: ErrInvalidOption},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			a := profileAnswers[tt.profile]
			a.output = filepath.Join(t.TempDir(), "values.yaml")
			tt.change(&a)

			require.ErrorIs(t, valuesInit(testKube(), nil, &bytes.Buffer{}, &a), tt.wantErr)
		})
	}
}

func TestSecretsOfAnswers(t *testing.T) {
	type key struct {
		Secret, Key, Flag string
		Generate          bool
	}
	tests := []struct {
		profile string
		change  func(*answers)
		want    []key
	}{
		{profile: "minimal", change: func(*answers) {}, want: []key{
			{"nullify-github-app", "private-key", "github-private-key", false},
			{"nullify-github-app", "webhook-secret", "github-webhook-secret", false},
			{"nullify-github-app", "client-secret", "github-client-secret", false},
			{"nullify-dex-connectors", "GITHUB_CLIENT_SECRET", "github-client-secret", false},
			{"nullify-ai", "anthropic-api-key", "anthropic-api-key", false},
			{"nullify-ai", "fireworks-api-key", "fireworks-api-key", false},
		}},
		{profile: "production", change: func(a *answers) { a.postgresProvision = "true" }, want: []key{
			{"nullify-github-app", "private-key", "github-private-key", false},
			{"nullify-github-app", "webhook-secret", "github-webhook-secret", false},
			{"nullify-github-app", "client-secret", "github-client-secret", false},
			{"nullify-oidc", "client-secret", "oidc-client-secret", false},
			{"nullify-ai", "anthropic-api-key", "anthropic-api-key", false},
			{"nullify-ai", "fireworks-api-key", "fireworks-api-key", false},
			{"nullify-tls", "tls.crt", "tls-cert", false},
			{"nullify-tls", "tls.key", "tls-key", false},
			{"nullify-postgres", "owner-password", "postgres-owner-password", false},
			{"nullify-postgres", "app-password", "postgres-app-password", true},
			{"nullify-postgres", "readonly-password", "postgres-readonly-password", true},
			{"nullify-postgres", "vulndb-app-password", "postgres-vulndb-app-password", true},
			{"nullify-postgres", "vulndb-readonly-password", "postgres-vulndb-readonly-password", true},
			{"nullify-postgres", "temporal-password", "postgres-temporal-password", true},
			{"nullify-postgres-ca", "ca.crt", "", false},
			{"nullify-object-store", "access-key-id", "object-store-access-key-id", false},
			{"nullify-object-store", "secret-access-key", "object-store-secret-access-key", false},
		}},
		{profile: "production", change: func(a *answers) {
			a.identityMode, a.oidcIssuer, a.dexGitHubOrg = "dex", "", "acme"
			a.postgresProvision, a.tlsMode, a.tlsIssuer = "true", "certManager", "letsencrypt"
		}, want: []key{
			{"nullify-github-app", "private-key", "github-private-key", false},
			{"nullify-github-app", "webhook-secret", "github-webhook-secret", false},
			{"nullify-github-app", "client-secret", "github-client-secret", false},
			{"nullify-dex-connectors", "GITHUB_CLIENT_SECRET", "github-client-secret", false},
			{"nullify-ai", "anthropic-api-key", "anthropic-api-key", false},
			{"nullify-ai", "fireworks-api-key", "fireworks-api-key", false},
			{"nullify-postgres", "owner-password", "postgres-owner-password", false},
			{"nullify-postgres", "app-password", "postgres-app-password", true},
			{"nullify-postgres", "readonly-password", "postgres-readonly-password", true},
			{"nullify-postgres", "vulndb-app-password", "postgres-vulndb-app-password", true},
			{"nullify-postgres", "vulndb-readonly-password", "postgres-vulndb-readonly-password", true},
			{"nullify-postgres", "nullify_dex-password", "postgres-dex-password", true},
			{"nullify-postgres", "temporal-password", "postgres-temporal-password", true},
			{"nullify-postgres-ca", "ca.crt", "", false},
			{"nullify-object-store", "access-key-id", "object-store-access-key-id", false},
			{"nullify-object-store", "secret-access-key", "object-store-secret-access-key", false},
		}},
	}
	for _, tt := range tests {
		t.Run(tt.profile, func(t *testing.T) {
			a := profileAnswers[tt.profile]
			tt.change(&a)
			require.NoError(t, a.collect(nil))

			var got []key
			for _, spec := range a.secrets() {
				for _, k := range spec.keys {
					got = append(got, key{spec.name, k.key, k.flag, k.generate})
				}
			}
			require.Equal(t, tt.want, got)
		})
	}
}

func TestSecretsOfGitLabAnswers(t *testing.T) {
	type key struct {
		Secret, Key, Flag string
		Generate          bool
	}
	tests := []struct {
		name   string
		change func(*answers)
		want   []key
	}{
		{name: "connect flow and dex", change: func(*answers) {}, want: []key{
			{"nullify-gitlab-scm", "token", "gitlab-token", false},
			{"nullify-gitlab-scm", "webhook-secret", "", true},
			{"nullify-gitlab-integration", "client-secret", "gitlab-client-secret", false},
			{"nullify-dex-connectors", "GITLAB_CLIENT_SECRET", "gitlab-signin-client-secret", false},
			{"nullify-ai", "anthropic-api-key", "anthropic-api-key", false},
			{"nullify-ai", "fireworks-api-key", "fireworks-api-key", false},
		}},
		{name: "token path and oidc", change: func(a *answers) {
			a.gitlabOAuthClientID, a.identityMode, a.oidcIssuer, a.gitlabSigninClientID = "", "oidc", "https://sso.acme.example", ""
		}, want: []key{
			{"nullify-gitlab-scm", "token", "gitlab-token", false},
			{"nullify-gitlab-scm", "webhook-secret", "", true},
			{"nullify-oidc", "client-secret", "oidc-client-secret", false},
			{"nullify-ai", "anthropic-api-key", "anthropic-api-key", false},
			{"nullify-ai", "fireworks-api-key", "fireworks-api-key", false},
		}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			a := profileAnswers["gitlab"]
			tt.change(&a)
			require.NoError(t, a.collect(nil))

			var got []key
			for _, spec := range a.secrets() {
				for _, k := range spec.keys {
					got = append(got, key{spec.name, k.key, k.flag, k.generate})
				}
			}
			require.Equal(t, tt.want, got)
		})
	}
}

func TestResolveSecret(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "key.pem")
	require.NoError(t, os.WriteFile(path, []byte("PEM\n"), 0o600))
	t.Setenv("NULLIFY_TEST_SECRET", "from-env")
	tests := []struct {
		name    string
		input   string
		file    bool
		want    string
		wantErr error
	}{
		{name: "literal", input: "s3cret", want: "s3cret"},
		{name: "environment", input: "env:NULLIFY_TEST_SECRET", want: "from-env"},
		{name: "file of a value is trimmed", input: "file:" + path, want: "PEM"},
		{name: "a file key reads the path as it is", input: path, file: true, want: "PEM\n"},
		{name: "empty environment", input: "env:NULLIFY_TEST_UNSET", wantErr: ErrInvalidOption},
		{name: "empty", input: "", wantErr: ErrInvalidOption},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := resolveSecret(tt.input, tt.file)
			require.ErrorIs(t, err, tt.wantErr)
			require.Equal(t, tt.want, got)
		})
	}
}

func TestValuesInitWithoutGitHubPointsToTheSourceControlExamples(t *testing.T) {
	a := profileAnswers["minimal"]
	a.output = filepath.Join(t.TempDir(), "values.yaml")
	a.githubAppID, a.githubClientID, a.githubOwnerID, a.githubInstallationID, a.dexGitHubOrg = "", "", "", "", ""

	err := valuesInit(testKube(), nil, &bytes.Buffer{}, &a)

	require.ErrorIs(t, err, ErrInvalidOption)
	require.ErrorContains(t, err, "set --dex-github-org, --github-app-id. Setup reads --github-client-id, --github-owner-id, --github-installation-id from GitHub")
	require.ErrorContains(t, err, "pass --scm with one of github-enterprise, gitlab")
	require.NoFileExists(t, a.output)
}

func TestGitLabValuesCommand(t *testing.T) {
	flags := func(extra ...string) []string {
		return append([]string{"--kube-api-cidrs", "10.96.0.1/32,10.0.0.10/32", "--platform", "onprem", "--profile", "minimal", "--domain", "nullify.acme.example", "--tls-issuer", "letsencrypt",
			"--admin-email", "admin@acme.example", "--scm", "gitlab", "--gitlab-base-url", "https://gitlab.acme.example", "--gitlab-group-id", "9",
			"--gitlab-group-name", "acme", "--gitlab-signin-client-id", "signin-app"}, extra...)
	}
	tests := []struct {
		name       string
		args       []string
		wantErr    string
		wantOut    []string
		notWantOut []string
		wantFile   []string
	}{
		{name: "connect flow", args: flags("--gitlab-oauth-client-id", "connect-app"),
			wantOut: []string{
				"kubectl --namespace nullify create secret generic nullify-gitlab-scm --from-file=token=<(printf %s \"$GITLAB_TOKEN\") --from-file=webhook-secret=<(openssl rand -hex 32 | tr -d '\\n')",
				"kubectl --namespace nullify create secret generic nullify-gitlab-integration --from-file=client-secret=<(printf %s \"$GITLAB_CLIENT_SECRET\")",
				"kubectl --namespace nullify create secret generic nullify-dex-connectors --from-file=GITLAB_CLIENT_SECRET=<(printf %s \"$GITLAB_SIGNIN_CLIENT_SECRET\")",
				"redirect URI https://nullify.acme.example/api/admin/integrations/gitlab/connect/callback, scopes api, read_repository and write_repository, confidential",
				"redirect URI https://dex.nullify.acme.example/dex/callback, scopes read_user and openid, confidential",
				"URL https://nullify.acme.example/api/core/gitlab/webhook, secret token = the value of key webhook-secret",
				"advanced.onboarding.requirements: scm, team_access",
				"GitLab at gitlab.acme.example: if its certificate comes from a private CA",
				"advanced.trust.caConfigMap: gitlab-ca",
			},
			notWantOut: []string{"GitHub App", "from-literal=token", "from-literal=webhook-secret", "from-literal=client-secret"},
			wantFile:   []string{"enabled: false", "provider: GitLab", "groupId: \"9\"", "baseURL: https://gitlab.acme.example", "existingSecret: nullify-gitlab-scm", "clientId: connect-app", "type: gitlab"}},
		{name: "token path only", args: flags(),
			wantOut:    []string{"nullify-gitlab-scm", "nullify-dex-connectors"},
			notWantOut: []string{"nullify-gitlab-integration", "connect-flow application"},
			wantFile:   []string{"provider: GitLab"}},
		{name: "relay webhooks have no token path hook", args: flags("--webhooks", "relay"),
			wantOut:    []string{"the token path gets no webhook in relay mode"},
			notWantOut: []string{"/api/core/gitlab/webhook"}},
		{name: "gitlab.com needs no trust note", args: flags("--gitlab-base-url", "https://gitlab.com", "--webhook-ingress-class", "nginx-public", "--webhook-allow-from", "10.0.128.0/23"),
			notWantOut: []string{"private CA"}},
		{name: "http base URL", args: flags("--gitlab-base-url", "http://gitlab.acme.example"), wantErr: "must be https"},
		{name: "empty group id", args: flags("--gitlab-group-id", ""), wantErr: "--gitlab-group-id"},
		{name: "missing group id", args: []string{"--kube-api-cidrs", "10.96.0.1/32,10.0.0.10/32", "--platform", "onprem", "--domain", "nullify.acme.example", "--tls-issuer", "letsencrypt", "--admin-email", "admin@acme.example",
			"--scm", "gitlab", "--gitlab-base-url", "https://gitlab.acme.example", "--gitlab-group-name", "acme", "--gitlab-signin-client-id", "signin-app"}, wantErr: "--gitlab-group-id"},
		{name: "github and gitlab flags", args: flags("--github-app-id", "42"), wantErr: "--github-app-id set GitHub flags, but --scm is gitlab"},
		{name: "gitlab flags without --scm gitlab", args: []string{"--kube-api-cidrs", "10.96.0.1/32,10.0.0.10/32", "--platform", "onprem", "--domain", "nullify.acme.example", "--tls-issuer", "letsencrypt",
			"--admin-email", "admin@acme.example", "--gitlab-group-id", "9"}, wantErr: "--gitlab-group-id set GitLab flags, but --scm is github"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			output := filepath.Join(t.TempDir(), "values.yaml")
			var out bytes.Buffer
			root := &cobra.Command{Use: "nullify", SilenceUsage: true, SilenceErrors: true}
			root.AddCommand(New(Options{}))
			root.SetOut(&out)
			root.SetErr(&bytes.Buffer{})
			root.SetArgs(append([]string{"selfhosted", "config", "init", "--values-output", output}, tt.args...))

			err := root.Execute()

			if tt.wantErr != "" {
				require.ErrorIs(t, err, ErrInvalidOption)
				require.ErrorContains(t, err, tt.wantErr)
				require.NoFileExists(t, output)
				return
			}
			require.NoError(t, err)
			for _, want := range tt.wantOut {
				require.Contains(t, out.String(), want)
			}
			for _, notWant := range tt.notWantOut {
				require.NotContains(t, out.String(), notWant)
			}
			written, err := os.ReadFile(output)
			require.NoError(t, err)
			for _, want := range tt.wantFile {
				require.Contains(t, string(written), want)
			}
		})
	}
}

func TestGitLabSecretData(t *testing.T) {
	t.Setenv("GITLAB_TOKEN_TEST", "glpat-example")
	a := profileAnswers["gitlab"]
	require.NoError(t, a.collect(nil))
	*a.secretInput("gitlab-token") = "env:GITLAB_TOKEN_TEST"

	data, err := a.secretData(a.secrets()[0])

	require.NoError(t, err)
	require.Equal(t, "glpat-example", data["token"])
	require.Regexp(t, "^[0-9a-f]{64}$", data["webhook-secret"])
}

// chartDir returns the chart directory in NULLIFY_CHART_DIR. A test that reads
// the chart skips without it, because the chart is not in this repository.
func chartDir(t *testing.T) string {
	t.Helper()
	dir := os.Getenv("NULLIFY_CHART_DIR")
	if dir == "" {
		t.Skip("NULLIFY_CHART_DIR names no chart directory")
	}
	return dir
}

func TestObjectStoreCIDRs(t *testing.T) {
	run := func(t *testing.T, args ...string) (string, error) {
		t.Helper()
		output := filepath.Join(t.TempDir(), "values.yaml")
		root := &cobra.Command{Use: "nullify", SilenceUsage: true, SilenceErrors: true}
		root.AddCommand(New(Options{}))
		root.SetOut(&bytes.Buffer{})
		root.SetErr(&bytes.Buffer{})
		a := profileAnswers["airgapped"]
		flags := []string{"selfhosted", "config", "init", "--values-output", output,
			"--platform", a.platform, "--sandbox-dns-ip", a.sandboxDNSIP, "--profile", a.profile, "--domain", a.domain, "--tls-mode", a.tlsMode,
			"--identity-mode", a.identityMode, "--oidc-issuer", a.oidcIssuer, "--scm", a.scm, "--scm-cidrs", a.scmCIDRs, "--github-base-url", a.githubBaseURL, "--github-app-id", a.githubAppID,
			"--github-client-id", a.githubClientID, "--github-owner-id", a.githubOwnerID, "--github-installation-id", a.githubInstallationID, "--admin-email", a.adminEmail, "--postgres-host", a.postgresHost,
			"--postgres-ca-file", a.postgresCAFile, "--object-store-provider", a.storeProvider, "--object-store-endpoint", a.storeEndpoint,
			"--bucket-prefix", a.bucketPrefix, "--openai-compatible-url", a.ai[aiOpenAICompatible].url, "--openai-compatible-models", a.ai[aiOpenAICompatible].modelSpec, "--model-standard", a.modelStandard,
			"--kube-api-cidrs", a.kubeAPICIDRs, "--image-registry", a.imageRegistry, "--vulndb-bundle-version", a.vulndbBundleVersion, "--temporal-address", a.temporalAddress}
		root.SetArgs(append(flags, args...))
		if err := root.Execute(); err != nil {
			return "", err
		}
		written, err := os.ReadFile(output)
		require.NoError(t, err)
		return string(written), nil
	}

	t.Run("the repeatable flag writes the sandbox egress CIDRs", func(t *testing.T) {
		written, err := run(t, "--object-store-cidr", "10.20.0.7/24", "--object-store-cidr", "10.21.0.0/24,fd00::/64")
		require.NoError(t, err)
		var values struct {
			Advanced struct {
				Jobs struct {
					SandboxAllowedEgressCIDRs []string `yaml:"sandboxAllowedEgressCIDRs"`
				} `yaml:"jobs"`
			} `yaml:"advanced"`
		}
		require.NoError(t, yaml.Unmarshal([]byte(written), &values))
		require.Equal(t, []string{"10.20.0.0/24", "10.21.0.0/24", "fd00::/64", "10.20.0.20/32"}, values.Advanced.Jobs.SandboxAllowedEgressCIDRs)
	})

	t.Run("no CIDR is refused with the message of the chart", func(t *testing.T) {
		_, err := run(t)
		require.ErrorIs(t, err, ErrInvalidOption)
		require.ErrorContains(t, err, "sandbox guests cannot reach the object store https://ceph.acme.internal: no public egress and no address for it: "+
			"set advanced.sandbox.proxy.cidrs or advanced.jobs.sandboxAllowedEgressCIDRs (--object-store-cidr)")
	})
}

// valueAt returns the value at a dotted path of a values document.
func valueAt(t *testing.T, values map[string]any, path string) any {
	t.Helper()
	var current any = values
	for _, key := range strings.Split(path, ".") {
		m, ok := current.(map[string]any)
		require.True(t, ok, "%s: %s is not a map", path, key)
		current = m[key]
	}
	return current
}

// TestPrivateSourceControlWritesTheChartExamples checks that the choices
// github-enterprise and bitbucket-datacenter write the values of the chart
// examples values-github-enterprise.example.yaml and
// values-bitbucket-datacenter.example.yaml.
func TestPrivateSourceControlWritesTheChartExamples(t *testing.T) {
	tests := []struct {
		profile    string
		want       map[string]any
		wantAbsent []string
		wantOut    []string
		wantSecret []string
	}{
		{profile: "github-enterprise",
			want: map[string]any{
				"github.baseURL": "https://github.example.com", "github.appId": "12", "github.appSlug": "nullify", "github.clientId": "Iv1.0000000000000000",
				"github.existingSecret": "nullify-github-app", "github.ownerId": "3", "github.ownerType": "Organization",
				"webhooks": "direct", "identity.mode": "dex", "identity.dex.connectorSecret": "nullify-dex-connectors",
				"identity.dex.connectors": []any{map[string]any{"type": "github", "id": "ghes", "name": "GitHub Enterprise", "config": map[string]any{
					"hostName": "github.example.com", "rootCA": "/etc/nullify/ca/ca.crt", "clientID": "Iv1.0000000000000000",
					"clientSecret": "$GHES_CLIENT_SECRET", "orgs": []any{map[string]any{"name": "example-org"}},
				}}},
				"advanced.trust.caConfigMap":                "ghes-ca",
				"advanced.networkPolicy.allowedEgressCIDRs": []any{"10.20.0.20/32"},
				"advanced.jobs.sandboxAllowedEgressCIDRs":   []any{"10.20.0.20/32"},
				"advanced.networkPolicy.kubeAPICIDRs":       []any{"10.96.0.1/32", "10.0.0.10/32"},
			},
			wantAbsent: []string{"advanced.tenant", "advanced.scm"},
			wantOut:    []string{"webhook URL https://nullify.example.com/api/core/github/webhook", "kubectl --context prod --namespace nullify create configmap ghes-ca --from-file=ca.crt=/etc/example/ghes-ca.pem"},
			wantSecret: []string{"nullify-github-app", "nullify-dex-connectors/GHES_CLIENT_SECRET", "ghes-ca"},
		},
		{profile: "bitbucket-datacenter",
			want: map[string]any{
				"github.enabled": false, "webhooks": "direct",
				"identity.mode": "oidc", "identity.issuerURL": "https://sso.example.com", "identity.clientSecretSecret": "nullify-oidc",
				"advanced.tenant.provider": "Bitbucket", "advanced.tenant.bitbucket.workspaceId": "example-datacenter", "advanced.tenant.bitbucket.workspaceName": "Example",
				"advanced.scm.bitbucketDataCenter.privateCIDRs": []any{"10.20.0.0/24"},
				"advanced.trust.caConfigMap":                    "bitbucket-ca",
				"advanced.jobs.sandboxAllowedEgressCIDRs":       []any{"10.20.0.0/24"},
			},
			wantAbsent: []string{"github.baseURL", "advanced.networkPolicy.allowedEgressCIDRs", "advanced.scm.bitbucket", "advanced.scm.bitbucketDataCenter.hosts"},
			wantOut: []string{"connect the server in the web app (Settings, Connectors, Source control connections)",
				"direct webhooks go to https://nullify.example.com/api/core/bitbucket-datacenter/webhook",
				"kubectl --context prod --namespace nullify create configmap bitbucket-ca --from-file=ca.crt=/etc/example/bitbucket-ca.pem"},
			wantSecret: []string{"nullify-oidc/client-secret", "bitbucket-ca"},
		},
	}
	for _, tt := range tests {
		t.Run(tt.profile, func(t *testing.T) {
			a := profileAnswers[tt.profile]
			a.output = filepath.Join(t.TempDir(), "values.yaml")
			var out bytes.Buffer

			require.NoError(t, valuesInit(testKube(), nil, &out, &a))

			data, err := os.ReadFile(a.output)
			require.NoError(t, err)
			values := map[string]any{}
			require.NoError(t, yaml.Unmarshal(data, &values))
			for path, want := range tt.want {
				require.Equal(t, want, valueAt(t, values, path), path)
			}
			for _, path := range tt.wantAbsent {
				require.Nil(t, valueAt(t, values, path), path)
			}
			for _, want := range tt.wantOut {
				require.Contains(t, out.String(), want)
			}
			var secrets []string
			for _, spec := range a.secrets() {
				secrets = append(secrets, spec.name)
				for _, key := range spec.keys {
					secrets = append(secrets, spec.name+"/"+key.key)
				}
			}
			for _, want := range tt.wantSecret {
				require.Contains(t, secrets, want)
			}
		})
	}
}

func TestPrivateSourceControlRefuses(t *testing.T) {
	tests := []struct {
		name    string
		profile string
		change  func(*answers)
		wantErr string
	}{
		{name: "github with a GHES URL", profile: "minimal", change: func(a *answers) { a.githubBaseURL = "https://github.acme.example" },
			wantErr: "pass --scm github-enterprise"},
		{name: "github-enterprise needs its URL", profile: "github-enterprise", change: func(a *answers) { a.githubBaseURL = "" }, wantErr: "--github-base-url"},
		{name: "github-enterprise on GitHub.com", profile: "github-enterprise", change: func(a *answers) { a.githubBaseURL = "https://github.com" }, wantErr: "use --scm github"},
		{name: "github-enterprise over http", profile: "github-enterprise", change: func(a *answers) { a.githubBaseURL = "http://github.example.com" }, wantErr: "must be https"},
		{name: "github-enterprise URL with a path", profile: "github-enterprise", change: func(a *answers) { a.githubBaseURL = "https://github.example.com/api/v3" }, wantErr: "not an https origin"},
		{name: "server CIDRs are CIDRs", profile: "github-enterprise", change: func(a *answers) { a.scmCIDRs = "10.20.0.20" }, wantErr: "invalid CIDR"},
		{name: "bitbucket-datacenter has no Dex sign-in", profile: "bitbucket-datacenter", change: func(a *answers) { a.identityMode = "dex" }, wantErr: "use --identity-mode oidc"},
		{name: "bitbucket-datacenter needs its workspace id", profile: "bitbucket-datacenter", change: func(a *answers) { a.bitbucketWorkspaceID = "" }, wantErr: "--bitbucket-workspace-id"},
		{name: "bitbucket-datacenter workspace id rejects slashes", profile: "bitbucket-datacenter", change: func(a *answers) { a.bitbucketWorkspaceID = "abc/def" }, wantErr: "letters, digits and dashes"},
		{name: "bitbucket-datacenter needs its private ranges", profile: "bitbucket-datacenter", change: func(a *answers) { a.scmCIDRs = "" }, wantErr: "--scm-cidrs"},
		{name: "bitbucket-datacenter ranges are private", profile: "bitbucket-datacenter", change: func(a *answers) { a.scmCIDRs = "203.0.113.0/24" }, wantErr: "RFC 1918"},
		{name: "bitbucket-datacenter ranges are /16 or narrower", profile: "bitbucket-datacenter", change: func(a *answers) { a.scmCIDRs = "10.0.0.0/8" }, wantErr: "/16 or narrower"},
		{name: "bitbucket flags with github", profile: "minimal", change: func(a *answers) { a.bitbucketWorkspaceID = "x" }, wantErr: "set Bitbucket flags, but --scm is github"},
		{name: "server flags with github", profile: "minimal", change: func(a *answers) { a.scmCIDRs = "10.20.0.0/24" }, wantErr: "set private server flags, but --scm is github"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			a := profileAnswers[tt.profile]
			a.output = filepath.Join(t.TempDir(), "values.yaml")
			tt.change(&a)

			err := valuesInit(testKube(), nil, &bytes.Buffer{}, &a)

			require.ErrorIs(t, err, ErrInvalidOption)
			require.ErrorContains(t, err, tt.wantErr)
			require.NoFileExists(t, a.output)
		})
	}
}

// airgappedLicence gives a an air-gapped licence and the answers that an
// air-gapped install needs: an in-network model gateway and the offline
// vulnerability data bundle.
func airgappedLicence(a *answers) {
	fixture := profileAnswers["airgapped"]
	a.licenseAirgapped, a.aiProviders, a.ai, a.modelStandard, a.vulndbBundleVersion, a.imageRegistry =
		true, "openai-compatible", fixture.ai, fixture.modelStandard, fixture.vulndbBundleVersion, fixture.imageRegistry
}

// TestAirgappedRefusesSaaSSourceControl checks that an air-gapped profile or
// licence refuses GitHub.com, GitLab.com and Bitbucket Cloud, and takes the
// servers on the customer's network.
func TestAirgappedRefusesSaaSSourceControl(t *testing.T) {
	tests := []struct {
		name    string
		profile string
		change  func(*answers)
		wantErr string
	}{
		{name: "github.com on the airgapped profile", profile: "airgapped", change: func(a *answers) { a.scm, a.githubBaseURL, a.scmCIDRs = "github", "", "" },
			wantErr: "GitHub.com is on the internet"},
		{name: "github.com with an air-gapped licence", profile: "minimal", change: func(a *answers) { airgappedLicence(a) },
			wantErr: "GitHub.com is on the internet"},
		{name: "gitlab.com with an air-gapped licence", profile: "gitlab", change: func(a *answers) { airgappedLicence(a); a.gitlabBaseURL = "https://gitlab.com" },
			wantErr: "GitLab.com is on the internet"},
		{name: "bitbucket cloud with an air-gapped licence", profile: "bitbucket-datacenter", change: func(a *answers) {
			airgappedLicence(a)
			a.scm, a.bitbucketAppKey, a.scmCIDRs, a.scmCAFile, a.scmHosts = scmBitbucketCloud, "com.nullify.bitbucket", "", "", ""
		}, wantErr: "is on the internet: use --scm bitbucket-datacenter"},
		{name: "github-enterprise on the airgapped profile needs the server CIDRs", profile: "airgapped", change: func(a *answers) { a.scmCIDRs = "" },
			wantErr: "set --scm-cidrs"},
		{name: "github-enterprise on the airgapped profile", profile: "airgapped", change: func(*answers) {}},
		{name: "gitlab self-managed with an air-gapped licence", profile: "gitlab", change: func(a *answers) { airgappedLicence(a); a.scmCIDRs = "10.20.0.30/32" }},
		{name: "bitbucket-datacenter with an air-gapped licence", profile: "bitbucket-datacenter", change: airgappedLicence},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			a := profileAnswers[tt.profile]
			a.output = filepath.Join(t.TempDir(), "values.yaml")
			tt.change(&a)

			err := valuesInit(testKube(), nil, &bytes.Buffer{}, &a)

			if tt.wantErr == "" {
				require.NoError(t, err)
				return
			}
			require.ErrorIs(t, err, ErrInvalidOption)
			require.ErrorContains(t, err, tt.wantErr)
			require.NoFileExists(t, a.output)
		})
	}
}

// TestAirgappedLicenceWritesTheAirgappedValues checks that an air-gapped
// licence writes the air-gapped values on any profile: no external egress,
// offline billing and the vulnerability data from the bundle.
func TestAirgappedLicenceWritesTheAirgappedValues(t *testing.T) {
	tests := []struct {
		name             string
		licenseAirgapped bool
		want             []any
	}{
		{name: "air-gapped licence on the minimal profile", licenseAirgapped: true, want: []any{true, false, false, "offline", "bundle"}},
		{name: "connected licence on the minimal profile", licenseAirgapped: false, want: []any{nil, nil, nil, nil, nil}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			a := profileAnswers["gitlab"]
			a.licenseAirgapped, a.scmCIDRs = tt.licenseAirgapped, "10.20.0.30/32"

			values := a.values()

			advanced, _ := values["advanced"].(map[string]any)
			networkPolicy, _ := advanced["networkPolicy"].(map[string]any)
			jobs, _ := advanced["jobs"].(map[string]any)
			billing, _ := values["billing"].(map[string]any)
			vulnDatabase, _ := advanced["vulnDatabase"].(map[string]any)
			toolData, _ := vulnDatabase["toolData"].(map[string]any)
			require.Equal(t, tt.want, []any{advanced["airGapped"], networkPolicy["allowExternalEgress"], jobs["allowExternalEgress"], billing["mode"], toolData["source"]})
		})
	}
}

func TestOnlyAnEvaluationHasOneReplicaOfEachComponent(t *testing.T) {
	bundled := map[string]any{"frontend": 1, "history": 1, "matching": 1, "worker": 1}
	tests := []struct {
		name    string
		profile string
		change  func(*answers)
		want    []any
	}{
		{name: "minimal", profile: "minimal", change: func(*answers) {}, want: []any{1, 1, bundled}},
		{name: "minimal with your Temporal", profile: "minimal", change: func(a *answers) { a.temporalAddress = "temporal.example.com:7233" }, want: []any{1, 1, nil}},
		{name: "minimal with a database of a Terraform overlay", profile: "minimal", change: func(a *answers) { a.postgresMode = "external" }, want: []any{nil, nil, nil}},
		{name: "production", profile: "production", change: func(*answers) {}, want: []any{nil, nil, nil}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			a := profileAnswers[tt.profile]
			a.postgresMode, a.postgresPort = cmp.Or(a.postgresMode, "internal"), cmp.Or(a.postgresPort, "5432")
			tt.change(&a)

			advanced := asMap(a.values()["advanced"])

			require.Equal(t, tt.want, []any{
				asMap(advanced["api"])["replicas"], asMap(asMap(advanced["sandbox"])["dns"])["replicas"], asMap(asMap(advanced["temporal"])["bundled"])["replicas"],
			})
		})
	}
}

func TestNextStepsKeepSecretValuesOutOfTheCommandLine(t *testing.T) {
	for _, a := range []*answers{
		{scm: scmGitHub, identityMode: "dex", aiProviders: "anthropic,fireworks", tlsMode: "secret", postgresMode: "external", postgresProvider: "generic",
			postgresProvision: "false", storeMode: "external", storeProvider: "s3", storeAuth: "accessKey", domain: "nullify.acme.example", output: "values.yaml"},
		{scm: scmGitHub, identityMode: "oidc", aiProviders: "openai-compatible", tlsMode: "certManager", postgresMode: "internal", storeMode: "internal",
			domain: "nullify.acme.example", output: "values.yaml"},
	} {
		steps := a.nextSteps(testKube())

		require.Contains(t, steps, "create secret")
		require.NotContains(t, steps, "--from-literal")
	}
}

func TestMissingSecretFixKeepsValuesOutOfTheCommandLine(t *testing.T) {
	for _, option := range []string{"github.existingSecret", "identity.dex.connectorSecret", "advanced.integrations.gitlab.existingSecret", "advanced.scm.gitlab.existingSecret"} {
		fix := missingObjectFix(testKube(), option, "secret", "nullify-x")

		require.Contains(t, fix, "--from-file=")
		require.NotContains(t, fix, "--from-literal")
	}
}

func TestNullifyGatewayAnswersWriteNoProvider(t *testing.T) {
	a := profileAnswers["minimal"]
	a.aiProviders, a.licenseAIMode, a.modelSmall, a.modelStandard, a.modelLarge = aiProviderNullify, aiModeGateway, "", "", "opus-5.5"

	require.NoError(t, a.validateAI())
	ai := a.aiValues()
	require.Equal(t, true, ai["enabled"])
	require.Equal(t, aiModeGateway, ai["mode"])
	require.Empty(t, ai["providers"])
	require.Equal(t, map[string]any{"large": map[string]any{"model": "opus-5.5"}}, ai["roles"])
	for _, spec := range a.secrets() {
		require.NotEqual(t, aiSecret, spec.name, "the Nullify AI gateway needs no key of the customer")
	}
}

func TestLicenceAIModeDecidesTheDefaultProviders(t *testing.T) {
	for _, tt := range []struct {
		mode string
		want string
	}{
		{mode: "", want: "anthropic,fireworks"},
		{mode: aiModeGateway, want: aiProviderNullify},
		{mode: aiModeCustomerGateway, want: "openai-compatible"},
	} {
		a := answers{licenseAIMode: tt.mode}
		var fallback string
		for _, q := range a.questions() {
			if q.flag == "ai-providers" {
				fallback = q.fallback
			}
		}
		require.Equal(t, tt.want, fallback, "licence ai.mode %q", tt.mode)
	}
}

// TestConfigInitRefusesTheVPCCNIAloneOnlyForANewInstall proves that config
// init with a kube context refuses coversNodeAddresses where the Amazon VPC
// CNI runs alone, unless the release exists: the chart only warns about an
// upgrade.
func TestConfigInitRefusesTheVPCCNIAloneOnlyForANewInstall(t *testing.T) {
	for _, tt := range []struct {
		name     string
		releases string
		wantErr  error
	}{
		{name: "a new install", releases: "[]", wantErr: ErrInvalidOption},
		{name: "an existing release", releases: `[{"name":"nullify"}]`},
	} {
		t.Run(tt.name, func(t *testing.T) {
			testHome(t)
			t.Setenv("K8S_CONTEXT", "")
			fakeTools(t, append([]response{{match: "helm*list*", out: tt.releases}}, vpcCNIAlone...))
			output := filepath.Join(t.TempDir(), "values.yaml")
			root := &cobra.Command{Use: "nullify", SilenceUsage: true, SilenceErrors: true}
			root.AddCommand(New(Options{}))
			root.SetOut(new(bytes.Buffer))
			root.SetErr(new(bytes.Buffer))
			root.SetArgs([]string{"selfhosted", "config", "init", "--values-output", output, "--kube-context", "prod", "--platform", "eks",
				"--postgres-mode", "internal", "--object-store-mode", "internal", "--network-policy-covers-nodes", "true", "--kube-api-cidrs", "10.0.0.1/32",
				"--domain", "acme.example", "--tls-mode", "upstream", "--admin-email", "admin@acme.example", "--dex-github-org", "acme",
				"--github-app-id", "1", "--github-client-id", "Iv1", "--github-owner-id", "2", "--github-installation-id", "101",
				"--ingress-peer-cidrs", "10.0.1.0/24", "--webhook-allow-from", "10.0.3.0/24"})

			err := root.Execute()

			require.ErrorIs(t, err, tt.wantErr)
		})
	}
}

func TestValidateAdminEmail(t *testing.T) {
	a := profileAnswers["minimal"]
	a.adminEmail = ""
	require.ErrorContains(t, a.validate(), "--admin-email")

	a.valuesAnswered = map[string]bool{"admin-email": true}
	require.NoError(t, a.validate())

	a.valuesAnswered = nil
	a.identityMode = "oidc"
	require.ErrorContains(t, a.validate(), "--admin-email")
	a.adminGroup = "admins"
	require.NoError(t, a.validate())

	a.adminEmail = "invalid"
	require.ErrorContains(t, a.validate(), "--admin-email")
}

func TestSignInRoles(t *testing.T) {
	group := func(name, role string) map[string]any { return map[string]any{"group": name, "role": role} }
	github := answers{scm: scmGitHub, dexGitHubOrg: "acme", adminEmail: "admin@acme.example"}
	gitlab := answers{scm: scmGitLab, gitlabGroupName: "acme/platform", adminEmail: "admin@acme.example"}
	for _, tt := range []struct {
		name        string
		a           answers
		change      func(*answers)
		wantRole    any
		wantMapping any
		wantText    string
	}{
		{name: "GitHub, viewer", a: github, change: func(a *answers) { a.defaultRole = "viewer" }, wantRole: "viewer", wantText: "members of acme sign in as viewer"},
		{name: "GitHub, member", a: github, change: func(a *answers) { a.defaultRole = "member" }, wantRole: "member", wantText: "members of acme sign in as member"},
		{name: "GitHub, none", a: github, change: func(a *answers) { a.defaultRole = defaultRoleNone }, wantRole: "", wantText: "nobody else has a role yet"},
		{name: "GitLab, viewer", a: gitlab, change: func(a *answers) { a.defaultRole = "viewer" }, wantRole: "viewer", wantText: "members of acme/platform sign in as viewer"},
		{name: "OIDC with both groups", a: answers{identityMode: "oidc"}, change: func(a *answers) { a.adminGroup, a.memberGroup = "admins", "developers" },
			wantMapping: []any{group("admins", "admin"), group("developers", "member")}, wantText: "group admins is administrator; group developers signs in as member"},
		{name: "OIDC with an email only", a: answers{identityMode: "oidc", adminEmail: "admin@acme.example"}, change: func(*answers) {}, wantText: "nobody else has a role yet"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			tt.change(&tt.a)

			identity := tt.a.identityValues()

			require.Equal(t, tt.wantRole, identity["defaultRole"])
			require.Equal(t, tt.wantMapping, identity["roleMapping"])
			require.Contains(t, tt.a.signInText(), tt.wantText)
		})
	}
}

func TestSetupAsksForTheDefaultRole(t *testing.T) {
	for _, tt := range []struct {
		name string
		a    answers
		want bool
	}{
		{name: "GitHub", a: answers{scm: scmGitHub}, want: true},
		{name: "GitLab", a: answers{scm: scmGitLab}, want: true},
		{name: "OIDC", a: answers{scm: scmGitHub, identityMode: "oidc"}},
		{name: "another connector of the files", a: answers{scm: scmGitHub, otherConnectors: true}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			asked := slices.ContainsFunc(tt.a.questions(), func(q question) bool { return q.flag == "default-role" && q.fallback == "viewer" })

			require.Equal(t, tt.want, asked)
		})
	}
}

func TestRoleMappingWithReplacesExistingGroup(t *testing.T) {
	initial := []any{
		map[string]any{"group": "eng", "role": "member"},
		map[string]any{"group": "ops", "role": "viewer"},
	}

	updated := roleMappingWith(initial, "eng", "admin")

	require.Equal(t, []any{
		map[string]any{"group": "eng", "role": "admin"},
		map[string]any{"group": "ops", "role": "viewer"},
	}, updated)
	require.Equal(t, "member", initial[0].(map[string]any)["role"], "caller slice maps must not be mutated")

	withNew := roleMappingWith(updated, "sec", "member")
	require.Equal(t, []any{
		map[string]any{"group": "eng", "role": "admin"},
		map[string]any{"group": "ops", "role": "viewer"},
		map[string]any{"group": "sec", "role": "member"},
	}, withNew)
}
