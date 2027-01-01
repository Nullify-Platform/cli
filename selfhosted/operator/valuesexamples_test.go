package operator

import (
	"crypto/rand"
	"crypto/rsa"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
	"gopkg.in/yaml.v3"
)

// exampleAnswers are the flags for the settings that an example values file
// leaves to the operator: onprem has no default public ingress class.
var exampleAnswers = map[string][]string{
	"values-minimal.yaml": {"--webhook-ingress-class", "nginx-public"},
}

// exampleSecretFlags returns the Secret flags that setup needs for each
// example values file of the chart.
func exampleSecretFlags() map[string][]string {
	github := []string{"--github-private-key", "--github-webhook-secret", "--github-client-secret"}
	aiKeys := []string{"--anthropic-api-key", "--fireworks-api-key"}
	postgres := []string{"--postgres-owner-password", "--postgres-app-password", "--postgres-readonly-password",
		"--postgres-vulndb-app-password", "--postgres-vulndb-readonly-password"}
	temporal := []string{"--postgres-temporal-password"}
	store := []string{"--object-store-access-key-id", "--object-store-secret-access-key"}
	join := func(lists ...[]string) []string {
		var all []string
		for _, list := range lists {
			all = append(all, list...)
		}
		return all
	}
	oidc := []string{"--oidc-client-secret"}
	return map[string][]string{
		"values-airgapped.example.yaml":            join(github, oidc, []string{"--openai-compatible-api-key", "--tls-cert", "--tls-key"}),
		"values-bitbucket-datacenter.example.yaml": join(oidc, aiKeys),
		"values-github-enterprise.example.yaml":    join(github, aiKeys),
		"values-gitlab.example.yaml":               join([]string{"--gitlab-signin-client-secret"}, aiKeys),
		"values-minimal.yaml":                      join(github, aiKeys),
		"values-production-ack.example.yaml":       join(github, oidc, aiKeys, postgres, temporal, store),
		"values-production-aks.example.yaml":       join(github, oidc, []string{"--fireworks-api-key"}, postgres),
		"values-production-eks.example.yaml":       join(github, oidc, []string{"--fireworks-api-key"}),
		"values-production-gke.example.yaml":       join(github, oidc, []string{"--fireworks-api-key"}, postgres),
		"values-production-iks.example.yaml":       join(github, oidc, aiKeys, postgres, temporal, store),
		"values-production-oke.example.yaml":       join(github, oidc, aiKeys, postgres, temporal, store),
		"values-production-onprem.example.yaml":    join(github, oidc, aiKeys),
		"values-production-openshift.example.yaml": join(github, oidc, aiKeys, postgres, temporal, store),
	}
}

// exampleFiles returns the example values files of the chart.
func exampleFiles(t *testing.T, chart string) []string {
	t.Helper()
	files, err := filepath.Glob(filepath.Join(chart, "values-*.example.yaml"))
	require.NoError(t, err)
	return append(files, filepath.Join(chart, "values-minimal.yaml"))
}

// TestSetupTakesTheChartExamples checks that setup -f accepts each example
// values file of the chart, and with exampleAnswers asks only for secrets.
func TestSetupTakesTheChartExamples(t *testing.T) {
	secrets := exampleSecretFlags()
	files := exampleFiles(t, chartDir(t))
	require.Len(t, files, len(secrets), "add the new example to exampleSecretFlags")
	for _, file := range files {
		t.Run(filepath.Base(file), func(t *testing.T) {
			r := setupWithFlags(t, kubeAPIResponses, exampleAnswers[filepath.Base(file)]...)
			r.a.platform, r.a.networkCoversNodes = "eks", "true"
			if values, err := readValuesFiles([]string{file}); err == nil && values["platform"] != nil {
				r.a.platform, r.a.networkCoversNodes = values["platform"].(string), ""
			}

			_, err := r.answerValues(t.Context(), []string{file})

			require.ErrorIs(t, err, ErrInvalidOption)
			missing, _, _ := strings.Cut(strings.TrimPrefix(err.Error(), ErrInvalidOption.Error()+": set "), ". ")
			require.ElementsMatch(t, secrets[filepath.Base(file)], strings.Split(missing, ", "))
		})
	}
}

// TestSetupTakesEachChoiceOfTheChart checks values files with a choice of the chart
// that the questions do not offer, or offer on another platform.
func TestSetupTakesEachChoiceOfTheChart(t *testing.T) {
	answered := func(drop ...string) []string {
		var flags []string
		for i := 0; i < len(eksAnswerFlags); i += 2 {
			keep := true
			for _, prefix := range drop {
				keep = keep && !strings.HasPrefix(eksAnswerFlags[i], prefix)
			}
			if keep {
				flags = append(flags, eksAnswerFlags[i], eksAnswerFlags[i+1])
			}
		}
		return flags
	}
	iks := "platform: iks\n"
	for _, tt := range []struct {
		name   string
		values string
		flags  []string
		unset  []string
	}{
		{name: "CloudNativePG", values: iks + "postgresql: {mode: cloudnativepg}\n", flags: answered()},
		{name: "Cloud SQL IAM", values: iks + "postgresql: {mode: external, external: {provider: cloudsql, auth: cloudSqlIam, host: h, ownerUser: o, caConfigMap: ca}}\n",
			flags: answered(), unset: []string{"postgresql.external.auth", "postgresql.external.existingSecret", "postgresql.external.awsRegion"}},
		{name: "Entra ID sign-in", values: iks + "postgresql: {mode: external, external: {provider: azure, auth: azureAd, host: h, ownerUser: o}}\n",
			flags: answered(), unset: []string{"postgresql.external.auth", "postgresql.external.existingSecret"}},
		{name: "PostgreSQL without TLS", values: iks + "postgresql: {mode: external, external: {provider: generic, host: h, sslMode: disable, existingSecret: own}}\n", flags: answered()},
		{name: "Google Cloud Storage", values: iks + "objectStore: {mode: external, bucketPrefix: p, external: {provider: gcs, region: eu, auth: workloadIdentity, gcs: {signerEmail: s@p.iam.gserviceaccount.com}}}\n", flags: answered()},
		{name: "Azure Blob", values: iks + "objectStore: {mode: external, bucketPrefix: p, external: {provider: azureBlob, auth: workloadIdentity, azureBlob: {account: acme}}}\n", flags: answered()},
		{name: "own proxy", values: iks + "ingress: {mode: none}\nadvanced: {publicURL: {app: https://n.example.com}}\n",
			flags: answered("--domain"), unset: []string{"ingress.className", "ingress.allowFrom", "exposure"}},
		{name: "Gemini on Vertex AI", values: iks + "ai: {providers: [{type: vertex-gemini, region: global, project: p, auth: {workloadIdentity: true}}]}\n",
			flags: answered("--ai", "--fireworks"), unset: []string{"ai.enabled", "ai.providers"}},
		{name: "Vertex AI", values: iks + "ai: {providers: [{type: vertex, region: global, project: p, auth: {workloadIdentity: true}}]}\n", flags: answered("--ai", "--fireworks")},
		{name: "Anthropic-compatible gateway", values: iks + "ai: {mode: customerGateway, providers: [{type: anthropic-compatible, baseURL: https://llm.example.com, auth: {apiKeySecret: {name: own, key: k}}}]}\n", flags: answered("--ai", "--fireworks")},
		{name: "LDAP", values: iks + "identity: {dex: {connectors: [{type: ldap, id: ldap}]}}\n",
			flags: answered("--dex"), unset: []string{"identity.dex"}},
		{name: "administrator group", values: iks + "identity: {roleMapping: [{group: g, role: admin}]}\n", flags: answered("--admin")},
		{name: "Azure DevOps", values: iks + "advanced: {tenant: {provider: Azure, azureDevOps: {tenantId: t, organizationId: o, organizationName: acme}}, scm: {azureDevOps: {enabled: true, tenantId: t, clientId: c, existingSecret: own}}}\nidentity: {mode: oidc, issuerURL: https://sso.example.com, clientSecretSecret: own}\n",
			flags: answered("--github", "--dex"), unset: []string{"github.appId"}},
		{name: "Bitbucket Cloud", values: iks + "advanced: {tenant: {provider: Bitbucket, bitbucket: {workspaceId: w, workspaceName: acme}}, scm: {bitbucket: {enabled: true, appKey: com.nullify.bitbucket}}}\nidentity: {mode: oidc, issuerURL: https://sso.example.com, clientSecretSecret: own}\n",
			flags: answered("--github", "--dex"), unset: []string{"github.appId"}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			for key, flag := range map[string]string{"postgresql:": "--postgres-mode", "objectStore:": "--object-store-mode"} {
				if !strings.Contains(tt.values, key) {
					tt.flags = append(tt.flags, flag, "internal")
				}
			}
			r := setupWithFlags(t, nil, append(tt.flags, "--postgres-temporal-password", "temporal", "--webhook-allow-from", "10.0.9.0/24")...)

			files, err := r.answerValues(t.Context(), []string{writeOverlay(t, tt.values)})

			require.NoError(t, err)
			wizard, err := readValuesFiles(files[:1])
			require.NoError(t, err)
			for _, path := range tt.unset {
				_, set := valuesAt(wizard, path)
				require.False(t, set, "setup writes %s, which the values file decides", path)
			}
			_, err = yaml.Marshal(wizard)
			require.NoError(t, err)
		})
	}
}

func TestSetupRefusesAChoiceOfTheChartInAFlag(t *testing.T) {
	r := setupWithFlags(t, nil, append(eksAnswerFlags, "--postgres-mode", "cloudnativepg")...)

	_, err := r.answerValues(t.Context(), []string{writeOverlay(t, "platform: iks\n")})

	require.ErrorContains(t, err, `--postgres-mode "cloudnativepg" (one of internal, external)`)
}

func TestIngressPeerQuestions(t *testing.T) {
	for _, tt := range []struct {
		platform, class, want, fallback string
	}{
		{platform: "openshift", class: "openshift-nullify-internal"},
		{platform: "onprem", class: "nginx"},
		{platform: "aks", class: "nginx-internal", want: "ingress-peer-namespace"},
		{platform: "oke", class: "native-ic-ingress-class", want: "ingress-peer-cidrs"},
		{platform: "ack", class: "nginx", want: "ingress-peer-namespace", fallback: "kube-system"},
		{platform: "iks", class: "private-iks-k8s-nginx", want: "ingress-peer-namespace", fallback: "kube-system"},
		{platform: "onprem", class: "haproxy", want: "ingress-peer-namespace"},
	} {
		t.Run(tt.platform+" "+tt.class, func(t *testing.T) {
			a := &answers{platform: tt.platform, ingressClass: tt.class, webhooks: "relay"}
			asked, fallback := "", ""
			for _, q := range a.questions() {
				if strings.HasPrefix(q.flag, "ingress-peer-") {
					asked, fallback = q.flag, q.fallback
				}
			}
			require.Equal(t, tt.want, asked)
			require.Equal(t, tt.fallback, fallback)
		})
	}
}

// TestChartExamplesRenderAfterSetup renders each example values file after
// the values that setup writes, as helm merges them, with the image pins of
// a release. The examples alone render too, so a refusal comes from setup. The
// flags give each id of the GitHub App, so that setup asks GitHub nothing.
func TestChartExamplesRenderAfterSetup(t *testing.T) {
	helm, err := exec.LookPath("helm")
	if err != nil {
		t.Skip("helm is not on PATH")
	}
	chart := chartDir(t)
	overlay := os.Getenv("NULLIFY_CHART_RELEASE_OVERLAY")
	if overlay == "" {
		t.Skip("NULLIFY_CHART_RELEASE_OVERLAY names no release overlay of the chart")
	}

	files := exampleFiles(t, chart)
	secrets := exampleSecretFlags()
	appKey, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)
	keyFiles := map[string]string{"--github-private-key": writeRSAKey(t, appKey)}
	ids := map[string][]string{"--github-private-key": {"--github-app-slug", "nullify", "--github-owner-type", "Organization", "--github-client-id", "Iv1.example"}}
	for _, file := range files {
		t.Run(filepath.Base(file), func(t *testing.T) {
			secretFile := filepath.Join(t.TempDir(), "secret")
			require.NoError(t, os.WriteFile(secretFile, []byte("example"), 0o600))
			flags := slices.Clone(exampleAnswers[filepath.Base(file)])
			for _, flag := range secrets[filepath.Base(file)] {
				flags = append(flags, flag, firstNonEmpty(keyFiles[flag], secretFile))
				flags = append(flags, ids[flag]...)
			}
			r := setupWithFlags(t, kubeAPIResponses, flags...)
			r.a.platform, r.a.networkCoversNodes = "eks", "true"
			values, err := readValuesFiles([]string{file})
			require.NoError(t, err)
			if platform, _ := values["platform"].(string); platform != "" {
				r.a.platform, r.a.networkCoversNodes = platform, ""
			}

			layers, err := r.answerValues(t.Context(), []string{file})

			require.NoError(t, err)
			args := []string{"template", "nullify", chart, "--namespace", "nullify", "--values", overlay}
			for _, layer := range layers {
				args = append(args, "--values", layer)
			}
			out, err := exec.CommandContext(t.Context(), helm, args...).CombinedOutput()
			require.NoError(t, err, "%s", lastLines(out, 5))
		})
	}
}
