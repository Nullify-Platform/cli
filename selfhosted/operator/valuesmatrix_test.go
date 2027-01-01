package operator

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
	"gopkg.in/yaml.v3"
)

// matrixAnswers are the answers to the questions that have no default.
var matrixAnswers = map[string]string{
	"domain": "nullify.acme.example", "admin-email": "admin@acme.example", "kube-api-cidrs": "10.96.0.1/32,10.0.0.10/32",
	"github-app-id": "42", "github-client-id": "Iv1.acme", "github-owner-id": "123", "github-installation-id": "987654", "dex-github-org": "acme",
	"github-base-url": "https://github.acme.example", "scm-cidrs": "10.20.0.20/32", "gitlab-group-id": "9", "gitlab-group-name": "acme",
	"gitlab-base-url": "https://gitlab.acme.example", "gitlab-signin-client-id": "signin", "bitbucket-workspace-id": "acme-dc", "bitbucket-workspace-name": "Acme", "bitbucket-app-key": "nullify-bb-app",
	"oidc-issuer": "https://sso.acme.example", "google-domain": "acme.example", "tls-issuer": "letsencrypt", "gateway-parent": "gateways/private", "webhook-gateway-parent": "gateways/public",
	"ingress-class": "openshift-nullify-internal", "ingress-peer-cidrs": "10.0.0.0/19", "ingress-peer-namespace": "ingress-private", "webhook-ingress-class": "nginx-public", "webhook-allow-from": "10.0.128.0/23",
	"postgres-mode": "internal", "object-store-mode": "internal", "postgres-host": "db.acme.example", "postgres-aws-region": "us-east-1", "postgres-ca-file": "/etc/acme/db-ca.pem",
	"object-store-region": "us-east-1", "object-store-endpoint": "https://s3.acme.example", "bucket-prefix": "acme-nullify",
	"openai-compatible-url": "https://llm.acme.example/v1", "openai-compatible-models": "sonnet-5.5:3:15", "anthropic-compatible-url": "https://llm.acme.example/anthropic",
	"vertex-region": "global", "vertex-project": "acme", "azure-foundry-url": "https://acme.services.ai.azure.com/anthropic",
	"azure-openai-url": "https://acme.openai.azure.com/openai/v1", "azure-openai-models": "glm-5.3-flash=flash:0.1:0.4",
	"gcp-service-account": "nullify@acme.iam.gserviceaccount.com", "azure-client-id": "00000000-0000-0000-0000-000000000001", "azure-storage-account": "acmenullify",
	"scm-host": "bitbucket.acme.example", "azure-tenant-id": "00000000-0000-0000-0000-000000000002", "azure-organization-id": "00000000-0000-0000-0000-000000000003",
	"azure-organization-name": "acme", "azure-devops-client-id": "00000000-0000-0000-0000-000000000001", "azure-collection-url": "https://tfs.acme.example/DefaultCollection",
	"bedrock-region": "us-east-1",
	"bedrock-models": "sonnet-5.5=us.anthropic.claude-sonnet-5-5-v1:0:3:15", "otlp-endpoint": "https://otlp.acme.example", "vulndb-bundle-version": "2026-11-30", "network-policy-covers-nodes": "true", "image-registry": "registry.acme.example/nullify",
}

// answerAll answers every question as an operator does: with the choice of
// the case, else the default, else a sample answer.
func answerAll(t *testing.T, a *answers, choices map[string]string) {
	t.Helper()
	for i := 0; i < len(a.questions()); i++ {
		q := a.questions()[i]
		if *q.field != "" {
			continue
		}
		choice, chosen := choices[q.flag]
		switch {
		case chosen:
			*q.field = choice
		case q.fallback != "":
			*q.field = q.fallback
		case !q.optional:
			require.Contains(t, matrixAnswers, q.flag, "give --%s a sample answer", q.flag)
			*q.field = matrixAnswers[q.flag]
		}
	}
}

// matrixCases are the choices that setup offers, one at a time on the
// defaults of the platform, and the webhook modes with each ingress class.
func matrixCases(platform string) map[string]map[string]string {
	cases := map[string]map[string]string{"defaults": {}}
	for _, profile := range scaffoldProfiles {
		choices := map[string]string{"profile": profile}
		if profile == "airgapped" {
			choices["scm"] = scmGitHubEnterprise
		}
		cases["profile "+profile] = choices
	}

	classes := append([]string{"nginx", "traefik", "haproxy"}, map[string][]string{
		"eks": {"alb"}, "gke": {"gce-internal"}, "aks": {"nginx-internal", "azure-application-gateway"}, "oke": {"native-ic-ingress-class"},
		"iks": {"private-iks-k8s-nginx"}, "openshift": {"openshift-nullify-internal"},
	}[platform]...)
	for _, webhooks := range []string{"direct", "relay"} {
		cases["gateway "+webhooks] = map[string]string{"ingress-mode": "gateway", "webhooks": webhooks}
		cases["managed gateway "+webhooks] = map[string]string{"ingress-mode": "gateway", "webhooks": webhooks, "ingress-peer-cidrs": "10.9.0.0/23,35.191.0.0/16"}
		for _, class := range classes {
			cases["class "+class+" "+webhooks] = map[string]string{"ingress-class": class, "webhooks": webhooks}
		}
	}

	databases := map[string]map[string]string{"internal": {"postgres-mode": "internal"}}
	for _, provider := range postgresVendors {
		databases[provider] = map[string]string{"postgres-mode": "external", "postgres-provider": provider}
	}
	if platform == "eks" {
		cases["sandbox security group"] = map[string]string{"sandbox-security-group-ids": "sg-0123456789abcdef0"}
		databases["aurora with passwords"] = map[string]string{"postgres-mode": "external", "postgres-provider": "aurora", "postgres-auth": "password"}
	}
	for name, choices := range databases {
		cases["database "+name] = choices
	}

	cases["store internal"] = map[string]string{"object-store-mode": "internal"}
	own := map[string]string{"gcs": "gke", "azureBlob": "aks"}
	for _, provider := range storeProviders {
		if cloud := own[provider]; cloud != "" && cloud != platform {
			continue
		}
		cases["store "+provider] = map[string]string{"object-store-mode": "external", "object-store-provider": provider}
	}

	for _, providers := range append(aiKindNames(anyAIKind), "anthropic,fireworks", "bedrock,fireworks", "off") {
		cases["ai "+providers] = map[string]string{"ai-providers": providers}
	}
	for _, provider := range []string{"azure-openai", "anthropic-compatible"} {
		cases["ai "+provider]["features"] = "autofix=false"
	}
	cases["scm gitlab.com"] = map[string]string{"scm": scmGitLab, "gitlab-base-url": "https://gitlab.com"}
	for _, scm := range scmModes[1:] {
		cases["scm "+scm] = map[string]string{"scm": scm}
	}
	for _, mode := range []string{"secret", "upstream"} {
		if platform != "eks" || mode == "upstream" {
			cases["tls "+mode] = map[string]string{"tls-mode": mode}
		}
	}
	return cases
}

// profileCases are the cases of matrixCases on each profile that takes them.
// An air-gapped install has no SaaS source control, and its AI is a gateway.
func profileCases(platform string) map[string]map[string]string {
	cases := map[string]map[string]string{}
	for name, choices := range matrixCases(platform) {
		if choices["profile"] != "" {
			cases[name] = choices
			continue
		}
		for _, profile := range scaffoldProfiles {
			scm := choices["scm"]
			if profile == "airgapped" && (strings.HasPrefix(name, "ai ") || slices.Contains([]string{"scm gitlab.com", "scm " + scmBitbucketCloud, "scm " + scmAzureDevOps}, name)) {
				continue
			}
			onProfile := map[string]string{"profile": profile}
			if profile == "airgapped" && scm == "" {
				onProfile["scm"] = scmGitHubEnterprise
			}
			for flag, choice := range choices {
				onProfile[flag] = choice
			}
			cases[profile+" "+name] = onProfile
		}
	}
	return cases
}

// missingSecretKeys returns the kind/name/key of each required key that the
// manifests read from a Secret or ConfigMap that setup makes, and that setup
// does not write.
func missingSecretKeys(t *testing.T, manifests []byte, a *answers) []string {
	t.Helper()
	written := map[string]map[string]bool{}
	for _, spec := range a.secrets() {
		object := "secret/" + spec.name
		if spec.configMap {
			object = "configMap/" + spec.name
		}
		written[object] = map[string]bool{}
		for _, key := range spec.keys {
			written[object][key.key] = true
		}
	}

	var missing []string
	require.NoError(t, checkSecretReads(manifests, func(object, key string) {
		keys, made := written[object]
		if entry := object + "/" + key; made && !keys[key] && !slices.Contains(missing, entry) {
			missing = append(missing, entry)
		}
	}))
	return missing
}

// checkSecretReads calls read for each required key that the manifests read
// from a Secret or ConfigMap, through env or a volume. object is kind/name.
func checkSecretReads(manifests []byte, read func(object, key string)) error {
	var walk func(any)
	walk = func(node any) {
		switch node := node.(type) {
		case []any:
			for _, item := range node {
				walk(item)
			}
		case map[string]any:
			for _, kind := range []string{"secret", "configMap"} {
				if ref := asMap(node[kind+"KeyRef"]); ref["optional"] != true && ref["name"] != nil {
					read(kind+"/"+fmt.Sprint(ref["name"]), fmt.Sprint(ref["key"]))
				}
			}
			for _, kind := range []string{"secret", "configMap"} {
				ref := asMap(node[kind])
				name := ref["secretName"]
				if name == nil {
					name = ref["name"]
				}
				items, _ := ref["items"].([]any)
				for _, item := range items {
					if ref["optional"] != true && name != nil {
						read(kind+"/"+fmt.Sprint(name), fmt.Sprint(asMap(item)["key"]))
					}
				}
			}
			for _, child := range node {
				walk(child)
			}
		}
	}

	decoder := yaml.NewDecoder(bytes.NewReader(manifests))
	for {
		var document any
		if err := decoder.Decode(&document); errors.Is(err, io.EOF) {
			return nil
		} else if err != nil {
			return err
		}
		walk(document)
	}
}

// TestSetupAnswersRender renders the values of every choice that setup
// offers on every platform. The chart must accept each one.
func TestSetupAnswersRender(t *testing.T) {
	helm, err := exec.LookPath("helm")
	if err != nil {
		t.Skip("helm is not on PATH")
	}
	chart := chartDir(t)
	overlay := os.Getenv("NULLIFY_CHART_RELEASE_OVERLAY")
	if overlay == "" {
		t.Skip("NULLIFY_CHART_RELEASE_OVERLAY names no release overlay of the chart")
	}

	for _, platform := range platforms {
		for name, choices := range profileCases(platform) {
			t.Run(platform+"/"+strings.ReplaceAll(name, ",", "+"), func(t *testing.T) {
				t.Parallel()
				a := &answers{platform: platform, output: filepath.Join(t.TempDir(), "values.yaml")}
				if choices["profile"] == "airgapped" {
					a.objectStoreCIDRs = []string{"10.20.0.0/24"}
				}
				answerAll(t, a, choices)
				require.NoError(t, valuesInit(testKube(), nil, &bytes.Buffer{}, a))

				var stderr bytes.Buffer
				cmd := exec.CommandContext(t.Context(), helm, "template", "nullify", chart, "--namespace", "nullify",
					"--values", overlay, "--values", a.output)
				cmd.Stderr = &stderr
				out, err := cmd.Output()

				require.NoError(t, err, "%s", lastLines(stderr.Bytes(), 5))
				require.Empty(t, missingSecretKeys(t, out, a), "the manifests read keys that setup does not write to its Secrets and ConfigMaps")
				require.Empty(t, emptyRequiredSecrets(t, filepath.Join(chart, "values.yaml"), a.output), "doctor asks for a Secret that the chart does not need")
			})
		}
	}
}

func TestMissingSecretKeysFindsAKeyThatSetupDoesNotWrite(t *testing.T) {
	a := &answers{scm: scmGitHub}
	var app secretSpec
	for _, spec := range a.secrets() {
		if !spec.configMap && len(spec.keys) > 0 {
			app = spec
			break
		}
	}
	require.NotEmpty(t, app.name)
	manifest := fmt.Sprintf(`env:
  - valueFrom: {secretKeyRef: {name: %[1]s, key: %[2]s}}
  - valueFrom: {secretKeyRef: {name: %[1]s, key: absent}}
  - valueFrom: {secretKeyRef: {name: %[1]s, key: maybe, optional: true}}
  - valueFrom: {configMapKeyRef: {name: %[1]s, key: other-kind}}
`, app.name, app.keys[0].key)

	require.Equal(t, []string{"secret/" + app.name + "/absent"}, missingSecretKeys(t, []byte(manifest), a))
}

// emptyRequiredSecrets returns the Secret options that doctor fails because
// the values leave them empty.
func emptyRequiredSecrets(t *testing.T, files ...string) []string {
	t.Helper()
	merged, err := readValuesFiles(files)
	require.NoError(t, err)
	values, err := decodeValues(merged)
	require.NoError(t, err)

	var empty []string
	for option, secret := range values.referencedSecrets() {
		if secret == "" && required(option, values) {
			empty = append(empty, option)
		}
	}
	return empty
}

func TestDoctorNeedsTheRoleSecretOnlyForPasswordSignIn(t *testing.T) {
	for auth, want := range map[string]bool{"": true, "password": true, "rdsIam": false} {
		values := &chartValues{}
		values.PostgreSQL.Mode, values.PostgreSQL.External.Auth = "external", auth

		require.Equal(t, want, required("postgresql.external.existingSecret", values), auth)
	}
}
