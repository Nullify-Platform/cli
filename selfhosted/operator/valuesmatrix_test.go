package operator

import (
	"bytes"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

// matrixAnswers are the answers to the questions that have no default.
var matrixAnswers = map[string]string{
	"domain": "nullify.acme.example", "admin-email": "admin@acme.example", "kube-api-cidrs": "10.96.0.1/32,10.0.0.10/32",
	"github-app-id": "42", "github-client-id": "Iv1.acme", "github-owner-id": "123", "github-installation-id": "456", "dex-github-org": "acme",
	"github-base-url": "https://github.acme.example", "scm-cidrs": "10.20.0.20/32", "gitlab-group-id": "9", "gitlab-group-name": "acme",
	"gitlab-base-url": "https://gitlab.acme.example", "gitlab-signin-client-id": "signin", "bitbucket-workspace-id": "acme-dc", "bitbucket-workspace-name": "Acme",
	"oidc-issuer": "https://sso.acme.example", "tls-issuer": "letsencrypt", "gateway-parent": "gateways/private", "webhook-gateway-parent": "gateways/public",
	"ingress-class": "openshift-nullify-internal", "ingress-peer-cidrs": "10.0.0.0/19", "ingress-peer-namespace": "ingress-private", "webhook-ingress-class": "nginx-public", "webhook-allow-from": "10.0.128.0/23",
	"postgres-host": "db.acme.example", "postgres-aws-region": "us-east-1", "postgres-ca-file": "/etc/acme/db-ca.pem",
	"object-store-region": "us-east-1", "object-store-endpoint": "https://s3.acme.example", "bucket-prefix": "acme-nullify",
	"ai-base-url": "https://llm.acme.example/v1", "ai-model": "sonnet-5.5:3:15", "bedrock-region": "us-east-1",
	"bedrock-models": "sonnet-5.5=us.anthropic.claude-sonnet-5-5-v1:0:3:15", "otlp-endpoint": "https://otlp.acme.example", "vulndb-bundle-version": "2026-11-30",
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
		for _, class := range classes {
			cases["class "+class+" "+webhooks] = map[string]string{"ingress-class": class, "webhooks": webhooks}
		}
	}

	databases := map[string]map[string]string{"internal": {"postgres-mode": "internal"}}
	for _, provider := range postgresVendors {
		databases[provider] = map[string]string{"postgres-mode": "external", "postgres-provider": provider}
	}
	if platform == "eks" {
		databases["aurora with passwords"] = map[string]string{"postgres-mode": "external", "postgres-provider": "aurora", "postgres-auth": "password"}
	}
	for name, choices := range databases {
		cases["database "+name] = choices
	}

	cases["store internal"] = map[string]string{"object-store-mode": "internal"}
	for _, provider := range storeProviders {
		cases["store "+provider] = map[string]string{"object-store-mode": "external", "object-store-provider": provider}
	}

	ai := []string{"anthropic", "fireworks", "anthropic,fireworks", "openaiCompatible", "off"}
	if platform == "eks" {
		ai = append(ai, "bedrock,fireworks")
		cases["ai bedrock without autofix"] = map[string]string{"ai-providers": "bedrock", "features": "autofix=false"}
	}
	for _, providers := range ai {
		cases["ai "+providers] = map[string]string{"ai-providers": providers}
	}
	cases["scm gitlab.com"] = map[string]string{"scm": scmGitLab, "gitlab-base-url": "https://gitlab.com"}
	for _, scm := range []string{scmGitLab, scmGitHubEnterprise, scmBitbucketDataCenter} {
		cases["scm "+scm] = map[string]string{"scm": scm}
	}
	for _, mode := range []string{"secret", "upstream"} {
		if platform != "eks" || mode == "upstream" {
			cases["tls "+mode] = map[string]string{"tls-mode": mode}
		}
	}
	return cases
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
		for name, choices := range matrixCases(platform) {
			t.Run(platform+"/"+strings.ReplaceAll(name, ",", "+"), func(t *testing.T) {
				t.Parallel()
				a := &answers{platform: platform, output: filepath.Join(t.TempDir(), "values.yaml")}
				if choices["profile"] == "airgapped" {
					a.objectStoreCIDRs = []string{"10.20.0.0/24"}
				}
				answerAll(t, a, choices)
				require.NoError(t, valuesInit(nil, &bytes.Buffer{}, a))

				out, err := exec.CommandContext(t.Context(), helm, "template", "nullify", chart, "--namespace", "nullify",
					"--values", overlay, "--values", a.output).CombinedOutput()

				require.NoError(t, err, "%s", lastLines(out, 5))
			})
		}
	}
}
