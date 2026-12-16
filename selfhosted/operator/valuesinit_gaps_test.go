package operator

import (
	"bytes"
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/require"
	"gopkg.in/yaml.v3"
)

// initValues runs values init on a and returns the values file it wrote.
func initValues(t *testing.T, a answers) (map[string]any, error) {
	t.Helper()
	a.output = filepath.Join(t.TempDir(), "values.yaml")
	if err := valuesInit(nil, &bytes.Buffer{}, &a); err != nil {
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
		a.platform, a.ingressPeerCIDRs, a.webhookAllowFrom = "eks", "10.0.0.0/19", "10.0.128.0/23"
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
			a.platform = "aks"
			return a
		}(), want: "workload identity of eks"},
		{name: "no models", answers: eks("bedrock", ""), want: "--bedrock-models"},
		{name: "no region", answers: func() answers {
			a := eks("bedrock", "sonnet-5.5=us.anthropic.claude-sonnet-5-5-v1:0:3:15")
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
