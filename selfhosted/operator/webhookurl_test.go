package operator

import (
	"testing"

	"github.com/stretchr/testify/require"
)

// TestGitHubWebhookURLIsAWebhookIngressRoute checks that the GitHub App
// webhook URL that values init and bootstrap print is a route of the webhook
// ingress (exposure.webhooks): it serves only /api/core/<sender>/... paths,
// so /webhooks/github/webhook gets 404 from GitHub.com.
func TestGitHubWebhookURLIsAWebhookIngressRoute(t *testing.T) {
	t.Run("values init with a webhook host", func(t *testing.T) {
		a := profileAnswers["minimal"]
		a.webhooks, a.webhookHost = "direct", "hooks.acme.example"

		out := a.nextSteps()

		require.Contains(t, out, "webhook URL https://hooks.acme.example/api/core/github/webhook")
		require.NotContains(t, out, "/webhooks/github/webhook")
	})

	tests := []struct {
		name   string
		host   string
		public any
		want   string
	}{
		{name: "public webhook host", host: "hooks.acme.example", want: "https://hooks.acme.example/api/core/github/webhook"},
		{name: "webhook host set public", host: "hooks.acme.example", public: true, want: "https://hooks.acme.example/api/core/github/webhook"},
		{name: "webhook ingress not public", host: "hooks.acme.example", public: false, want: "https://nullify.acme.example/api/core/github/webhook"},
		{name: "no webhook ingress", want: "https://nullify.acme.example/api/core/github/webhook"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var v chartValues
			v.Exposure.Webhooks.Host, v.Exposure.Webhooks.Public = tt.host, tt.public

			require.Equal(t, tt.want, v.githubWebhookURL("https://nullify.acme.example"))
		})
	}
}
