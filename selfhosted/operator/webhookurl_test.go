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

// TestBootstrapNamesTheRedirectOfTheSignInMode checks the first-run step of
// bootstrap: with Dex, the GitHub App (the upstream of the GitHub connector)
// needs the Dex callback, and the API callbacks would make GitHub refuse the
// sign-in with a redirect_uri mismatch.
func TestBootstrapNamesTheRedirectOfTheSignInMode(t *testing.T) {
	const api = "https://nullify.acme.example/api"
	for _, tt := range []struct {
		mode    string
		want    string
		notWant string
	}{
		{mode: "dex", want: "https://dex.acme.example/dex/callback", notWant: api + "/auth/oidc/callback"},
		{mode: "oidc", want: api + "/auth/oidc/callback and " + api + "/auth/cli/callback", notWant: "/dex/callback"},
	} {
		t.Run(tt.mode, func(t *testing.T) {
			var v chartValues
			v.Identity.Mode = tt.mode
			v.facts.PublicURL = map[string]string{"api": api, "dex": "https://dex.acme.example"}

			step := redirectStep(&v, api)

			require.Contains(t, step, tt.want)
			require.NotContains(t, step, tt.notWant)
		})
	}
}
