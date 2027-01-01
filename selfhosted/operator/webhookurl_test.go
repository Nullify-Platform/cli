package operator

import (
	"bytes"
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

		out := a.nextSteps(testKube())

		require.Contains(t, out, "webhook URL https://hooks.acme.example/api/core/github/webhook")
		require.NotContains(t, out, "/webhooks/github/webhook")
	})

	tests := []struct {
		name   string
		github string
		host   string
		public any
		want   string
	}{
		{name: "public webhook host", host: "hooks.acme.example", want: "https://hooks.acme.example/api/core/github/webhook"},
		{name: "webhook host set public", host: "hooks.acme.example", public: true, want: "https://hooks.acme.example/api/core/github/webhook"},
		{name: "webhook ingress not public", host: "hooks.acme.example", public: false, want: "https://nullify.acme.example/api/core/github/webhook"},
		{name: "GitHub.com by its URL", github: "https://github.com/", host: "hooks.acme.example", want: "https://hooks.acme.example/api/core/github/webhook"},
		{name: "GitHub Enterprise Cloud data residency", github: "https://acme.ghe.com", host: "hooks.acme.example", want: "https://hooks.acme.example/api/core/github/webhook"},
		{name: "a spelling that the chart does not take for GitHub.com", github: "https://GitHub.com", host: "hooks.acme.example", want: "https://nullify.acme.example/api/core/github/webhook"},
		{name: "GitHub Enterprise Server uses the private host", github: "https://github.acme.example", host: "hooks.acme.example", want: "https://nullify.acme.example/api/core/github/webhook"},
		{name: "no webhook ingress", want: "https://nullify.acme.example/api/core/github/webhook"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var v chartValues
			v.Domain, v.GitHub.BaseURL = "nullify.acme.example", tt.github
			v.Exposure.Webhooks.Host, v.Exposure.Webhooks.Public = tt.host, tt.public

			require.Equal(t, tt.want, v.githubWebhookURL("https://nullify.acme.example"))
			require.Equal(t, tt.want, expectedGitHubWebhookURL(&v))
		})
	}
}

func TestGitLabWebhookURLIsAWebhookIngressRoute(t *testing.T) {
	tests := []struct {
		name   string
		gitlab string
		want   string
	}{
		{name: "GitLab.com", gitlab: "https://gitlab.com", want: "https://hooks.acme.example/api/core/gitlab/webhook"},
		{name: "a group of GitLab.com", gitlab: "https://gitlab.com/acme", want: "https://hooks.acme.example/api/core/gitlab/webhook"},
		{name: "a host that starts with the name of GitLab.com", gitlab: "https://gitlab.com.acme.example", want: "https://nullify.acme.example/api/core/gitlab/webhook"},
		{name: "GitLab Self-Managed uses the private host", gitlab: "https://gitlab.acme.example", want: "https://nullify.acme.example/api/core/gitlab/webhook"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var v chartValues
			v.Advanced.SCM.GitLab.BaseURL, v.Exposure.Webhooks.Host = tt.gitlab, "hooks.acme.example"

			require.Equal(t, tt.want, v.gitlabWebhookURL("https://nullify.acme.example/api"))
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

// TestConnectionSettingsNameTheURLsBeforeTheInstall checks the list that
// the setup preview prints, so that the GitHub App and the GitLab webhook
// get their URLs before the install.
func TestConnectionSettingsNameTheURLsBeforeTheInstall(t *testing.T) {
	t.Run("GitHub App with Dex and a public webhook host", func(t *testing.T) {
		var v chartValues
		v.GitHub.Enabled, v.GitHub.ExistingSecret, v.Webhooks = true, "nullify-github-app", "direct"
		v.Identity.Mode = "dex"
		v.Exposure.Webhooks.Host = "hooks.acme.example"
		v.facts.PublicURL = map[string]string{"ui": "https://nullify.acme.example", "dex": "https://dex.acme.example"}

		lines := connectionSettings(&v)

		require.Equal(t, []string{
			"GitHub App webhook URL: https://hooks.acme.example/api/core/github/webhook (its secret is key webhook-secret of Secret nullify-github-app)",
			redirectStep(&v, "https://nullify.acme.example/api"),
		}, lines)
		require.Contains(t, lines[1], "https://dex.acme.example/dex/callback")
	})

	t.Run("GitLab token path on the public webhook host", func(t *testing.T) {
		var v chartValues
		v.Webhooks, v.Identity.Mode = "direct", "oidc"
		v.Advanced.SCM.GitLab = scmProvider{Enabled: true, ExistingSecret: "nullify-gitlab"}
		v.Exposure.Webhooks.Host = "hooks.acme.example"
		v.facts.PublicURL = map[string]string{"ui": "https://nullify.acme.example"}

		lines := connectionSettings(&v)

		require.Contains(t, lines, "GitLab webhook URL (token path): https://hooks.acme.example/api/core/gitlab/webhook")
	})

	t.Run("GitLab token path without a webhook host stays on the API", func(t *testing.T) {
		var v chartValues
		v.facts.PublicURL = map[string]string{"api": "https://nullify.acme.example/api"}

		require.Equal(t, "https://nullify.acme.example/api/core/gitlab/webhook", v.gitlabWebhookURL("https://nullify.acme.example/api"))
	})
}

// TestConfigInitNamesTheCallbacksOfTheSignInMode checks the GitHub App
// steps of config init: with Dex the App has the Dex callback only; with
// OIDC the API redirects belong at the identity provider, not in the App.
func TestConfigInitNamesTheCallbacksOfTheSignInMode(t *testing.T) {
	a := profileAnswers["minimal"]
	a.domain, a.identityMode = "acme.example", "dex"

	out := a.nextSteps(testKube())

	require.Contains(t, out, "callback URL https://dex.acme.example/dex/callback")
	require.NotContains(t, out, "/api/auth/oidc/callback")

	a.identityMode, a.oidcIssuer = "oidc", "https://idp.acme.example"

	out = a.nextSteps(testKube())

	require.Contains(t, out, "Identity provider https://idp.acme.example: register the redirect URIs https://acme.example/api/auth/oidc/callback and https://acme.example/api/auth/cli/callback")
	require.NotContains(t, out, "/dex/callback")
}

func TestNoteUnusedWebhookHost(t *testing.T) {
	tests := []struct {
		name string
		host string
		base string
		want string
	}{
		{name: "GitHub.com uses the flag", host: "hooks.acme.example", base: "https://github.com"},
		{name: "no flag", base: "https://github.acme.example"},
		{name: "GitHub Enterprise Server", host: "hooks.acme.example", base: "https://github.acme.example",
			want: "Note: --webhook-host hooks.acme.example is not used: GitHub Enterprise Server at https://github.acme.example sends its events to the private host of the release.\n"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var out bytes.Buffer

			noteUnusedWebhookHost(&out, tt.host, tt.base)

			require.Equal(t, tt.want, out.String())
		})
	}
}
