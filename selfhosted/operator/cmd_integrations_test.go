package operator

import (
	"bytes"
	"encoding/json"
	"maps"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"strings"
	"testing"

	"github.com/spf13/cobra"
	"github.com/stretchr/testify/require"
)

func testIntegrationEnv(mode string) integrationEnv {
	values := &chartValues{Domain: "nullify.example.com"}
	values.Identity.Mode = mode
	computed := map[string]any{
		"advanced": map[string]any{"integrations": map[string]any{"slack": map[string]any{"scopes": "app_mentions:read,chat:write"}}},
		"identity": map[string]any{"roleMapping": []any{map[string]any{"group": "security", "role": "member"}}},
	}
	return integrationEnv{values: values, computed: computed, domain: "nullify.example.com", api: "https://nullify.example.com/api", webhook: "https://hooks.example.com"}
}

func specNamed(specs []integrationSpec, name string) integrationSpec {
	return specs[slices.IndexFunc(specs, func(spec integrationSpec) bool { return spec.name == name })]
}

func TestIntegrationPlans(t *testing.T) {
	tests := []struct {
		name         string
		spec         integrationSpec
		mode         string
		answers      map[string]string
		adminGroup   string
		adminSubject string
		apply        bool
		wantRegister []string
		wantValues   map[string]any
		wantErr      error
	}{
		{name: "linear", spec: specNamed(integrationSpecs, "linear"),
			wantRegister: []string{"Callback URL: https://nullify.example.com/api/admin/integrations/linear/oauth/callback",
				"Webhook URL: https://hooks.example.com/api/core/linear/webhook (data change events Issues and Comments)"}},
		{name: "gitlab", spec: specNamed(integrationSpecs, "gitlab"),
			wantRegister: []string{"Redirect URI: https://nullify.example.com/api/admin/integrations/gitlab/connect/callback", "Scopes: api, read_repository, write_repository", "Confidential: on"}},
		{name: "teams has no inbound address", spec: specNamed(integrationSpecs, "teams")},
		{name: "jira with the id of the app", spec: specNamed(integrationSpecs, "jira"),
			answers: map[string]string{"forge-app-id": "0b0e2b1c", "install-url": "https://developer.atlassian.com/console/install/0b0e2b1c?signature=x"},
			wantRegister: []string{"Forge app remote: https://hooks.example.com (the app files of scripts/jira-app.sh hold it)",
				"OAuth 2.0 callback URL: https://nullify.example.com/api/admin/integrations/jira/oauth/callback", "OAuth 2.0 scopes (Jira API): read:jira-user, read:permission:jira"}},
		{name: "jira with the link of another app", spec: specNamed(integrationSpecs, "jira"),
			answers: map[string]string{"forge-app-id": "0b0e2b1c", "install-url": "https://developer.atlassian.com/console/install/ffff"}, wantErr: ErrInvalidOption},
		{name: "entra with an admin group", spec: specNamed(ssoSpecs, "entra"), mode: "oidc", answers: map[string]string{"tenant-id": "tid"}, adminGroup: "g-admins",
			wantRegister: []string{"Redirect URI (browser): https://nullify.example.com/api/auth/oidc/callback", "Redirect URI (CLI): https://nullify.example.com/api/auth/cli/callback"},
			wantValues: map[string]any{"identity.mode": "oidc", "identity.issuerURL": "https://login.microsoftonline.com/tid/v2.0", "identity.scopes": oidcRefreshScopes,
				"identity.requiredClaims": map[string]any{"tid": "tid"},
				"identity.roleMapping":    []any{map[string]any{"group": "security", "role": "member"}, map[string]any{"group": "g-admins", "role": "admin"}}}},
		{name: "entra with an admin subject", spec: specNamed(ssoSpecs, "entra"), mode: "oidc", answers: map[string]string{"tenant-id": "tid"}, adminSubject: "oid-1",
			wantRegister: []string{"Redirect URI (browser): https://nullify.example.com/api/auth/oidc/callback", "Redirect URI (CLI): https://nullify.example.com/api/auth/cli/callback"},
			wantValues: map[string]any{"identity.mode": "oidc", "identity.issuerURL": "https://login.microsoftonline.com/tid/v2.0", "identity.scopes": oidcRefreshScopes,
				"identity.requiredClaims": map[string]any{"tid": "tid"}, "admin.subject": "oid-1", "identity.claims.subject": "oid"}},
		{name: "entra without an administrator previews", spec: specNamed(ssoSpecs, "entra"), mode: "oidc", answers: map[string]string{"tenant-id": "tid"},
			wantRegister: []string{"Redirect URI (browser): https://nullify.example.com/api/auth/oidc/callback", "Redirect URI (CLI): https://nullify.example.com/api/auth/cli/callback"},
			wantValues: map[string]any{"identity.mode": "oidc", "identity.issuerURL": "https://login.microsoftonline.com/tid/v2.0", "identity.scopes": oidcRefreshScopes,
				"identity.requiredClaims": map[string]any{"tid": "tid"}}},
		{name: "entra without an administrator stops at --apply", spec: specNamed(ssoSpecs, "entra"), answers: map[string]string{"tenant-id": "tid"}, apply: true, wantErr: ErrInvalidOption},
		{name: "entra without a tenant or az previews the manual steps", spec: specNamed(ssoSpecs, "entra"), mode: "oidc", adminGroup: "g",
			wantRegister: []string{"Redirect URI (browser): https://nullify.example.com/api/auth/oidc/callback", "Redirect URI (CLI): https://nullify.example.com/api/auth/cli/callback"},
			wantValues: map[string]any{"identity.mode": "oidc", "identity.scopes": oidcRefreshScopes,
				"identity.roleMapping": []any{map[string]any{"group": "security", "role": "member"}, map[string]any{"group": "g", "role": "admin"}}}},
		{name: "google keeps the people of the domain", spec: specNamed(ssoSpecs, "google"), mode: "oidc", answers: map[string]string{"google-domain": "example.com"},
			wantRegister: []string{"Redirect URI (browser): https://nullify.example.com/api/auth/oidc/callback", "Redirect URI (CLI): https://nullify.example.com/api/auth/cli/callback"},
			wantValues:   map[string]any{"identity.mode": "oidc", "identity.issuerURL": "https://accounts.google.com", "identity.scopes": oidcRefreshScopes, "identity.requiredClaims": map[string]any{"hd": "example.com"}}},
		{name: "google without a domain", spec: specNamed(ssoSpecs, "google"), wantErr: ErrInvalidOption},
		{name: "keycloak gives a refresh token without offline_access", spec: specNamed(ssoSpecs, "keycloak"), mode: "oidc", answers: map[string]string{"issuer": "https://kc.example.com/realms/acme"},
			wantRegister: []string{"Redirect URI (browser): https://nullify.example.com/api/auth/oidc/callback", "Redirect URI (CLI): https://nullify.example.com/api/auth/cli/callback"},
			wantValues:   map[string]any{"identity.mode": "oidc", "identity.issuerURL": "https://kc.example.com/realms/acme"}},
		{name: "okta with the org", spec: specNamed(ssoSpecs, "okta"), mode: "oidc", answers: map[string]string{},
			wantErr: ErrInvalidOption},
		{name: "oidc without an issuer", spec: specNamed(ssoSpecs, "oidc"), wantErr: ErrInvalidOption},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			o := &integrationOptions{adminGroup: tt.adminGroup, adminSubject: tt.adminSubject, apply: tt.apply}
			for flag, value := range tt.answers {
				*o.answer(flag) = value
			}

			plan, err := tt.spec.plan(testIntegrationEnv(tt.mode), o)

			require.ErrorIs(t, err, tt.wantErr)
			require.Equal(t, tt.wantRegister, plan.register)
			require.Equal(t, tt.wantValues, plan.values)
		})
	}
}

func TestOktaPlanIssuer(t *testing.T) {
	tests := []struct {
		name       string
		org        string
		issuer     string
		wantIssuer any
		wantErr    error
	}{
		{name: "the default authorization server of the org", org: "https://acme.okta.com/", wantIssuer: "https://acme.okta.com/oauth2/default"},
		{name: "an issuer of the flag", org: "https://acme.okta.com", issuer: "https://acme.okta.com/oauth2/aus1", wantIssuer: "https://acme.okta.com/oauth2/aus1"},
		{name: "an org that is not https", org: "acme.okta.com", wantErr: ErrInvalidOption},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			o := &integrationOptions{oktaOrg: tt.org}
			*o.answer("issuer") = tt.issuer

			plan, err := oktaPlan(testIntegrationEnv("oidc"), o)

			require.ErrorIs(t, err, tt.wantErr)
			require.Equal(t, tt.wantIssuer, plan.values["identity.issuerURL"])
		})
	}
}

func TestSlackManifestLink(t *testing.T) {
	plan, err := slackPlan(testIntegrationEnv("dex"), &integrationOptions{})
	require.NoError(t, err)
	link, err := url.Parse(plan.open)
	require.NoError(t, err)
	var manifest struct {
		OAuth struct {
			RedirectURLs []string `json:"redirect_urls"`
			Scopes       struct {
				Bot []string `json:"bot"`
			} `json:"scopes"`
		} `json:"oauth_config"`
		Settings struct {
			Events struct {
				RequestURL string   `json:"request_url"`
				BotEvents  []string `json:"bot_events"`
			} `json:"event_subscriptions"`
		} `json:"settings"`
	}

	require.NoError(t, json.Unmarshal([]byte(link.Query().Get("manifest_json")), &manifest))

	require.Equal(t, "https://api.slack.com/apps?new_app=1&manifest_json="+url.QueryEscape(link.Query().Get("manifest_json")), plan.open)
	require.Equal(t, []string{"https://nullify.example.com/api/admin/integrations/slack/oauth/callback"}, manifest.OAuth.RedirectURLs)
	require.Equal(t, []string{"app_mentions:read", "chat:write"}, manifest.OAuth.Scopes.Bot)
	require.Equal(t, "https://hooks.example.com/api/core/slack/webhook", manifest.Settings.Events.RequestURL)
	require.Equal(t, slackBotEvents, manifest.Settings.Events.BotEvents)
}

func routeEnv(platform, mode, class string, computed map[string]any) integrationEnv {
	values := &chartValues{Platform: platform}
	values.Ingress.Mode, values.Ingress.ClassName = mode, class
	return integrationEnv{values: values, computed: computed}
}

func TestWebhookRoute(t *testing.T) {
	traefikPeers := []any{map[string]any{"namespaceSelector": map[string]any{"matchLabels": map[string]any{"kubernetes.io/metadata.name": "traefik"}}}}
	lbPeers := []any{map[string]any{"ipBlock": map[string]any{"cidr": "203.0.113.0/24"}}, map[string]any{"ipBlock": map[string]any{"cidr": "198.51.100.7/32"}}}
	tests := []struct {
		name        string
		env         integrationEnv
		o           integrationOptions
		want        map[string]any
		wantMissing []string
		wantNotes   int
		wantErr     error
	}{
		{name: "onprem with Traefik and no route flags names each flag", env: routeEnv("onprem", "ingress", "traefik", nil), o: integrationOptions{webhookHost: "hooks.example.com"},
			want: map[string]any{"exposure.webhooks.host": "hooks.example.com", "ingress.allowFrom": traefikPeers},
			wantMissing: []string{"--webhook-ingress-class <IngressClass of your internet-facing ingress controller> (platform onprem has no public class)",
				"--webhook-allow-from <CIDRs of the internet-facing load balancer, or of the Pods of its controller>"}, wantNotes: 1},
		{name: "onprem with Traefik and the route flags", env: routeEnv("onprem", "ingress", "traefik", nil),
			o: integrationOptions{webhookHost: "hooks.example.com", webhookClass: "traefik-public", webhookAllowFrom: "203.0.113.0/24, 198.51.100.7/32", ingressPeerNamespace: "traefik-private"},
			want: map[string]any{"exposure.webhooks.host": "hooks.example.com", "exposure.webhooks.className": "traefik-public", "exposure.webhooks.allowFrom": lbPeers,
				"ingress.allowFrom": []any{map[string]any{"namespaceSelector": map[string]any{"matchLabels": map[string]any{"kubernetes.io/metadata.name": "traefik-private"}}}}}},
		{name: "a release that has the class and the peers", env: routeEnv("onprem", "ingress", "traefik", map[string]any{"exposure": map[string]any{"webhooks": map[string]any{"className": "traefik-public", "allowFrom": lbPeers}}}),
			o: integrationOptions{webhookHost: "hooks.example.com"}, want: map[string]any{"exposure.webhooks.host": "hooks.example.com", "ingress.allowFrom": traefikPeers}, wantNotes: 1},
		{name: "gke derives the class and the peers", env: routeEnv("gke", "ingress", "gce-internal", nil), o: integrationOptions{webhookHost: "hooks.example.com"},
			want: map[string]any{"exposure.webhooks.host": "hooks.example.com"}},
		{name: "eks needs the peers of the ALB", env: routeEnv("eks", "ingress", "alb", nil), o: integrationOptions{webhookHost: "hooks.example.com"},
			want: map[string]any{"exposure.webhooks.host": "hooks.example.com"}, wantMissing: []string{"--webhook-allow-from <CIDRs of the internet-facing load balancer, or of the Pods of its controller>"}},
		{name: "gateway mode needs the internet-facing Gateway", env: routeEnv("onprem", "gateway", "", nil), o: integrationOptions{webhookHost: "hooks.example.com", webhookAllowFrom: "203.0.113.0/24"},
			want:        map[string]any{"exposure.webhooks.host": "hooks.example.com", "exposure.webhooks.allowFrom": lbPeers[:1]},
			wantMissing: []string{"--webhook-gateway-parent <namespace/name of the internet-facing Gateway>"}},
		{name: "an address that is not a DNS name", env: routeEnv("gke", "ingress", "gce-internal", nil), o: integrationOptions{webhookHost: "https://hooks.example.com"}, want: map[string]any{}, wantErr: ErrInvalidOption},
		{name: "every address of the internet", env: routeEnv("eks", "ingress", "alb", nil), o: integrationOptions{webhookHost: "hooks.example.com", webhookAllowFrom: "0.0.0.0/0"},
			want: map[string]any{"exposure.webhooks.host": "hooks.example.com"}, wantErr: ErrInvalidOption},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			values := map[string]any{}

			missing, notes, err := webhookRoute(&tt.o, tt.env, values)

			require.ErrorIs(t, err, tt.wantErr)
			require.Equal(t, tt.want, values)
			require.Equal(t, tt.wantMissing, missing)
			require.Len(t, notes, tt.wantNotes)
		})
	}
}

func TestAskIntegrationInputsWithoutATerminal(t *testing.T) {
	t.Setenv("TEST_SLACK_SIGNING", "signing-value")
	tests := []struct {
		name    string
		answers map[string]string
		known   map[string]string
		want    map[string][]byte
		wantErr error
	}{
		{name: "flags and env: references", answers: map[string]string{"client-id": "123.456", "client-secret": "secret-value", "signing-secret": "env:TEST_SLACK_SIGNING"},
			want: map[string][]byte{"client-secret": []byte("secret-value"), "signing-secret": []byte("signing-value")}},
		{name: "a secret that the command got itself", answers: map[string]string{"client-id": "123.456", "signing-secret": "env:TEST_SLACK_SIGNING"},
			known: map[string]string{"client-secret": "made"}, want: map[string][]byte{"client-secret": []byte("made"), "signing-secret": []byte("signing-value")}},
		{name: "missing answers", answers: map[string]string{"client-id": "123.456"}, wantErr: ErrInvalidOption},
		{name: "an env: reference to nothing", answers: map[string]string{"client-id": "123.456", "client-secret": "env:TEST_NOT_SET_ANYWHERE", "signing-secret": "x"}, wantErr: ErrInvalidOption},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			o := &integrationOptions{known: tt.known}
			for flag, value := range tt.answers {
				*o.answer(flag) = value
			}

			data, err := askIntegrationInputs(specNamed(integrationSpecs, "slack"), o, nil)

			require.ErrorIs(t, err, tt.wantErr)
			require.Equal(t, tt.want, data)
		})
	}
}

func TestOktaCreateApp(t *testing.T) {
	t.Setenv("TEST_OKTA_TOKEN", "okta-token")
	tests := []struct {
		name         string
		status       int
		body         string
		wantClientID string
		wantKnown    map[string]string
		wantErr      error
	}{
		{name: "Okta creates the application", status: http.StatusOK, body: `{"id":"0oa1","credentials":{"oauthClient":{"client_id":"0oaclient","client_secret":"made-secret"}}}`,
			wantClientID: "0oaclient", wantKnown: map[string]string{"client-secret": "made-secret"}},
		{name: "Okta refuses the token", status: http.StatusForbidden, body: `{}`, wantErr: ErrInvalidOption},
		{name: "an application without a secret", status: http.StatusOK, body: `{"id":"0oa1","credentials":{"oauthClient":{"client_id":"0oaclient"}}}`, wantErr: ErrInvalidOption},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var got map[string]any
			var auth string
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
				auth = req.Header.Get("Authorization")
				_ = json.NewDecoder(req.Body).Decode(&got)
				w.WriteHeader(tt.status)
				_, _ = w.Write([]byte(tt.body))
			}))
			t.Cleanup(server.Close)
			stderr := &bytes.Buffer{}
			cmd := &cobra.Command{}
			cmd.SetErr(stderr)
			o := &integrationOptions{oktaToken: "env:TEST_OKTA_TOKEN"}

			err := oktaCreateApp(t.Context(), cmd, server.Client(), server.URL, "https://nullify.example.com/api", o)

			require.ErrorIs(t, err, tt.wantErr)
			require.Equal(t, "SSWS okta-token", auth)
			require.Equal(t, oktaJSON(t, oktaAppRequest("https://nullify.example.com/api")), got)
			require.Equal(t, tt.wantClientID, *o.answer("client-id"))
			require.Equal(t, tt.wantKnown, o.known)
			require.NotContains(t, stderr.String(), "made-secret")
		})
	}
}

func oktaJSON(t *testing.T, value any) map[string]any {
	t.Helper()
	raw, err := json.Marshal(value)
	require.NoError(t, err)
	var out map[string]any
	require.NoError(t, json.Unmarshal(raw, &out))
	return out
}

func TestIntegrationPreview(t *testing.T) {
	route := map[string]any{"exposure.webhooks.host": "hooks.example.com"}
	tests := []struct {
		name        string
		answers     map[string]string
		wantValues  map[string]string
		wantMissing []string
		wantRender  []string
	}{
		{name: "every answer is a flag", answers: map[string]string{"client-id": "lin-client", "client-secret": "lin-secret-value", "webhook-signing-secret": "lin-signing-value"},
			wantValues: map[string]string{"advanced.integrations.linear.clientId": "lin-client", "advanced.integrations.linear.existingSecret": "nullify-linear", "exposure.webhooks.host": "hooks.example.com"},
			wantRender: []string{"advanced.integrations.linear.clientId", "advanced.integrations.linear.existingSecret", "exposure.webhooks.host"}},
		{name: "a setting that --apply asks for shows its flag, and the render checks the route", answers: map[string]string{},
			wantValues:  map[string]string{"advanced.integrations.linear.clientId": "<from --client-id>", "advanced.integrations.linear.existingSecret": "nullify-linear", "exposure.webhooks.host": "hooks.example.com"},
			wantMissing: []string{"--client-id", "--client-secret", "--webhook-signing-secret"}, wantRender: []string{"exposure.webhooks.host"}},
		{name: "a secret that --apply asks for keeps the whole render", answers: map[string]string{"client-id": "lin-client"},
			wantValues:  map[string]string{"advanced.integrations.linear.clientId": "lin-client", "advanced.integrations.linear.existingSecret": "nullify-linear", "exposure.webhooks.host": "hooks.example.com"},
			wantMissing: []string{"--client-secret", "--webhook-signing-secret"}, wantRender: []string{"advanced.integrations.linear.clientId", "advanced.integrations.linear.existingSecret", "exposure.webhooks.host"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			spec := specNamed(integrationSpecs, "linear")
			o := &integrationOptions{}
			for flag, value := range tt.answers {
				*o.answer(flag) = value
			}
			plan, err := spec.plan(testIntegrationEnv("dex"), o)
			require.NoError(t, err)
			extra := maps.Clone(route)
			addPlanValues(extra, spec, plan, o, "nullify-linear")
			out := &bytes.Buffer{}

			preview := integrationPreview(spec, plan, "nullify-linear", o, extra)
			printIntegrationPlan(out, spec, preview)
			raw, err := json.Marshal(preview)
			require.NoError(t, err)

			require.Equal(t, tt.wantValues, preview.Values)
			require.Equal(t, tt.wantMissing, preview.Missing)
			require.Equal(t, tt.wantRender, sortedKeys(previewValues(extra, spec, o)))
			require.Equal(t, []string{"client-secret", "webhook-signing-secret"}, preview.SecretKeys)
			require.NotContains(t, out.String()+string(raw), "lin-secret-value")
			require.NotContains(t, out.String()+string(raw), "lin-signing-value")
		})
	}
}

func TestOptionalSteps(t *testing.T) {
	tests := []struct {
		name       string
		webhooks   string
		mode       string
		gitlab     bool
		wantGitHub string
		wantSSO    bool
		wantGitLab bool
	}{
		{name: "relay with oidc sign-in needs nothing of the App", webhooks: "relay", mode: "oidc"},
		{name: "relay with Dex needs the callback", webhooks: "relay", mode: "dex", wantSSO: true,
			wantGitHub: "Make sure that the GitHub App has the callback URL of Dex of this install: nullify selfhosted bootstrap prints them."},
		{name: "direct webhooks with oidc need the webhook URL", webhooks: "direct", mode: "oidc", gitlab: true, wantGitLab: true,
			wantGitHub: "Make sure that the GitHub App has the webhook URL of this install: nullify selfhosted bootstrap prints them."},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			values := &chartValues{Webhooks: tt.webhooks}
			values.Identity.Mode = tt.mode
			values.Advanced.SCM.GitLab.Enabled = tt.gitlab

			steps := strings.Join(optionalSteps(values), "\n")

			require.Equal(t, tt.wantGitHub, githubAppStep(values))
			require.Contains(t, steps, "nullify selfhosted integrations create slack")
			require.Equal(t, tt.wantSSO, strings.Contains(steps, "nullify selfhosted sso create <entra|okta|google|keycloak|oidc>"))
			require.Equal(t, tt.wantGitLab, strings.Contains(steps, "nullify selfhosted integrations create gitlab"))
		})
	}
}

func TestEntraManualSteps(t *testing.T) {
	tests := []struct {
		name      string
		mode      string
		tenant    string
		admin     string
		wantSteps []string
	}{
		{name: "the flags that are missing", mode: "oidc", wantSteps: []string{
			"Give --admin-group <object id of a group> or --admin-subject <object id of a person>: Entra sends no verified email, so --apply refuses without one.",
			"Give --tenant-id <Entra tenant id> (on the Overview page of Microsoft Entra ID), or --use-az to register the application with the Azure CLI; on a terminal, --apply asks for it."}},
		{name: "every flag given", mode: "oidc", tenant: "tid", admin: "g"},
		{name: "a release on Dex says that Dex sign-in stops", mode: "dex", tenant: "tid", admin: "g", wantSteps: []string{dexReplaced(testIntegrationEnv("dex"))}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			o := &integrationOptions{adminGroup: tt.admin}
			*o.answer("tenant-id") = tt.tenant

			plan, err := entraPlan(testIntegrationEnv(tt.mode), o)

			require.ErrorIs(t, err, nil)
			require.Subset(t, plan.steps, tt.wantSteps)
			require.Len(t, plan.steps, 4+len(tt.wantSteps))
		})
	}
}

func TestConfirmReplaceDex(t *testing.T) {
	tests := []struct {
		name       string
		mode       string
		apply      bool
		replaceDex bool
		wantErr    error
	}{
		{name: "a preview", mode: "dex"},
		{name: "--apply on a release that uses Dex", mode: "dex", apply: true, wantErr: ErrInvalidOption},
		{name: "--apply with --replace-dex", mode: "dex", apply: true, replaceDex: true},
		{name: "--apply on a release that uses oidc", mode: "oidc", apply: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			o := &integrationOptions{apply: tt.apply, replaceDex: tt.replaceDex}

			err := confirmReplaceDex(specNamed(ssoSpecs, "okta"), testIntegrationEnv(tt.mode), o, nil)

			require.ErrorIs(t, err, tt.wantErr)
		})
	}
}
