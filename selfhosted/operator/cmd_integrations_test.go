package operator

import (
	"bytes"
	"encoding/json"
	"fmt"
	"maps"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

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

func TestPlanOfEachIntegration(t *testing.T) {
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
		{name: "teams gives the bot its messaging endpoint", spec: specNamed(integrationSpecs, "teams"),
			wantRegister: []string{"Messaging endpoint of the bot: https://hooks.example.com/api/core/teams/messages"}},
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
			wantValues: map[string]any{"identity.mode": "oidc", "identity.scopes": oidcRefreshScopes, "identity.issuerURL": "https://login.microsoftonline.com/<from --tenant-id>/v2.0",
				"identity.roleMapping": []any{map[string]any{"group": "security", "role": "member"}, map[string]any{"group": "g", "role": "admin"}}}},
		{name: "google keeps the people of the domain", spec: specNamed(ssoSpecs, "google"), mode: "oidc", answers: map[string]string{"google-domain": "example.com"},
			wantRegister: []string{"Redirect URI (browser): https://nullify.example.com/api/auth/oidc/callback", "Redirect URI (CLI): https://nullify.example.com/api/auth/cli/callback"},
			wantValues:   map[string]any{"identity.mode": "oidc", "identity.issuerURL": "https://accounts.google.com", "identity.scopes": oidcRefreshScopes, "identity.requiredClaims": map[string]any{"hd": "example.com"}}},
		{name: "google without a domain", spec: specNamed(ssoSpecs, "google"), wantErr: ErrInvalidOption},
		{name: "keycloak gives a refresh token without offline_access", spec: specNamed(ssoSpecs, "keycloak"), mode: "oidc", answers: map[string]string{"issuer": "https://kc.example.com/realms/acme"},
			wantRegister: []string{"Redirect URI (browser): https://nullify.example.com/api/auth/oidc/callback", "Redirect URI (CLI): https://nullify.example.com/api/auth/cli/callback"},
			wantValues:   map[string]any{"identity.mode": "oidc", "identity.issuerURL": "https://kc.example.com/realms/acme"}},
		{name: "okta without an org or issuer", spec: specNamed(ssoSpecs, "okta"), mode: "oidc", answers: map[string]string{},
			wantErr: ErrInvalidOption},
		{name: "oidc without an issuer", spec: specNamed(ssoSpecs, "oidc"), wantErr: ErrInvalidOption},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			o := &integrationOptions{adminGroup: tt.adminGroup, adminSubject: tt.adminSubject, integrationRun: integrationRun{apply: tt.apply}}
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

func TestJiraStepNamesTheFolder(t *testing.T) {
	plan, err := jiraPlan(testIntegrationEnv("dex"), &integrationOptions{appDir: "my-app"})

	require.ErrorIs(t, err, nil)
	require.Contains(t, plan.hand[0], "In the folder my-app, run forge login")
}

func TestSlackManifestLink(t *testing.T) {
	plan, err := slackPlan(testIntegrationEnv("dex"), &integrationOptions{})
	require.ErrorIs(t, err, nil)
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
			Interactivity struct {
				Enabled    bool   `json:"is_enabled"`
				RequestURL string `json:"request_url"`
			} `json:"interactivity"`
		} `json:"settings"`
	}

	require.NoError(t, json.Unmarshal([]byte(link.Query().Get("manifest_json")), &manifest))

	require.Equal(t, "https://api.slack.com/apps?new_app=1&manifest_json="+url.QueryEscape(link.Query().Get("manifest_json")), plan.open)
	require.Equal(t, []string{"https://nullify.example.com/api/admin/integrations/slack/oauth/callback"}, manifest.OAuth.RedirectURLs)
	require.Equal(t, []string{"app_mentions:read", "chat:write"}, manifest.OAuth.Scopes.Bot)
	require.Equal(t, "https://hooks.example.com/api/core/slack/webhook", manifest.Settings.Events.RequestURL)
	require.Equal(t, []string{"app_mention", "app_uninstalled", "member_joined_channel", "member_left_channel", "message.channels", "message.groups", "message.im", "message.mpim", "tokens_revoked"}, manifest.Settings.Events.BotEvents)
	require.True(t, manifest.Settings.Interactivity.Enabled)
	require.Equal(t, "https://hooks.example.com/api/core/slack/interactivity", manifest.Settings.Interactivity.RequestURL)
}

func routeEnv(platform, mode, class string, computed map[string]any) integrationEnv {
	values := &chartValues{Platform: platform}
	values.Ingress.Mode, values.Ingress.ClassName = mode, class
	return integrationEnv{values: values, computed: computed}
}

func TestWebhookRoute(t *testing.T) {
	traefikPeers := []any{map[string]any{"namespaceSelector": map[string]any{"matchLabels": map[string]any{"kubernetes.io/metadata.name": "traefik"}}}}
	publicOff := routeEnv("gke", "ingress", "gce-internal", nil)
	publicOff.values.Exposure.Webhooks.Public = false
	lbPeers := []any{map[string]any{"ipBlock": map[string]any{"cidr": "203.0.113.0/24"}}, map[string]any{"ipBlock": map[string]any{"cidr": "198.51.100.7/32"}}}
	tests := []struct {
		name        string
		env         integrationEnv
		o           integrationRun
		want        map[string]any
		wantMissing []string
		wantNotes   int
		wantErr     error
	}{
		{name: "onprem with Traefik and no route flags names each flag", env: routeEnv("onprem", "ingress", "traefik", nil), o: integrationRun{webhookHost: "hooks.example.com"},
			want: map[string]any{"exposure.webhooks.host": "hooks.example.com", "ingress.allowFrom": traefikPeers},
			wantMissing: []string{"--webhook-ingress-class <IngressClass of your internet-facing ingress controller> (platform onprem has no public class)",
				"--webhook-allow-from <CIDRs of the internet-facing load balancer, or of the Pods of its controller>"}, wantNotes: 1},
		{name: "onprem with Traefik and the route flags", env: routeEnv("onprem", "ingress", "traefik", nil),
			o: integrationRun{webhookHost: "hooks.example.com", webhookClass: "traefik-public", webhookAllowFrom: "203.0.113.0/24, 198.51.100.7/32", ingressPeerNamespace: "traefik-private"},
			want: map[string]any{"exposure.webhooks.host": "hooks.example.com", "exposure.webhooks.className": "traefik-public", "exposure.webhooks.allowFrom": lbPeers,
				"ingress.allowFrom": []any{map[string]any{"namespaceSelector": map[string]any{"matchLabels": map[string]any{"kubernetes.io/metadata.name": "traefik-private"}}}}}},
		{name: "a release that has the class and the peers", env: routeEnv("onprem", "ingress", "traefik", map[string]any{"exposure": map[string]any{"webhooks": map[string]any{"className": "traefik-public", "allowFrom": lbPeers}}}),
			o: integrationRun{webhookHost: "hooks.example.com"}, want: map[string]any{"exposure.webhooks.host": "hooks.example.com", "ingress.allowFrom": traefikPeers}, wantNotes: 1},
		{name: "a release with the public route off gets it again", env: publicOff, o: integrationRun{webhookHost: "hooks.example.com"},
			want: map[string]any{"exposure.webhooks.host": "hooks.example.com", "exposure.webhooks.public": "auto"}, wantNotes: 1},
		{name: "gke derives the class and the peers", env: routeEnv("gke", "ingress", "gce-internal", nil), o: integrationRun{webhookHost: "hooks.example.com"},
			want: map[string]any{"exposure.webhooks.host": "hooks.example.com"}},
		{name: "eks needs the peers of the ALB", env: routeEnv("eks", "ingress", "alb", nil), o: integrationRun{webhookHost: "hooks.example.com"},
			want: map[string]any{"exposure.webhooks.host": "hooks.example.com"}, wantMissing: []string{"--webhook-allow-from <CIDRs of the internet-facing load balancer, or of the Pods of its controller>"}},
		{name: "gateway mode needs the internet-facing Gateway", env: routeEnv("onprem", "gateway", "", nil), o: integrationRun{webhookHost: "hooks.example.com", webhookAllowFrom: "203.0.113.0/24"},
			want:        map[string]any{"exposure.webhooks.host": "hooks.example.com", "exposure.webhooks.allowFrom": lbPeers[:1]},
			wantMissing: []string{"--webhook-gateway-parent <namespace/name of the internet-facing Gateway>"}},
		{name: "an address that is not a DNS name", env: routeEnv("gke", "ingress", "gce-internal", nil), o: integrationRun{webhookHost: "https://hooks.example.com"}, want: map[string]any{}, wantErr: ErrInvalidOption},
		{name: "every address of the internet", env: routeEnv("eks", "ingress", "alb", nil), o: integrationRun{webhookHost: "hooks.example.com", webhookAllowFrom: "0.0.0.0/0"},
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
	secretFile := filepath.Join(t.TempDir(), "client-secret.txt")
	require.NoError(t, os.WriteFile(secretFile, []byte("file-secret\n"), 0o600))
	tests := []struct {
		name    string
		answers map[string]string
		known   map[string]string
		want    map[string][]byte
		wantErr error
	}{
		{name: "file: and env: references", answers: map[string]string{"client-id": "123.456", "client-secret": "file:" + secretFile, "signing-secret": "env:TEST_SLACK_SIGNING"},
			want: map[string][]byte{"client-secret": []byte("file-secret"), "signing-secret": []byte("signing-value")}},
		{name: "a secret that the command got itself", answers: map[string]string{"client-id": "123.456", "signing-secret": "env:TEST_SLACK_SIGNING"},
			known: map[string]string{"client-secret": "made"}, want: map[string][]byte{"client-secret": []byte("made"), "signing-secret": []byte("signing-value")}},
		{name: "missing answers keep the ones that are given", answers: map[string]string{"client-id": "123.456", "signing-secret": "env:TEST_SLACK_SIGNING"},
			want: map[string][]byte{"signing-secret": []byte("signing-value")}, wantErr: ErrPersonNeeded},
		{name: "an env: reference to nothing", answers: map[string]string{"client-id": "123.456", "client-secret": "env:TEST_NOT_SET_ANYWHERE", "signing-secret": "env:TEST_SLACK_SIGNING"},
			want: map[string][]byte{}, wantErr: ErrInvalidOption},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			o := &integrationOptions{known: tt.known}
			for flag, value := range tt.answers {
				*o.answer(flag) = value
			}

			data, err := askIntegrationInputs(specNamed(integrationSpecs, "slack"), integrationPlan{}, o, nil)

			require.ErrorIs(t, err, tt.wantErr)
			require.Equal(t, tt.want, data)
		})
	}
}

// fakeOkta serves the Okta Apps API calls of oktaEnsureApp, and records the
// paths and the bodies of the writes.
type fakeOkta struct {
	listed  string
	secrets string
	refuse  bool
	writes  []string
	created map[string]any
}

func (f *fakeOkta) ServeHTTP(w http.ResponseWriter, req *http.Request) {
	if req.Header.Get("Authorization") != "SSWS okta-token" || f.refuse {
		w.WriteHeader(http.StatusForbidden)
		return
	}
	switch {
	case req.Method == http.MethodGet && req.URL.Path == "/api/v1/apps":
		_, _ = w.Write([]byte(f.listed))
	case req.Method == http.MethodPost && req.URL.Path == "/api/v1/apps":
		f.writes = append(f.writes, req.URL.Path)
		_ = json.NewDecoder(req.Body).Decode(&f.created)
		_, _ = w.Write([]byte(`{"id":"0oanew","label":"Nullify","signOnMode":"OPENID_CONNECT","credentials":{"oauthClient":{"client_id":"0oaclientnew","client_secret":"made-secret"}}}`))
	case req.Method == http.MethodGet && req.URL.Path == "/api/v1/apps/0oa1/credentials/secrets":
		_, _ = w.Write([]byte(f.secrets))
	case req.Method == http.MethodPost && req.URL.Path == "/api/v1/apps/0oa1/credentials/secrets":
		f.writes = append(f.writes, req.URL.Path)
		_, _ = w.Write([]byte(`{"id":"ocs1","client_secret":"rotated-secret","status":"ACTIVE"}`))
	default:
		w.WriteHeader(http.StatusNotFound)
	}
}

func TestOktaEnsureApp(t *testing.T) {
	t.Setenv("TEST_OKTA_TOKEN", "okta-token")
	const assign = "assign the application Nullify to your people in Okta, Assignments."
	nullifyApp := `{"id":"0oa1","label":"Nullify","signOnMode":"OPENID_CONNECT","credentials":{"oauthClient":{"client_id":"0oaclient"}},"settings":{"oauthClient":{"redirect_uris":["https://nullify.example.com/api/auth/oidc/callback"]}}}`
	tests := []struct {
		name         string
		listed       string
		secrets      string
		refuse       bool
		clientID     string
		existing     map[string][]byte
		token        string
		wantWrites   []string
		wantClientID string
		wantKnown    map[string]string
		wantNext     []string
		wantErr      error
	}{
		{name: "no application: Okta creates it", listed: `[{"id":"0oa9","label":"Other","signOnMode":"OPENID_CONNECT"}]`, token: "env:TEST_OKTA_TOKEN",
			wantWrites: []string{"/api/v1/apps"}, wantClientID: "0oaclientnew", wantKnown: map[string]string{"client-secret": "made-secret"}, wantNext: []string{assign}},
		{name: "the application and the secret of the release are reused", listed: "[" + nullifyApp + "]", token: "env:TEST_OKTA_TOKEN",
			clientID: "0oaclient", existing: map[string][]byte{"client-secret": []byte("kept-secret")},
			wantClientID: "0oaclient", wantKnown: map[string]string{"client-secret": "kept-secret"}, wantNext: []string{assign}},
		{name: "the application is reused with a new secret when the release has none for it", listed: "[" + nullifyApp + "]", secrets: `[{"id":"ocs0"}]`, token: "env:TEST_OKTA_TOKEN",
			clientID: "0oaother", existing: map[string][]byte{"client-secret": []byte("other-secret")},
			wantWrites: []string{"/api/v1/apps/0oa1/credentials/secrets"}, wantClientID: "0oaclient", wantKnown: map[string]string{"client-secret": "rotated-secret"}, wantNext: []string{assign}},
		{name: "an application with two client secrets gets no third", listed: "[" + nullifyApp + "]", secrets: `[{"id":"ocs0"},{"id":"ocs1"}]`, token: "env:TEST_OKTA_TOKEN",
			clientID: "0oaother", existing: map[string][]byte{"client-secret": []byte("other-secret")}, wantErr: ErrInvalidOption},
		{name: "two applications of the name", listed: "[" + nullifyApp + "," + strings.Replace(nullifyApp, "0oa1", "0oa2", 1) + "]", token: "env:TEST_OKTA_TOKEN", wantErr: ErrInvalidOption},
		{name: "an application with the redirect URIs of another install is refused", listed: "[" + strings.Replace(nullifyApp, "nullify.example.com", "staging.example.com", 1) + "]", secrets: `[{"id":"ocs0"}]`, token: "env:TEST_OKTA_TOKEN", wantErr: ErrInvalidOption},
		{name: "the application of the release is reused after a change of domain", listed: "[" + strings.Replace(nullifyApp, "nullify.example.com", "old.example.com", 1) + "]", token: "env:TEST_OKTA_TOKEN",
			clientID: "0oaclient", existing: map[string][]byte{"client-secret": []byte("kept-secret")},
			wantClientID: "0oaclient", wantKnown: map[string]string{"client-secret": "kept-secret"}, wantNext: []string{assign, "at https://okta.example.com, on the General tab of application 0oa1, add the sign-in redirect URIs https://nullify.example.com/api/auth/oidc/callback and https://nullify.example.com/api/auth/cli/callback. Sign-in fails until it has them."}},
		{name: "Okta refuses the token", refuse: true, token: "env:TEST_OKTA_TOKEN", wantErr: ErrInvalidOption},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			fake := &fakeOkta{listed: tt.listed, secrets: tt.secrets, refuse: tt.refuse}
			server := httptest.NewTLSServer(fake)
			t.Cleanup(server.Close)
			stderr := &bytes.Buffer{}
			cmd := &cobra.Command{}
			cmd.SetErr(stderr)
			o := &integrationOptions{tokens: oktaToken(tt.token), clientID: tt.clientID, existing: tt.existing}

			err := oktaEnsureApp(t.Context(), cmd, server.Client(), server.URL, "https://nullify.example.com/api", o, oktaAccess{})

			require.ErrorIs(t, err, tt.wantErr)
			require.Equal(t, tt.wantWrites, fake.writes)
			require.Equal(t, tt.wantClientID, *o.answer("client-id"))
			require.Equal(t, tt.wantKnown, o.known)
			for i := range o.next {
				o.next[i] = strings.Replace(o.next[i], server.URL, "https://okta.example.com", 1)
			}
			require.Equal(t, tt.wantNext, o.next)
			require.NotContains(t, stderr.String(), "made-secret")
			require.NotContains(t, stderr.String(), "rotated-secret")
		})
	}
}

func TestOktaCreatesTheNullifyApplication(t *testing.T) {
	t.Setenv("TEST_OKTA_TOKEN", "okta-token")
	fake := &fakeOkta{listed: "[]"}
	server := httptest.NewTLSServer(fake)
	t.Cleanup(server.Close)
	cmd := &cobra.Command{}
	cmd.SetErr(&bytes.Buffer{})

	err := oktaEnsureApp(t.Context(), cmd, server.Client(), server.URL, "https://nullify.example.com/api", &integrationOptions{tokens: oktaToken("env:TEST_OKTA_TOKEN")}, oktaAccess{})

	require.ErrorIs(t, err, nil)

	require.Equal(t, oktaJSON(t, oktaAppRequest("https://nullify.example.com/api")), fake.created)
}

func TestOktaStepsWithAToken(t *testing.T) {
	tests := []struct {
		name      string
		mode      string
		wantSteps []string
	}{
		{name: "a release that signs in through Dex", mode: "dex", wantSteps: []string{dexReplaced(testIntegrationEnv("dex")),
			"With --apply, this command creates the OIDC web application Nullify through the Okta Apps API with --okta-api-token, with the redirect URIs and the authorization code and refresh token grants, or reuses the application of that name. It assigns the groups of identity.roleMapping to the application and adds the groups claim to the authorization server."}},
		{name: "a release on oidc", mode: "oidc", wantSteps: []string{
			"With --apply, this command creates the OIDC web application Nullify through the Okta Apps API with --okta-api-token, with the redirect URIs and the authorization code and refresh token grants, or reuses the application of that name. It assigns the groups of identity.roleMapping to the application and adds the groups claim to the authorization server."}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			plan, err := oktaPlan(testIntegrationEnv(tt.mode), &integrationOptions{oktaOrg: "https://acme.okta.com", tokens: oktaToken("env:OKTA_API_TOKEN")})

			require.ErrorIs(t, err, nil)
			require.Equal(t, tt.wantSteps, plan.steps)
		})
	}
}

func TestTeamsOnAReleaseWithAzureDevOps(t *testing.T) {
	ado := func(secret string) integrationEnv {
		e := testIntegrationEnv("oidc")
		e.values.Advanced.SCM.AzureDevOps.Enabled, e.values.Advanced.SCM.AzureDevOps.ExistingSecret = true, secret
		e.computed["advanced"].(map[string]any)["scm"] = map[string]any{"azureDevOps": map[string]any{"tenantId": "tid", "clientId": "ado-client"}}
		return e
	}
	tests := []struct {
		name       string
		env        integrationEnv
		clientID   string
		teamsCLI   bool
		wantShared string
		wantTenant string
		wantClient string
		wantNext   string
		wantErr    error
	}{
		{name: "the bot takes the application and the Secret of Azure DevOps", env: ado("nullify-azure-devops"), wantShared: "nullify-azure-devops", wantTenant: "tid", wantClient: "ado-client", wantNext: "--tenant-id tid --appid ado-client --endpoint https://hooks.example.com/api/core/teams/messages"},
		{name: "Azure DevOps without a Secret", env: ado(""), wantTenant: "tid", wantClient: "ado-client", wantNext: "--tenant-id tid --appid ado-client --endpoint https://hooks.example.com/api/core/teams/messages"},
		{name: "another client id", env: ado("nullify-azure-devops"), clientID: "other", wantTenant: "tid", wantClient: "other", wantErr: ErrInvalidOption},
		{name: "the Teams CLI would register a second application", env: ado("nullify-azure-devops"), teamsCLI: true, wantErr: ErrInvalidOption},
		{name: "no Azure DevOps", env: testIntegrationEnv("oidc"), wantNext: "app package"},
		{name: "the Teams CLI makes the app", env: testIntegrationEnv("oidc"), teamsCLI: true, wantNext: "central channel"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			o := &integrationOptions{useTeamsCLI: tt.teamsCLI}
			*o.answer("client-id") = tt.clientID

			plan, err := teamsPlan(tt.env, o)

			require.ErrorIs(t, err, tt.wantErr)
			require.Equal(t, tt.wantShared, plan.sharedSecret)
			require.Equal(t, tt.wantTenant, *o.answer("tenant-id"))
			require.Equal(t, tt.wantClient, *o.answer("client-id"))
			require.Contains(t, strings.Join(plan.next, "\n"), tt.wantNext)
		})
	}
}

func TestWithSharedSecretAsksForNoKey(t *testing.T) {
	spec := withSharedSecret(specNamed(integrationSpecs, "teams"), integrationPlan{sharedSecret: "nullify-azure-devops"})

	require.Empty(t, spec.secretKeys())
	require.Equal(t, []string{"client-secret"}, specNamed(integrationSpecs, "teams").secretKeys())
}

func TestEntraPreviewWithAzRendersOnlyTheRoute(t *testing.T) {
	spec := specNamed(ssoSpecs, "entra")
	o := &integrationOptions{useAz: true, adminGroup: "g"}
	plan, err := entraPlan(testIntegrationEnv("oidc"), o)
	require.ErrorIs(t, err, nil)
	values := map[string]any{}
	addPlanValues(values, spec, plan, o, oidcSecret)

	preview := integrationPreview(spec, plan, oidcSecret, o, values)

	require.Equal(t, "https://login.microsoftonline.com/<this command gets it>/v2.0", preview.Values["identity.issuerURL"])
	require.Equal(t, "<this command gets it>", preview.Values["identity.clientId"])
	require.Empty(t, previewValues(values, spec, o))
}

func TestAzEnsureApp(t *testing.T) {
	const (
		exact  = "az ad app list --filter displayName eq 'Nullify' --query [].appId --output tsv"
		create = "az ad app create --display-name Nullify --sign-in-audience AzureADMyOrg --query appId --output tsv --web-redirect-uris https://nullify.example.com/callback"
		update = "az ad app update --id app-1 --web-redirect-uris https://nullify.example.com/callback"
		show   = "az ad app show --id app-1 --query web.redirectUris[] --output tsv"
		reset  = "az ad app credential reset --id %s --append --display-name nullify --years 1 --query password --output tsv"
		spList = "az ad sp list --filter appId eq '%s' --query [].id --output tsv"
	)
	for _, tc := range []struct {
		name      string
		appName   string
		clientID  string
		secret    string
		found     string
		prefixed  string
		principal string
		redirects string
		wantApp   azApp
		wantCalls []string
		wantErr   error
	}{
		{name: "no application makes one with a service principal and a secret", appName: "Nullify",
			wantApp:   azApp{id: "app-new", principal: "sp-new", secret: "new-secret"},
			wantCalls: []string{exact, create, fmt.Sprintf(spList, "app-new"), "az ad sp create --id app-new --query id --output tsv", fmt.Sprintf(reset, "app-new")}},
		{name: "an application whose name only starts with the name is not used", appName: "Nullify", prefixed: "app-bot",
			wantApp:   azApp{id: "app-new", principal: "sp-new", secret: "new-secret"},
			wantCalls: []string{exact, create, fmt.Sprintf(spList, "app-new"), "az ad sp create --id app-new --query id --output tsv", fmt.Sprintf(reset, "app-new")}},
		{name: "one application of the name gets the settings and a new secret", appName: "Nullify", found: "app-1", principal: "sp-1", redirects: "https://nullify.example.com/callback",
			wantApp:   azApp{id: "app-1", principal: "sp-1", secret: "new-secret", reused: true},
			wantCalls: []string{exact, show, update, fmt.Sprintf(spList, "app-1"), fmt.Sprintf(reset, "app-1")}},
		{name: "an application with the redirect URIs of another install is refused", appName: "Nullify", found: "app-1", principal: "sp-1", clientID: "app-2", secret: "kept", redirects: "https://staging.example.com/callback",
			wantCalls: []string{exact, show}, wantErr: ErrInvalidOption},
		{name: "the redirect URIs of a shared application stay", appName: "Nullify", found: "app-1", principal: "sp-1", redirects: "https://staging.example.com/callback\nhttps://nullify.example.com/callback",
			wantApp:   azApp{id: "app-1", principal: "sp-1", secret: "new-secret", reused: true},
			wantCalls: []string{exact, show, update + " https://staging.example.com/callback", fmt.Sprintf(spList, "app-1"), fmt.Sprintf(reset, "app-1")}},
		{name: "the application of the release keeps the secret of the release", appName: "Nullify", found: "app-1", principal: "sp-1", clientID: "app-1", secret: "kept", redirects: "https://staging.example.com/callback",
			wantApp:   azApp{id: "app-1", principal: "sp-1", secret: "kept", reused: true},
			wantCalls: []string{exact, show, update + " https://staging.example.com/callback", fmt.Sprintf(spList, "app-1")}},
		{name: "two applications of the name are refused", appName: "Nullify", found: "app-1\napp-2",
			wantCalls: []string{exact}, wantErr: ErrInvalidOption},
		{name: "a quote in the name is escaped in the filter", appName: "Nullify's", found: "app-1\napp-2",
			wantCalls: []string{"az ad app list --filter displayName eq 'Nullify''s' --query [].appId --output tsv"}, wantErr: ErrInvalidOption},
	} {
		t.Run(tc.name, func(t *testing.T) {
			calls := fakeTools(t, []response{
				{match: "az ad app list --filter*", out: tc.found},
				{match: "az ad app list --display-name*", out: tc.prefixed},
				{match: "az ad app create*", out: "app-new"},
				{match: "az ad app show*", out: tc.redirects},
				{match: "az ad app update*"},
				{match: "az ad sp list*", out: tc.principal},
				{match: "az ad sp create*", out: "sp-new"},
				{match: "az ad app credential reset*", out: "new-secret"},
			})
			require.NoError(t, os.WriteFile(filepath.Join(filepath.Dir(calls), "az"), []byte(fakeTool), 0o700))

			app, err := azEnsureApp(t.Context(), tc.appName, tc.clientID, []byte(tc.secret), "https://nullify.example.com/callback")

			require.ErrorIs(t, err, tc.wantErr)
			app.expires = time.Time{}
			require.Equal(t, tc.wantApp, app)
			logged, _ := os.ReadFile(calls)
			require.Equal(t, tc.wantCalls, strings.Split(strings.TrimSpace(string(logged)), "\n"))
		})
	}
}

func TestRotationText(t *testing.T) {
	app := azApp{id: "app-1", expires: time.Date(2027, 12, 21, 0, 0, 0, 0, time.UTC)}

	got := rotationText(&integrationOptions{app: "entra"}, app)

	require.Equal(t, "The client secret of Entra application app-1 expires on 2027-12-21, and the integration stops then. Before that date, run: nullify selfhosted integrations setup entra --rotate --entra-use-az --apply", got)
}

func oktaToken(input string) map[string]*string {
	return map[string]*string{oktaTokenFlag: &input}
}

func TestSecretSnapshotRestorePatch(t *testing.T) {
	tests := []struct {
		name     string
		snapshot secretSnapshot
		want     map[string]any
	}{
		{name: "a Secret that the change made is deleted", snapshot: secretSnapshot{name: "nullify-slack", keys: []string{"client-secret"}}},
		{name: "a key that the Secret had gets its value again, a new key goes", snapshot: secretSnapshot{name: "nullify-oidc", found: true,
			data: map[string][]byte{"client-secret": []byte("old")}, keys: []string{"client-secret", "signing-secret"}},
			want: map[string]any{"data": map[string]any{"client-secret": "b2xk", "signing-secret": nil}}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			require.Equal(t, tt.want, tt.snapshot.restorePatch())
		})
	}
}

func TestWriteSecretKeys(t *testing.T) {
	const (
		getSlack    = "kubectl --namespace nullify get secret nullify-slack --ignore-not-found -o json"
		getLinear   = "kubectl --namespace nullify get secret nullify-linear --ignore-not-found -o json"
		patchSlack  = "kubectl --namespace nullify patch secret nullify-slack --type merge --patch-file <file>"
		createNew   = "kubectl --namespace nullify create -f -"
		deleteNew   = "kubectl --namespace nullify delete secret nullify-linear --ignore-not-found"
		slackSecret = `{"metadata":{"name":"nullify-slack"},"data":{"client-secret":"b2xk"}}`
	)
	writes := []secretWrite{
		{name: "nullify-slack", data: map[string][]byte{"client-secret": []byte("new")}},
		{name: "nullify-linear", data: map[string][]byte{"client-secret": []byte("new")}},
	}
	for _, tc := range []struct {
		name       string
		createExit int
		deleteExit int
		wantCalls  []string
		wantText   string
		wantErr    error
	}{
		{name: "every Secret is written",
			wantCalls: []string{getSlack, getLinear, getSlack, patchSlack, getLinear, createNew}},
		{name: "a failed write gives the written Secrets their earlier keys", createExit: 1,
			wantCalls: []string{getSlack, getLinear, getSlack, patchSlack, getLinear, createNew, patchSlack, deleteNew},
			wantText:  "Secret nullify-slack, nullify-linear has its earlier keys again.", wantErr: ErrCommand},
		{name: "a failed restore says which Secret keeps the new keys", createExit: 1, deleteExit: 1,
			wantCalls: []string{getSlack, getLinear, getSlack, patchSlack, getLinear, createNew, patchSlack, deleteNew},
			wantText:  "the new keys stay in Secret nullify-linear", wantErr: ErrCommand},
	} {
		t.Run(tc.name, func(t *testing.T) {
			calls := fakeTools(t, []response{
				{match: "kubectl*get secret nullify-slack*", out: slackSecret},
				{match: "kubectl*get secret nullify-linear*"},
				{match: "kubectl*patch secret*"},
				{match: "kubectl*create -f -", exit: tc.createExit},
				{match: "kubectl*delete secret*", out: `secret "nullify-linear" deleted`, exit: tc.deleteExit},
			})
			k := &kube{namespace: "nullify", release: "nullify", stdout: &bytes.Buffer{}, stderr: &bytes.Buffer{}}

			_, err := writeSecretKeys(t.Context(), k, writes)

			require.ErrorIs(t, err, tc.wantErr)
			require.Contains(t, fmt.Sprint(err), tc.wantText)
			logged, _ := os.ReadFile(calls)
			require.Equal(t, tc.wantCalls, strings.Split(strings.TrimSpace(regexp.MustCompile(`--patch-file \S+`).ReplaceAllString(string(logged), "--patch-file <file>")), "\n"))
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

func TestPreviewOfAnIntegration(t *testing.T) {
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
			require.ErrorIs(t, err, nil)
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
		{name: "relay needs the webhook URL too", webhooks: "relay", mode: "oidc",
			wantGitHub: "Make sure that the GitHub App has the webhook URL of this install: nullify selfhosted bootstrap prints them."},
		{name: "relay with Dex needs the callback too", webhooks: "relay", mode: "dex", wantSSO: true,
			wantGitHub: "Make sure that the GitHub App has the webhook URL and the callback URL of Dex of this install: nullify selfhosted bootstrap prints them."},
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
			require.Contains(t, steps, "nullify selfhosted integrations setup, with one or more of slack linear teams jira")
			require.Equal(t, tt.wantSSO, strings.Contains(steps, "nullify selfhosted integrations setup <entra|okta|google|keycloak|oidc>"))
			require.Equal(t, tt.wantGitLab, strings.Contains(steps, "jira gitlab"))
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
			o := &integrationOptions{integrationRun: integrationRun{apply: tt.apply}, replaceDex: tt.replaceDex}

			err := confirmReplaceDex(specNamed(ssoSpecs, "okta"), testIntegrationEnv(tt.mode), o, nil)

			require.ErrorIs(t, err, tt.wantErr)
		})
	}
}

func TestChangedSecretWrites(t *testing.T) {
	current := map[string]map[string][]byte{
		"nullify-slack": {"client-secret": []byte("cs"), "signing-secret": []byte("ss"), "other": []byte("o")},
	}
	tests := []struct {
		name          string
		writes        []secretWrite
		wantChanged   []secretWrite
		wantUnchanged []string
	}{
		{name: "the same keys and values write nothing", writes: []secretWrite{{name: "nullify-slack", data: map[string][]byte{"client-secret": []byte("cs"), "signing-secret": []byte("ss")}}},
			wantUnchanged: []string{"nullify-slack"}},
		{name: "a new value is written", writes: []secretWrite{{name: "nullify-slack", data: map[string][]byte{"client-secret": []byte("new"), "signing-secret": []byte("ss")}}},
			wantChanged: []secretWrite{{name: "nullify-slack", data: map[string][]byte{"client-secret": []byte("new"), "signing-secret": []byte("ss")}}}},
		{name: "a new key is written", writes: []secretWrite{{name: "nullify-slack", data: map[string][]byte{"webhook-secret": []byte("w")}}},
			wantChanged: []secretWrite{{name: "nullify-slack", data: map[string][]byte{"webhook-secret": []byte("w")}}}},
		{name: "a Secret that does not exist is written", writes: []secretWrite{{name: "nullify-linear", data: map[string][]byte{"client-secret": []byte("cs")}}},
			wantChanged: []secretWrite{{name: "nullify-linear", data: map[string][]byte{"client-secret": []byte("cs")}}}},
		{name: "a write whose keys are not known yet is not unchanged", writes: []secretWrite{{name: "nullify-slack", data: map[string][]byte{}}},
			wantChanged: []secretWrite{{name: "nullify-slack", data: map[string][]byte{}}}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			changed, unchanged := changedSecretWrites(tt.writes, current)

			require.Equal(t, tt.wantChanged, changed)
			require.Equal(t, tt.wantUnchanged, unchanged)
		})
	}
}
