package operator

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"maps"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/spf13/cobra"
	"github.com/stretchr/testify/require"
)

// fakeVendor answers the calls to every vendor host without a network. A key
// is "METHOD host/path"; each call takes the next answer of its key, and the
// last one stays.
type fakeVendor struct {
	answers map[string][]vendorAnswer
	calls   []string
	bodies  []string
	headers []http.Header
}

// vendorAnswer is one answer. $request in its body is the body of the request.
type vendorAnswer struct {
	status   int
	body     string
	location string
}

func answer(body string) []vendorAnswer { return []vendorAnswer{{status: http.StatusOK, body: body}} }

func (f *fakeVendor) RoundTrip(r *http.Request) (*http.Response, error) {
	key := r.Method + " " + r.URL.Host + r.URL.Path
	raw := []byte{}
	if r.Body != nil {
		raw, _ = io.ReadAll(r.Body)
	}
	f.calls, f.bodies, f.headers = append(f.calls, key), append(f.bodies, string(raw)), append(f.headers, r.Header)
	recorder := httptest.NewRecorder()
	next := vendorAnswer{status: http.StatusNotFound, body: "{}"}
	if queue := f.answers[key]; len(queue) > 0 {
		next = queue[0]
		f.answers[key] = queue[min(len(queue)-1, 1):]
	}
	recorder.Header().Set("Location", next.location)
	recorder.WriteHeader(next.status)
	_, _ = recorder.WriteString(strings.ReplaceAll(next.body, "$request", string(raw)))
	return recorder.Result(), nil
}

func quietCommand() (*cobra.Command, *bytes.Buffer) {
	cmd, out := &cobra.Command{}, &bytes.Buffer{}
	cmd.SetOut(out)
	cmd.SetErr(out)
	return cmd, out
}

func TestSlackApp(t *testing.T) {
	t.Setenv("TEST_SLACK_TOKEN", "xoxe-config-token")
	const create, update = "POST slack.com/api/apps.manifest.create", "POST slack.com/api/apps.manifest.update"
	const made = `{"ok":true,"app_id":"A1","credentials":{"client_id":"1.2","client_secret":"made-secret","signing_secret":"made-signing"}}`
	stored := map[string][]byte{"client-secret": []byte("kept"), "signing-secret": []byte("kept-signing")}
	appA1 := map[string]string{"app-id": "A1"}
	tests := []struct {
		name       string
		existing   map[string][]byte
		ids        map[string]string
		clientID   string
		rotate     bool
		rotated    bool
		answers    map[string][]vendorAnswer
		wantCalls  []string
		wantClient string
		wantIDs    map[string]string
		wantKnown  map[string]string
		wantText   string
		wantErr    error
	}{
		{name: "no app: Slack creates it", answers: map[string][]vendorAnswer{create: answer(made)}, wantCalls: []string{create}, wantClient: "1.2",
			wantIDs: map[string]string{"app-id": "A1"}, wantKnown: map[string]string{"client-secret": "made-secret", "signing-secret": "made-signing"}},
		{name: "the app of an earlier run is reused", existing: stored, ids: appA1, clientID: "1.2", wantIDs: appA1},
		{name: "the new secrets of an interrupted rotation are used", existing: stored, ids: appA1, clientID: "1.2", rotate: true, rotated: true, wantIDs: appA1},
		{name: "an app whose secrets are lost needs a person", ids: appA1, clientID: "1.2", wantIDs: appA1, wantText: "https://api.slack.com/apps/A1/general", wantErr: ErrPersonNeeded},
		{name: "an app that a person made gets no second one", existing: map[string][]byte{"client-secret": []byte("kept")}, clientID: "9.9", wantText: "9.9", wantErr: ErrInvalidOption},
		{name: "Slack makes new secrets only on its page", existing: stored, ids: appA1, clientID: "1.2", rotate: true, wantIDs: appA1,
			wantText: "https://api.slack.com/apps/A1/general", wantErr: ErrPersonNeeded},
		{name: "a token that expired", answers: map[string][]vendorAnswer{create: answer(`{"ok":false,"error":"token_expired"}`)}, wantCalls: []string{create},
			wantText: "make a new one at the end of https://api.slack.com/apps", wantErr: ErrInvalidOption},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			fake := &fakeVendor{answers: tt.answers}
			o := &integrationOptions{app: "slack", existing: tt.existing, ids: maps.Clone(tt.ids), rotated: tt.rotated, clientID: tt.clientID, integrationRun: integrationRun{client: &http.Client{Transport: fake}, rotate: tt.rotate}}
			*o.token(slackTokenFlag) = "env:TEST_SLACK_TOKEN"
			_, out := quietCommand()

			err := slackEnsureApp(t.Context(), out, slackManifest("https://api/callback", "https://hooks/events", "https://hooks/buttons", "chat:write"), o)

			require.ErrorIs(t, err, tt.wantErr)
			require.Contains(t, fmt.Sprint(err), tt.wantText)
			require.Equal(t, tt.wantCalls, fake.calls)
			require.Equal(t, tt.wantClient, *o.answer("client-id"))
			require.Equal(t, tt.wantIDs, o.ids)
			require.Equal(t, tt.wantKnown, o.known)
			require.NotContains(t, strings.Join(fake.bodies, ""), "request_url", "Slack checks the request URL, and the release cannot answer yet")
			require.NotContains(t, out.String()+fmt.Sprint(err), "made-secret")
			require.NotContains(t, out.String()+fmt.Sprint(err), "xoxe-config-token")
		})
	}

	fake := &fakeVendor{answers: map[string][]vendorAnswer{update: answer(`{"ok":true,"app_id":"A1"}`)}}
	o := &integrationOptions{app: "slack", ids: map[string]string{"app-id": "A1"}, integrationRun: integrationRun{client: &http.Client{Transport: fake}}}
	*o.token(slackTokenFlag) = "env:TEST_SLACK_TOKEN"
	require.NoError(t, slackUpdateApp(t.Context(), io.Discard, slackManifest("https://api/callback", "https://hooks/events", "https://hooks/buttons", "chat:write"), o))
	form, err := url.ParseQuery(fake.bodies[0])
	require.NoError(t, err)
	require.Equal(t, "A1", form.Get("app_id"))
	require.Contains(t, form.Get("manifest"), `"request_url":"https://hooks/events"`)
	require.Contains(t, form.Get("manifest"), `"app_home":{"messages_tab_enabled":true,"messages_tab_read_only_enabled":false}`)
	require.Equal(t, "Bearer xoxe-config-token", fake.headers[0].Get("Authorization"))
}

func TestGitLabEnsureApp(t *testing.T) {
	t.Setenv("TEST_GITLAB_TOKEN", "glpat-token")
	const (
		redirect = "https://nullify.example.com/api/callback"
		instance = "gitlab.example.com/api/v4/applications"
		group    = "gitlab.example.com/api/v4/groups/acme/applications"
		listed   = `[{"id":1,"application_id":"other","application_name":"Nullify","callback_url":"https://elsewhere"},{"id":7,"application_id":"app-7","application_name":"Nullify","callback_url":"` + redirect + `"}]`
	)
	made := answer(`{"id":8,"application_id":"app-8","secret":"made-secret"}`)
	tests := []struct {
		name       string
		group      string
		existing   map[string][]byte
		clientID   string
		answers    map[string][]vendorAnswer
		wantCalls  []string
		wantClient string
		wantKnown  map[string]string
		wantText   string
		wantErr    error
	}{
		{name: "a group without the application gets one", group: "acme", answers: map[string][]vendorAnswer{"GET " + group: answer("[]"), "POST " + group: made},
			wantCalls: []string{"GET " + group, "POST " + group}, wantClient: "app-8", wantKnown: map[string]string{"client-secret": "made-secret"}},
		{name: "the application and the secret of the release are reused", existing: map[string][]byte{"client-secret": []byte("kept")}, clientID: "app-7",
			answers: map[string][]vendorAnswer{"GET " + instance: answer(listed)}, wantCalls: []string{"GET " + instance}, wantClient: "app-7", wantKnown: map[string]string{"client-secret": "kept"}},
		{name: "an application of the instance without a known secret gets a new one", answers: map[string][]vendorAnswer{"GET " + instance: answer(listed),
			"POST " + instance + "/7/renew-secret": answer(`{"id":7,"application_id":"app-7","secret":"renewed-secret"}`)},
			wantCalls: []string{"GET " + instance, "POST " + instance + "/7/renew-secret"}, wantClient: "app-7", wantKnown: map[string]string{"client-secret": "renewed-secret"}},
		{name: "an application of a group needs a person for a new secret", group: "acme", answers: map[string][]vendorAnswer{"GET " + group: answer(listed)},
			wantCalls: []string{"GET " + group}, wantText: "https://gitlab.example.com/groups/acme/-/settings/applications", wantErr: ErrPersonNeeded},
		{name: "GitLab without the API of a group", group: "acme", wantCalls: []string{"GET " + group}, wantText: "GitLab 19.6 or later", wantErr: ErrInvalidOption},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			fake := &fakeVendor{answers: tt.answers}
			o := &integrationOptions{app: "gitlab", existing: tt.existing, clientID: tt.clientID, integrationRun: integrationRun{client: &http.Client{Transport: fake}}}
			*o.token(gitlabTokenFlag) = "env:TEST_GITLAB_TOKEN"
			_, out := quietCommand()

			err := gitlabEnsureApp(t.Context(), out, "https://gitlab.example.com", tt.group, redirect, o)

			require.ErrorIs(t, err, tt.wantErr)
			require.Contains(t, fmt.Sprint(err), tt.wantText)
			require.Equal(t, tt.wantCalls, fake.calls)
			require.Equal(t, tt.wantClient, *o.answer("client-id"))
			require.Equal(t, tt.wantKnown, o.known)
			require.NotContains(t, out.String()+fmt.Sprint(err), "made-secret")
			require.NotContains(t, out.String()+fmt.Sprint(err), "glpat-token")
		})
	}
}

func TestKeycloakEnsureClient(t *testing.T) {
	t.Setenv("TEST_KEYCLOAK_TOKEN", "admin-token")
	const clients = "keycloak.example.com/admin/realms/acme/clients"
	const secret = clients + "/uuid-1/client-secret"
	found := answer(`[{"id":"uuid-1","redirectUris":["https://nullify.example.com/api/auth/oidc/callback"]}]`)
	tests := []struct {
		name      string
		issuer    string
		rotate    bool
		existing  map[string][]byte
		clientID  string
		answers   map[string][]vendorAnswer
		wantCalls []string
		wantKnown map[string]string
		// wantReplaced is true when Keycloak refuses the earlier secret.
		wantReplaced bool
		wantErr      error
	}{
		{name: "a new client keeps the secret that Keycloak made", issuer: "https://keycloak.example.com/realms/acme",
			answers:   map[string][]vendorAnswer{"GET " + clients: append(answer("[]"), found...), "POST " + clients: {{status: http.StatusCreated}}, "GET " + secret: answer(`{"value":"made-secret"}`)},
			wantCalls: []string{"GET " + clients, "POST " + clients, "GET " + clients, "GET " + secret}, wantKnown: map[string]string{"client-secret": "made-secret"}},
		{name: "the client and the secret of the release are reused", issuer: "https://keycloak.example.com/realms/acme", clientID: "nullify", existing: map[string][]byte{"client-secret": []byte("kept")},
			answers: map[string][]vendorAnswer{"GET " + clients: found}, wantCalls: []string{"GET " + clients}, wantKnown: map[string]string{"client-secret": "kept"}},
		{name: "--rotate makes a new secret", issuer: "https://keycloak.example.com/realms/acme", rotate: true, clientID: "nullify", existing: map[string][]byte{"client-secret": []byte("kept")},
			answers: map[string][]vendorAnswer{"GET " + clients: found, "POST " + secret: answer(`{"value":"rotated-secret"}`)}, wantCalls: []string{"GET " + clients, "POST " + secret},
			wantKnown: map[string]string{"client-secret": "rotated-secret"}, wantReplaced: true},
		{name: "a client whose secret the release lost keeps it", issuer: "https://keycloak.example.com/realms/acme",
			answers: map[string][]vendorAnswer{"GET " + clients: found, "GET " + secret: answer(`{"value":"made-secret"}`)}, wantCalls: []string{"GET " + clients, "GET " + secret},
			wantKnown: map[string]string{"client-secret": "made-secret"}},
		{name: "the client of another install keeps its secret", issuer: "https://keycloak.example.com/realms/acme",
			answers:   map[string][]vendorAnswer{"GET " + clients: answer(`[{"id":"uuid-1","redirectUris":["https://staging.example.com/api/auth/oidc/callback"]}]`)},
			wantCalls: []string{"GET " + clients}, wantErr: ErrInvalidOption},
		{name: "an administrator token that Keycloak refuses", issuer: "https://keycloak.example.com/realms/acme",
			answers: map[string][]vendorAnswer{"GET " + clients: {{status: http.StatusForbidden}}}, wantCalls: []string{"GET " + clients}, wantErr: ErrInvalidOption},
		{name: "an issuer without a realm gets no token", issuer: "https://keycloak.example.com", wantErr: ErrInvalidOption},
		{name: "an issuer without TLS gets no token", issuer: "http://keycloak.example.com/realms/acme", wantErr: ErrInvalidOption},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			fake := &fakeVendor{answers: tt.answers}
			o := &integrationOptions{app: "keycloak", existing: tt.existing, clientID: tt.clientID, integrationRun: integrationRun{client: &http.Client{Transport: fake}, rotate: tt.rotate}}
			*o.token(keycloakTokenFlag) = "env:TEST_KEYCLOAK_TOKEN"
			_, out := quietCommand()

			err := keycloakEnsureClient(t.Context(), out, tt.issuer, "https://nullify.example.com/api", o)

			require.ErrorIs(t, err, tt.wantErr)
			require.Equal(t, tt.wantCalls, fake.calls)
			require.Equal(t, tt.wantKnown, o.known)
			require.Equal(t, tt.wantReplaced, o.replaced)
			require.NotContains(t, out.String()+fmt.Sprint(err), "made-secret")
		})
	}
}

func TestVendorCallNeedsTLS(t *testing.T) {
	fake := &fakeVendor{}

	_, err := vendorCall(t.Context(), &http.Client{Transport: fake}, http.MethodGet, "http://gitlab.example.com/api/v4/applications", map[string]string{"PRIVATE-TOKEN": "secret-token"}, nil, nil)

	require.ErrorIs(t, err, ErrInvalidOption)
	require.Empty(t, fake.calls)
}

func TestVendorCallSendsNoTokenToARedirect(t *testing.T) {
	fake := &fakeVendor{answers: map[string][]vendorAnswer{"GET vendor.example.com/apps": {{status: http.StatusFound, body: "leaked-answer", location: "https://vendor.example.com/elsewhere"}}}}

	status, err := vendorCall(t.Context(), &http.Client{Transport: fake}, http.MethodGet, "https://vendor.example.com/apps", map[string]string{"Authorization": "Bearer secret-token"}, nil, nil)

	require.ErrorIs(t, err, ErrInvalidOption)
	require.Equal(t, http.StatusFound, status)
	require.Len(t, fake.calls, 1)
	require.NotContains(t, err.Error(), "leaked-answer")
}

func TestOktaGiveAccess(t *testing.T) {
	const (
		groups = "GET acme.okta.com/api/v1/groups"
		assign = "PUT acme.okta.com/api/v1/apps/0oa1/groups/g1"
		claims = "acme.okta.com/api/v1/authorizationServers/default/claims"
	)
	group := answer(`[{"id":"g0","profile":{"name":"nullify-admins-old"}},{"id":"g1","profile":{"name":"nullify-admins"}}]`)
	tests := []struct {
		name      string
		access    oktaAccess
		answers   map[string][]vendorAnswer
		wantCalls []string
		wantSteps []string
	}{
		{name: "the group and its claim", access: oktaAccess{issuer: "https://acme.okta.com/oauth2/default", groups: []string{"nullify-admins"}},
			answers:   map[string][]vendorAnswer{groups: group, assign: answer("{}"), "GET " + claims: answer("[]"), "POST " + claims: {{status: http.StatusCreated, body: "{}"}}},
			wantCalls: []string{groups, assign, "GET " + claims, "POST " + claims}},
		{name: "a claim that does not name a mapped group is a step for a person", access: oktaAccess{issuer: "https://acme.okta.com/oauth2/default", groups: []string{"nullify-admins"}},
			answers:   map[string][]vendorAnswer{groups: group, assign: answer("{}"), "GET " + claims: answer(`[{"name":"groups","claimType":"IDENTITY","valueType":"GROUPS","group_filter_type":"REGEX","value":"^(old-admins)$"}]`)},
			wantCalls: []string{groups, assign, "GET " + claims}, wantSteps: []string{"does not match nullify-admins"}},
		{name: "a claim that names the group stays", access: oktaAccess{issuer: "https://acme.okta.com/oauth2/default", groups: []string{"nullify-admins"}},
			answers:   map[string][]vendorAnswer{groups: group, assign: answer("{}"), "GET " + claims: answer(`[{"name":"groups","claimType":"IDENTITY","valueType":"GROUPS","group_filter_type":"STARTS_WITH","value":"nullify-"}]`)},
			wantCalls: []string{groups, assign, "GET " + claims}},
		{name: "a group that Okta does not have, and the org authorization server", access: oktaAccess{issuer: "https://acme.okta.com", groups: []string{"nobody"}},
			answers: map[string][]vendorAnswer{groups: answer("[]")}, wantCalls: []string{groups}, wantSteps: []string{"assign the group nobody", "Okta has no API for the claim"}},
		{name: "no group: a person assigns people", access: oktaAccess{issuer: "https://acme.okta.com/oauth2/default"}, wantSteps: []string{"assign the application Nullify to your people"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			fake := &fakeVendor{answers: tt.answers}

			steps := oktaGiveAccess(t.Context(), &http.Client{Transport: fake}, "https://acme.okta.com", "token", "0oa1", tt.access)

			require.Equal(t, tt.wantCalls, fake.calls)
			require.Len(t, steps, len(tt.wantSteps))
			for i, want := range tt.wantSteps {
				require.Contains(t, steps[i], want)
			}
		})
	}
	require.Equal(t, `^(nullify-admins|a\.b)$`, oktaGroupsClaim([]string{"nullify-admins", "a.b"})["value"])
}

// addFakeTool puts one more tool beside those of fakeTools.
func addFakeTool(t *testing.T, calls, tool, script string) {
	t.Helper()
	require.NoError(t, os.WriteFile(filepath.Join(filepath.Dir(calls), tool), []byte(script), 0o700))
}

func TestTeamsEnsureApp(t *testing.T) {
	const (
		list   = "teams app list --json"
		create = "teams app create --name Nullify Teams bot --sign-in-audience myOrg --teams-managed --endpoint https://hooks.example.com/api/core/teams/messages --json"
		get    = "teams app get T1 --json"
		update = "teams app update T1 --endpoint https://hooks.example.com/api/core/teams/messages --json"
		secret = "teams app auth secret create T1 --json"
		tenant = "az account show --query tenantId --output tsv"
		add    = "az ad app permission add --id bot-1 --api 00000003-0000-0000-c000-000000000000 --api-permissions role-1=Role role-1=Role role-1=Role role-1=Role"
		grant  = "az ad app permission admin-consent --id bot-1"
	)
	const credentials = `"credentials":{"CLIENT_ID":"bot-1","CLIENT_SECRET":"made-secret","TENANT_ID":"tid"}`
	var roles []string
	for _, permission := range teamsPermissions {
		roles = append(roles, "az ad sp show --id "+graphAppID+" --query appRoles[?value=='"+permission+"'].id | [0] --output tsv")
	}
	permissions := append(append([]string{tenant}, roles...), add, grant)
	tests := []struct {
		name      string
		listed    string
		endpoint  string
		existing  map[string][]byte
		ids       map[string]string
		clientID  string
		azTenant  string
		grantExit int
		wantCalls []string
		wantKnown map[string]string
		wantNext  []string
		wantErr   error
	}{
		{name: "no app: the Teams CLI makes the bot and az its permissions", listed: "[]", azTenant: "tid", wantCalls: append([]string{list, create}, permissions...),
			wantKnown: map[string]string{"client-secret": "made-secret"}, wantNext: []string{"https://teams.example/install"}},
		{name: "the app of the name gets a new secret", listed: `[{"teamsAppId":"T1","appName":"Nullify Teams bot"},{"teamsAppId":"T2","appName":"Nullify"}]`, azTenant: "tid", endpoint: "https://hooks.example.com/api/core/teams/messages",
			wantCalls: append(append([]string{list, get, secret}, permissions...), get), wantKnown: map[string]string{"client-secret": "made-secret"}, wantNext: []string{"--install-link"}},
		{name: "the app and the secret of the release are reused, and an administrator grants the consent", clientID: "bot-1", azTenant: "tid", grantExit: 1, endpoint: "https://hooks.old.example.com/api/core/teams/messages",
			ids: map[string]string{"teams-app-id": "T1"}, existing: map[string][]byte{"client-secret": []byte("kept")},
			wantCalls: append(append([]string{get, update}, permissions...), get), wantKnown: map[string]string{"client-secret": "kept"},
			wantNext: []string{"https://login.microsoftonline.com/tid/adminconsent?client_id=bot-1", "--install-link"}},
		{name: "an app that is not of the release does not get the secret of the release", listed: `[{"teamsAppId":"T1","appName":"Nullify Teams bot"}]`, clientID: "other-1", azTenant: "tid", endpoint: "https://hooks.example.com/api/core/teams/messages",
			existing:  map[string][]byte{"client-secret": []byte("kept")},
			wantCalls: append(append([]string{list, get, secret}, permissions...), get), wantKnown: map[string]string{"client-secret": "made-secret"}, wantNext: []string{"--install-link"}},
		{name: "the app that an earlier run left keeps its endpoint", listed: `[{"teamsAppId":"T1","appName":"Nullify Teams bot"}]`, azTenant: "tid", endpoint: "https://hooks.example.com/api/core/teams/messages",
			wantCalls: append(append([]string{list, get, secret}, permissions...), get), wantKnown: map[string]string{"client-secret": "made-secret"}, wantNext: []string{"--install-link"}},
		{name: "the app of another install is refused", listed: `[{"teamsAppId":"T1","appName":"Nullify Teams bot"}]`, azTenant: "tid", endpoint: "https://hooks.staging.example.com/api/core/teams/messages",
			wantCalls: []string{list, get}, wantErr: ErrInvalidOption},
		{name: "an app whose endpoint the Teams CLI does not give is refused", listed: `[{"teamsAppId":"T1","appName":"Nullify Teams bot"}]`, azTenant: "tid",
			wantCalls: []string{list, get}, wantErr: ErrInvalidOption},
		{name: "az in another tenant changes nothing", listed: "[]", azTenant: "other", wantCalls: []string{list, create, tenant},
			wantKnown: map[string]string{"client-secret": "made-secret"}, wantNext: []string{"Team.ReadBasic.All", "https://teams.example/install"}},
		{name: "two apps of the name", listed: `[{"teamsAppId":"T1","appName":"Nullify Teams bot"},{"teamsAppId":"T2","appName":"Nullify Teams bot"}]`, wantCalls: []string{list}, wantErr: ErrInvalidOption},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			calls := fakeTools(t, []response{
				{match: "teams app list*", out: tt.listed},
				{match: "teams app create*", out: `{"teamsAppId":"T1","installLink":"https://teams.example/install",` + credentials + `}`},
				{match: "teams app auth secret create*", out: "{" + credentials + "}"},
				{match: "teams app get*", out: `{"endpoint":"` + tt.endpoint + `"}`},
				{match: "teams app update*", out: "{}"},
				{match: "az account show*", out: tt.azTenant},
				{match: "az ad sp show*", out: "role-1"},
				{match: "az ad app permission admin-consent*", exit: tt.grantExit},
				{match: "az ad app permission add*"},
			})
			addFakeTool(t, calls, "teams", fakeTool)
			addFakeTool(t, calls, "az", fakeTool)
			cmd, out := quietCommand()
			o := &integrationOptions{app: "teams", existing: tt.existing, ids: maps.Clone(tt.ids), clientID: tt.clientID}
			*o.answer("tenant-id") = "tid"

			err := teamsEnsureApp(t.Context(), cmd, "https://hooks.example.com/api/core/teams/messages", o)

			require.ErrorIs(t, err, tt.wantErr)
			logged, _ := os.ReadFile(calls)
			require.Equal(t, tt.wantCalls, strings.Split(strings.TrimSpace(string(logged)), "\n"))
			require.Equal(t, tt.wantKnown, o.known)
			require.Len(t, o.next, len(tt.wantNext))
			for i, want := range tt.wantNext {
				require.Contains(t, o.next[i], want)
			}
			require.NotContains(t, out.String()+fmt.Sprint(err)+strings.Join(o.next, ""), "made-secret")
		})
	}
}

func TestTeamsTenantAnswer(t *testing.T) {
	tests := []struct {
		name    string
		status  string
		given   string
		want    string
		wantErr error
	}{
		{name: "the tenant of the Teams CLI", status: `{"loggedIn":true,"tenantId":"tid"}`, want: "tid"},
		{name: "nobody signed in", status: `{"loggedIn":false}`, wantErr: ErrPersonNeeded},
		{name: "another tenant", status: `{"loggedIn":true,"tenantId":"tid"}`, given: "other", want: "other", wantErr: ErrInvalidOption},
		{name: "an answer that is not JSON", status: "Update available", wantErr: ErrCommand},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			calls := fakeTools(t, []response{{match: "teams status*", out: tt.status}})
			addFakeTool(t, calls, "teams", fakeTool)
			o := &integrationOptions{app: "teams"}
			*o.answer("tenant-id") = tt.given

			require.ErrorIs(t, teamsTenantAnswer(t.Context(), o), tt.wantErr)
			require.Equal(t, tt.want, *o.answer("tenant-id"))
		})
	}
}

// fakeForge is the Forge CLI: register writes the id of the app to the
// manifest, as the real one does.
const fakeForge = `#!/usr/bin/env bash
printf 'forge %s email=%s\n' "$*" "$FORGE_EMAIL" >>"$FAKE_DIR/calls.log"
[[ "$1" == "$FAKE_FORGE_FAIL" ]] && { echo "not signed in" >&2; exit 1; }
[[ "$1" == register ]] && sed -i.bak 's/00000000-0000-0000-0000-000000000000/11111111-1111-1111-1111-111111111111/' manifest.yml
exit 0
`

func TestForgeEnsureApp(t *testing.T) {
	t.Setenv("TEST_FORGE_TOKEN", "atlassian-token")
	const (
		template   = "app:\n  runtime:\n    name: nodejs22.x\n  id: ari:cloud:ecosystem::app/00000000-0000-0000-0000-000000000000\n"
		registered = "app:\n  id: ari:cloud:ecosystem::app/11111111-1111-1111-1111-111111111111\n"
		register   = "forge register Nullify --accept-terms --non-interactive email="
		deploy     = "forge deploy --environment production --non-interactive email="
		install    = "forge install --environment production --site acme.atlassian.net --product Jira --confirm-scopes --non-interactive email="
		app        = jiraAppPrefix + "11111111-1111-1111-1111-111111111111"
	)
	tests := []struct {
		name     string
		manifest string
		site     string
		email    string
		token    string
		given    string
		fail     string
		want     []string
		wantApp  string
		wantLink string
		wantErr  error
	}{
		{name: "a new folder registers, deploys and installs", manifest: template, site: "acme.atlassian.net", want: []string{register, deploy, install},
			wantApp: app, wantLink: jiraInstallPrefix + "11111111-1111-1111-1111-111111111111"},
		{name: "a registered folder deploys the same app", manifest: registered, want: []string{deploy}, wantApp: app},
		{name: "an API token goes to the Forge CLI with its account", manifest: registered, email: "dev@example.com", token: "env:TEST_FORGE_TOKEN", want: []string{deploy + "dev@example.com"}, wantApp: app},
		{name: "an API token without its account", manifest: registered, token: "env:TEST_FORGE_TOKEN", want: []string{""}, wantErr: ErrInvalidOption},
		{name: "a Forge CLI without a sign-in", manifest: template, fail: "register", want: []string{register}, wantErr: ErrCommand},
		{name: "the folder of another app", manifest: registered, given: jiraAppPrefix + "22222222-2222-2222-2222-222222222222", want: []string{""},
			wantApp: jiraAppPrefix + "22222222-2222-2222-2222-222222222222", wantErr: ErrInvalidOption},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			calls := fakeTools(t, nil)
			addFakeTool(t, calls, "forge", fakeForge)
			t.Setenv("FAKE_FORGE_FAIL", tt.fail)
			t.Setenv("FORGE_EMAIL", "")
			dir := t.TempDir()
			require.NoError(t, os.WriteFile(filepath.Join(dir, "manifest.yml"), []byte(tt.manifest), 0o600))
			cmd, out := quietCommand()
			o := &integrationOptions{app: "jira", appDir: dir, jiraSite: tt.site, forgeEmail: tt.email}
			*o.token(forgeTokenFlag), *o.answer("forge-app-id") = tt.token, tt.given

			err := forgeEnsureApp(t.Context(), cmd, o)

			require.ErrorIs(t, err, tt.wantErr)
			logged, _ := os.ReadFile(calls)
			require.Equal(t, tt.want, strings.Split(strings.TrimSuffix(string(logged), "\n"), "\n"))
			require.Equal(t, tt.wantApp, *o.answer("forge-app-id"))
			require.Equal(t, tt.wantLink, *o.answer("install-url"))
			require.NotContains(t, out.String()+fmt.Sprint(err)+string(logged), "atlassian-token")
		})
	}
}

// TestJiraAppFilesComeFromTheSignedChart makes the files of the Forge app
// without --chart, on a cluster whose helm record has a chart too.
func TestJiraAppFilesComeFromTheSignedChart(t *testing.T) {
	testHome(t)
	f := newReleaseFixture(t)
	f.cacheIndex(t)
	f.cacheRelease(t, "1.2.0")
	fakeTools(t, []response{
		{match: "helm*get metadata*", out: `{"chart":"nullify","version":"1.2.0","revision":3,"status":"deployed"}`},
		{match: "kubectl*get secret sh.helm.release.v1.nullify.v3*", out: storedRelease(t, storedMetadata, map[string]string{"scripts/jira-app.sh": "exit 1"})},
	})
	cmd, _ := quietCommand()
	cmd.SetContext(t.Context())
	dir := filepath.Join(t.TempDir(), "app")
	plan, err := jiraPlan(testIntegrationEnv("dex"), &integrationOptions{app: "jira", appDir: dir})
	require.NoError(t, err)

	err = plan.write(t.Context(), cmd, &settings{opts: f.options()}, testKube())

	require.ErrorIs(t, err, nil)
	require.Equal(t, "app: {}", string(mustRead(t, filepath.Join(dir, "manifest.yml"))))
	require.Equal(t, "{}", string(mustRead(t, filepath.Join(dir, "package.json"))))
	require.Equal(t, "hooks.example.com\n", string(mustRead(t, filepath.Join(dir, "host"))))
}

func TestGoogleClientAnswers(t *testing.T) {
	const redirects = `"redirect_uris":["https://nullify.example.com/api/auth/oidc/callback","https://nullify.example.com/api/auth/cli/callback"]`
	tests := []struct {
		name       string
		file       string
		wantClient string
		wantKnown  map[string]string
		wantErr    error
	}{
		{name: "the file of a web client", file: `{"web":{"client_id":"1.apps.googleusercontent.com","client_secret":"google-secret",` + redirects + `}}`,
			wantClient: "1.apps.googleusercontent.com", wantKnown: map[string]string{"client-secret": "google-secret"}},
		{name: "a client without the redirect URIs", file: `{"web":{"client_id":"1","client_secret":"google-secret","redirect_uris":["https://elsewhere"]}}`, wantErr: ErrInvalidOption},
		{name: "a desktop client", file: `{"installed":{"client_id":"1","client_secret":"google-secret"}}`, wantErr: ErrInvalidOption},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "client.json")
			require.NoError(t, os.WriteFile(path, []byte(tt.file), 0o600))
			o := &integrationOptions{app: "google", googleClientFile: path}

			err := googleClientAnswers(o, "https://nullify.example.com/api")

			require.ErrorIs(t, err, tt.wantErr)
			require.Equal(t, tt.wantClient, *o.answer("client-id"))
			require.Equal(t, tt.wantKnown, o.known)
			require.NotContains(t, fmt.Sprint(err), "google-secret")
		})
	}
}

func TestAssignEntraGroups(t *testing.T) {
	const address = "https://graph.microsoft.com/v1.0/servicePrincipals/sp-1/appRoleAssignedTo"
	const list = "az rest --method GET --url " + address + " --query value[].principalId --output tsv"
	tests := []struct {
		name     string
		assigned string
		postExit int
		want     []string
		wantNote string
	}{
		{name: "the groups that are missing", assigned: "g1", want: []string{list,
			`az rest --method POST --url ` + address + ` --body {"appRoleId":"00000000-0000-0000-0000-000000000000","principalId":"g2","resourceId":"sp-1"} --query id --output tsv`}},
		{name: "a refusal is a step for an administrator", assigned: "g1", postExit: 1, want: []string{list,
			`az rest --method POST --url ` + address + ` --body {"appRoleId":"00000000-0000-0000-0000-000000000000","principalId":"g2","resourceId":"sp-1"} --query id --output tsv`}, wantNote: "assigns g1, g2 in the Entra admin center"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			calls := fakeTools(t, []response{{match: "az rest --method GET*", out: tt.assigned}, {match: "az rest --method POST*", exit: tt.postExit}})
			addFakeTool(t, calls, "az", fakeTool)

			steps := assignEntraGroups(t.Context(), azApp{id: "app-1", principal: "sp-1"}, []string{"g1", "g2"})

			logged, _ := os.ReadFile(calls)
			require.Equal(t, tt.want, strings.Split(strings.TrimSpace(string(logged)), "\n"))
			require.Contains(t, strings.Join(steps, ""), tt.wantNote)
		})
	}
}

func jwtWithRoles(roles ...string) string {
	raw, _ := json.Marshal(map[string]any{"roles": roles})
	return "h." + base64.RawURLEncoding.EncodeToString(raw) + ".s"
}

func TestCheckIntegrationsWithoutOne(t *testing.T) {
	tests := []struct {
		name  string
		names []string
		want  []checkResult
	}{
		{name: "nothing to check says so", want: []checkResult{{check: "integrations", status: statusSkip, detail: "the release has none besides source control: nullify selfhosted integrations list shows what it can have"}}},
		{name: "a name that the release does not have", names: []string{"slack"}, want: []checkResult{{check: "slack", status: statusNotChecked, detail: "the release does not have it", fix: "nullify selfhosted integrations setup slack --apply"}}},
		{name: "single sign-on that the release does not have", names: []string{"sso"}, want: []checkResult{{check: "sso", status: statusNotChecked, detail: "the release does not have it", fix: "nullify selfhosted sso create <entra|okta|google|keycloak|oidc> --apply"}}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			r := &report{out: io.Discard}

			checkIntegrations(t.Context(), testKube(), http.DefaultClient, testIntegrationEnv("dex"), tt.names, r)

			require.Equal(t, tt.want, r.results)
		})
	}
}

func TestCheckIntegration(t *testing.T) {
	const (
		hooks       = "https://hooks.example.com"
		slackAccess = "POST slack.com/api/oauth.v2.access"
		slackEvents = "POST hooks.example.com/api/core/slack/webhook"
		linearToken = "POST api.linear.app/oauth/token"
		teamsHook   = "POST hooks.example.com/api/core/teams/messages"
		linearHook  = "POST hooks.example.com/api/core/linear/webhook"
		microsoft   = "POST login.microsoftonline.com/tid/oauth2/v2.0/token"
	)
	secrets := map[string]string{"client-secret": "cs-value", "signing-secret": "ss-value", "webhook-signing-secret": "ws-value"}
	grant, refusal := vendorAnswer{status: http.StatusBadRequest, body: `{"error":"invalid_grant"}`}, vendorAnswer{status: http.StatusUnauthorized, body: `{"error":"invalid_client"}`}
	tests := []struct {
		name      string
		app       string
		webhook   string
		airGapped bool
		secret    map[string]string
		answers   map[string][]vendorAnswer
		want      map[string]string
		wantFix   string
	}{
		{name: "Slack takes the client, and a gateway answers for the release", app: "slack", webhook: hooks, secret: secrets,
			answers: map[string][]vendorAnswer{slackAccess: answer(`{"ok":false,"error":"invalid_code"}`), slackEvents: answer("<html>")}, want: map[string]string{"slack client": statusPass, "slack events": statusFail}},
		{name: "Slack refuses the secret, and the release refuses the signature", app: "slack", webhook: hooks, secret: secrets,
			answers: map[string][]vendorAnswer{slackAccess: answer(`{"ok":false,"error":"bad_client_secret"}`), slackEvents: {{status: http.StatusUnauthorized}}},
			want:    map[string]string{"slack client": statusFail, "slack events": statusFail}, wantFix: "nullify selfhosted integrations setup slack --rotate --apply"},
		{name: "a Secret without a key", app: "slack", webhook: hooks, secret: map[string]string{"client-secret": "cs-value"}, want: map[string]string{"slack keys": statusFail}, wantFix: "nullify selfhosted integrations setup slack --apply"},
		{name: "Linear takes the client, and the api refuses an event without a signature", app: "linear", webhook: hooks, secret: secrets,
			answers: map[string][]vendorAnswer{linearToken: {grant}, linearHook: {{status: http.StatusUnauthorized}}}, want: map[string]string{"linear client": statusPass, "linear events": statusPass}},
		{name: "Linear refuses the client, and nothing serves the webhook", app: "linear", webhook: hooks, secret: secrets,
			answers: map[string][]vendorAnswer{linearToken: {refusal}}, want: map[string]string{"linear client": statusFail, "linear events": statusFail}},
		{name: "Linear gives no clear answer", app: "linear", webhook: hooks, secret: secrets,
			answers: map[string][]vendorAnswer{linearToken: {{status: http.StatusBadGateway, body: "{}"}}, linearHook: {{status: http.StatusBadRequest}}}, want: map[string]string{"linear client": statusNotChecked, "linear events": statusPass}},
		{name: "Linear webhook returns 403 Forbidden", app: "linear", webhook: hooks, secret: secrets,
			answers: map[string][]vendorAnswer{linearToken: {grant}, linearHook: {{status: http.StatusForbidden}}}, want: map[string]string{"linear client": statusPass, "linear events": statusFail}, wantFix: "allowFrom"},
		{name: "Teams with its permissions", app: "teams", webhook: hooks, secret: secrets, answers: map[string][]vendorAnswer{microsoft: answer(`{"access_token":"` + jwtWithRoles(teamsPermissions...) + `"}`), teamsHook: {{status: http.StatusUnauthorized}}},
			want: map[string]string{"teams client": statusPass, "teams permissions": statusPass, "teams events": statusPass}, wantFix: "does not read the messaging endpoint of the bot"},
		{name: "Teams without the consent", app: "teams", webhook: hooks, secret: secrets, answers: map[string][]vendorAnswer{microsoft: answer(`{"access_token":"` + jwtWithRoles("User.Read.All") + `"}`), teamsHook: {{status: http.StatusUnauthorized}}},
			want: map[string]string{"teams client": statusPass, "teams permissions": statusFail, "teams events": statusPass}, wantFix: "https://login.microsoftonline.com/tid/adminconsent?client_id=client-1"},
		{name: "Teams with a secret that expired", app: "teams", webhook: hooks, secret: secrets, answers: map[string][]vendorAnswer{microsoft: {{status: http.StatusUnauthorized, body: `{"error":"invalid_client","error_description":"AADSTS7000222"}`}}},
			want: map[string]string{"teams client": statusFail, "teams events": statusFail}, wantFix: "setup teams --rotate --apply"},
		{name: "Teams on a release without the route", app: "teams", webhook: hooks, secret: secrets, answers: map[string][]vendorAnswer{microsoft: answer(`{"access_token":"` + jwtWithRoles(teamsPermissions...) + `"}`), teamsHook: {{status: http.StatusNotFound}}},
			want: map[string]string{"teams client": statusPass, "teams permissions": statusPass, "teams events": statusFail}, wantFix: "upgrade the release when it is older than this command"},
		{name: "Teams without a webhook host", app: "teams", secret: secrets, answers: map[string][]vendorAnswer{microsoft: answer(`{"access_token":"` + jwtWithRoles(teamsPermissions...) + `"}`)},
			want: map[string]string{"teams client": statusPass, "teams permissions": statusPass, "teams events": statusFail}, wantFix: "setup teams --webhook-host"},
		{name: "Teams on an air-gapped release", app: "teams", airGapped: true, secret: secrets, answers: map[string][]vendorAnswer{microsoft: answer(`{"access_token":"` + jwtWithRoles(teamsPermissions...) + `"}`)},
			want: map[string]string{"teams client": statusPass, "teams permissions": statusPass}},
		{name: "Teams webhook returns 503 Service Unavailable", app: "teams", webhook: hooks, secret: secrets, answers: map[string][]vendorAnswer{microsoft: answer(`{"access_token":"` + jwtWithRoles(teamsPermissions...) + `"}`), teamsHook: {{status: http.StatusServiceUnavailable}}},
			want: map[string]string{"teams client": statusPass, "teams permissions": statusPass, "teams events": statusFail}, wantFix: "nullify selfhosted doctor"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			stateDir := t.TempDir()
			spec := specNamed(integrationSpecs, tt.app)
			seedStoredSecret(t, stateDir, spec.defaultSecret, tt.secret)
			fakeToolsStatefulSecrets(t, stateDir)
			e := testIntegrationEnv("oidc")
			e.webhook, e.values.Advanced.AirGapped = tt.webhook, tt.airGapped
			for path, value := range map[string]string{spec.secretValue: spec.defaultSecret, spec.clientIDPath(): "client-1", "advanced.integrations.teams.tenantId": "tid"} {
				setPath(e.computed, path, value)
			}
			sink := &bytes.Buffer{}
			r := &report{out: sink}

			checkIntegration(t.Context(), testKube(), &http.Client{Transport: &fakeVendor{answers: tt.answers}}, e, spec, r)

			got := map[string]string{}
			for _, result := range r.results {
				got[result.check] = result.status
			}
			require.Equal(t, tt.want, got)
			require.Contains(t, fmt.Sprintf("%+v", r.results), tt.wantFix)
			for _, value := range secrets {
				require.NotContains(t, fmt.Sprintf("%+v", r.results)+sink.String(), value)
			}
		})
	}

	t.Run("empty existingSecret fails cleanly without calling kubectl", func(t *testing.T) {
		calls := fakeTools(t, []response{{match: "*", exit: 1, stderr: "should not run"}})
		spec := specNamed(integrationSpecs, "slack")
		e := testIntegrationEnv("oidc")
		setPath(e.computed, spec.clientIDPath(), "client-1")
		r := &report{out: io.Discard}

		checkIntegration(t.Context(), testKube(), http.DefaultClient, e, spec, r)

		require.Len(t, r.results, 1)
		require.Equal(t, "slack keys", r.results[0].check)
		require.Equal(t, statusFail, r.results[0].status)
		require.Contains(t, r.results[0].detail, spec.secretValue+" is empty")
		require.Empty(t, loggedCalls(t, calls))
	})

	t.Run("Teams inherits existingSecret and tenantId from Azure DevOps", func(t *testing.T) {
		stateDir := t.TempDir()
		seedStoredSecret(t, stateDir, "nullify-azure", map[string]string{"client-secret": "cs-value"})
		fakeToolsStatefulSecrets(t, stateDir)
		spec := specNamed(integrationSpecs, "teams")
		e := testIntegrationEnv("oidc")
		e.webhook = hooks
		e.values.Advanced.SCM.AzureDevOps.Enabled = true
		e.values.Advanced.SCM.AzureDevOps.ExistingSecret = "nullify-azure"
		setPath(e.computed, spec.clientIDPath(), "client-1")
		setPath(e.computed, "advanced.scm.azureDevOps.tenantId", "tid")
		r := &report{out: io.Discard}

		checkIntegration(t.Context(), testKube(), &http.Client{Transport: &fakeVendor{answers: map[string][]vendorAnswer{
			microsoft: answer(`{"access_token":"` + jwtWithRoles(teamsPermissions...) + `"}`),
			teamsHook: {{status: http.StatusUnauthorized}},
		}}}, e, spec, r)

		got := map[string]string{}
		for _, result := range r.results {
			got[result.check] = result.status
		}
		require.Equal(t, map[string]string{"teams client": statusPass, "teams permissions": statusPass, "teams events": statusPass}, got)
	})
}

func TestTeamsAppOfAnAirGappedRelease(t *testing.T) {
	const (
		list   = "teams app list --json"
		get    = "teams app get T1 --json"
		create = "teams app create --name Nullify Teams bot --sign-in-audience myOrg --teams-managed --json"
	)
	tests := []struct {
		name      string
		listed    string
		ids       map[string]string
		wantCalls []string
		wantErr   error
	}{
		{name: "a new bot gets no endpoint", listed: "[]", wantCalls: []string{list, create, "az account show --query tenantId --output tsv"}},
		{name: "a bot of unknown origin is refused", listed: `[{"teamsAppId":"T1","appName":"Nullify Teams bot"}]`, wantCalls: []string{list, get}, wantErr: ErrInvalidOption},
		{name: "the bot of the release stays", ids: map[string]string{"teams-app-id": "T1"},
			wantCalls: []string{get, "teams app auth secret create T1 --json", "az account show --query tenantId --output tsv", get}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			const credentials = `"credentials":{"CLIENT_ID":"bot-1","CLIENT_SECRET":"made-secret"}`
			calls := fakeTools(t, []response{
				{match: "teams app list*", out: tt.listed},
				{match: "teams app create*", out: `{"teamsAppId":"T1","installLink":"https://teams.example/install",` + credentials + `}`},
				{match: "teams app auth secret create*", out: "{" + credentials + "}"},
				{match: "teams app get*", out: `{"endpoint":null}`},
				{match: "az account show*", out: "other"},
			})
			addFakeTool(t, calls, "teams", fakeTool)
			addFakeTool(t, calls, "az", fakeTool)
			cmd, _ := quietCommand()
			o := &integrationOptions{app: "teams", ids: maps.Clone(tt.ids)}
			*o.answer("tenant-id") = "tid"

			err := teamsEnsureApp(t.Context(), cmd, "", o)

			require.ErrorIs(t, err, tt.wantErr)
			logged, _ := os.ReadFile(calls)
			require.Equal(t, tt.wantCalls, strings.Split(strings.TrimSpace(string(logged)), "\n"))
		})
	}
}

func TestTeamsStatusFollowsTheWebhookHost(t *testing.T) {
	tests := []struct {
		name       string
		webhook    string
		airGapped  bool
		want       bool
		wantDetail string
	}{
		{name: "a release with a webhook host", webhook: "https://hooks.example.com", want: true, wantDetail: "Secret nullify-teams"},
		{name: "a release without one", wantDetail: "the release has no public webhook host"},
		{name: "an air-gapped release", airGapped: true, want: true, wantDetail: "Secret nullify-teams"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			stateDir := t.TempDir()
			spec := specNamed(integrationSpecs, "teams")
			seedStoredSecret(t, stateDir, spec.defaultSecret, map[string]string{"client-secret": "cs-value"})
			fakeToolsStatefulSecrets(t, stateDir)
			e := testIntegrationEnv("oidc")
			e.webhook, e.values.Advanced.AirGapped = tt.webhook, tt.airGapped
			for path, value := range map[string]string{spec.secretValue: spec.defaultSecret, spec.configured: "client-1"} {
				setPath(e.computed, path, value)
			}

			row, err := integrationStatus(t.Context(), testKube(), e, spec)

			require.NoError(t, err)
			require.Equal(t, tt.want, row.Configured)
			require.Contains(t, row.Detail, tt.wantDetail)
		})
	}
}

func TestTeamsNeedsAWebhookHostUnlessTheReleaseIsAirGapped(t *testing.T) {
	const served = "https://hooks.example.com/api/core/teams/messages"
	tests := []struct {
		name         string
		webhook      string
		airGapped    bool
		wantEndpoint string
		wantErr      error
	}{
		{name: "a release with a webhook host", webhook: "https://hooks.example.com", wantEndpoint: served},
		{name: "a release without one", wantEndpoint: "https://<exposure.webhooks.host>/api/core/teams/messages", wantErr: ErrInvalidOption},
		{name: "an air-gapped release", airGapped: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			e := testIntegrationEnv("oidc")
			e.webhook, e.values.Advanced.AirGapped = tt.webhook, tt.airGapped
			cmd, _ := quietCommand()

			_, err := runWebhookRoute(cmd, &integrationRun{}, nil, &e, []*integrationItem{{spec: specNamed(integrationSpecs, "teams"), o: &integrationOptions{}}})

			require.ErrorIs(t, err, tt.wantErr)
			require.Equal(t, tt.wantEndpoint, teamsEndpoint(e))
		})
	}
}

func TestCheckSlackEventsVerifiesTheChallenge(t *testing.T) {
	echo := roundTrip(func(r *http.Request) *http.Response {
		recorder := httptest.NewRecorder()
		_, _ = io.Copy(recorder, r.Body)
		return recorder.Result()
	})
	r := &report{out: io.Discard}

	checkSlackEvents(t.Context(), &http.Client{Transport: echo}, "https://hooks.example.com/api/core/slack/webhook", "signing", r)

	require.Len(t, r.results, 1)
	require.Equal(t, statusPass, r.results[0].status)
}

type roundTrip func(r *http.Request) *http.Response

func (f roundTrip) RoundTrip(r *http.Request) (*http.Response, error) { return f(r), nil }
