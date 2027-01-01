package auth

import (
	"encoding/json"
	"errors"
	"net/http"
	"net/url"
	"strconv"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const testInstall = "nullify.example.com/api"

// installServer is an install with the tenants acme and globex. The browser signs in to the tenant of the start
// address, or to acme without one. It records the tenant of each start address.
func installServer(t *testing.T) *[]string {
	t.Helper()
	var started []string
	port := 0
	srv := newAuthServer(t, nil)
	srv.Config.Handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		token := r.Header.Get("Authorization")
		switch r.URL.Path {
		case "/auth/cli/config":
			_, _ = w.Write([]byte(`{"auth_host":"nullify.example.com"}`))
		case "/auth/cli/session":
			var body struct{ Port int }
			assert.NoError(t, json.NewDecoder(r.Body).Decode(&body))
			port = body.Port
			_ = json.NewEncoder(w).Encode(cliSessionResponse{SessionID: "sid", AuthURL: srv.URL + "/auth/cli/start?session_id=sid"})
		case "/auth/cli/start":
			started = append(started, r.URL.Query().Get("tenant"))
			callback := url.Values{"session_id": {"sid"}, "redemption_secret": {testRedemptionSecret}}
			http.Redirect(w, r, "http://127.0.0.1:"+strconv.Itoa(port)+"/callback?"+callback.Encode(), http.StatusFound)
		case "/auth/cli/token":
			tenant := map[string]string{"": "acme", "GitHub-1": "acme", "GitHub-2": "globex"}[started[len(started)-1]]
			_ = json.NewEncoder(w).Encode(cliTokenResponse{AccessToken: tenant, RefreshToken: tenant + "-refresh", ExpiresIn: 3600})
		case "/auth/tenants":
			_ = json.NewEncoder(w).Encode(map[string]any{"tenants": []map[string]any{
				{"id": "GitHub-1", "displayName": "acme", "current": token == "Bearer acme", "queryParameters": map[string]string{"githubOwnerId": "1"}},
				{"id": "GitHub-2", "displayName": "globex", "current": token == "Bearer globex", "queryParameters": map[string]string{"githubOwnerId": "2"}},
			}})
		default:
			t.Errorf("unexpected request %s %s", r.Method, r.URL.Path)
		}
	})
	stubBrowser(t)
	return &started
}

func TestLoginToAnOrganizationOfAnInstall(t *testing.T) {
	tests := []struct {
		name        string
		logins      []string
		wantStarted []string
		wantTenant  string
		wantLogins  []string
		wantText    string
	}{
		{name: "the person chooses in the browser", logins: []string{""}, wantStarted: []string{""}, wantTenant: "GitHub-1", wantLogins: []string{"acme"}},
		{name: "another organization needs a second sign-in", logins: []string{"globex"}, wantStarted: []string{"", "GitHub-2"},
			wantTenant: "GitHub-2", wantLogins: []string{"acme", "globex"}},
		{name: "a stored login names the organization before the sign-in", logins: []string{"", "globex"}, wantStarted: []string{"", "GitHub-2"},
			wantTenant: "GitHub-2", wantLogins: []string{"acme", "globex"}},
		{name: "an unknown organization keeps the login and lists the others", logins: []string{"initech"}, wantStarted: []string{""},
			wantTenant: "GitHub-1", wantLogins: []string{"acme"}, wantText: "available: acme, globex"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			started := installServer(t)

			var err error
			for _, name := range tt.logins {
				err = Login(t.Context(), testInstall, InstallationPicker{Name: name})
			}

			require.Contains(t, errText(err), tt.wantText)
			require.Equal(t, tt.wantText == "", err == nil, "%v", err)
			require.Equal(t, tt.wantStarted, *started)
			tenant, err := SelectedTenant(testInstall)
			require.NoError(t, err)
			require.Equal(t, tt.wantTenant, tenant)
			orgs, err := StoredOrgs(testInstall)
			require.NoError(t, err)
			names := make([]string, 0, len(orgs))
			for _, org := range orgs {
				names = append(names, org.Name)
			}
			require.Equal(t, tt.wantLogins, names)
			known, err := KnownHosts()
			require.NoError(t, err)
			require.Equal(t, []string{testInstall}, known)
		})
	}
}

func errText(err error) string {
	if err == nil {
		return ""
	}
	return err.Error()
}

// Two logins of one install refresh and log out alone.
func TestLoginsOfOneInstallAreSeparate(t *testing.T) {
	newAuthServer(t, refreshHandler)
	expired := time.Now().Add(-time.Hour).Unix()
	login := func(name, id string) HostCredentials {
		return HostCredentials{AccessToken: name, RefreshToken: name + "-refresh", ExpiresAt: expired, Installation: name, QueryParameters: map[string]string{"githubOwnerId": id}}
	}
	require.NoError(t, SaveCredentials(Credentials{
		tenantLoginKey(testInstall, "GitHub-1"): login("acme", "1"),
		tenantLoginKey(testInstall, "GitHub-2"): login("globex", "2"),
	}))
	globex, ok, err := StoredOrg(testInstall, "globex")
	require.NoError(t, err)
	require.True(t, ok)
	require.NoError(t, SelectOrg(globex))

	token, err := GetValidToken(t.Context(), testInstall)
	require.NoError(t, err)
	require.Equal(t, "new-id-token", token)
	creds, err := LoadCredentials()
	require.NoError(t, err)
	require.Equal(t, "acme", creds[tenantLoginKey(testInstall, "GitHub-1")].AccessToken)
	require.Equal(t, "new-id-token", creds[tenantLoginKey(testInstall, "GitHub-2")].AccessToken)

	require.NoError(t, Logout(testInstall))
	orgs, err := StoredOrgs(testInstall)
	require.NoError(t, err)
	require.Len(t, orgs, 1)
	require.Equal(t, "acme", orgs[0].Name)
}

func TestResolveOrgOnAnInstall(t *testing.T) {
	acme := Org{Name: "acme", Key: "githubOwnerId", ID: "1", Tenant: "GitHub-1", Host: testInstall, SignedIn: true}
	globex := Org{Name: "globex", Key: "githubOwnerId", ID: "2", Tenant: "GitHub-2", Host: testInstall}
	signedIn := globex
	signedIn.SignedIn = true
	tests := []struct {
		name          string
		orgs          []Org
		in            OrgInputs
		want          string
		wantNotSigned bool
	}{
		{name: "the login in use", orgs: []Org{acme, globex}, in: OrgInputs{Tenant: "GitHub-1"}, want: "acme"},
		{name: "a named organization without a login", orgs: []Org{acme, globex}, in: OrgInputs{Flag: "globex", FlagSource: "--org", Tenant: "GitHub-1"}, wantNotSigned: true},
		{name: "the git owner without a login does not switch", orgs: []Org{acme, globex}, in: OrgInputs{GitOwner: "globex", Tenant: "GitHub-1"}, want: "acme"},
		{name: "the git owner with a login", orgs: []Org{acme, signedIn}, in: OrgInputs{GitOwner: "globex", Tenant: "GitHub-1"}, want: "globex"},
		{name: "the default without a login is not replaced", orgs: []Org{acme, globex}, in: OrgInputs{Stored: pickOf(globex), Tenant: "GitHub-1"}, wantNotSigned: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			org, err := ResolveOrg(testInstall, OrgList{Orgs: tt.orgs}, tt.in)

			var notSigned *ErrOrgNotSignedIn
			require.Equal(t, tt.wantNotSigned, errors.As(err, &notSigned), "%v", err)
			require.Equal(t, tt.want, org.Name)
		})
	}
}

func TestInstallLoginFallsBackToTokenQueryParameters(t *testing.T) {
	port := 0
	srv := newAuthServer(t, nil)
	srv.Config.Handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/auth/cli/config":
			_, _ = w.Write([]byte(`{"auth_host":"nullify.example.com"}`))
		case "/auth/cli/session":
			var body struct{ Port int }
			assert.NoError(t, json.NewDecoder(r.Body).Decode(&body))
			port = body.Port
			_ = json.NewEncoder(w).Encode(cliSessionResponse{SessionID: "sid", AuthURL: srv.URL + "/auth/cli/start?session_id=sid"})
		case "/auth/cli/start":
			callback := url.Values{"session_id": {"sid"}, "redemption_secret": {testRedemptionSecret}}
			http.Redirect(w, r, "http://127.0.0.1:"+strconv.Itoa(port)+"/callback?"+callback.Encode(), http.StatusFound)
		case "/auth/cli/token":
			_ = json.NewEncoder(w).Encode(cliTokenResponse{
				AccessToken:     "nxa_testtoken",
				ExpiresIn:       3600,
				QueryParameters: map[string]string{"githubOwnerId": "42"},
			})
		case "/auth/tenants":
			_ = json.NewEncoder(w).Encode(map[string]any{"tenants": []map[string]any{
				{"id": "GitHub-42", "displayName": "acme", "current": true},
			}})
		default:
			t.Errorf("unexpected request %s %s", r.Method, r.URL.Path)
		}
	})
	stubBrowser(t)

	require.NoError(t, Login(t.Context(), testInstall, InstallationPicker{}))
	tenant, err := SelectedTenant(testInstall)
	require.NoError(t, err)
	require.Equal(t, "GitHub-42", tenant)
	orgs, err := StoredOrgs(testInstall)
	require.NoError(t, err)
	require.Len(t, orgs, 1)
	require.Equal(t, "githubOwnerId", orgs[0].Key)
	require.Equal(t, "42", orgs[0].ID)
}

func TestRevokeLoginSelfHostedBearerToken(t *testing.T) {
	var gotMethod, gotPath, gotAuth string
	newAuthServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotMethod = r.Method
		gotPath = r.URL.Path
		gotAuth = r.Header.Get("Authorization")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"signedOut":true}`))
	}))

	require.NoError(t, SaveCredentials(Credentials{
		tenantLoginKey(testInstall, "GitHub-1"): {
			AccessToken:     "nxa_session_abc",
			ExpiresAt:       time.Now().Add(time.Hour).Unix(),
			Installation:    "acme",
			QueryParameters: map[string]string{"githubOwnerId": "1"},
		},
	}))
	require.NoError(t, UpdateHostConfig(testInstall, func(hc HostConfig) HostConfig {
		hc.AuthHost = apiHost(testInstall)
		hc.Tenant = "GitHub-1"
		return hc
	}))

	require.NoError(t, RevokeLogin(t.Context(), testInstall))
	require.Equal(t, http.MethodPost, gotMethod)
	require.Equal(t, "/auth/logout", gotPath)
	require.Equal(t, "Bearer nxa_session_abc", gotAuth)
}
