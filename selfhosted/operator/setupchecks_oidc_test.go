package operator

import (
	"cmp"
	"encoding/json"
	"encoding/pem"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

// newIssuer starts an OIDC issuer with one client, nullify, that knows the
// given scopes and the redirect URIs of https://nullify.acme.example.
func newIssuer(t *testing.T, scopes ...string) (issuer, caFile string) {
	t.Helper()
	var server *httptest.Server
	server = httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/.well-known/openid-configuration":
			_ = json.NewEncoder(w).Encode(map[string]any{"issuer": server.URL, "authorization_endpoint": server.URL + "/auth", "token_endpoint": server.URL + "/token", "scopes_supported": scopes})
		case "/auth":
			query := r.URL.Query()
			if query.Get("client_id") != "nullify" || !strings.HasPrefix(query.Get("redirect_uri"), "https://nullify.acme.example/api/auth/") {
				http.Error(w, "unknown client", http.StatusBadRequest)
				return
			}
			for _, scope := range strings.Fields(query.Get("scope")) {
				if !slices.Contains(scopes, scope) {
					http.Redirect(w, r, query.Get("redirect_uri")+"?"+url.Values{"error": {"invalid_scope"}, "error_description": {"Invalid scopes"}}.Encode(), http.StatusFound)
					return
				}
			}
		case "/token":
			code := "invalid_client"
			_, secret, _ := r.BasicAuth()
			switch cmp.Or(secret, r.PostFormValue("client_secret")) {
			case "right":
				code = "invalid_grant"
			case "wrong at Keycloak":
				code = "unauthorized_client"
			}
			w.WriteHeader(http.StatusBadRequest)
			_ = json.NewEncoder(w).Encode(map[string]string{"error": code})
		}
	}))
	t.Cleanup(server.Close)

	caFile = filepath.Join(t.TempDir(), "ca.pem")
	require.NoError(t, os.WriteFile(caFile, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: server.Certificate().Raw}), 0o600))
	return server.URL, caFile
}

func TestCheckIssuerSendsTheSignInRequest(t *testing.T) {
	standard := []string{"openid", "email", "profile"}
	tests := []struct {
		name   string
		client string
		app    string
		scopes []string
		secret string
		failed string
		fix    string
	}{
		{name: "a correct client", client: "nullify", app: "https://nullify.acme.example", scopes: standard, secret: "right"},
		{name: "a scope that the issuer does not know", client: "nullify", app: "https://nullify.acme.example", scopes: append(slices.Clone(standard), "groups"), secret: "right",
			failed: "oidc sign-in /api/auth/oidc/callback", fix: "identity.scopes: [openid, email, profile]"},
		{name: "no scopes, which the release chooses itself", client: "nullify", app: "https://nullify.acme.example", secret: "right"},
		{name: "another client id", client: "other", app: "https://nullify.acme.example", scopes: standard, secret: "right",
			failed: "oidc sign-in /api/auth/oidc/callback", fix: "--oidc-client-id"},
		{name: "a redirect URI that is not registered", client: "nullify", app: "https://nullify.other.example", scopes: standard, secret: "right",
			failed: "oidc sign-in /api/auth/cli/callback", fix: "https://nullify.other.example/api/auth/cli/callback"},
		{name: "a wrong secret", client: "nullify", app: "https://nullify.acme.example", scopes: standard, secret: "wrong",
			failed: "oidc client secret", fix: "--oidc-client-secret"},
		{name: "a wrong secret at Keycloak", client: "nullify", app: "https://nullify.acme.example", scopes: standard, secret: "wrong at Keycloak",
			failed: "oidc client secret", fix: "--oidc-client-secret"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			issuer, caFile := newIssuer(t, standard...)
			values := &chartValues{facts: chartFacts{PublicURL: map[string]string{"app": tt.app}}}
			values.Identity.ClientID, values.Identity.Scopes = tt.client, tt.scopes
			a := &answers{identityMode: "oidc", oidcIssuer: issuer, privateCAFile: caFile}
			*a.secretInput("oidc-client-secret") = tt.secret
			r := &report{table: true}

			(&setupCheck{a: a, values: values, net: fixedAddress("203.0.113.9")}).checkIssuer(t.Context(), r)

			require.Len(t, r.results, 4)
			for _, result := range r.results {
				require.NotContains(t, result.detail, tt.secret+" ")
				if tt.failed == "" {
					require.Equal(t, statusPass, result.status, result.detail)
				}
				if result.check == tt.failed {
					require.Equal(t, statusFail, result.status, result.detail)
					require.Contains(t, result.fix, tt.fix)
				}
			}
		})
	}
}

func TestSupportedScopes(t *testing.T) {
	require.Equal(t, []string{"openid", "email", "profile"}, supportedScopes(oidcDocument{}), "an issuer that advertises no scopes")
	require.Equal(t, []string{"openid", "email", "profile"}, supportedScopes(oidcDocument{ScopesSupported: []string{"openid", "email", "offline_access"}}))
	require.Equal(t, []string{"openid", "email", "profile", "groups"}, supportedScopes(oidcDocument{ScopesSupported: []string{"openid", "groups"}}))
}

func TestEntraRefusesTheGroupsScope(t *testing.T) {
	const entra = "https://login.microsoftonline.com/11111111-2222-3333-4444-555555555555/v2.0"
	for _, tt := range []struct {
		name, issuer string
		scopes       []string
		want         bool
	}{
		{name: "entra with groups", issuer: entra, scopes: []string{"openid", "email", "profile", "groups"}, want: true},
		{name: "entra with the standard scopes", issuer: entra, scopes: []string{"openid", "email", "profile"}},
		{name: "another issuer with groups", issuer: "https://sso.acme.example", scopes: []string{"openid", "groups"}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			values := &chartValues{}
			values.Identity.Mode, values.Identity.IssuerURL, values.Identity.Scopes = "oidc", tt.issuer, tt.scopes
			r := &report{table: true}

			(&setupCheck{values: values}).checkEntraScopes(r)

			require.Equal(t, tt.want, len(r.results) == 1)
			if tt.want {
				require.Equal(t, statusFail, r.results[0].status)
				require.Contains(t, r.results[0].fix, "identity.scopes: [openid, email, profile, offline_access]")
			}
		})
	}
}

func TestSetupWritesScopesOnlyForAnOlderChart(t *testing.T) {
	standard := []string{"openid", "email", "profile"}
	withGroups := []string{"openid", "email", "profile", "groups"}
	for _, tt := range []struct {
		name              string
		planned, supports []string
		file              string
		want              bool
	}{
		{name: "an older chart and an issuer without groups", planned: withGroups, supports: standard, want: true},
		{name: "an older chart and an issuer with groups", planned: withGroups, supports: withGroups},
		{name: "a chart that finds the scopes itself", supports: standard},
		{name: "a list in the values file", planned: withGroups, supports: standard, file: "identity: {scopes: [openid, email, profile, groups]}\n"},
		{name: "an issuer that cannot be read", planned: withGroups},
	} {
		t.Run(tt.name, func(t *testing.T) {
			s := &settings{}
			if tt.file != "" {
				s.values = []string{writeOverlay(t, tt.file)}
			}
			values := &chartValues{}
			values.Identity.Scopes = tt.planned
			r := &setupRun{s: s, values: values, oidcScopes: tt.supports}

			path, err := r.olderChartScopes(t.Context())

			require.NoError(t, err)
			t.Cleanup(func() {
				for _, clean := range r.cleanup {
					clean()
				}
			})
			if !tt.want {
				require.Empty(t, path)
				return
			}
			written, err := readValuesFiles([]string{path})
			require.NoError(t, err)
			scopes, _ := valuesAt(written, "identity.scopes")
			require.Equal(t, []any{"openid", "email", "profile"}, scopes)
		})
	}
}

func TestSessionScopes(t *testing.T) {
	const entra = "https://login.microsoftonline.com/11111111-2222-3333-4444-555555555555/v2.0"
	standard := []string{"openid", "email", "profile"}
	offline := []string{"openid", "email", "profile", "offline_access"}
	for _, tt := range []struct {
		name, issuer, ttl string
		scopes, supports  []string
		want              bool
	}{
		{name: "entra", issuer: entra, ttl: "1h", scopes: standard, supports: offline, want: true},
		{name: "okta", issuer: "https://acme.okta.com", ttl: "1h", scopes: standard, supports: offline, want: true},
		{name: "google without offline_access", issuer: "https://accounts.google.com", ttl: "1h", scopes: standard, supports: standard, want: true},
		{name: "google with offline_access", issuer: "https://accounts.google.com", ttl: "1h", scopes: offline, supports: standard},
		{name: "keycloak gives a refresh token without the scope", issuer: "https://sso.acme.example/realms/acme", ttl: "1h", scopes: standard, supports: offline},
		{name: "a host that only ends like okta", issuer: "https://notokta.com", ttl: "1h", scopes: standard, supports: offline},
		{name: "a list with the scope", issuer: entra, ttl: "1h", scopes: offline, supports: offline},
		{name: "an issuer that does not list it", issuer: entra, ttl: "1h", scopes: standard, supports: standard},
		{name: "no list uses effective default scopes", issuer: entra, ttl: "1h", supports: offline, want: true},
		{name: "an older chart", issuer: entra, scopes: standard, supports: offline},
	} {
		t.Run(tt.name, func(t *testing.T) {
			values := &chartValues{}
			values.Identity.IssuerURL, values.Identity.Scopes = tt.issuer, tt.scopes
			values.Advanced.Identity.Session.UncheckedTTL = tt.ttl

			got, found := sessionScopes(values, oidcDocument{ScopesSupported: tt.supports})

			require.Equal(t, tt.want, found)
			if tt.want {
				require.Equal(t, statusWarn, got.status)
				require.Contains(t, got.fix, "identity.scopes=[openid, email, profile, offline_access]")
			}
		})
	}
}
