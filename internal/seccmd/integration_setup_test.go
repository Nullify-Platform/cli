package seccmd

import (
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

const setupCatalog = `{"connectors":[
 {"providerId":"Grafana","capability":"observability","status":"connected","multiInstance":true,"auth":"api_token","lifecycle":{"connect":true},"configSchema":[{"key":"token","required":true,"secret":true}]},
 {"providerId":"CircleCI","capability":"ci","status":"not_connected","auth":"api_token","lifecycle":{"connect":true},"configSchema":[{"key":"token"}]},
 {"providerId":"Jenkins","capability":"ci","status":"connected","auth":"api_token","lifecycle":{"configure":true},"configSchema":[{"key":"token"}]},
 {"providerId":"AzureCloud","capability":"cloud","auth":"cloud_role","lifecycle":{"configure":true}},
 {"providerId":"AWS","capability":"observability","multiInstance":true,"auth":"cloud_role","lifecycle":{"connect":true},"configSchema":[{"key":"accountId"}]},
 {"providerId":"Slack","capability":"chat","auth":"oauth2","lifecycle":{"connect":true}}
]}`

func TestConnectorSetup(t *testing.T) {
	catalog := ok("GET", "/admin/integrations/catalog", setupCatalog)
	f := &fakeAPI{routes: []route{catalog}}
	v, err := IntegrationSetup(t.Context(), f.client(), IntegrationSetupOptions{})
	require.NoError(t, err)
	require.Contains(t, v.Text, "Settings → Connectors")
	require.Contains(t, v.Text, "Grafana observability")
	require.Contains(t, v.Text, "create-integrations-cloud-azure-settings --help")
	require.Contains(t, v.Text, "AWS observability  "+"  --create")
	v, err = IntegrationSetup(t.Context(), f.client(), IntegrationSetupOptions{Provider: "grafana", Capability: "observability"})
	require.NoError(t, err)
	require.Contains(t, v.Text, "token required secret")
	require.Len(t, f.calls, 2)

	for _, tc := range []struct{ provider, capability, method, action string }{
		{"Grafana", "observability", "POST", "connections"},
		{"CircleCI", "ci", "POST", "connect"},
		{"Jenkins", "ci", "PUT", "configure"},
	} {
		t.Run(tc.provider, func(t *testing.T) {
			path := "/admin/integrations/" + tc.provider + "/" + tc.capability + "/" + tc.action
			f := &fakeAPI{routes: []route{catalog, ok(tc.method, path, `{"connection":{"status":"connected","id":"abc","config":{"token":"sensitive"}}}`)}}
			v, err := IntegrationSetup(t.Context(), f.client(), IntegrationSetupOptions{Provider: tc.provider, Capability: tc.capability, Update: tc.method == "PUT", Fields: strings.NewReader(`{"token":"sensitive"}`)})
			require.NoError(t, err)
			require.Len(t, f.calls, 2)
			require.JSONEq(t, `{"fields":{"token":"sensitive"}}`, f.bodies[1])
			require.NotContains(t, string(v.Data)+v.Text, "sensitive")
			require.Contains(t, v.Text, "connected")
			if tc.action == "connections" {
				require.Contains(t, v.Text, "abc")
			}
		})
	}
}

func TestConnectorSetupGuardrails(t *testing.T) {
	for _, tc := range []struct{ provider, capability, body string }{
		{"Slack", "chat", `{"token":"sensitive"}`},
		{"Jenkins", "ci", `{"token":"sensitive"}`},
		{"Grafana", "ci", `{"token":"sensitive"}`},
		{"Grafana", "observability", `{"token":null}`},
		{"Grafana", "observability", `{"token":"sensitive","other":"x"}`},
		{"Grafana", "observability", `{"token":"sensitive"}{}`},
		{"Grafana", "observability", strings.Repeat("x", 1<<20+1)},
	} {
		f := &fakeAPI{routes: []route{ok("GET", "/admin/integrations/catalog", setupCatalog)}}
		_, err := IntegrationSetup(t.Context(), f.client(), IntegrationSetupOptions{Provider: tc.provider, Capability: tc.capability, Fields: strings.NewReader(tc.body)})
		require.Error(t, err)
		require.NotContains(t, err.Error(), "sensitive")
		require.Len(t, f.calls, 1)
	}
	f := &fakeAPI{routes: []route{ok("GET", "/admin/integrations/catalog", setupCatalog), {method: "POST", path: "/admin/integrations/Grafana/observability/connections", status: 400, body: `{"error":"sensitive"}`}}}
	_, err := IntegrationSetup(t.Context(), f.client(), IntegrationSetupOptions{Provider: "Grafana", Capability: "observability", Fields: strings.NewReader(`{"token":"sensitive"}`)})
	require.Error(t, err)
	require.Contains(t, err.Error(), "HTTP 400")
	require.NotContains(t, err.Error(), "sensitive")
	require.Len(t, f.calls, 2)

	for _, tc := range []struct {
		name   string
		status int
		want   string
	}{
		{"forbidden", 403, "HTTP 403: check permissions"},
		{"conflict", 409, "HTTP 409: connection already exists"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := &fakeAPI{routes: []route{ok("GET", "/admin/integrations/catalog", setupCatalog), {method: "POST", path: "/admin/integrations/Grafana/observability/connections", status: tc.status, body: `{"error":"sensitive"}`}}}
			_, err := IntegrationSetup(t.Context(), f.client(), IntegrationSetupOptions{Provider: "Grafana", Capability: "observability", Fields: strings.NewReader(`{"token":"sensitive"}`)})
			require.Error(t, err)
			require.Contains(t, err.Error(), tc.want)
			require.NotContains(t, err.Error(), "sensitive")
		})
	}
}
