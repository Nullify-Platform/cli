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

func TestIntegrationsTest(t *testing.T) {
	t.Run("healthy connection", func(t *testing.T) {
		f := &fakeAPI{routes: []route{
			ok("POST", "/admin/integrations/connections/conn-123/test", `{"healthy":true,"status":"connected"}`),
		}}
		v, err := IntegrationsTest(t.Context(), f.client(), "conn-123")
		require.NoError(t, err)
		require.Equal(t, []string{"POST /admin/integrations/connections/conn-123/test"}, f.calls)
		require.Contains(t, v.Text, "Connection conn-123 is healthy (connected).")
		require.JSONEq(t, `{"connectionId":"conn-123","healthy":true,"status":"connected"}`, string(v.Data))
	})

	t.Run("unhealthy connection", func(t *testing.T) {
		f := &fakeAPI{routes: []route{
			ok("POST", "/admin/integrations/connections/conn-123/test", `{"healthy":false,"status":"error","lastError":"upstream 401 unauthorized"}`),
		}}
		v, err := IntegrationsTest(t.Context(), f.client(), "conn-123")
		require.NoError(t, err)
		require.Contains(t, v.Text, "Connection conn-123 is unhealthy (error): upstream 401 unauthorized")
		require.JSONEq(t, `{"connectionId":"conn-123","healthy":false,"status":"error","lastError":"upstream 401 unauthorized"}`, string(v.Data))
	})

	t.Run("empty connection ID returns usage error", func(t *testing.T) {
		f := &fakeAPI{}
		_, err := IntegrationsTest(t.Context(), f.client(), "   ")
		require.ErrorIs(t, err, ErrUsage)
		require.Empty(t, f.calls)
	})

	for _, tc := range []struct {
		name   string
		status int
		want   string
	}{
		{"not found", 404, "HTTP 404: connection not found"},
		{"forbidden", 403, "HTTP 403: check permissions"},
		{"bad request", 400, "HTTP 400: invalid connection ID or request"},
		{"unprocessable entity", 422, "HTTP 422: invalid connection ID or request"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := &fakeAPI{routes: []route{
				{method: "POST", path: "/admin/integrations/connections/conn-123/test", status: tc.status, body: `{"error":"secret-token-value"}`},
			}}
			_, err := IntegrationsTest(t.Context(), f.client(), "conn-123")
			require.Error(t, err)
			require.Contains(t, err.Error(), tc.want)
			require.NotContains(t, err.Error(), "secret-token-value")
		})
	}
}

func TestIntegrationsDisconnect(t *testing.T) {
	t.Run("success with full lifecycle flags", func(t *testing.T) {
		f := &fakeAPI{routes: []route{
			ok("DELETE", "/admin/integrations/connections/conn-123", `{"connectionId":"conn-123","status":"disconnected","storedSecretDeleted":true,"newLeasesBlocked":true,"upstreamRevocationRequired":true,"maxOutstandingLeaseExpiry":"2026-12-31T12:00:00Z"}`),
		}}
		v, err := IntegrationsDisconnect(t.Context(), f.client(), "conn-123")
		require.NoError(t, err)
		require.Equal(t, []string{"DELETE /admin/integrations/connections/conn-123"}, f.calls)
		require.Contains(t, v.Text, "Connection conn-123: disconnected")
		require.Contains(t, v.Text, "Stored credentials deleted.")
		require.Contains(t, v.Text, "New credential leases blocked.")
		require.Contains(t, v.Text, "Existing leases expire by 2026-12-31T12:00:00Z.")
		require.Contains(t, v.Text, "Revoke the credential in the upstream provider to complete removal.")
		require.JSONEq(t, `{"connectionId":"conn-123","status":"disconnected","storedSecretDeleted":true,"newLeasesBlocked":true,"upstreamRevocationRequired":true,"maxOutstandingLeaseExpiry":"2026-12-31T12:00:00Z"}`, string(v.Data))
	})

	t.Run("empty connection ID returns usage error", func(t *testing.T) {
		f := &fakeAPI{}
		_, err := IntegrationsDisconnect(t.Context(), f.client(), "")
		require.ErrorIs(t, err, ErrUsage)
		require.Empty(t, f.calls)
	})

	for _, tc := range []struct {
		name   string
		status int
		want   string
	}{
		{"not found", 404, "HTTP 404: connection not found"},
		{"forbidden", 403, "HTTP 403: check permissions"},
		{"bad request", 400, "HTTP 400: invalid connection ID or request"},
		{"unprocessable entity", 422, "HTTP 422: invalid connection ID or request"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := &fakeAPI{routes: []route{
				{method: "DELETE", path: "/admin/integrations/connections/conn-123", status: tc.status, body: `{"error":"secret-token-value"}`},
			}}
			_, err := IntegrationsDisconnect(t.Context(), f.client(), "conn-123")
			require.Error(t, err)
			require.Contains(t, err.Error(), tc.want)
			require.NotContains(t, err.Error(), "secret-token-value")
		})
	}
}
