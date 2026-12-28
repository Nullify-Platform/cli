package operator

import (
	"crypto/rand"
	"crypto/rsa"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestWebhookFaults(t *testing.T) {
	const want = "https://nullify.acme.example/api/core/github/webhook"
	good := githubHookConfig{URL: want, ContentType: "json", Secret: "********"}
	other := githubHookConfig{URL: "https://user:hook-token@old.acme.example/hook?token=hook-token", ContentType: "json", Secret: "********"}
	for _, tt := range []struct {
		name            string
		hook            githubHookConfig
		status          int
		relay, forwards bool
		wantStatus      []string
		wantDetail      string
	}{
		{name: "relay with the webhook of the install", hook: good, status: http.StatusOK, relay: true},
		{name: "direct with the webhook of the install", hook: good, status: http.StatusOK},
		{name: "relay without a webhook", status: http.StatusNotFound, relay: true, wantStatus: []string{statusFail}, wantDetail: "relay gets none"},
		{name: "relay with an empty URL", hook: githubHookConfig{ContentType: "json", Secret: "********"}, status: http.StatusOK, relay: true, wantStatus: []string{statusFail}, wantDetail: "relay gets none"},
		{name: "direct without a webhook", status: http.StatusNotFound, wantStatus: []string{statusFail}, wantDetail: "no webhook URL"},
		{name: "relay without a secret", hook: githubHookConfig{URL: want, ContentType: "json"}, status: http.StatusOK, relay: true, wantStatus: []string{statusFail}, wantDetail: "no secret"},
		{name: "relay with another server, and a release that loses events", hook: other, status: http.StatusOK, relay: true, wantStatus: []string{statusFail}, wantDetail: "loses each event"},
		{name: "relay with another server, and a release that reads every event", hook: other, status: http.StatusOK, relay: true, forwards: true, wantStatus: []string{statusWarn}, wantDetail: "also gets the code events"},
		{name: "direct with another server", hook: other, status: http.StatusOK, wantStatus: []string{statusFail}, wantDetail: "https://old.acme.example/hook"},
		{name: "a form content type", hook: githubHookConfig{URL: want, ContentType: "form", Secret: "********"}, status: http.StatusOK, relay: true, wantStatus: []string{statusWarn}, wantDetail: "content type"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			var got []string
			var detail string
			for _, fault := range webhookFaults(tt.hook, tt.status, want, "nullify-github-app", tt.relay, tt.forwards) {
				got = append(got, fault.status)
				detail += fault.detail + fault.fix
			}

			require.Equal(t, tt.wantStatus, got)
			require.Contains(t, detail, tt.wantDetail)
			require.NotContains(t, detail, "hook-token")
		})
	}
}

func TestRelayDeliveriesResult(t *testing.T) {
	for _, tt := range []struct {
		name       string
		deliveries []githubHookDelivery
		want       string
	}{
		{name: "a recorded delivery that failed", deliveries: []githubHookDelivery{{ID: 1, Event: "push", StatusCode: 502}}, want: statusPass},
		{name: "no recorded delivery, as after some quiet days", want: statusWarn},
	} {
		t.Run(tt.name, func(t *testing.T) {
			require.Equal(t, tt.want, relayDeliveriesResult(tt.deliveries).status)
		})
	}
}

// TestCheckGitHubRelay checks the rows that health adds in relay mode.
func TestCheckGitHubRelay(t *testing.T) {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)
	perms := requiredGitHubPermissions(false)
	inst := githubInstallation{ID: 55, Permissions: perms}
	inst.Account.ID, inst.Account.Login, inst.Account.Type = 42, "acme", "Organization"
	good := githubHookConfig{URL: "https://nullify.acme.example/api/core/github/webhook", ContentType: "json", Secret: "********"}
	recorded := []githubHookDelivery{{ID: 3, Event: "push", StatusCode: 0}}

	for _, tt := range []struct {
		name, webhooks string
		hook           githubHookConfig
		deliveries     []githubHookDelivery
		want           map[string]string
	}{
		{name: "relay that works", webhooks: "relay", hook: good, deliveries: recorded, want: map[string]string{githubInstallationCheck: statusNotChecked, githubWebhookCheck: statusPass, githubDeliveriesCheck: statusPass}},
		{name: "relay without a webhook URL", webhooks: "relay", want: map[string]string{githubInstallationCheck: statusNotChecked, githubWebhookCheck: statusFail, githubDeliveriesCheck: statusWarn}},
		{name: "relay without events", webhooks: "relay", hook: good, want: map[string]string{githubInstallationCheck: statusNotChecked, githubWebhookCheck: statusPass, githubDeliveriesCheck: statusWarn}},
		{name: "direct mode", webhooks: "direct", want: map[string]string{}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			srv := httptest.NewTLSServer(&fakeGitHubDoctorServer{key: key, appID: "12345", hook: tt.hook, deliveries: tt.deliveries, installations: []githubInstallation{inst},
				app: githubApp{Slug: "nullify-acme", ClientID: "Iv1.acme", Permissions: perms, Events: githubAppEvents}})
			defer srv.Close()
			_, caPEM := writeServerCAPEM(t, srv)
			ca, err := json.Marshal(map[string]any{"data": map[string]string{"ca.crt": caPEM}})
			require.NoError(t, err)
			fakeTools(t, []response{
				secretGetResponse(githubAppSecret, map[string]string{"private-key": encodeRSAKeyPEM(t, key), "webhook-secret": "whsec-local", "client-secret": "ghcs-local"}),
				{match: "kubectl*get configmap scm-ca -o json", out: string(ca)},
				{match: "kubectl*get configmap nullify-operator -o json", out: `{"metadata":{"name":"nullify-operator"},"data":{"facts.json":"{}"}}`},
				{match: "helm*get values*", out: `{"domain":"nullify.acme.example","webhooks":"` + tt.webhooks + `","identity":{"mode":"oidc"},` +
					`"advanced":{"trust":{"caConfigMap":"scm-ca"}},"github":{"enabled":true,"baseURL":"` + srv.URL + `","appId":"12345","existingSecret":"` + githubAppSecret + `"}}`},
			})
			r := &report{table: true}

			checkGitHubRelay(t.Context(), testKube(), r)

			got := map[string]string{}
			for _, result := range r.results {
				got[result.check] = result.status
				require.NotContains(t, result.detail+result.fix, "whsec-local")
			}
			require.Equal(t, tt.want, got)
		})
	}
}
