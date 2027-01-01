package operator

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestAzureCollectionID(t *testing.T) {
	for _, tt := range []struct {
		name     string
		status   int
		body     string
		want     string
		wantErr  error
		wantText string
	}{
		{name: "the id of the collection", status: http.StatusOK, body: `{"instanceId":"c0113c71","deploymentType":"onPremises"}`, want: "c0113c71"},
		{name: "a token that the server refuses", status: http.StatusUnauthorized, wantErr: errAzureCollection, wantText: "refuses the token"},
		{name: "a sign-in page", status: http.StatusFound, wantErr: errAzureCollection, wantText: "refuses the token"},
		{name: "an old server", status: http.StatusBadRequest, wantErr: errAzureCollection, wantText: azureServerVersion},
		{name: "an answer without the id", status: http.StatusOK, body: `{}`, wantErr: errAzureCollection, wantText: "no instanceId"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				_, token, _ := r.BasicAuth()
				if r.URL.Path != "/tfs/Main/_apis/connectionData" || token != "pat" {
					w.WriteHeader(http.StatusTeapot)
					return
				}
				w.WriteHeader(tt.status)
				_, _ = w.Write([]byte(tt.body))
			}))
			defer server.Close()

			got, err := azureCollectionID(t.Context(), server.Client(), server.URL+"/tfs/Main/", "pat")

			require.ErrorIs(t, err, tt.wantErr)
			require.Contains(t, errorText(err), tt.wantText)
			require.Equal(t, tt.want, got)
		})
	}
}

// TestSetupAsksForTheCollectionThatItCannotRead leaves the id a question when this
// machine has no way to the server.
func TestSetupAsksForTheCollectionThatItCannotRead(t *testing.T) {
	server := httptest.NewTLSServer(http.NotFoundHandler())
	server.Close()
	a := &answers{scm: scmAzureDevOpsServer, azureCollectionURL: server.URL + "/Main"}
	*a.secretInput("azure-token") = "pat"
	var out strings.Builder

	require.NoError(t, a.readAzureCollection(t.Context(), &out))

	require.Empty(t, a.azureOrganizationID)
	require.Contains(t, out.String(), "--azure-organization-id")
	require.NotContains(t, out.String(), "pat ")
}

func TestSplitCollection(t *testing.T) {
	for address, want := range map[string][2]string{
		"https://tfs.example.com/DefaultCollection":      {"tfs.example.com", "DefaultCollection"},
		"https://tfs.example.com:8443/tfs/Main/":         {"tfs.example.com", "Main"},
		"https://tfs.example.com":                        {},
		"http://tfs.example.com/Main":                    {},
		"https://user:secret@tfs.example.com/Collection": {},
	} {
		host, name := splitCollection(address)

		require.Equal(t, want, [2]string{host, name}, address)
	}
}

// TestConnectedSystems checks the values and the Secrets of each system that an
// administrator connects in the web app.
func TestConnectedSystems(t *testing.T) {
	const entra, organization = "00000000-0000-0000-0000-000000000002", "00000000-0000-0000-0000-000000000003"
	connected := func(change func(*answers)) answers {
		a := profileAnswers["bitbucket-datacenter"]
		a.scmCIDRs, a.scmCAFile, a.scmHosts, a.bitbucketWorkspaceID, a.bitbucketWorkspaceName = "", "", "", "", ""
		a.webhookClass, a.webhookAllowFrom = "nginx-public", "10.0.128.0/23"
		change(&a)
		return a
	}
	for _, tt := range []struct {
		name    string
		answers answers
		want    map[string]any
		secrets []string
	}{
		{name: "Bitbucket Cloud", answers: connected(func(a *answers) {
			a.scm, a.bitbucketWorkspaceID, a.bitbucketWorkspaceName, a.bitbucketAppKey = scmBitbucketCloud, "{1f2e}", "acme", "nullify-bb-app"
		}), want: map[string]any{"github.enabled": false, "advanced.tenant.provider": "Bitbucket", "advanced.tenant.bitbucket.workspaceId": "1f2e",
			"advanced.scm.bitbucket.enabled": true, "advanced.scm.bitbucket.appKey": "nullify-bb-app", "exposure.webhooks.host": "hooks.nullify.example.com"}},
		{name: "Azure DevOps Services", answers: connected(func(a *answers) {
			a.scm, a.azureEntraTenantID, a.azureOrganizationID, a.azureOrganizationName, a.azureDevOpsClientID = scmAzureDevOps, entra, organization, "acme", "client"
		}), want: map[string]any{"advanced.tenant.provider": "Azure", "advanced.tenant.azureDevOps.tenantId": entra, "advanced.scm.azureDevOps.enabled": true,
			"advanced.scm.azureDevOps.existingSecret": azureDevOpsSecret, "exposure.webhooks.host": "hooks.nullify.example.com"}, secrets: []string{azureDevOpsSecret}},
		{name: "Azure DevOps Server", answers: connected(func(a *answers) {
			a.scm, a.azureCollectionURL, a.azureEntraTenantID, a.azureOrganizationID, a.scmCIDRs = scmAzureDevOpsServer, "https://tfs.example.com/Main", entra, organization, "10.20.0.0/24"
			a.webhookClass, a.webhookAllowFrom, a.scmCAFile = "", "", "/etc/example/tfs-ca.pem"
		}), want: map[string]any{"advanced.tenant.azureDevOps.organizationName": "Main", "advanced.tenant.azureDevOps.tenantId": entra,
			"advanced.scm.azureDevOpsServer.hosts": nil, "advanced.scm.azureDevOpsServer.privateCIDRs": []any{"10.20.0.0/24"},
			"advanced.trust.caConfigMap": "azure-devops-ca", "exposure.webhooks.host": nil}, secrets: []string{"azure-devops-ca"}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			values, err := initValues(t, tt.answers)
			require.NoError(t, err)

			for path, want := range tt.want {
				got, _ := valuesAt(values, path)
				require.Equal(t, want, got, path)
			}
			var names []string
			for _, spec := range tt.answers.secrets() {
				names = append(names, spec.name)
			}
			require.Subset(t, names, tt.secrets)
		})
	}
}
