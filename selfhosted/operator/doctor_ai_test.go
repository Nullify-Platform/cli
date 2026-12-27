package operator

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

const testAIKey = "fw-example-key-0123456789"

func aiSecretResponse(name string, data map[string]string) response {
	var fields []string
	for key, value := range data {
		fields = append(fields, `"`+key+`":"`+base64.StdEncoding.EncodeToString([]byte(value))+`"`)
	}
	return response{match: "kubectl --namespace nullify get secret " + name + " -o json", out: `{"data":{` + strings.Join(fields, ",") + `}}`}
}

func aiKeyValues(providers ...aiProvider) *chartValues {
	values := &chartValues{facts: chartFacts{AIMode: "byo"}}
	values.AI.Enabled = true
	values.AI.Providers = providers
	return values
}

func keyProvider(providerType, baseURL, secret, key string) aiProvider {
	provider := aiProvider{Type: providerType, BaseURL: baseURL}
	provider.Auth.APIKeySecret = secretRef{Name: secret, Key: key}
	return provider
}

func TestCheckAIKeys(t *testing.T) {
	const where = "GET %s/v1/models from this machine"
	for _, tt := range []struct {
		name   string
		status int
		body   string
		closed bool
		want   checkResult
	}{
		{name: "accepted", status: http.StatusOK, body: `{"data":[]}`,
			want: checkResult{status: statusPass, detail: where + ": HTTP 200, the key is accepted"}},
		{name: "rejected", status: http.StatusUnauthorized, body: `{"error":{"object":"error","type":"invalid_request_error","message":"The API key you provided is invalid."}}`,
			want: checkResult{status: statusFail, detail: where + ": the key is rejected with HTTP 401: The API key you provided is invalid.",
				fix: "put a valid key in key fireworks-api-key of Secret nullify-ai (ai.providers[0].auth.apiKeySecret); nullify selfhosted config set --fireworks-api-key env:<variable> --apply writes it and restarts the Deployments"}},
		{name: "forbidden", status: http.StatusForbidden, body: "  forbidden:\n account suspended  ",
			want: checkResult{status: statusFail, detail: where + ": the key is rejected with HTTP 403: forbidden: account suspended",
				fix: "put a valid key in key fireworks-api-key of Secret nullify-ai (ai.providers[0].auth.apiKeySecret); nullify selfhosted config set --fireworks-api-key env:<variable> --apply writes it and restarts the Deployments"}},
		{name: "reply echoes the key", status: http.StatusUnauthorized, body: `{"error":"key ` + testAIKey + ` is unknown"}`,
			want: checkResult{status: statusFail, detail: where + ": the key is rejected with HTTP 401: key [REDACTED] is unknown",
				fix: "put a valid key in key fireworks-api-key of Secret nullify-ai (ai.providers[0].auth.apiKeySecret); nullify selfhosted config set --fireworks-api-key env:<variable> --apply writes it and restarts the Deployments"}},
		{name: "server error", status: http.StatusBadGateway, body: `{"message":"upstream down"}`,
			want: checkResult{status: statusFail, detail: where + ": HTTP 502: upstream down", fix: "check ai.providers[0].baseURL and the provider status"}},
		{name: "network error", closed: true,
			want: checkResult{status: statusWarn, fix: "check that this machine reaches the provider; nullify selfhosted health checks the key from the cluster"}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			var got *http.Request
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if refusedWithoutKey(w, r) {
					return
				}
				got = r
				w.WriteHeader(tt.status)
				_, _ = w.Write([]byte(tt.body))
			}))
			defer server.Close()
			if tt.closed {
				server.Close()
			}
			calls := fakeTools(t, []response{aiSecretResponse(aiSecret, map[string]string{"fireworks-api-key": testAIKey + "\n"})})
			k := &kube{namespace: "nullify", release: "nullify", stdout: &bytes.Buffer{}, stderr: &bytes.Buffer{}}
			r := &report{table: true}

			checkAIKeys(t.Context(), k, aiKeyValues(keyProvider("fireworks", server.URL, aiSecret, "fireworks-api-key")), r)

			require.Len(t, r.results, 1)
			result := r.results[0]
			require.Equal(t, "ai provider fireworks key", result.check)
			require.Equal(t, tt.want.status, result.status)
			require.Equal(t, tt.want.fix, result.fix)
			if tt.closed {
				require.True(t, strings.HasPrefix(result.detail, strings.Replace(where, "%s", server.URL, 1)+": "))
				require.Nil(t, got)
			} else {
				require.Equal(t, strings.Replace(tt.want.detail, "%s", server.URL, 1), result.detail)
				require.Equal(t, "Bearer "+testAIKey, got.Header.Get("Authorization"))
			}
			require.NotContains(t, result.detail+result.fix, testAIKey)
			log, err := os.ReadFile(calls)
			require.NoError(t, err)
			require.NotContains(t, string(log), testAIKey)
		})
	}
}

func TestCheckAIKeysRequestOfEachType(t *testing.T) {
	gateway := keyProvider("openai-compatible", "", "gateway-keys", "gateway-api-key")
	gateway.HeadersSecret.Name = "gateway-headers"
	gateway.HeadersSecret.Headers = []string{"x-team"}
	for _, tt := range []struct {
		provider aiProvider
		path     string
		headers  map[string]string
	}{
		{provider: keyProvider("anthropic", "", aiSecret, "anthropic-api-key"), path: "/v1/models?limit=1",
			headers: map[string]string{"x-api-key": testAIKey, "anthropic-version": "2023-06-01"}},
		{provider: keyProvider("fireworks", "", aiSecret, "fireworks-api-key"), path: "/v1/models",
			headers: map[string]string{"Authorization": "Bearer " + testAIKey}},
		{provider: gateway, path: "/models",
			headers: map[string]string{"Authorization": "Bearer " + testAIKey, "x-team": "security"}},
		{provider: keyProvider("azure-openai", "", aiSecret, "azure-api-key"), path: "/models",
			headers: map[string]string{"api-key": testAIKey}},
	} {
		t.Run(tt.provider.Type, func(t *testing.T) {
			var got *http.Request
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if refusedWithoutKey(w, r) {
					return
				}
				got = r
				_, _ = w.Write([]byte(`{"data":[]}`))
			}))
			defer server.Close()
			tt.provider.BaseURL = server.URL + "/"
			ref := tt.provider.Auth.APIKeySecret
			fakeTools(t, []response{
				aiSecretResponse(ref.Name, map[string]string{ref.Key: testAIKey}),
				aiSecretResponse("gateway-headers", map[string]string{"x-team": "security"}),
			})
			k := &kube{namespace: "nullify", release: "nullify", stdout: &bytes.Buffer{}, stderr: &bytes.Buffer{}}
			r := &report{table: true}

			checkAIKeys(t.Context(), k, aiKeyValues(tt.provider), r)

			require.Equal(t, []checkResult{{check: "ai provider " + tt.provider.Type + " key", status: statusPass,
				detail: "GET " + server.URL + tt.path + " from this machine: HTTP 200, the key is accepted"}}, r.results)
			require.Equal(t, http.MethodGet, got.Method)
			require.Equal(t, tt.path, got.URL.RequestURI())
			for name, value := range tt.headers {
				require.Equal(t, value, got.Header.Get(name), name)
			}
		})
	}
}

func TestCheckAIKeysFixOfAnotherSecret(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusUnauthorized)
	}))
	defer server.Close()
	fakeTools(t, []response{aiSecretResponse("team-ai", map[string]string{"token": testAIKey})})
	k := &kube{namespace: "nullify", release: "nullify", stdout: &bytes.Buffer{}, stderr: &bytes.Buffer{}}
	r := &report{table: true}

	checkAIKeys(t.Context(), k, aiKeyValues(keyProvider("openai-compatible", server.URL, "team-ai", "token")), r)

	require.Equal(t, []checkResult{{check: "ai provider openai-compatible key", status: statusFail,
		detail: "GET " + server.URL + "/models from this machine: the key is rejected with HTTP 401",
		fix:    "put a valid key in key token of Secret team-ai (ai.providers[0].auth.apiKeySecret); nullify selfhosted config set --openai-compatible-api-key env:<variable> --apply writes it and restarts the Deployments"}}, r.results)
}

func TestCheckAIKeysSkips(t *testing.T) {
	bedrock := aiProvider{Type: "bedrock", Region: "us-east-1"}
	bedrock.Auth.WorkloadIdentity = true
	vertex := aiProvider{Type: "vertex", Region: "global"}
	vertex.Auth.CredentialsSecret = secretRef{Name: "vertex-sa", Key: "credentials.json"}
	federated := aiProvider{Type: "anthropic"}
	foundry := keyProvider("azure-foundry", "https://foundry.example", aiSecret, "foundry-api-key")
	compatible := keyProvider("anthropic-compatible", "https://gateway.example", aiSecret, "gateway-api-key")
	fakeTools(t, []response{aiSecretResponse(aiSecret, map[string]string{"foundry-api-key": testAIKey, "gateway-api-key": testAIKey})})
	k := &kube{namespace: "nullify", release: "nullify", stdout: &bytes.Buffer{}, stderr: &bytes.Buffer{}}
	r := &report{table: true}

	checkAIKeys(t.Context(), k, aiKeyValues(bedrock, vertex, federated, foundry, compatible), r)

	require.Equal(t, []checkResult{
		{check: "ai provider bedrock key", status: statusSkip, detail: "signs in with workload identity, which only the cluster has; nullify selfhosted health checks it. With the Nullify Terraform module, enable_bedrock of infra/eks gives the access"},
		{check: "ai provider vertex key", status: statusSkip, detail: "signs in with the credentials of Secret vertex-sa; nullify selfhosted health checks it"},
		{check: "ai provider anthropic key", status: statusSkip, detail: "signs in without an API key Secret; nullify selfhosted health checks it"},
		{check: "ai provider azure-foundry key", status: statusSkip, detail: "Azure AI Foundry has no free endpoint that checks a key without a model; nullify selfhosted health checks it"},
		{check: "ai provider anthropic-compatible key", status: statusSkip, detail: "an Anthropic-compatible gateway has no standard free endpoint; nullify selfhosted health checks its configuration"},
	}, r.results)
}

func TestCheckAIKeysNullifyGateway(t *testing.T) {
	values := &chartValues{facts: chartFacts{AIMode: aiModeGateway}}
	values.AI.Enabled = true
	r := &report{table: true}

	checkAIKeys(t.Context(), testKube(), values, r)

	require.Equal(t, []checkResult{{check: "ai provider key", status: statusSkip,
		detail: "the Nullify AI gateway needs no key; nullify selfhosted health checks the licence and the models"}}, r.results)
}

func TestCheckAIKeysTrustsTheCAOfTheValues(t *testing.T) {
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if refusedWithoutKey(w, r) {
			return
		}
		_, _ = w.Write([]byte(`{"data":[]}`))
	}))
	defer server.Close()
	ca, err := json.Marshal(string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: server.Certificate().Raw})))
	require.NoError(t, err)
	fakeTools(t, []response{
		{match: "kubectl --namespace nullify get configmap private-ca -o json", out: `{"data":{"ca.crt":` + string(ca) + `}}`},
		aiSecretResponse("team-ai", map[string]string{"token": testAIKey}),
	})
	k := &kube{namespace: "nullify", release: "nullify", stdout: &bytes.Buffer{}, stderr: &bytes.Buffer{}}
	values := aiKeyValues(keyProvider("openai-compatible", server.URL, "team-ai", "token"))
	values.Advanced.Trust.CAConfigMap = "private-ca"
	r := &report{table: true}

	checkAIKeys(t.Context(), k, values, r)

	require.Len(t, r.results, 1)
	require.Equal(t, statusPass, r.results[0].status, r.results[0].detail)
}

// refusedWithoutKey answers a request that has no key as a provider does.
func refusedWithoutKey(w http.ResponseWriter, r *http.Request) bool {
	if r.Header.Get("Authorization")+r.Header.Get("x-api-key")+r.Header.Get("api-key") != "" {
		return false
	}
	w.WriteHeader(http.StatusUnauthorized)
	return true
}

func TestCheckAIKeysGatewayThatListsModelsWithoutAKey(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte(`{"data":[]}`))
	}))
	defer server.Close()
	fakeTools(t, []response{aiSecretResponse("team-ai", map[string]string{"token": testAIKey})})
	k := &kube{namespace: "nullify", release: "nullify", stdout: &bytes.Buffer{}, stderr: &bytes.Buffer{}}
	r := &report{table: true}

	checkAIKeys(t.Context(), k, aiKeyValues(keyProvider("openai-compatible", server.URL, "team-ai", "token")), r)

	require.Len(t, r.results, 1)
	require.Equal(t, statusNotChecked, r.results[0].status)
	require.Contains(t, r.results[0].detail, "also without a key")
}
