package operator

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestCheckAIKeyInputs(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		if req.URL.Path != "/v1/models" || req.Header.Get("x-api-key") != "sk-good" {
			w.WriteHeader(http.StatusUnauthorized)
			_, _ = w.Write([]byte(`{"error":{"message":"invalid x-api-key"}}`))
			return
		}
		_, _ = w.Write([]byte(`{"data":[]}`))
	}))
	t.Cleanup(server.Close)

	for _, tt := range []struct {
		name   string
		key    string
		status string
	}{
		{name: "an accepted key", key: "sk-good", status: statusPass},
		{name: "a rejected key", key: "sk-typo", status: statusFail},
	} {
		t.Run(tt.name, func(t *testing.T) {
			provider := aiProvider{Type: "anthropic", BaseURL: server.URL}
			provider.Auth.APIKeySecret = secretRef{Name: aiSecret, Key: "anthropic-api-key"}
			values := &chartValues{}
			values.AI.Enabled, values.AI.Providers = true, []aiProvider{provider}
			key := tt.key
			a := &answers{secretInputs: map[string]*string{"anthropic-api-key": &key}}
			c := &setupCheck{k: testKube(), a: a, values: values}
			r := &report{table: true}

			c.checkAIKeyInputs(t.Context(), r)

			require.Len(t, r.results, 1)
			require.Equal(t, tt.status, r.results[0].status, r.results[0].detail)
			require.NotContains(t, r.results[0].detail, tt.key)
			if tt.status == statusFail {
				require.Contains(t, r.results[0].fix, "--anthropic-api-key")
			}
		})
	}
}

func TestCheckAIKeyInputsSkipsKeysThatNoFlagGives(t *testing.T) {
	provider := aiProvider{Type: "anthropic", BaseURL: "https://127.0.0.1:1"}
	provider.Auth.APIKeySecret = secretRef{Name: "my-ai", Key: "anthropic-api-key"}
	values := &chartValues{}
	values.AI.Enabled, values.AI.Providers = true, []aiProvider{provider}
	key := "sk-good"
	c := &setupCheck{a: &answers{secretInputs: map[string]*string{"anthropic-api-key": &key}}, k: testKube(), values: values}
	r := &report{table: true}

	c.checkAIKeyInputs(t.Context(), r)

	require.Empty(t, r.results)
}
