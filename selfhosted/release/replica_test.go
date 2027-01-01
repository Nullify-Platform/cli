package release

import (
	"encoding/json"
	"io"
	"net/http"
	"strings"
	"testing"
	"time"
)

func TestDisableRegistryReplicaOverridesRegionalHostname(t *testing.T) {
	t.Parallel()

	var bodies []map[string]any
	httpClient := &http.Client{
		Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
			raw, err := io.ReadAll(r.Body)
			if err != nil {
				return nil, err
			}
			var decoded map[string]any
			if err := json.Unmarshal(raw, &decoded); err != nil {
				return nil, err
			}
			bodies = append(bodies, decoded)
			respBody, _ := json.Marshal(RegistryToken{
				Registry:  "123456789012.dkr.ecr.ap-southeast-2.amazonaws.com",
				Username:  "AWS",
				Password:  "tok",
				ExpiresAt: time.Now().Add(time.Hour).UTC(),
			})
			return &http.Response{
				StatusCode: http.StatusOK,
				Header:     http.Header{"Content-Type": {"application/json"}},
				Body:       io.NopCloser(strings.NewReader(string(respBody))),
			}, nil
		}),
	}

	client, err := NewClient("https://distribution.eu.nullify.ai", Credentials{License: json.RawMessage(`{"id":"lic"}`), Credential: "cred"}, httpClient)
	if err != nil {
		t.Fatalf("NewClient: %v", err)
	}
	client.DisableRegistryReplica = true

	if _, err := client.RegistryToken(t.Context()); err != nil {
		t.Fatalf("RegistryToken: %v", err)
	}
	if len(bodies) != 1 {
		t.Fatalf("expected 1 request, got %d", len(bodies))
	}
	if v, ok := bodies[0]["registry_replica"]; ok {
		t.Fatalf("expected registry_replica omitted when DisableRegistryReplica is true, got %v", v)
	}

	client.DisableRegistryReplica = false
	if _, err := client.RegistryToken(t.Context()); err != nil {
		t.Fatalf("RegistryToken (regional default): %v", err)
	}
	if v, ok := bodies[1]["registry_replica"]; !ok || v != true {
		t.Fatalf("expected registry_replica=true for regional host by default, got %v (present=%v)", v, ok)
	}
}
