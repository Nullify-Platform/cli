package operator

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestCheckNewAIAddresses(t *testing.T) {
	wait, policies := dialRetryWait, policyWait
	dialRetryWait, policyWait = 0, 0
	t.Cleanup(func() { dialRetryWait, policyWait = wait, policies })

	const (
		fireworks = `{"ai":{"enabled":true,"providers":[{"type":"fireworks"}]}}`
		gateway   = `{"ai":{"enabled":true,"providers":[{"type":"fireworks"},{"type":"openai-compatible","baseURL":"https://user:pw-in-url@gateway.corp.example:8443/v1"}]}}`
		off       = `{"ai":{"enabled":false,"providers":[{"type":"openai-compatible","baseURL":"https://gateway.corp.example:8443/v1"}]}}`
		dial      = "nc -z -w 10 gateway.corp.example 8443"
		ready     = `{"status":{"containerStatuses":[{"ready":true}]}}`
	)
	for _, tt := range []struct {
		name          string
		current, next string
		keys          []string
		pod           string
		dial          response
		wantDials     int
		wantText      string
		wantErr       error
	}{
		{name: "the address answers", current: fireworks, next: gateway, pod: ready, wantDials: 1, wantText: "a Pod of the release reaches gateway.corp.example:8443"},
		{name: "the address does not answer", current: fireworks, next: gateway, pod: ready, dial: response{exit: 1, stderr: remoteExit + " 1"}, wantDials: 2, wantErr: ErrChecksFailed},
		{name: "exec does not work", current: fireworks, next: gateway, pod: ready, dial: response{exit: 1, stderr: "forbidden"}, wantDials: 2, wantText: "Warning: the new AI address is not tested"},
		{name: "the Pod cannot start", current: fireworks, next: gateway, pod: `{"status":{"phase":"Failed"}}`, wantText: "Warning: the new AI address is not tested: the probe Pod stopped"},
		{name: "the same command opens the network", current: fireworks, next: gateway, keys: []string{"advanced.networkPolicy.allowedEgressCIDRs"}, pod: ready, wantText: "Warning: gateway.corp.example is not tested before the change"},
		{name: "an address that the release has", current: gateway, next: gateway, pod: ready},
		{name: "AI is off", current: fireworks, next: off, pod: ready},
	} {
		t.Run(tt.name, func(t *testing.T) {
			tt.dial.match = "kubectl*exec*" + dial
			calls := fakeTools(t, []response{
				{match: "helm*get values*", out: tt.current},
				{match: "kubectl*get pod nullify-egress-probe-*", out: tt.pod},
				tt.dial,
			})
			plan := &helmPlan{Manifest: plannedAPI + "---\nkind: ConfigMap\nmetadata: {name: nullify-operator}\ndata: {facts.json: '{}'}\n"}
			require.NoError(t, json.Unmarshal([]byte(tt.next), &plan.Config))
			k := &kube{context: "c", namespace: "nullify", release: "nullify", stdout: &bytes.Buffer{}, stderr: &bytes.Buffer{}}
			var out bytes.Buffer

			err := checkNewAIAddresses(t.Context(), k, plan, append(tt.keys, "ai.providers"), &out)

			require.ErrorIs(t, err, tt.wantErr)
			require.Contains(t, out.String(), tt.wantText)
			require.Equal(t, tt.wantDials, strings.Count(strings.Join(loggedCalls(t, calls), "\n"), dial))
			require.NotContains(t, out.String(), "pw-in-url")
		})
	}
}
