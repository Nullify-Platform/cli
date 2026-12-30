package operator

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

const (
	readyProbePod   = `{"status":{"containerStatuses":[{"ready":true}]}}`
	newAIGateway    = `{"type":"openai-compatible","baseURL":"https://user:pw-in-url@gateway.corp.example:8443/v1","auth":{"apiKeySecret":{"name":"nullify-ai","key":"gateway-api-key"}}}`
	fireworksValues = `{"ai":{"enabled":true,"providers":[{"type":"fireworks"}]}}`
	gatewayValues   = `{"ai":{"enabled":true,"providers":[{"type":"fireworks"},` + newAIGateway + `]}}`
	proxyValues     = `{"advanced":{"proxy":{"httpsProxy":"http://user:pw-in-url@proxy.corp.example:3128"}},"ai":{"enabled":true,"providers":[%s]}}`
)

func plannedAI(t *testing.T, config string) *helmPlan {
	t.Helper()
	plan := &helmPlan{Manifest: "kind: ConfigMap\nmetadata: {name: nullify-operator}\ndata: {facts.json: '{}'}\n---\n" + plannedAPI}
	require.NoError(t, json.Unmarshal([]byte(config), &plan.Config))
	return plan
}

func setProbeWaits(t *testing.T, dialRetry time.Duration) {
	t.Helper()
	wait, policies := dialRetryWait, policyWait
	dialRetryWait, policyWait = dialRetry, 0
	t.Cleanup(func() { dialRetryWait, policyWait = wait, policies })
}

func TestCheckNewAIAddresses(t *testing.T) {
	setProbeWaits(t, 0)
	answer := func(address, status, detail string) string {
		return fmt.Sprintf(`{"check":"endpoint.%s","status":%q,"detail":%q,"fix":"open the firewall"}`+"\n", address, status, detail)
	}
	const (
		gateway = "gateway.corp.example:8443"
		clock   = `{"check":"clock.skew","status":"skip"}`
	)
	refused := response{exit: 1, stderr: remoteExit + " 1", out: answer(gateway, "fail", "gives no answer") + clock}
	proxyRefuses := response{exit: 1, stderr: remoteExit + " 1", out: answer(gateway, "fail", "the outbound proxy refuses it") + clock}
	for _, tt := range []struct {
		name          string
		current, next string
		diff          ConfigDiff
		pod           string
		ask           response
		wantAsks      []string
		wantText      string
		wantErr       error
		wantErrText   string
	}{
		{name: "the address answers", current: fireworksValues, next: gatewayValues, pod: readyProbePod, ask: response{out: answer(gateway, "pass", "") + clock},
			wantAsks: []string{gateway + "=https://" + gateway}, wantText: "a Pod of the release reaches gateway.corp.example:8443"},
		{name: "the address does not answer", current: fireworksValues, next: gatewayValues, pod: readyProbePod, ask: refused,
			wantAsks: []string{gateway + "=https://" + gateway, gateway + "=https://" + gateway}, wantErr: ErrChecksFailed, wantErrText: "cannot reach gateway.corp.example:8443, which ai.providers[1].baseURL names"},
		{name: "the change also opens the network", current: fireworksValues, next: gatewayValues, diff: ConfigDiff{Changed: []string{"CiliumNetworkPolicy/nullify/nullify-ai"}}, pod: readyProbePod, ask: refused,
			wantAsks: []string{gateway + "=https://" + gateway, gateway + "=https://" + gateway}, wantText: "Warning: a Pod of the release cannot reach gateway.corp.example:8443"},
		{name: "the change also sets the proxy", current: fireworksValues, next: fmt.Sprintf(proxyValues, newAIGateway), pod: readyProbePod, ask: proxyRefuses,
			wantAsks: []string{gateway + "=https://" + gateway, gateway + "=https://" + gateway}, wantText: "Warning: a Pod of the release cannot reach gateway.corp.example:8443"},
		{name: "the proxy refuses the address", current: fmt.Sprintf(proxyValues, ""), next: fmt.Sprintf(proxyValues, newAIGateway), pod: readyProbePod, ask: proxyRefuses,
			wantAsks: []string{gateway + "=https://" + gateway, gateway + "=https://" + gateway}, wantErr: ErrChecksFailed, wantErrText: "the outbound proxy refuses it"},
		{name: "two regions", current: fireworksValues, next: `{"ai":{"enabled":true,"providers":[{"type":"bedrock","region":"eu-west-1"},{"type":"vertex","region":"eu"}]}}`, pod: readyProbePod,
			ask:      response{out: answer("bedrock-runtime.eu-west-1.amazonaws.com:443", "pass", "") + answer("aiplatform.eu.rep.googleapis.com:443", "pass", "") + clock},
			wantAsks: []string{"bedrock-runtime.eu-west-1.amazonaws.com:443=https://bedrock-runtime.eu-west-1.amazonaws.com:443,aiplatform.eu.rep.googleapis.com:443=https://aiplatform.eu.rep.googleapis.com:443"},
			wantText: "reaches aiplatform.eu.rep.googleapis.com:443"},
		{name: "exec does not work", current: fireworksValues, next: gatewayValues, pod: readyProbePod, ask: response{exit: 1, stderr: "forbidden"},
			wantAsks: []string{gateway + "=https://" + gateway, gateway + "=https://" + gateway}, wantText: "Warning: the new AI address is not tested"},
		{name: "the Pod cannot start", current: fireworksValues, next: gatewayValues, pod: `{"status":{"phase":"Failed"}}`, wantText: "Warning: the new AI address is not tested: the probe Pod stopped"},
		{name: "an address that the release has", current: gatewayValues, next: gatewayValues},
		{name: "AI is off", current: fireworksValues, next: `{"ai":{"enabled":false,"providers":[` + newAIGateway + `]}}`},
	} {
		t.Run(tt.name, func(t *testing.T) {
			tt.ask.match = "kubectl*exec*k8s-preflight*"
			calls := fakeTools(t, []response{
				{match: "helm*get values*", out: tt.current},
				{match: "kubectl*get pod nullify-egress-probe-*", out: tt.pod},
				tt.ask,
			})
			k := &kube{context: "c", namespace: "nullify", release: "nullify", stdout: &bytes.Buffer{}, stderr: &bytes.Buffer{}}
			var out bytes.Buffer

			err := checkNewAIAddresses(t.Context(), k, plannedAI(t, tt.next), tt.diff, &out)

			require.ErrorIs(t, err, tt.wantErr)
			require.Contains(t, fmt.Sprint(err), tt.wantErrText)
			require.Contains(t, out.String(), tt.wantText)
			require.NotContains(t, out.String()+fmt.Sprint(err), "pw-in-url")
			var asks []string
			for _, call := range callsWith(t, calls, "k8s-preflight") {
				_, address, _ := strings.Cut(call, "-endpoints ")
				asks = append(asks, address)
			}
			require.Equal(t, tt.wantAsks, asks)
			require.Len(t, callsWith(t, calls, "delete pod nullify-egress-probe-"), min(len(callsWith(t, calls, "apply")), 1))
		})
	}
}

func TestAnInterruptedAIAddressTestRemovesItsPod(t *testing.T) {
	setProbeWaits(t, time.Hour)
	calls := fakeTools(t, []response{
		{match: "helm*get values*", out: fireworksValues},
		{match: "kubectl*get pod nullify-egress-probe-*", out: readyProbePod},
		{match: "kubectl*exec*k8s-preflight*", exit: 1, stderr: remoteExit + " 1", out: `{"check":"endpoint.gateway.corp.example:8443","status":"fail"}` + "\n" + `{"check":"clock.skew","status":"skip"}`},
	})
	k := &kube{context: "c", namespace: "nullify", release: "nullify", stdout: &bytes.Buffer{}, stderr: &bytes.Buffer{}}
	ctx, cancel := context.WithTimeoutCause(t.Context(), 3*time.Second, ErrInterrupted)
	defer cancel()

	err := checkNewAIAddresses(ctx, k, plannedAI(t, gatewayValues), ConfigDiff{}, &bytes.Buffer{})

	require.ErrorIs(t, err, ErrInterrupted)
	require.Len(t, callsWith(t, calls, "delete pod nullify-egress-probe-"), 1)
}

func TestConfigSetChangesNothingWhenTheNewAIAddressDoesNotAnswer(t *testing.T) {
	setProbeWaits(t, 0)
	testHome(t)
	t.Setenv("TEST_GATEWAY_KEY", "gw-new-key")
	planned := plannedAI(t, gatewayValues)
	planned.Chart.Metadata.Version = "1.2.0"
	plan, err := json.Marshal(planned)
	require.NoError(t, err)
	calls := fakeTools(t, []response{
		{match: "helm*list*", out: installed},
		{match: "helm*get values*", out: `{"platform":"eks","domain":"a.example","admin":{"email":"admin@example.com"},"ai":{"enabled":true,"providers":[{"type":"fireworks"}]}}`},
		{match: "helm*get metadata*", out: deployed},
		{match: "helm*--dry-run=client*", out: string(plan)},
		{match: "helm*get manifest*", out: "kind: ConfigMap\nmetadata: {name: nullify-operator}\ndata: {facts.json: '{}'}\n"},
		{match: "kubectl*get configmap nullify-operator*", out: operator},
		{match: "kubectl*get secret nullify-license*", out: licenseSecretJSON(t, euGatewayLicense)},
		{match: "kubectl*get secret nullify-ai*", out: `{"metadata":{"name":"nullify-ai"},"data":{}}`},
		{match: "kubectl*get pod nullify-egress-probe-*", out: readyProbePod},
		{match: "kubectl*exec*k8s-preflight*", exit: 1, stderr: remoteExit + " 1", out: `{"check":"endpoint.gateway.corp.example:8443","status":"fail"}` + "\n" + `{"check":"clock.skew","status":"skip"}`},
	})

	_, _, err = runSelfhosted(t, Options{}, "--kube-context", "prod", "config", "set", "--chart", "/chart", "--apply", "--yes",
		"ai.providers=["+newAIGateway+"]", "--openai-compatible-api-key", "env:TEST_GATEWAY_KEY")

	require.ErrorIs(t, err, ErrChecksFailed)
	require.ErrorContains(t, err, "Nothing changed")
	require.Empty(t, callsWith(t, calls, "patch secret"))
	require.Empty(t, callsWith(t, calls, "--timeout"), "no helm upgrade ran")
}
