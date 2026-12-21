package operator

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/spf13/cobra"
	"github.com/stretchr/testify/require"
)

func newAIChange(t *testing.T, args ...string) *aiChange {
	t.Helper()
	c := &aiChange{}
	cmd := &cobra.Command{Use: "set"}
	c.flags(cmd)
	require.NoError(t, cmd.ParseFlags(args))
	return c
}

func TestAIChangeSetsProvidersAsSetup(t *testing.T) {
	c := newAIChange(t, "--ai-providers", "fireworks", "--fireworks-api-key", "fw-key")
	keys, err := c.resolve()
	require.NoError(t, err)
	require.Equal(t, []string{"ai.enabled", "ai.providers"}, keys)
	require.Equal(t, map[string][]byte{"fireworks-api-key": []byte("fw-key")}, c.keys)

	values := map[string]any{"ai": map[string]any{"enabled": false, "embeddings": map[string]any{"provider": "fireworks"}}}
	c.change(values)
	require.Equal(t, map[string]any{
		"enabled":    true,
		"embeddings": map[string]any{"provider": "fireworks"},
		"providers":  []any{map[string]any{"type": "fireworks", "auth": map[string]any{"apiKeySecret": map[string]any{"name": aiSecret, "key": "fireworks-api-key"}}}},
	}, values["ai"])
}

func TestAIChangeKeyOnly(t *testing.T) {
	path := filepath.Join(t.TempDir(), "key")
	require.NoError(t, os.WriteFile(path, []byte("rotated\n"), 0o600))
	c := newAIChange(t, "--fireworks-api-key", "file:"+path)
	require.True(t, c.given())
	keys, err := c.resolve()
	require.NoError(t, err)
	require.Empty(t, keys)
	require.Equal(t, []byte("rotated"), c.keys["fireworks-api-key"])

	values := map[string]any{"ai": map[string]any{"enabled": true}}
	c.change(values)
	require.Equal(t, map[string]any{"ai": map[string]any{"enabled": true}}, values)
}

func TestAIChangeRefusesAnIncompleteProvider(t *testing.T) {
	for _, tt := range []struct {
		name    string
		args    []string
		wantMsg string
	}{
		{name: "unknown provider", args: []string{"--ai-providers", "openai"}, wantMsg: "--ai-providers \"openai\""},
		{name: "gateway without a base URL", args: []string{"--ai-providers", "openaiCompatible", "--ai-model", "sonnet-5.5:3:15"}, wantMsg: "needs --ai-base-url"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			_, err := newAIChange(t, tt.args...).resolve()

			require.ErrorIs(t, err, ErrInvalidOption)
			require.ErrorContains(t, err, tt.wantMsg)
		})
	}
}

func TestAIChangeReadsTheRelease(t *testing.T) {
	bedrock := []string{"--ai-providers", "bedrock", "--bedrock-region", "us-east-1", "--bedrock-models", "sonnet-5.5=us.anthropic.claude-sonnet-5-5-v1:0:3:15"}
	for _, tt := range []struct {
		name    string
		release string
		args    []string
		changes []string
		wantErr string
	}{
		{name: "Bedrock on eks", release: `{"platform":"eks"}`, args: bedrock},
		{name: "Bedrock on gke", release: `{"platform":"gke"}`, args: bedrock, wantErr: "on gke use a gateway"},
		{name: "Bedrock without a region", release: `{"platform":"eks"}`, args: append([]string{"--bedrock-region", ""}, bedrock[:2]...), wantErr: "bedrock-models"},
		{name: "the Nullify gateway of the licence", release: `{"platform":"eks","ai":{"mode":"nullifyGateway"}}`, args: []string{"--ai-providers", "nullify"}},
		{name: "own providers with a gateway licence", release: `{"platform":"eks","ai":{"mode":"nullifyGateway"}}`,
			args: []string{"--ai-providers", "fireworks"}, wantErr: "Use --ai-providers nullify"},
		{name: "own providers and another AI mode", release: `{"platform":"eks","ai":{"mode":"nullifyGateway"}}`,
			args: []string{"--ai-providers", "fireworks"}, changes: []string{"ai.mode=byo"}},
		{name: "offline billing refuses direct cloud providers", release: `{"platform":"eks","billing":{"mode":"offline"}}`,
			args: []string{"--ai-providers", "fireworks"}, wantErr: "the airgapped profile reaches only an in-network gateway"},
		{name: "offline billing allows in-network gateway", release: `{"platform":"eks","billing":{"mode":"offline"}}`,
			args: []string{"--ai-providers", "openaiCompatible", "--ai-base-url", "https://ai.internal", "--ai-model", "sonnet-5.5:3:15"}},
		{name: "advanced airGapped refuses direct cloud providers", release: `{"platform":"eks","advanced":{"airGapped":true}}`,
			args: []string{"--ai-providers", "fireworks"}, wantErr: "the airgapped profile reaches only an in-network gateway"},
		{name: "customerGateway refuses direct cloud providers", release: `{"platform":"eks","ai":{"mode":"customerGateway"}}`,
			args: []string{"--ai-providers", "fireworks"}, wantErr: "ai.mode=customerGateway"},
		{name: "customerGateway allows openaiCompatible", release: `{"platform":"eks","ai":{"mode":"customerGateway"}}`,
			args: []string{"--ai-providers", "openaiCompatible", "--ai-base-url", "https://ai.internal", "--ai-model", "sonnet-5.5:3:15"}},
		{name: "customerGateway allows own providers when ai.mode changes", release: `{"platform":"eks","ai":{"mode":"customerGateway"}}`,
			args: []string{"--ai-providers", "fireworks"}, changes: []string{"ai.mode=byo"}},
		{name: "transitioning into nullifyGateway refuses direct providers", release: `{"platform":"eks","ai":{"mode":"byo"}}`,
			args: []string{"--ai-providers", "fireworks"}, changes: []string{"ai.mode=nullifyGateway"}, wantErr: "Use --ai-providers nullify"},
		{name: "transitioning into nullifyGateway allows nullify provider", release: `{"platform":"eks","ai":{"mode":"byo"}}`,
			args: []string{"--ai-providers", "nullify"}, changes: []string{"ai.mode=nullifyGateway"}},
		{name: "transitioning into customerGateway refuses direct providers", release: `{"platform":"eks","ai":{"mode":"byo"}}`,
			args: []string{"--ai-providers", "fireworks"}, changes: []string{"ai.mode=customerGateway"}, wantErr: "ai.mode=customerGateway"},
		{name: "transitioning into customerGateway allows openaiCompatible", release: `{"platform":"eks","ai":{"mode":"byo"}}`,
			args: []string{"--ai-providers", "openaiCompatible", "--ai-base-url", "https://ai.internal", "--ai-model", "sonnet-5.5:3:15"}, changes: []string{"ai.mode=customerGateway"}},
		{name: "last ai.mode argument wins", release: `{"platform":"eks","ai":{"mode":"nullifyGateway"}}`,
			args: []string{"--ai-providers", "fireworks"}, changes: []string{"ai.mode=customerGateway", "ai.mode=byo"}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			fakeTools(t, []response{{match: "helm * get values nullify --all --output json", out: tt.release}})
			c := newAIChange(t, tt.args...)
			require.NoError(t, c.readRelease(t.Context(), &kube{context: "c", namespace: "nullify", release: "nullify", stdout: &bytes.Buffer{}, stderr: &bytes.Buffer{}}, tt.changes))

			_, err := c.resolve()

			if tt.wantErr != "" {
				require.ErrorContains(t, err, tt.wantErr)
				return
			}
			require.NoError(t, err)
		})
	}
}

func TestMissingAIKeys(t *testing.T) {
	fakeTools(t, []response{
		{match: "kubectl * get secret nullify-ai -o json", out: `{"data":{"anthropic-api-key":"YQ=="}}`},
	})
	k := &kube{namespace: "nullify", release: "nullify", stdout: &bytes.Buffer{}, stderr: &bytes.Buffer{}}
	values := map[string]any{"ai": map[string]any{"enabled": true, "providers": []any{
		map[string]any{"type": "anthropic", "auth": map[string]any{"apiKeySecret": map[string]any{"name": aiSecret, "key": "anthropic-api-key"}}},
		map[string]any{"type": "fireworks", "auth": map[string]any{"apiKeySecret": map[string]any{"name": aiSecret, "key": "fireworks-api-key"}}},
	}}}

	require.Equal(t, []string{"fireworks-api-key"}, (&aiChange{}).missingAIKeys(t.Context(), k, values))
	require.Empty(t, (&aiChange{keys: map[string][]byte{"fireworks-api-key": []byte("k")}}).missingAIKeys(t.Context(), k, values))
	require.Empty(t, (&aiChange{}).missingAIKeys(t.Context(), k, map[string]any{"ai": map[string]any{"enabled": false}}))
	require.Equal(t, "--fireworks-api-key", keyFlag("fireworks-api-key"))
}

func TestWriteKeysKeepsOtherKeys(t *testing.T) {
	calls := fakeToolsWithInput(t, []response{
		{match: "kubectl * get secret nullify-ai --ignore-not-found -o json", out: `{"data":{"anthropic-api-key":"YW50"}}`},
		{match: "kubectl * get secret nullify-ai --ignore-not-found -o name", out: "secret/nullify-ai\n"},
		{match: "kubectl * replace -f -"},
	})
	k := &kube{namespace: "nullify", release: "nullify", stdout: &bytes.Buffer{}, stderr: &bytes.Buffer{}}

	require.NoError(t, (&aiChange{keys: map[string][]byte{"fireworks-api-key": []byte("fw")}}).writeKeys(t.Context(), k))

	var secret struct {
		Data map[string]string `json:"data"`
	}
	require.NoError(t, json.Unmarshal(callInput(t, calls, 3), &secret))
	require.Equal(t, map[string]string{"anthropic-api-key": "YW50", "fireworks-api-key": "Znc="}, secret.Data)
	require.NotContains(t, strings.Join(loggedCalls(t, calls), "\n"), "fw")
}

func TestRestartDeployments(t *testing.T) {
	calls := fakeTools(t, []response{
		{match: "kubectl * get deployment --selector app.kubernetes.io/instance=nullify -o name", out: "deployment.apps/nullify-api\ndeployment.apps/nullify-worker\n"},
		{match: "kubectl * rollout restart *"},
		{match: "kubectl * rollout status *"},
	})
	k := &kube{namespace: "nullify", release: "nullify", stdout: &bytes.Buffer{}, stderr: &bytes.Buffer{}}
	var out bytes.Buffer

	require.NoError(t, restartDeployments(t.Context(), k, &out, "5m"))

	logged := strings.Join(loggedCalls(t, calls), "\n")
	require.Contains(t, logged, "rollout restart deployment.apps/nullify-api deployment.apps/nullify-worker")
	require.Contains(t, logged, "rollout status deployment.apps/nullify-worker --timeout=5m")
	require.Contains(t, out.String(), "Restarted 2 Deployments")
}
