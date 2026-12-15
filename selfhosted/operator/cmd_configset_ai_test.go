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

func TestAIChangeRefusesUnknownProvider(t *testing.T) {
	_, err := newAIChange(t, "--ai-providers", "openai").resolve()
	require.ErrorIs(t, err, ErrInvalidOption)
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
