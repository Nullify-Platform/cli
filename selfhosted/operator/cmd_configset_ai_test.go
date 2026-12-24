package operator

import (
	"bytes"
	"encoding/base64"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"slices"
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

func TestAIKeysGoToTheSecretThatTheProviderReads(t *testing.T) {
	provider := func(kind, name, key string) any {
		return map[string]any{"type": kind, "auth": map[string]any{"apiKeySecret": map[string]any{"name": name, "key": key}}}
	}
	workloadIdentity := map[string]any{"type": "anthropic", "auth": map[string]any{"workloadIdentity": true}}
	tests := []struct {
		name      string
		args      []string
		providers []any
		want      []secretWrite
		wantErr   error
	}{
		{name: "the Secret that setup makes", args: []string{"--fireworks-api-key", "a"}, providers: []any{provider("fireworks", aiSecret, "fireworks-api-key")},
			want: []secretWrite{{name: aiSecret, data: map[string][]byte{"fireworks-api-key": []byte("a")}}}},
		{name: "a Secret and key of the operator", args: []string{"--fireworks-api-key", "a"}, providers: []any{provider("fireworks", "team-ai", "token")},
			want: []secretWrite{{name: "team-ai", data: map[string][]byte{"token": []byte("a")}}}},
		{name: "each provider in its own Secret", args: []string{"--anthropic-api-key", "a", "--fireworks-api-key", "b"},
			providers: []any{provider("fireworks", "team-fireworks", "token"), provider("anthropic", "team-anthropic", "token")},
			want:      []secretWrite{{name: "team-anthropic", data: map[string][]byte{"token": []byte("a")}}, {name: "team-fireworks", data: map[string][]byte{"token": []byte("b")}}}},
		{name: "a gateway", args: []string{"--ai-gateway-api-key", "a"}, providers: []any{provider("openai-compatible", "team-ai", "gateway")},
			want: []secretWrite{{name: "team-ai", data: map[string][]byte{"gateway": []byte("a")}}}},
		{name: "no provider of the type", args: []string{"--anthropic-api-key", "a"}, providers: []any{provider("fireworks", "team-ai", "token")}, wantErr: ErrInvalidOption},
		{name: "a provider without an API key", args: []string{"--anthropic-api-key", "a"}, providers: []any{workloadIdentity}, wantErr: ErrInvalidOption},
		{name: "two providers of the type with two keys", args: []string{"--fireworks-api-key", "a"},
			providers: []any{provider("fireworks", "team-ai", "one"), provider("fireworks", "team-ai", "two")}, wantErr: ErrInvalidOption},
		{name: "two flags for one key", args: []string{"--anthropic-api-key", "a", "--fireworks-api-key", "b"},
			providers: []any{provider("fireworks", "team-ai", "token"), provider("anthropic", "team-ai", "token")}, wantErr: ErrInvalidOption},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			c := newAIChange(t, tt.args...)
			_, err := c.resolve()
			require.NoError(t, err)

			got, err := c.secretWrites(map[string]any{"ai": map[string]any{"providers": tt.providers}})

			require.ErrorIs(t, err, tt.wantErr)
			require.Equal(t, tt.want, got)
		})
	}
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

func TestAFailedConfigSetGivesTheAIKeysTheirEarlierValue(t *testing.T) {
	const (
		facts      = `{"manifest":"kind: ConfigMap\nmetadata: {name: nullify-operator}\ndata: {facts.json: '{}'}\n","chart":{"metadata":{"version":"1.2.0"},"values":{"platform":"eks","domain":"a.example","admin":{"email":"admin@example.com"}}}}`
		deployment = "deployment.apps/nullify-api\n"
	)
	for _, tt := range []struct {
		name      string
		args      []string
		responses []response
		wantOrder []string
		wantText  string
	}{
		{name: "a new key that the Deployments refuse", args: []string{"--fireworks-api-key", "env:TEST_FIREWORKS_KEY"},
			responses: []response{{match: "kubectl*rollout status*", exit: 1, stderr: "timed out"}},
			wantOrder: []string{"patch secret nullify-ai", "rollout restart", "rollout status", "patch secret nullify-ai", "rollout restart", "rollout status"},
			wantText:  "Pod nullify-api-6c9f-x: api: CrashLoopBackOff"},
		{name: "new values whose upgrade fails", args: []string{"domain=b.example", "--fireworks-api-key", "env:TEST_FIREWORKS_KEY"},
			responses: []response{
				{match: "helm*upgrade nullify *--timeout*", exit: 1, stderr: "timed out"},
				{match: "helm*status nullify --output json", out: `{"version":3,"info":{"status":"deployed"}}`, next: `{"version":4,"info":{"status":"failed"}}`},
			},
			wantOrder: []string{"patch secret nullify-ai", "patch secret nullify-ai", "rollback nullify 3"}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			testHome(t)
			runHolder(t, "me@host/run-1")
			t.Setenv("TEST_FIREWORKS_KEY", "fw-new-key")
			calls := fakeToolsWithInput(t, append(tt.responses,
				response{match: "helm*list*", out: installed},
				response{match: "helm*get values*", out: `{"platform":"eks","domain":"a.example","admin":{"email":"admin@example.com"},"ai":{"providers":[{"type":"fireworks","auth":{"apiKeySecret":{"name":"nullify-ai","key":"fireworks-api-key"}}}]}}`},
				response{match: "helm*get metadata*", out: deployed},
				response{match: "helm*status nullify --output json", out: `{"version":3,"info":{"status":"deployed"}}`},
				response{match: "helm*--dry-run=client*", out: facts},
				response{match: "helm*get manifest*", out: "kind: ConfigMap\nmetadata: {name: nullify-operator}\ndata: {facts.json: '{}'}\n"},
				response{match: "kubectl*get configmap nullify-operator*", out: operator},
				response{match: "kubectl*get secret nullify-generated*", out: generatedSecret(t, secretLabels("nullify"))},
				response{match: "kubectl*get secret nullify-license*", out: licenseSecretJSON(t, euGatewayLicense)},
				response{match: "kubectl*get secret nullify-ai*", out: `{"metadata":{"name":"nullify-ai"},"data":{"fireworks-api-key":"b2xk"}}`},
				response{match: "kubectl*get deployment --selector*", out: deployment},
				response{match: "kubectl*get pods*", out: podsJSON(`{"metadata":{"name":"nullify-api-6c9f-x"},"status":{"containerStatuses":[{"name":"api","state":{"waiting":{"reason":"CrashLoopBackOff"}}}]}}`)},
				response{match: "kubectl*get jobs*", out: `{"items":[]}`},
			))
			root, out := commandRoot(t, append([]string{"--kube-context", "prod", "config", "set", "--chart", "/chart", "--apply", "--yes"}, tt.args...)...)

			err := root.Execute()

			require.ErrorIs(t, err, ErrCommand)
			require.ErrorContains(t, err, "Secret nullify-ai has its earlier keys again")
			require.ErrorContains(t, err, tt.wantText)
			got := regexp.MustCompile(`patch secret nullify-ai|rollout restart|rollout status|rollback nullify 3`).FindAllString(strings.Join(loggedCalls(t, calls), "\n"), -1)
			require.Equal(t, tt.wantOrder, got)
			require.NotContains(t, out.String()+err.Error(), "fw-new-key")
		})
	}
}

func TestConfigSetDoesTheRestartThatAnEarlierRunDidNotDo(t *testing.T) {
	const values = `{"domain":"nullify.example.com","admin":{"email":"admin@example.com"},"platform":"onprem","webhooks":"direct","postgresql":{"mode":"external","external":{"host":"db.example.com"}},"objectStore":{"mode":"external"},` +
		`"observability":{"mode":"off"},"advanced":{"install":{"testInstall":true}},"ai":{"providers":[{"type":"fireworks","auth":{"apiKeySecret":{"name":"nullify-ai","key":"fireworks-api-key"}}}]}}`
	const (
		write   = "patch secret nullify-ai"
		restart = "rollout restart"
		status  = "rollout status"
		clear   = "annotate secret nullify-ai " + unreadKeysAnnotation + "-"
		stored  = "get secret nullify-setup --ignore-not-found -o name"
	)
	oldKey := fmt.Sprintf(`{"metadata":{"name":"nullify-ai"},"data":{"fireworks-api-key":%q}}`, base64.StdEncoding.EncodeToString([]byte("fw-old-key")))
	newKey := base64.StdEncoding.EncodeToString([]byte("fw-new-key"))
	failedRestart := response{match: "kubectl*rollout restart*", exit: 1, stderr: "timed out"}
	for _, tt := range []struct {
		name      string
		args      []string
		secret    string
		responses []response
		wantErr   error
		wantOrder []string
	}{
		{name: "new values and a new key", args: []string{"features.dast=true"}, secret: oldKey,
			wantOrder: []string{write, restart, status, clear, stored}},
		{name: "a restart that fails keeps the mark and the new values", args: []string{"features.dast=true"}, secret: oldKey, responses: []response{failedRestart}, wantErr: ErrCommand,
			wantOrder: []string{write, restart, stored}},
		{name: "the same key after a failed restart", secret: fmt.Sprintf(`{"metadata":{"name":"nullify-ai","annotations":{%q:"true"}},"data":{"fireworks-api-key":%q}}`, unreadKeysAnnotation, newKey),
			wantOrder: []string{restart, status, clear}},
		{name: "the same key that the Deployments read", secret: fmt.Sprintf(`{"metadata":{"name":"nullify-ai"},"data":{"fireworks-api-key":%q}}`, newKey)},
	} {
		t.Run(tt.name, func(t *testing.T) {
			testHome(t)
			runHolder(t, "me@host/run-1")
			t.Setenv("TEST_FIREWORKS_KEY", "fw-new-key")
			calls := fakeToolsWithInput(t, slices.Concat(tt.responses, []response{
				{match: "helm*get manifest*", out: "kind: ConfigMap\nmetadata: {name: nullify-operator}\ndata: {facts.json: '{\"publicURL\":{\"ui\":\"https://nullify.example.com\"}}'}\n"},
				{match: "kubectl*get secret nullify-ai*", out: tt.secret},
				{match: "kubectl*get deployment --selector*", out: "deployment.apps/nullify-api\n"},
			}, healthyRelease(t, values)))
			patches := recordPatches(t, calls)
			root, _ := commandRoot(t, append([]string{"--kube-context", "prod", "config", "set", "--chart", "/chart", "--apply", "--yes", "--fireworks-api-key", "env:TEST_FIREWORKS_KEY"}, tt.args...)...)

			require.ErrorIs(t, root.Execute(), tt.wantErr)

			got := regexp.MustCompile(`patch secret nullify-ai|rollout restart|rollout status|annotate secret .*|`+stored).FindAllString(strings.Join(loggedCalls(t, calls), "\n"), -1)
			require.Equal(t, tt.wantOrder, got)
			require.Equal(t, strings.Count(strings.Join(got, "\n"), write), strings.Count(string(mustRead(t, patches)), unreadKeysAnnotation))
		})
	}
}
