package operator

import (
	"bytes"
	"cmp"
	"encoding/base64"
	"encoding/json"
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

// TestAIChangeWritesEachProvider writes each provider of the table as setup does,
// and checks the credentials that the release then reads.
func TestAIChangeWritesEachProvider(t *testing.T) {
	keyFrom := func(key string) map[string]any {
		return map[string]any{"apiKeySecret": map[string]any{"name": aiSecret, "key": key}}
	}
	model := func(id, wire string) []any {
		entry := map[string]any{"id": id, "pricing": map[string]any{"input": 3.0, "output": 15.0}}
		if wire != "" {
			entry["wire"] = wire
		}
		return []any{entry}
	}
	t.Setenv("TEST_AI_VALUE", "secret-value")
	credentials := writeFile(t, t.TempDir(), "google.json", `{"type":"service_account"}`)
	identity := map[string]any{"workloadIdentity": true}
	for _, tt := range []struct {
		name     string
		platform string
		args     []string
		want     map[string]any
		writes   []secretWrite
	}{
		{name: "anthropic", args: []string{"--anthropic-api-key", "env:TEST_AI_VALUE"}, want: map[string]any{"type": "anthropic", "auth": keyFrom("anthropic-api-key")},
			writes: []secretWrite{{name: aiSecret, data: map[string][]byte{"anthropic-api-key": []byte("secret-value")}}}},
		{name: "anthropic", args: []string{"--anthropic-auth", "federation", "--anthropic-federation", "ruleId=r,organizationId=o,serviceAccountId=s,audience=a"},
			want: map[string]any{"type": "anthropic", "auth": map[string]any{"federation": map[string]any{"ruleId": "r", "organizationId": "o", "serviceAccountId": "s", "audience": "a"}}}},
		{name: "fireworks", want: map[string]any{"type": "fireworks", "auth": keyFrom("fireworks-api-key")}},
		{name: "bedrock", platform: "eks", args: []string{"--bedrock-region", "us-east-1", "--bedrock-models", "sonnet-5.5=us.anthropic.sonnet:0:3:15"},
			want: map[string]any{"type": "bedrock", "region": "us-east-1", "auth": identity, "models": model("sonnet-5.5", "us.anthropic.sonnet:0")}},
		{name: "bedrock", platform: "onprem", args: []string{"--bedrock-region", "us-east-1", "--bedrock-models", "sonnet-5.5=us.anthropic.sonnet:0:3:15"},
			want: map[string]any{"type": "bedrock", "region": "us-east-1", "auth": keyFrom("bedrock-api-key"), "models": model("sonnet-5.5", "us.anthropic.sonnet:0")}},
		{name: "vertex", platform: "gke", args: []string{"--vertex-region", "global", "--vertex-project", "acme"},
			want: map[string]any{"type": "vertex", "region": "global", "project": "acme", "auth": identity}},
		{name: "vertex", platform: "onprem", args: []string{"--vertex-region", "global", "--vertex-project", "acme", "--vertex-credentials", "file:" + credentials},
			want:   map[string]any{"type": "vertex", "region": "global", "project": "acme", "auth": map[string]any{"credentialsSecret": map[string]any{"name": aiSecret, "key": "vertex-credentials"}}},
			writes: []secretWrite{{name: aiSecret, data: map[string][]byte{"vertex-credentials": []byte(`{"type":"service_account"}`)}}}},
		{name: "azure-foundry", platform: "aks", args: []string{"--azure-foundry-url", "https://acme.services.ai.azure.com/anthropic"},
			want: map[string]any{"type": "azure-foundry", "baseURL": "https://acme.services.ai.azure.com/anthropic", "auth": identity}},
		{name: "azure-openai", platform: "eks", args: []string{"--azure-openai-url", "https://acme.openai.azure.com/openai/v1", "--azure-openai-models", "glm-5.3-flash=flash:3:15"},
			want: map[string]any{"type": "azure-openai", "baseURL": "https://acme.openai.azure.com/openai/v1", "auth": keyFrom("azure-openai-api-key"), "models": model("glm-5.3-flash", "flash")}},
		{name: "openai-compatible", args: []string{"--openai-compatible-url", "https://llm.example.com/v1", "--openai-compatible-models", "sonnet-5.5:3:15"},
			want: map[string]any{"type": "openai-compatible", "baseURL": "https://llm.example.com/v1", "auth": keyFrom("openai-compatible-api-key"), "models": model("sonnet-5.5", "")}},
		{name: "anthropic-compatible", args: []string{"--anthropic-compatible-url", "https://llm.example.com", "--anthropic-compatible-auth", "headers", "--anthropic-compatible-headers", "x-team=env:TEST_AI_VALUE"},
			want:   map[string]any{"type": "anthropic-compatible", "baseURL": "https://llm.example.com", "headersSecret": map[string]any{"name": aiHeadersSecret, "headers": []any{"x-team"}}},
			writes: []secretWrite{{name: aiHeadersSecret, data: map[string][]byte{"x-team": []byte("secret-value")}}}},
	} {
		t.Run(tt.name+" "+tt.platform, func(t *testing.T) {
			c := newAIChange(t, append([]string{"--ai-providers", tt.name}, tt.args...)...)
			c.answers.platform = tt.platform
			_, err := c.resolve()
			require.NoError(t, err)
			values := map[string]any{}

			c.change(values)
			writes, err := c.secretWrites(values)

			require.NoError(t, err)
			require.Equal(t, []any{tt.want}, providersOf(values))
			require.Equal(t, tt.writes, writes)
		})
	}
}

// TestTheTableHasEachProviderOfTheChart compares aiKinds with the schema.
// vertex-gemini works only in the roles that a values file gives it.
func TestTheTableHasEachProviderOfTheChart(t *testing.T) {
	require.ElementsMatch(t, schemaEnum(t, "ai", "providers", "items", "type"), append(aiKindNames(anyAIKind), "vertex-gemini"))
	require.ElementsMatch(t, schemaEnum(t, "objectStore", "external", "provider"), storeProviders)

	providers := map[string]bool{"GitHub": true}
	for _, scm := range scmModes {
		advanced := map[string]any{}
		(&answers{scm: scm}).sourceControlAdvanced(advanced)
		if provider := stringAt(advanced, "tenant", "provider"); provider != "" {
			providers[provider] = true
		}
	}
	require.ElementsMatch(t, schemaEnum(t, "advanced", "tenant", "provider"), sortedKeys(providers))
}

// schemaEnum returns the choices of a value in values.schema.json of the chart.
func schemaEnum(t *testing.T, path ...string) []string {
	t.Helper()
	var schema map[string]any
	require.NoError(t, json.Unmarshal(mustRead(t, filepath.Join(chartDir(t), "values.schema.json")), &schema))
	resolve := func(node map[string]any) map[string]any {
		for node["$ref"] != nil {
			target, _ := valuesAt(schema, strings.ReplaceAll(strings.TrimPrefix(node["$ref"].(string), "#/"), "/", "."))
			node = asMap(target)
		}
		return node
	}
	node := schema
	for _, key := range path {
		next := asMap(resolve(node)["properties"])[key]
		if key == "items" {
			next = resolve(node)["items"]
		}
		node = asMap(next)
	}
	var choices []string
	for _, choice := range anyList(resolve(node)["enum"]) {
		choices = append(choices, choice.(string))
	}
	return choices
}

func TestAIChangeOfRoles(t *testing.T) {
	for _, tt := range []struct {
		name   string
		args   []string
		values string
		want   string
	}{
		{name: "a role of a provider that is removed", args: []string{"--ai-providers", "anthropic"},
			values: `{"ai":{"roles":{"fast":{"model":"glm-5.3-flash","provider":"fireworks"},"large":{"provider":"anthropic"}}}}`,
			want:   `{"fast":{"model":"glm-5.3-flash"},"large":{"provider":"anthropic"}}`},
		{name: "a model for a role", args: []string{"--model-fast", "glm-5.3-flash"}, values: `{"ai":{"roles":{"large":{"model":"opus-5.5"}}}}`,
			want: `{"fast":{"model":"glm-5.3-flash"},"large":{"model":"opus-5.5"}}`},
	} {
		t.Run(tt.name, func(t *testing.T) {
			c := newAIChange(t, tt.args...)
			_, err := c.resolve()
			require.NoError(t, err)
			var values map[string]any
			require.NoError(t, json.Unmarshal([]byte(tt.values), &values))

			c.change(values)

			roles, _ := valuesAt(values, "ai.roles")
			require.JSONEq(t, tt.want, string(mustJSON(t, roles)))
		})
	}
}

// The values of a release with its own providers, and with the Nullify AI gateway.
const (
	ownProviders = `{"platform":"eks","ai":{"enabled":true,"mode":"","providers":[{"type":"anthropic"}],"roles":{"fast":{"model":"","provider":"anthropic"},"large":{"model":"opus-4.6","provider":""},"standard":{"model":"sonnet-5.5"}}},"advanced":{"ai":{"fallbackModel":"opus-4.6"}}}`
	gatewayOn    = `{"platform":"eks","ai":{"enabled":true,"mode":"nullifyGateway","providers":[]}}`
	gatewayOff   = `{"platform":"eks","ai":{"enabled":false,"mode":"nullifyGateway","providers":[]}}`
)

// TestAIChangeForALicence moves a release between its own providers and the Nullify
// AI gateway, as its licence says.
func TestAIChangeForALicence(t *testing.T) {
	for _, tt := range []struct {
		name   string
		source string
		values string
		args   []string
		want   bool
		wantAI string
	}{
		{name: "to the gateway", source: aiSourceGateway, values: ownProviders, want: true,
			wantAI: `{"enabled":true,"mode":"nullifyGateway","providers":[],"roles":{"fast":{"model":""},"large":{"provider":""},"standard":{"model":"sonnet-5.5"}}}`},
		{name: "to own providers", source: aiSourceBYOK, values: gatewayOn, args: []string{"--ai-providers", "fireworks"}, want: true,
			wantAI: `{"enabled":true,"mode":"byo","providers":[{"type":"fireworks","auth":{"apiKeySecret":{"name":"nullify-ai","key":"fireworks-api-key"}}}]}`},
		{name: "to own providers with AI off", source: aiSourceBYOK, values: gatewayOff, want: true, wantAI: `{"enabled":false,"mode":"byo","providers":[]}`},
		{name: "the gateway stays", source: aiSourceGateway, values: gatewayOn, wantAI: `{"enabled":true,"mode":"nullifyGateway","providers":[]}`},
	} {
		t.Run(tt.name, func(t *testing.T) {
			values := mustMap(t, tt.values)
			c := newAIChange(t, tt.args...)

			got, err := c.forLicense(LicenseClaims{ID: "lic-2", AISource: tt.source}, values, "nullify selfhosted license install --pending")
			require.NoError(t, err)
			require.Equal(t, tt.want, got)

			_, err = c.resolve()
			require.NoError(t, err)
			c.change(values)
			ai, _ := valuesAt(values, "ai")
			require.JSONEq(t, tt.wantAI, string(mustJSON(t, ai)))
		})
	}
}

func TestBYOKGatewayLicenseChange(t *testing.T) {
	claims := LicenseClaims{AISource: aiSourceBYOK, AIModes: []string{aiModeCustomerGateway}}
	for _, tt := range []struct {
		name       string
		values     string
		args       []string
		wantChange bool
		wantErr    string
	}{
		{name: "replace direct providers", values: ownProviders, wantErr: "--ai-providers openai-compatible"},
		{name: "replace Nullify gateway", values: gatewayOn, wantErr: "--ai-providers openai-compatible"},
		{name: "preserve compatible providers", values: `{"ai":{"mode":"byo","providers":[{"type":"openai-compatible"}]}}`},
		{name: "preserve disabled AI", values: gatewayOff, wantChange: true},
		{name: "turn off direct providers", values: ownProviders, args: []string{"--ai-providers", "off"}, wantChange: true},
		{name: "configure the gateway", values: ownProviders, args: []string{"--ai-providers", "openai-compatible", "--openai-compatible-url", "https://ai.internal", "--openai-compatible-models", "sonnet-5.5:3:15"}, wantChange: true},
	} {
		t.Run(tt.name, func(t *testing.T) {
			c := newAIChange(t, tt.args...)
			changed, err := c.forLicense(claims, mustMap(t, tt.values), "nullify selfhosted license install --pending")
			if tt.wantErr != "" {
				require.ErrorContains(t, err, tt.wantErr)
				return
			}
			require.NoError(t, err)
			require.Equal(t, tt.wantChange, changed)
			if changed {
				require.Equal(t, aiModeCustomerGateway, c.mode)
				_, err = c.resolve()
				require.NoError(t, err)
			}
		})
	}
}

func TestAIChangeRefusesWhatTheLicenceDoesNotAllow(t *testing.T) {
	fireworks := []string{"--ai-providers", "fireworks"}
	for _, tt := range []struct {
		name   string
		source string
		values string
		args   []string
		want   string
	}{
		{name: "own providers that nobody named", source: aiSourceBYOK, values: gatewayOn, want: "nullify selfhosted license install --pending --ai-providers"},
		{name: "own providers with the gateway", source: aiSourceGateway, values: ownProviders, args: fireworks, want: "leave out --ai-providers"},
		{name: "other providers and the same source", source: aiSourceBYOK, values: ownProviders, args: fireworks, want: "config set --ai-providers"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			_, err := newAIChange(t, tt.args...).forLicense(LicenseClaims{ID: "lic-2", AISource: tt.source}, mustMap(t, tt.values), "nullify selfhosted license install --pending")

			require.ErrorIs(t, err, ErrInvalidOption)
			require.ErrorContains(t, err, tt.want)
		})
	}
}

// TestALicenceForOwnProvidersLimitsTheMode reports a release that still uses the
// Nullify AI gateway, and leaves the other modes to the install.
func TestALicenceForOwnProvidersLimitsTheMode(t *testing.T) {
	settings, err := licenseSettings(LicenseClaims{AISource: aiSourceBYOK})
	require.NoError(t, err)

	for mode, want := range map[string][]string{"": nil, "byo": nil, "customerGateway": nil, "nullifyGateway": {"ai.mode"}} {
		drift := licenseDrift(settings, map[string]any{"ai": map[string]any{"mode": mode}})

		require.Equal(t, want, drift, "ai.mode %q", mode)
		require.Equal(t, want != nil, limitedDrift(settings, drift))
	}
	require.Empty(t, licenseValues(settings))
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
		{name: "gateway without a base URL", args: []string{"--ai-providers", "openai-compatible", "--openai-compatible-models", "sonnet-5.5:3:15"}, wantMsg: "needs --openai-compatible-url"},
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
		{name: "Bedrock on gke with a key", release: `{"platform":"gke"}`, args: bedrock},
		{name: "Bedrock on gke with the identity of eks", release: `{"platform":"gke"}`, args: append([]string{"--bedrock-auth", "workloadIdentity"}, bedrock...), wantErr: "on gke use apiKey"},
		{name: "Bedrock without a region", release: `{"platform":"eks"}`, args: append([]string{"--bedrock-region", ""}, bedrock[:2]...), wantErr: "bedrock-models"},
		{name: "the Nullify gateway of the licence", release: `{"platform":"eks","ai":{"mode":"nullifyGateway"}}`, args: []string{"--ai-providers", "nullify"}},
		{name: "own providers with a gateway licence", release: `{"platform":"eks","ai":{"mode":"nullifyGateway"}}`,
			args: []string{"--ai-providers", "fireworks"}, wantErr: "Use --ai-providers nullify"},
		{name: "own providers and another AI mode", release: `{"platform":"eks","ai":{"mode":"nullifyGateway"}}`,
			args: []string{"--ai-providers", "fireworks"}, changes: []string{"ai.mode=byo"}},
		{name: "offline billing refuses direct cloud providers", release: `{"platform":"eks","billing":{"mode":"offline"}}`,
			args: []string{"--ai-providers", "fireworks"}, wantErr: "the airgapped profile reaches only an in-network gateway"},
		{name: "offline billing allows in-network gateway", release: `{"platform":"eks","billing":{"mode":"offline"}}`,
			args: []string{"--ai-providers", "openai-compatible", "--openai-compatible-url", "https://ai.internal", "--openai-compatible-models", "sonnet-5.5:3:15"}},
		{name: "advanced airGapped refuses direct cloud providers", release: `{"platform":"eks","advanced":{"airGapped":true}}`,
			args: []string{"--ai-providers", "fireworks"}, wantErr: "the airgapped profile reaches only an in-network gateway"},
		{name: "customerGateway refuses direct cloud providers", release: `{"platform":"eks","ai":{"mode":"customerGateway"}}`,
			args: []string{"--ai-providers", "fireworks"}, wantErr: "ai.mode=customerGateway"},
		{name: "customerGateway allows a gateway", release: `{"platform":"eks","ai":{"mode":"customerGateway"}}`,
			args: []string{"--ai-providers", "openai-compatible", "--openai-compatible-url", "https://ai.internal", "--openai-compatible-models", "sonnet-5.5:3:15"}},
		{name: "customerGateway allows own providers when ai.mode changes", release: `{"platform":"eks","ai":{"mode":"customerGateway"}}`,
			args: []string{"--ai-providers", "fireworks"}, changes: []string{"ai.mode=byo"}},
		{name: "transitioning into nullifyGateway refuses direct providers", release: `{"platform":"eks","ai":{"mode":"byo"}}`,
			args: []string{"--ai-providers", "fireworks"}, changes: []string{"ai.mode=nullifyGateway"}, wantErr: "Use --ai-providers nullify"},
		{name: "transitioning into nullifyGateway allows nullify provider", release: `{"platform":"eks","ai":{"mode":"byo"}}`,
			args: []string{"--ai-providers", "nullify"}, changes: []string{"ai.mode=nullifyGateway"}},
		{name: "transitioning into customerGateway refuses direct providers", release: `{"platform":"eks","ai":{"mode":"byo"}}`,
			args: []string{"--ai-providers", "fireworks"}, changes: []string{"ai.mode=customerGateway"}, wantErr: "ai.mode=customerGateway"},
		{name: "transitioning into customerGateway allows a gateway", release: `{"platform":"eks","ai":{"mode":"byo"}}`,
			args: []string{"--ai-providers", "openai-compatible", "--openai-compatible-url", "https://ai.internal", "--openai-compatible-models", "sonnet-5.5:3:15"}, changes: []string{"ai.mode=customerGateway"}},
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

	require.Equal(t, []missingAIKey{{key: "fireworks-api-key", flag: "--fireworks-api-key"}}, (&aiChange{}).missingAIKeys(t.Context(), k, values))
	require.Empty(t, (&aiChange{keys: map[string][]byte{"fireworks-api-key": []byte("k")}}).missingAIKeys(t.Context(), k, values))
	require.Empty(t, (&aiChange{}).missingAIKeys(t.Context(), k, map[string]any{"ai": map[string]any{"enabled": false}}))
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
		{name: "a gateway", args: []string{"--openai-compatible-api-key", "a"}, providers: []any{provider("openai-compatible", "team-ai", "gateway")},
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
				{match: "kubectl*get deployment --selector * -o json", out: `{"items":[]}`},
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
				response{match: "helm*history nullify*", out: `[{"revision":3,"status":"deployed","chart":"nullify-1.2.0"}]`},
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
			got := regexp.MustCompile(`get deployment,statefulset,daemonset|patch secret nullify-ai|rollout restart|rollout status|rollback nullify 3`).FindAllString(strings.Join(loggedCalls(t, calls), "\n"), -1)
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
			wantOrder: []string{write, stored, restart, status, clear}},
		{name: "a restart that fails keeps the mark and the new values", args: []string{"features.dast=true"}, secret: oldKey, responses: []response{failedRestart}, wantErr: ErrCommand,
			wantOrder: []string{write, stored, restart}},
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
				{match: "kubectl*get deployment --selector * -o json", out: `{"items":[]}`},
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

// TestAFailedRollbackNamesOnlyAWorkingRevision fails a change and its rollback.
func TestAFailedRollbackNamesOnlyAWorkingRevision(t *testing.T) {
	const (
		manifest  = "kind: ConfigMap\nmetadata: {name: nullify-operator}\ndata: {facts.json: '{}'}\n---\nkind: Deployment\nmetadata: {name: nullify-api}\n"
		facts     = `{"manifest":"kind: ConfigMap\nmetadata: {name: nullify-operator}\ndata: {facts.json: '{}'}\n---\nkind: Deployment\nmetadata: {name: nullify-api}\n","chart":{"metadata":{"version":"1.2.0"},"values":{"platform":"eks","domain":"a.example","admin":{"email":"admin@example.com"}}}}`
		ready     = `{"items":[{"kind":"Deployment","metadata":{"name":"nullify-api","generation":1},"spec":{"replicas":1},"status":{"observedGeneration":1,"replicas":1,"readyReplicas":1,"updatedReplicas":1}}]}`
		importing = `{"items":[{"kind":"Deployment","metadata":{"name":"nullify-api","generation":1},"spec":{"replicas":1},"status":{"observedGeneration":1,"replicas":1,"readyReplicas":1,"updatedReplicas":1}},{"kind":"Deployment","metadata":{"name":"nullify-vuln-database","generation":1},"spec":{"replicas":1},"status":{"observedGeneration":1,"replicas":1,"updatedReplicas":1}}]}`
		notReady  = `{"items":[{"kind":"StatefulSet","metadata":{"name":"nullify-minio","generation":1},"spec":{"replicas":1},"status":{"observedGeneration":1,"replicas":1,"updatedReplicas":1}}]}`
		dns       = `{"items":[{"kind":"Deployment","metadata":{"name":"nullify-sandbox-dns","generation":1},"spec":{"replicas":1},"status":{"observedGeneration":1,"replicas":1,"updatedReplicas":1}}]}`
		stopped   = `{"items":[{"metadata":{"name":"nullify-api","annotations":{"nullify.io/replicas-before-restore":"1"}},"spec":{"replicas":0}}]}`
		none      = `{"items":[]}`
		rollback  = "helm rollback nullify 3"
		doctor    = "Run nullify selfhosted --kube-context prod doctor"
	)
	for _, tt := range []struct {
		name      string
		status    string
		workloads response
		jobs      string
		owned     string
		pods      string
		want      []string
		notWant   string
		timeout   string
	}{
		{name: "all workloads were ready", status: "deployed", workloads: response{out: ready}, want: []string{"All workloads of revision 3 were ready before the change", rollback}, notWant: doctor, timeout: "45m"},
		{name: "the vulnerability database waited for its first import", status: "deployed", workloads: response{out: importing}, pods: podsJSON(firstImportPod, waitingVulnDBPod),
			want: []string{"except deployment/nullify-vuln-database, which waited for the first vulnerability data import (importing osv-advisories", rollback}, notWant: doctor, timeout: "45m"},
		{name: "a workload was not ready", status: "deployed", workloads: response{out: notReady}, want: []string{doctor, "statefulset/nullify-minio 0/1 ready"}, notWant: rollback, timeout: "10m0s"},
		{name: "helm marked the revision as failed", status: "failed", workloads: response{out: ready}, want: []string{doctor, "helm gave it the status failed"}, notWant: rollback, timeout: "10m0s"},
		{name: "the workloads cannot be read", status: "deployed", workloads: response{exit: 1, stderr: "forbidden"}, want: []string{doctor, "forbidden"}, notWant: rollback, timeout: "10m0s"},
		{name: "a workload in the Job namespace was not ready", status: "deployed", workloads: response{out: ready}, jobs: dns, want: []string{doctor, "deployment/nullify-sandbox-dns 0/1 ready"}, notWant: rollback, timeout: "10m0s"},
		{name: "a maintenance run stopped Deployments", status: "deployed", workloads: response{out: ready}, owned: stopped, want: []string{doctor, "a maintenance run stopped Deployments"}, notWant: rollback, timeout: "10m0s"},
		{name: "a workload is missing", status: "deployed", workloads: response{out: none}, want: []string{doctor, "deployment/nullify-api is missing"}, notWant: rollback, timeout: "10m0s"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			testHome(t)
			runHolder(t, "me@host/run-1")
			tt.workloads.match = "kubectl*get deployment,statefulset,daemonset *"
			calls := fakeToolsWithInput(t, []response{
				{match: "kubectl*-jobs get deployment,statefulset,daemonset *", out: cmp.Or(tt.jobs, none)},
				{match: "kubectl*get deployments --selector *", out: cmp.Or(tt.owned, none)},
				tt.workloads,
				{match: "helm*upgrade nullify *--timeout*", exit: 1, stderr: "timed out"},
				{match: "helm*rollback nullify 3*", exit: 1, stderr: "the rollback timed out"},
				{match: "helm*status nullify --output json", out: `{"version":3,"info":{"status":"` + tt.status + `"}}`, next: `{"version":4,"info":{"status":"failed"}}`},
				{match: "helm*list*", out: installed},
				{match: "helm*get values*", out: `{"platform":"eks","domain":"a.example","admin":{"email":"admin@example.com"}}`},
				{match: "helm*get metadata*", out: deployed},
				{match: "helm*--dry-run=client*", out: facts},
				{match: "helm*get manifest*", out: manifest},
				{match: "kubectl*get configmap nullify-operator*", out: operator},
				{match: "kubectl*get secret nullify-generated*", out: generatedSecret(t, secretLabels("nullify"))},
				{match: "kubectl*get secret nullify-license*", out: licenseSecretJSON(t, euGatewayLicense)},
				{match: "kubectl*get jobs*", out: `{"items":[]}`},
				{match: "kubectl*get pods*", out: cmp.Or(tt.pods, none)},
			})
			root, _ := commandRoot(t, "--kube-context", "prod", "config", "set", "--chart", "/chart", "--apply", "--yes", "domain=b.example")

			err := root.Execute()

			require.ErrorIs(t, err, ErrCommand)
			require.ErrorContains(t, err, "the rollback to revision 3 also failed")
			for _, want := range tt.want {
				require.ErrorContains(t, err, want)
			}
			require.NotContains(t, err.Error(), tt.notWant)
			require.Len(t, callsWith(t, calls, "rollback nullify 3 --timeout "+tt.timeout), 1)
		})
	}
}

func TestWayBackGivesEveryReason(t *testing.T) {
	last := helmState{Version: 3}
	for _, tt := range []struct {
		name       string
		before     revisionProof
		restoreErr error
		want       string
	}{
		{name: "proven", want: "All workloads of revision 3 were ready before the change: run helm"},
		{name: "the vulnerability database waits for its first import", before: revisionProof{importing: "importing osv-advisories for 57m0s"},
			want: "All workloads of revision 3 were ready before the change, except deployment/nullify-vuln-database, which waited for the first vulnerability data import (importing osv-advisories for 57m0s): run helm"},
		{name: "unproven", before: revisionProof{unproven: "deployment/nullify-api is missing"},
			want: "cannot prove that revision 3 does: deployment/nullify-api is missing. Run nullify selfhosted doctor"},
		{name: "the Secrets keep the new keys", restoreErr: ErrCommand,
			want: "cannot prove that revision 3 does: it had other keys in the Secrets of the release. Run nullify selfhosted doctor"},
		{name: "unproven and the Secrets keep the new keys", before: revisionProof{unproven: "deployment/nullify-api is missing"}, restoreErr: ErrCommand,
			want: "cannot prove that revision 3 does: deployment/nullify-api is missing; it had other keys in the Secrets of the release. Run nullify selfhosted doctor"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			require.Contains(t, wayBack(testKube(), last, tt.before, tt.restoreErr), tt.want)
		})
	}
}
