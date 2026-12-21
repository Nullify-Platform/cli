package operator

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"slices"
	"strings"

	"github.com/spf13/cobra"
)

// aiKeyFlags maps each provider key flag of config set to its key in the
// Secret nullify-ai, the same keys that setup writes.
var aiKeyFlags = []struct{ flag, key, usage string }{
	{"anthropic-api-key", "anthropic-api-key", "Anthropic API key (a value, file:<path> or env:<variable>)"},
	{"fireworks-api-key", "fireworks-api-key", "Fireworks API key (a value, file:<path> or env:<variable>)"},
	{"ai-gateway-api-key", "gateway-api-key", "API key of the OpenAI-compatible gateway (a value, file:<path> or env:<variable>)"},
}

// aiChange is the AI change of config set: the providers to set, as setup
// sets them, and the provider keys to write to the Secret nullify-ai.
type aiChange struct {
	answers answers
	inputs  map[string]*string
	keys    map[string][]byte
}

func (c *aiChange) flags(cmd *cobra.Command) {
	f := cmd.Flags()
	f.StringVar(&c.answers.aiProviders, "ai-providers", "", "turn AI on with these providers, as setup does: anthropic, bedrock and fireworks, comma-separated with the primary first; openaiCompatible alone; nullify alone (a licence with the Nullify AI gateway); or off")
	f.StringVar(&c.answers.bedrockRegion, "bedrock-region", "", "AWS region of Amazon Bedrock (with --ai-providers bedrock, on eks only)")
	f.StringVar(&c.answers.bedrockModelSpec, "bedrock-models", "", "Bedrock models as id=wire:inputUSD:outputUSD per million tokens, comma-separated (with --ai-providers bedrock)")
	f.StringVar(&c.answers.aiBaseURL, "ai-base-url", "", "OpenAI-compatible gateway base URL (with --ai-providers openaiCompatible)")
	f.StringVar(&c.answers.aiModelSpec, "ai-model", "", "gateway model as id:inputUSD:outputUSD per million tokens (with --ai-providers openaiCompatible)")
	c.inputs = map[string]*string{}
	for _, k := range aiKeyFlags {
		c.inputs[k.key] = f.String(k.flag, "", k.usage+"; config set writes it to the Secret "+aiSecret+" and restarts the Deployments of the release")
	}
}

func (c *aiChange) given() bool {
	if c.answers.aiProviders != "" {
		return true
	}
	for _, input := range c.inputs {
		if *input != "" {
			return true
		}
	}
	return false
}

// readRelease takes the platform, the air gap and the AI mode of the
// installed release, which decide the providers that it can use. changes are
// the key=value arguments: one that sets ai.mode decides the AI mode.
func (c *aiChange) readRelease(ctx context.Context, k *kube, changes []string) error {
	if c.answers.aiProviders == "" {
		return nil
	}
	values, computed, err := installedValues(ctx, k)
	if err != nil {
		return err
	}
	c.answers.platform = values.Platform
	p := values.InstallProfile()
	if p.BillingMode == "" {
		if billing, _ := valuesAt(computed, "billing.mode"); billing != nil {
			if mode, ok := billing.(string); ok {
				p.BillingMode = BillingMode(mode)
			}
		}
	}
	if p.AIMode == "" {
		if mode, _ := valuesAt(computed, "ai.mode"); mode != nil {
			if aiMode, ok := mode.(string); ok {
				p.AIMode = AIMode(aiMode)
			}
		}
	}
	if airGapped, _ := valuesAt(computed, "advanced.airGapped"); airGapped == true {
		p.Connectivity = ConnectivityAirgapped
		p.BillingMode = BillingModeOffline
	}
	for _, change := range changes {
		if mode, ok := strings.CutPrefix(change, "ai.mode="); ok {
			p.AIMode = AIMode(strings.TrimSpace(mode))
			p.AISource = ""
		}
	}
	c.answers.applyInstallProfile(p)
	return nil
}

// resolve reads the provider keys and returns the keys of the values that
// change, which change applies.
func (c *aiChange) resolve() ([]string, error) {
	c.keys = map[string][]byte{}
	for _, k := range aiKeyFlags {
		if input := *c.inputs[k.key]; input != "" {
			value, err := resolveSecret(input, false)
			if err != nil {
				return nil, fmt.Errorf("--%s: %w", k.flag, err)
			}
			c.keys[k.key] = []byte(value)
		}
	}
	if c.answers.aiProviders == "" {
		return nil, nil
	}
	if err := c.answers.validateAI(); err != nil {
		return nil, err
	}
	if slices.Contains(c.answers.aiProviderList(), "bedrock") && c.answers.bedrockRegion == "" {
		return nil, fmt.Errorf("%w: --ai-providers bedrock needs --bedrock-region", ErrInvalidOption)
	}
	if c.answers.gateway() && c.answers.aiBaseURL == "" {
		return nil, fmt.Errorf("%w: --ai-providers openaiCompatible needs --ai-base-url, the base URL of your OpenAI-compatible gateway", ErrInvalidOption)
	}
	if c.answers.aiProviderList() == nil {
		return []string{"ai.enabled"}, nil
	}
	return []string{"ai.enabled", "ai.providers"}, nil
}

// change sets the AI values that --ai-providers gives.
func (c *aiChange) change(values map[string]any) {
	if c.answers.aiProviders == "" {
		return
	}
	ai := c.answers.aiValues()
	setPath(values, "ai.enabled", ai["enabled"])
	if providers, ok := ai["providers"]; ok {
		setPath(values, "ai.providers", providers)
	}
}

// missingAIKeys returns the keys of the Secret nullify-ai that the AI
// providers of the values read and that neither the Secret nor a key flag
// has.
func (c *aiChange) missingAIKeys(ctx context.Context, k *kube, values map[string]any) []string {
	ai, _ := values["ai"].(map[string]any)
	if enabled, _ := ai["enabled"].(bool); !enabled {
		return nil
	}
	providers, _ := ai["providers"].([]any)
	var missing []string
	for _, p := range providers {
		provider, _ := p.(map[string]any)
		auth, _ := provider["auth"].(map[string]any)
		ref, _ := auth["apiKeySecret"].(map[string]any)
		name, _ := ref["name"].(string)
		key, _ := ref["key"].(string)
		if name != aiSecret || key == "" || c.keys[key] != nil {
			continue
		}
		if _, err := secretValue(ctx, k, aiSecret, key); err != nil {
			missing = append(missing, key)
		}
	}
	return missing
}

// keyFlag returns the config set flag that gives a key of the Secret
// nullify-ai.
func keyFlag(key string) string {
	for _, k := range aiKeyFlags {
		if k.key == key {
			return "--" + k.flag
		}
	}
	return key
}

// writeKeys adds the provider keys to the Secret nullify-ai and keeps its
// other keys.
func (c *aiChange) writeKeys(ctx context.Context, k *kube) error {
	var object struct {
		Data map[string]string `json:"data"`
	}
	data := map[string][]byte{}
	if out, err := k.kubectlIn(ctx, "get", "secret", aiSecret, "--ignore-not-found", "-o", "json"); err != nil {
		return fmt.Errorf("read Secret %s: %w", aiSecret, err)
	} else if strings.TrimSpace(string(out)) != "" {
		if err := json.Unmarshal(out, &object); err != nil {
			return fmt.Errorf("decode Secret %s: %w", aiSecret, err)
		}
		for key, encoded := range object.Data {
			value, err := base64.StdEncoding.DecodeString(encoded)
			if err != nil {
				return fmt.Errorf("decode %s of Secret %s: %w", key, aiSecret, err)
			}
			data[key] = value
		}
	}
	for key, value := range c.keys {
		data[key] = value
	}
	return writeSecret(ctx, k, k.namespace, aiSecret, "Opaque", data, nil)
}

// restartDeployments restarts the Deployments of the release, so they read
// the new provider keys, and waits for each.
func restartDeployments(ctx context.Context, k *kube, out io.Writer, timeout string) error {
	names, err := k.kubectlIn(ctx, "get", "deployment", "--selector", releaseSelector(k.release), "-o", "name")
	if err != nil {
		return fmt.Errorf("list the Deployments of release %s: %w", k.release, err)
	}
	deployments := slices.DeleteFunc(strings.Split(strings.TrimSpace(string(names)), "\n"), func(s string) bool { return s == "" })
	if len(deployments) == 0 {
		return nil
	}
	if _, err := k.kubectlIn(ctx, append([]string{"rollout", "restart"}, deployments...)...); err != nil {
		return fmt.Errorf("restart the Deployments of release %s: %w", k.release, err)
	}
	_, _ = fmt.Fprintf(out, "Restarted %d Deployments to read the new keys; waiting for them\n", len(deployments))
	for _, d := range deployments {
		if _, err := k.kubectlIn(ctx, "rollout", "status", d, "--timeout="+timeout); err != nil {
			return fmt.Errorf("%s did not become ready with the new keys: %w. nullify selfhosted diagnose shows why", d, err)
		}
	}
	return nil
}
