package operator

import (
	"context"
	"fmt"
	"io"
	"slices"
	"strings"

	"github.com/spf13/cobra"
)

// aiChange is a change of the AI values: the answers, which setup reads in the
// same way, and the provider credentials to write, by flag.
type aiChange struct {
	answers answers
	keys    map[string][]byte
	// mode is the ai.mode to set, for a licence that changes the AI source.
	mode string
}

func (c *aiChange) flags(cmd *cobra.Command) {
	f := cmd.Flags()
	f.StringVar(&c.answers.aiProviders, "ai-providers", "", "turn AI on with these providers, as setup does, comma-separated with the primary first: "+strings.Join(aiKindNames(anyAIKind), ", ")+
		"; nullify alone (a licence with the Nullify AI gateway); or off")
	for id, kind := range aiKinds {
		for _, q := range c.answers.aiQuestions(aiKindID(id)) {
			f.StringVar(q.field, q.flag, "", firstNonEmpty(q.usage, q.prompt)+" (with --ai-providers "+kind.name+")")
		}
	}
	for _, role := range c.answers.aiRoles() {
		f.StringVar(role.field, role.flag, "", "model of the "+role.role+" tier (ai.roles."+role.role+".model)")
	}
	for _, key := range aiSecretFlags() {
		secretFlag(f, c.answers.secretInput(key.name), key.name, key.usage+"; the command writes it to the Secret that ai.providers names and restarts the Deployments of the release")
	}
}

// given reports a change of ai.providers, of a role or of a credential.
func (c *aiChange) given() bool {
	return c.readsRelease() || slices.ContainsFunc(aiSecretFlags(), func(key aiSecretFlag) bool { return *c.answers.secretInput(key.name) != "" })
}

// readsRelease reports a change that the release and its chart decide.
func (c *aiChange) readsRelease() bool {
	return c.answers.aiProviders != "" || slices.ContainsFunc(c.answers.aiRoles(), func(role aiRoleAnswer) bool { return *role.field != "" })
}

// forLicense makes the change that a licence with another AI source needs, and
// reports whether it needs one. The licence decides ai.mode for the Nullify AI
// gateway, and the chart refuses that mode together with own providers. A licence
// for own providers needs --ai-providers, which the error adds to the command install.
func (c *aiChange) forLicense(claims LicenseClaims, computed map[string]any, install string) (bool, error) {
	p := InstallProfileFromLicense(claims)
	mode, _ := valuesAt(computed, "ai.mode")
	enabled, _ := valuesAt(computed, "ai.enabled")
	platform, _ := valuesAt(computed, "platform")
	c.answers.platform, _ = platform.(string)
	c.answers.applyInstallProfile(p)

	gateway := mode == string(AIModeNullifyGateway)
	switch {
	case p.UsesNullifyGateway() && !gateway:
		if c.answers.aiProviders != "" && !c.answers.nullifyGateway() {
			return false, fmt.Errorf("%w: licence %s takes the models from the Nullify AI gateway, which needs no provider of your own: leave out --ai-providers. Nothing changed", ErrInvalidOption, claims.ID)
		}
		if enabled != false && !hasOwnModels(computed) {
			return false, nil
		}
		c.answers.aiProviders, c.mode = aiProviderNullify, string(AIModeNullifyGateway)
	case p.UsesCustomerGateway() && mode != string(AIModeCustomerGateway):
		if enabled == false && c.answers.aiProviders == "" {
			c.answers.aiProviders = "off"
		}
		if c.answers.aiProviders == "" {
			providers := providersOf(computed)
			needsGateway := len(providers) == 0 || slices.ContainsFunc(providers, func(provider any) bool {
				id, ok := aiKindOf(stringAt(asMap(provider), "type"))
				return !ok || !aiKinds[id].private
			})
			if !needsGateway {
				return false, nil
			}
			return false, fmt.Errorf("%w: licence %s allows only your own AI gateway. Run %s with --ai-providers openai-compatible or anthropic-compatible and its connection settings, or use --ai-providers off. Nothing changed", ErrInvalidOption, claims.ID, install)
		}
		c.mode = string(AIModeCustomerGateway)
	case gateway && refusesNullifyGateway(claims):
		if enabled != false && (c.answers.aiProviders == "" || c.answers.nullifyGateway()) {
			return false, fmt.Errorf("%w: licence %s takes the models from your own providers, and the release uses the Nullify AI gateway. Name the providers in the same command, for example: "+
				"%s --ai-providers anthropic,fireworks --anthropic-api-key env:ANTHROPIC_API_KEY --fireworks-api-key env:FIREWORKS_API_KEY --apply. To stop every AI step instead, give --ai-providers off. Nothing changed", ErrInvalidOption, claims.ID, install)
		}
		c.mode = firstNonEmpty(string(p.AIMode), string(AIModeBYO))
		if enabled == false {
			c.answers.aiProviders = "off"
		}
	default:
		installed, _ := aiProviders(computed)
		if c.answers.aiProviders != "" && c.answers.aiProviders != installed {
			return false, fmt.Errorf("%w: licence %s does not change where the models come from: change the providers with nullify selfhosted config set --ai-providers. Nothing changed", ErrInvalidOption, claims.ID)
		}
		return false, nil
	}
	return true, nil
}

// hasOwnModels reports values with a provider or a model of the customer, which the
// Nullify AI gateway may not serve.
func hasOwnModels(values map[string]any) bool {
	fallback, _ := valuesAt(values, "advanced.ai.fallbackModel")
	own := len(providersOf(values)) > 0 || fallback != nil && fallback != ""
	roles, _ := valuesAt(values, "ai.roles")
	for _, role := range asMap(roles) {
		own = own || firstNonEmpty(stringAt(asMap(role), "model"), stringAt(asMap(role), "provider")) != ""
	}
	return own
}

// sourceText names where the models come from after the change.
func (c *aiChange) sourceText() string {
	switch c.answers.aiProviders {
	case aiProviderNullify:
		return "the models of the Nullify AI gateway"
	case "off":
		return "no provider"
	}
	return "your providers " + c.answers.aiProviders
}

// readRelease takes the platform, the air gap and the AI mode of the
// installed release, which decide the providers that it can use. changes are
// the key=value arguments: one that sets ai.mode decides the AI mode.
func (c *aiChange) readRelease(ctx context.Context, k *kube, changes []string) error {
	if !c.readsRelease() {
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

// readCatalog takes the models that the chart of the installed release serves.
func (c *aiChange) readCatalog(cmd *cobra.Command, s *settings, k *kube) error {
	if !c.readsRelease() {
		return nil
	}
	chart, cleanup, err := s.installedChart(cmd, k)
	if err != nil {
		return err
	}
	defer cleanup()
	c.answers.catalog, err = s.loadCatalog(cmd.Context(), chart)
	return err
}

// resolve reads the provider credentials and returns the keys of the values that
// change, which change applies.
func (c *aiChange) resolve() ([]string, error) {
	c.keys = map[string][]byte{}
	for _, key := range aiSecretFlags() {
		if input := *c.answers.secretInput(key.name); input != "" {
			value, err := resolveSecret(input, key.file)
			if err != nil {
				return nil, fmt.Errorf("--%s: %w", key.name, err)
			}
			c.keys[key.name] = []byte(value)
		}
	}
	if !c.readsRelease() {
		return nil, nil
	}

	providers := c.answers.aiProviders
	if providers == "" {
		if c.answers.installProfile().UsesNullifyGateway() {
			c.answers.aiProviders = aiProviderNullify
		}
		err := c.answers.validateAI()
		c.answers.aiProviders = providers
		if err != nil {
			return nil, err
		}
		return c.roleKeys(), nil
	}
	if err := c.answers.validateAI(); err != nil {
		return nil, err
	}
	for _, id := range c.answers.aiKindIDs() {
		for _, q := range c.answers.aiQuestions(id) {
			if *q.field == "" && q.fallback == "" && !q.optional {
				return nil, fmt.Errorf("%w: --ai-providers %s needs --%s", ErrInvalidOption, aiKinds[id].name, q.flag)
			}
		}
	}
	keys := []string{"ai.enabled"}
	if c.answers.aiProviderList() != nil {
		keys = append(keys, "ai.providers")
	}
	return append(keys, c.roleKeys()...), nil
}

func (c *aiChange) roleKeys() []string {
	var keys []string
	for _, role := range c.answers.aiRoles() {
		if *role.field != "" {
			keys = append(keys, "ai.roles."+role.role+".model")
		}
	}
	return keys
}

// change sets the AI values of the answers. A role that names a provider which the
// list does not have any more loses it, because the chart refuses such a role.
func (c *aiChange) change(values map[string]any) {
	for _, role := range c.answers.aiRoles() {
		if *role.field != "" {
			setPath(values, "ai.roles."+role.role+".model", *role.field)
		}
	}
	if c.answers.aiProviders == "" {
		return
	}

	ai := c.answers.aiValues()
	setPath(values, "ai.enabled", ai["enabled"])
	if c.mode != "" {
		setPath(values, "ai.mode", c.mode)
	}
	if providers, ok := ai["providers"]; ok {
		setPath(values, "ai.providers", providers)
	} else if c.mode != "" {
		setPath(values, "ai.providers", []any{})
	}

	listed := providersOf(values)
	roles, _ := valuesAt(values, "ai.roles")
	for name, role := range asMap(roles) {
		provider, _ := asMap(role)["provider"].(string)
		if provider != "" && !slices.ContainsFunc(listed, func(item any) bool { return asMap(item)["type"] == provider }) {
			unsetPath(values, "ai.roles."+name+".provider")
		}
	}
	if c.mode == string(AIModeNullifyGateway) {
		c.dropOwnModels(values)
	}
}

// dropOwnModels removes the models that the Nullify AI gateway does not serve.
func (c *aiChange) dropOwnModels(values map[string]any) {
	served := c.answers.chartCatalog().GatewayModels
	paths := []string{"advanced.ai.fallbackModel"}
	for _, role := range c.answers.aiRoles() {
		paths = append(paths, "ai.roles."+role.role+".model")
	}
	for _, path := range paths {
		if model, _ := valuesAt(values, path); model != nil && model != "" && !slices.Contains(served, fmt.Sprint(model)) {
			unsetPath(values, path)
		}
	}
}

// secretWrites returns the Secrets and keys that ai.providers of the values
// names for the given provider keys. It refuses a key that no provider reads,
// because the release would keep its old key, and a key that providers of one
// type read from different places.
func (c *aiChange) secretWrites(values map[string]any) ([]secretWrite, error) {
	var writes []secretWrite
	for _, flag := range aiSecretFlags() {
		if c.keys[flag.name] == nil {
			continue
		}
		var refs []secretRef
		for _, provider := range providersOf(values) {
			if ref := flag.secretRefOf(asMap(provider)); ref.Name != "" && ref.Key != "" && !slices.Contains(refs, ref) {
				refs = append(refs, ref)
			}
		}
		switch len(refs) {
		case 0:
			return nil, fmt.Errorf("%w: --%s: no provider of ai.providers with type %s reads this credential from a Secret, so the release would not use it. "+
				"Nothing changed. Turn the provider on with --ai-providers, or see nullify selfhosted config show ai.providers", ErrInvalidOption, flag.name, flag.kind.name)
		case 1:
		default:
			var places []string
			for _, ref := range refs {
				places = append(places, "key "+ref.Key+" of Secret "+ref.Name)
			}
			return nil, fmt.Errorf("%w: --%s: the providers of ai.providers with type %s read their keys from different places (%s). Nothing changed. Write the key to the right Secret, then restart the Deployments of the release",
				ErrInvalidOption, flag.name, flag.kind.name, strings.Join(places, ", "))
		}
		i := slices.IndexFunc(writes, func(w secretWrite) bool { return w.name == refs[0].Name })
		if i < 0 {
			writes = append(writes, secretWrite{name: refs[0].Name, data: map[string][]byte{}})
			i = len(writes) - 1
		}
		if _, taken := writes[i].data[refs[0].Key]; taken {
			return nil, fmt.Errorf("%w: --%s: another provider reads key %s of Secret %s too, and the two flags give it two values. Nothing changed", ErrInvalidOption, flag.name, refs[0].Key, refs[0].Name)
		}
		writes[i].data[refs[0].Key] = c.keys[flag.name]
	}
	headers, err := c.headerWrite()
	if err != nil {
		return nil, err
	}
	return append(writes, headers...), nil
}

// headerWrite is the Secret with the request headers of the gateways that
// --ai-providers sets.
func (c *aiChange) headerWrite() ([]secretWrite, error) {
	headers, err := c.answers.aiHeaders()
	if err != nil || len(headers) == 0 {
		return nil, err
	}
	data := map[string][]byte{}
	for _, header := range headers {
		value, err := resolveSecret(header.input, false)
		if err != nil {
			return nil, fmt.Errorf("the gateway header %s: %w", header.name, err)
		}
		data[header.name] = []byte(value)
	}
	return []secretWrite{{name: aiHeadersSecret, data: data}}, nil
}

// missingAIKey is a key of the Secret nullify-ai that a provider reads, and the
// flag that gives it.
type missingAIKey struct{ key, flag string }

// missingAIKeys returns the keys of the Secret nullify-ai that the AI
// providers of the values read and that neither the Secret nor a flag has.
func (c *aiChange) missingAIKeys(ctx context.Context, k *kube, values map[string]any) []missingAIKey {
	if enabled, _ := valuesAt(values, "ai.enabled"); enabled != true {
		return nil
	}
	var missing []missingAIKey
	for _, provider := range providersOf(values) {
		for _, flag := range aiSecretFlags() {
			ref := flag.secretRefOf(asMap(provider))
			if ref.Name != aiSecret || ref.Key == "" || c.keys[flag.name] != nil {
				continue
			}
			if _, err := secretValue(ctx, k, aiSecret, ref.Key); err != nil {
				missing = append(missing, missingAIKey{key: ref.Key, flag: "--" + flag.name})
			}
		}
	}
	return missing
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
			return withFailedPods(ctx, k, []waitTarget{{ref: d}}, fmt.Errorf("%s did not become ready with the new keys: %w", d, err))
		}
	}
	return nil
}
