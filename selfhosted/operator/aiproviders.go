package operator

import (
	"fmt"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"
)

// aiKindID is a type of ai.providers that the questions write.
type aiKindID int

const (
	aiAnthropic aiKindID = iota
	aiFireworks
	aiBedrock
	aiVertex
	aiAzureFoundry
	aiAzureOpenAI
	aiOpenAICompatible
	aiAnthropicCompatible
	aiKindCount
)

// modelNeed says whether a provider needs a list of its models.
type modelNeed int

const (
	modelsNone modelNeed = iota
	modelsOptional
	modelsRequired
)

// The answers of --<provider>-auth.
const (
	signInAPIKey           = "apiKey"
	signInWorkloadIdentity = "workloadIdentity"
	signInCredentials      = "credentials"
	signInFederation       = "federation"
	signInHeaders          = "headers"
)

// aiHeadersSecret is the Secret with the request headers of the AI gateways,
// one key for each header.
const aiHeadersSecret = "nullify-ai-headers"

// aiKind is what a provider type needs. The questions, the flags, the values, the
// Secrets and the checks of the AI providers all come from aiKinds.
type aiKind struct {
	// name is the type in ai.providers, the --ai-providers answer and the start
	// of the flags of the provider.
	name  string
	title string
	// region, project and url are the parts of the address that the values need.
	region, project, url bool
	// signIn are the ways to sign in, the default first.
	signIn []string
	// platform is where workloadIdentity works.
	platform string
	models   modelNeed
	// wire is true when a model needs the id that the provider gives it.
	wire bool
	// claude is true for a provider of the Claude models.
	claude bool
	// private is true for a gateway that can be in the customer's network.
	private bool
}

// aiKinds has each type of the chart except vertex-gemini, whose models work
// only in the roles that a values file gives them.
var aiKinds = [aiKindCount]aiKind{
	aiAnthropic:           {name: "anthropic", title: "Anthropic", signIn: []string{signInAPIKey, signInFederation}, claude: true},
	aiFireworks:           {name: "fireworks", title: "Fireworks", signIn: []string{signInAPIKey}},
	aiBedrock:             {name: "bedrock", title: "Amazon Bedrock", region: true, signIn: []string{signInWorkloadIdentity, signInAPIKey}, platform: "eks", models: modelsRequired, wire: true, claude: true},
	aiVertex:              {name: "vertex", title: "Claude on Vertex AI", region: true, project: true, signIn: []string{signInWorkloadIdentity, signInCredentials}, platform: "gke", models: modelsOptional, claude: true},
	aiAzureFoundry:        {name: "azure-foundry", title: "Claude in Microsoft Foundry", url: true, signIn: []string{signInWorkloadIdentity, signInAPIKey}, platform: "aks", models: modelsOptional, claude: true},
	aiAzureOpenAI:         {name: "azure-openai", title: "Azure OpenAI", url: true, signIn: []string{signInWorkloadIdentity, signInAPIKey}, platform: "aks", models: modelsRequired},
	aiOpenAICompatible:    {name: "openai-compatible", title: "OpenAI-compatible gateway", url: true, signIn: []string{signInAPIKey, signInHeaders}, models: modelsRequired, private: true},
	aiAnthropicCompatible: {name: "anthropic-compatible", title: "Anthropic-compatible gateway", url: true, signIn: []string{signInAPIKey, signInHeaders}, models: modelsOptional, private: true},
}

// aiAnswer holds the answers for one provider.
type aiAnswer struct {
	region, project, url string
	signIn               string
	modelSpec            string
	federation, headers  string

	// models are the entries of modelSpec, which validateAI reads.
	models []any
}

func aiKindOf(name string) (aiKindID, bool) {
	i := slices.IndexFunc(aiKinds[:], func(kind aiKind) bool { return kind.name == name })
	return aiKindID(i), i >= 0
}

// aiKindNames are the names of the providers that pass accepts.
func aiKindNames(pass func(aiKind) bool) []string {
	var names []string
	for _, kind := range aiKinds {
		if pass(kind) {
			names = append(names, kind.name)
		}
	}
	return names
}

func anyAIKind(aiKind) bool { return true }

func (kind aiKind) flag(answer string) string { return kind.name + "-" + answer }

// apiKeyFlag is the flag of the key and its key in the Secret nullify-ai.
func (kind aiKind) apiKeyFlag() string { return kind.flag("api-key") }

// signInsOn are the ways to sign in on the platform, the default first.
func (kind aiKind) signInsOn(platform string) []string {
	return slices.DeleteFunc(slices.Clone(kind.signIn), func(way string) bool { return way == signInWorkloadIdentity && platform != kind.platform })
}

// aiSecretFlag is a flag that gives a credential of a provider. Its name is also
// its key in the Secret nullify-ai.
type aiSecretFlag struct {
	kind aiKind
	name string
	// source is the field of auth that names the Secret.
	source string
	usage  string
	file   bool
}

func aiSecretFlags() []aiSecretFlag {
	var flags []aiSecretFlag
	for _, kind := range aiKinds {
		if slices.Contains(kind.signIn, signInAPIKey) {
			flags = append(flags, aiSecretFlag{kind: kind, name: kind.apiKeyFlag(), source: "apiKeySecret", usage: kind.title + " API key"})
		}
		if slices.Contains(kind.signIn, signInCredentials) {
			flags = append(flags, aiSecretFlag{kind: kind, name: kind.flag("credentials"), source: "credentialsSecret", usage: "Google credentials JSON file for " + kind.title, file: true})
		}
	}
	return flags
}

// secretRefOf returns the key that auth of a provider of the values names for the
// flag, or an empty reference.
func (f aiSecretFlag) secretRefOf(provider map[string]any) secretRef {
	if provider["type"] != f.kind.name {
		return secretRef{}
	}
	source := asMap(asMap(provider["auth"])[f.source])
	name, _ := source["name"].(string)
	key, _ := source["key"].(string)
	return secretRef{Name: name, Key: key}
}

// aiKeyFlag returns the flag that gives the API key of a provider type, or empty.
func aiKeyFlag(providerType string) string {
	id, known := aiKindOf(providerType)
	if !known || !slices.Contains(aiKinds[id].signIn, signInAPIKey) {
		return ""
	}
	return aiKinds[id].apiKeyFlag()
}

// aiKindIDs are the providers of --ai-providers that the questions write.
func (a *answers) aiKindIDs() []aiKindID {
	var ids []aiKindID
	for _, name := range a.aiProviderList() {
		if id, known := aiKindOf(name); known {
			ids = append(ids, id)
		}
	}
	return ids
}

// privateGateway reports an AI provider that can be in the customer's network.
func (a *answers) privateGateway() bool {
	return slices.ContainsFunc(a.aiKindIDs(), func(id aiKindID) bool { return aiKinds[id].private })
}

// aiSignIn is how the release signs in to the provider.
func (a *answers) aiSignIn(id aiKindID) string {
	return firstNonEmpty(a.ai[id].signIn, aiKinds[id].signInsOn(a.platform)[0])
}

// signInTexts say what each way to sign in needs.
var signInTexts = map[string]string{
	signInAPIKey:           "an API key in the Secret nullify-ai",
	signInWorkloadIdentity: "the cloud identity of the ServiceAccounts",
	signInCredentials:      "a Google credentials JSON file",
	signInFederation:       "a token of the ServiceAccount, with --anthropic-federation",
	signInHeaders:          "only the request headers of --<provider>-headers",
}

// aiQuestions are the questions for one provider. The questions of the sign-in are
// always there, so that each has a flag.
func (a *answers) aiQuestions(id aiKindID) []question {
	kind, v := aiKinds[id], &a.ai[id]
	var qs []question
	if kind.region {
		qs = append(qs, question{field: &v.region, flag: kind.flag("region"), prompt: "Region of " + kind.title})
	}
	if kind.project {
		qs = append(qs, question{field: &v.project, flag: kind.flag("project"), prompt: "Google Cloud project of " + kind.title})
	}
	if kind.url {
		qs = append(qs, question{field: &v.url, flag: kind.flag("url"), prompt: "Base URL of the " + kind.title})
	}
	if len(kind.signIn) > 1 {
		choices := kind.signInsOn(a.platform)
		var ways []string
		for _, way := range kind.signIn {
			text := way + " (" + signInTexts[way]
			if way == signInWorkloadIdentity {
				text += ", on " + kind.platform
			}
			ways = append(ways, text+")")
		}
		qs = append(qs, question{field: &v.signIn, flag: kind.flag("auth"), prompt: "Sign-in to " + kind.title, choices: choices, fallback: choices[0], flagOnly: id == aiAnthropic || len(choices) == 1,
			usage: "sign-in to " + kind.title + ": " + strings.Join(ways, " or ")})
	}
	if slices.Contains(kind.signIn, signInFederation) {
		used := a.aiSignIn(id) == signInFederation
		qs = append(qs, question{field: &v.federation, flag: kind.flag("federation"), optional: !used, flagOnly: !used,
			prompt: "Workload identity federation of " + kind.title + " as " + federationForm})
	}
	if slices.Contains(kind.signIn, signInHeaders) {
		qs = append(qs, question{field: &v.headers, flag: kind.flag("headers"), optional: a.aiSignIn(id) != signInHeaders,
			prompt: "Request headers of the " + kind.title + " as Name=env:VARIABLE or Name=file:PATH, comma-separated"})
	}
	if kind.models != modelsNone {
		form, need := "id[=wire]:inputUSD:outputUSD", ""
		if kind.wire {
			form = "id=wire:inputUSD:outputUSD"
		}
		if kind.models == modelsOptional {
			need = " (empty: every Claude model of the catalog)"
		}
		qs = append(qs, question{field: &v.modelSpec, flag: kind.flag("models"), optional: kind.models == modelsOptional,
			prompt: "Models of " + kind.title + " as " + form + " per million tokens, comma-separated, e.g. " + a.modelExample(id) + need,
			usage:  "models of " + kind.title + " as " + form + ", comma-separated" + need + ": the Nullify model id, the name of the model at the provider when it is another one, and your prices per million tokens"})
	}
	return qs
}

// modelExample is an example of --<provider>-models with the newest model.
func (a *answers) modelExample(id aiKindID) string {
	model := a.chartCatalog().newestModel("sonnet-")
	if aiKinds[id].wire {
		return model + "=us.anthropic.claude-" + strings.ReplaceAll(model, ".", "-") + "-v1:0:3:15"
	}
	return model + ":3:15"
}

// parseModels reads the models of --<provider>-models. The wire can contain
// colons, so the prices are the last two fields. Budget admission prices every call
// with them. A nil allowed takes every id.
func parseModels(kind aiKind, spec string, allowed []string) ([]any, error) {
	flag := kind.flag("models")
	var models []any
	for _, item := range strings.Split(spec, ",") {
		fields := strings.Split(strings.TrimSpace(item), ":")
		if len(fields) < 3 {
			return nil, fmt.Errorf("%w: --%s %q (want id[=wire]:inputUSD:outputUSD, comma-separated)", ErrInvalidOption, flag, item)
		}
		id, wire, renamed := strings.Cut(strings.Join(fields[:len(fields)-2], ":"), "=")
		in, inErr := strconv.ParseFloat(fields[len(fields)-2], 64)
		out, outErr := strconv.ParseFloat(fields[len(fields)-1], 64)
		switch {
		case inErr != nil || outErr != nil || in <= 0 || out <= 0:
			return nil, fmt.Errorf("%w: --%s %q needs positive prices", ErrInvalidOption, flag, item)
		case renamed && wire == "" || kind.wire && !renamed:
			return nil, fmt.Errorf("%w: --%s %q needs the id of the model at %s (id=wire:inputUSD:outputUSD)", ErrInvalidOption, flag, item, kind.title)
		case allowed != nil && !slices.Contains(allowed, id):
			return nil, fmt.Errorf("%w: --%s %q (the id is one of %s; a model of your own needs a values file with its class and billingName)", ErrInvalidOption, flag, id, strings.Join(allowed, ", "))
		}
		model := map[string]any{"id": id, "pricing": map[string]any{"input": in, "output": out}}
		if renamed {
			model["wire"] = wire
		}
		models = append(models, model)
	}
	return models, nil
}

// modelSpecOf writes models of a values file as --<provider>-models. It is empty
// when the flag cannot hold them, for example without prices.
func modelSpecOf(models []any) string {
	var items []string
	for _, item := range models {
		model := asMap(item)
		id, _ := scalarText(model["id"])
		in, inOK := scalarText(asMap(model["pricing"])["input"])
		out, outOK := scalarText(asMap(model["pricing"])["output"])
		if id == "" || !inOK || !outOK {
			return ""
		}
		if wire, _ := scalarText(model["wire"]); wire != "" {
			id += "=" + wire
		}
		items = append(items, id+":"+in+":"+out)
	}
	return strings.Join(items, ",")
}

const federationForm = "ruleId=...,organizationId=...,serviceAccountId=...,audience=...[,workspaceId=...]"

// parseFederation reads --anthropic-federation.
func parseFederation(spec string) (map[string]any, error) {
	required, optional := []string{"ruleId", "organizationId", "serviceAccountId", "audience"}, []string{"workspaceId"}
	values := map[string]any{}
	for _, item := range strings.Split(spec, ",") {
		key, value, _ := strings.Cut(strings.TrimSpace(item), "=")
		if value == "" || !slices.Contains(append(slices.Clone(required), optional...), key) {
			return nil, fmt.Errorf("%w: --anthropic-federation %q (want %s)", ErrInvalidOption, item, federationForm)
		}
		values[key] = value
	}
	for _, key := range required {
		if values[key] == nil {
			return nil, fmt.Errorf("%w: --anthropic-federation has no %s (want %s)", ErrInvalidOption, key, federationForm)
		}
	}
	return values, nil
}

var headerName = regexp.MustCompile(`^[A-Za-z0-9][-A-Za-z0-9_]*$`)

// aiHeader is a request header of a gateway with the reference to its value.
type aiHeader struct{ name, input string }

// parseHeaders reads --<provider>-headers. A value is a reference, so that no
// credential is in the shell history or in the saved answers.
func parseHeaders(kind aiKind, spec string) ([]aiHeader, error) {
	if spec == "" {
		return nil, nil
	}
	var headers []aiHeader
	for _, item := range strings.Split(spec, ",") {
		name, input, _ := strings.Cut(strings.TrimSpace(item), "=")
		if !headerName.MatchString(name) || !isSecretReference(input) {
			return nil, fmt.Errorf("%w: --%s: each header is Name=env:VARIABLE or Name=file:PATH", ErrInvalidOption, kind.flag("headers"))
		}
		if slices.ContainsFunc(headers, func(h aiHeader) bool { return h.name == name }) {
			return nil, fmt.Errorf("%w: --%s names %s twice", ErrInvalidOption, kind.flag("headers"), name)
		}
		headers = append(headers, aiHeader{name: name, input: input})
	}
	return headers, nil
}

// aiHeaders are the headers of every gateway, by name. One Secret holds them, so
// two gateways can share a header only with one value.
func (a *answers) aiHeaders() ([]aiHeader, error) {
	var all []aiHeader
	for _, id := range a.aiKindIDs() {
		headers, err := parseHeaders(aiKinds[id], a.ai[id].headers)
		if err != nil {
			return nil, err
		}
		for _, header := range headers {
			i := slices.IndexFunc(all, func(h aiHeader) bool { return h.name == header.name })
			if i < 0 {
				all = append(all, header)
				continue
			}
			if all[i].input != header.input {
				return nil, fmt.Errorf("%w: two gateways have the header %s with different values: name another Secret for one of them in a values file (ai.providers[].headersSecret)", ErrInvalidOption, header.name)
			}
		}
	}
	return all, nil
}

// validateAI checks the AI answers against the licence, the platform and the
// catalog of the chart, and reads the models.
func (a *answers) validateAI() error {
	providers := a.aiProviderList()
	seen := map[string]bool{}
	for _, name := range providers {
		_, known := aiKindOf(name)
		alone := name == aiProviderNullify
		if !known && !alone || alone && len(providers) > 1 || seen[name] {
			return fmt.Errorf("%w: --ai-providers %q (%s, each once, the primary first; nullify alone; or off)", ErrInvalidOption, a.aiProviders, strings.Join(aiKindNames(anyAIKind), ", "))
		}
		seen[name] = true
	}

	p, ids := a.installProfile(), a.aiKindIDs()
	gateways := strings.Join(aiKindNames(func(kind aiKind) bool { return kind.private }), " or ")
	public := slices.ContainsFunc(ids, func(id aiKindID) bool { return !aiKinds[id].private })
	switch {
	case p.UsesNullifyGateway() && !a.nullifyGateway():
		return fmt.Errorf("%w: --ai-providers %q: the licence takes the models from the Nullify AI gateway (ai.mode=nullifyGateway), which needs AI on and no provider of your own. Use --ai-providers nullify", ErrInvalidOption, a.aiProviders)
	case a.nullifyGateway() && !p.UsesNullifyGateway():
		return fmt.Errorf("%w: --ai-providers nullify needs a licence whose AI source is the Nullify AI gateway: give that licence with --license, or choose your own providers", ErrInvalidOption)
	case p.UsesCustomerGateway() && public:
		return fmt.Errorf("%w: --ai-providers %q: the licence allows only your own gateway (ai.mode=customerGateway). Use --ai-providers %s, or off", ErrInvalidOption, a.aiProviders, gateways)
	case p.IsAirgapped() && public:
		return fmt.Errorf("%w: the airgapped profile reaches only an in-network gateway: --ai-providers %s, or off", ErrInvalidOption, gateways)
	}

	allowed := a.chartCatalog().BYOKModelIDs
	if a.nullifyGateway() {
		allowed = a.chartCatalog().GatewayModels
	}
	for _, id := range ids {
		if err := a.validateAIProvider(id, allowed); err != nil {
			return err
		}
	}
	if _, err := a.aiHeaders(); err != nil {
		return err
	}
	if listed := a.listedModels(ids); listed != nil {
		allowed = listed
	}
	for _, role := range a.aiRoles() {
		if model := *role.field; model != "" && !slices.Contains(allowed, model) && model != a.valuesGiven[role.flag] {
			return fmt.Errorf("%w: --%s %q (one of %s)", ErrInvalidOption, role.flag, model, strings.Join(allowed, ", "))
		}
	}
	return nil
}

func (a *answers) validateAIProvider(id aiKindID, allowed []string) error {
	kind, v := aiKinds[id], &a.ai[id]
	ways := kind.signInsOn(a.platform)
	if flag := kind.flag("auth"); v.signIn != "" && !slices.Contains(ways, v.signIn) && v.signIn != a.valuesGiven[flag] {
		where := " is not possible:"
		if v.signIn == signInWorkloadIdentity && kind.platform != "" {
			where = " works on " + kind.platform + " only; on " + a.platform
		}
		return fmt.Errorf("%w: --%s %s%s use %s", ErrInvalidOption, flag, v.signIn, where, strings.Join(ways, " or "))
	}
	if v.url != "" {
		address, err := url.Parse(v.url)
		if err != nil || address.Host == "" || address.User != nil || address.Scheme != "https" && address.Scheme != "http" {
			return fmt.Errorf("%w: --%s %q is not a URL without a user (want https://gateway.example.com/v1)", ErrInvalidOption, kind.flag("url"), withoutURLSecrets(v.url))
		}
	}
	if v.federation != "" {
		if _, err := parseFederation(v.federation); err != nil {
			return err
		}
	}

	flag := kind.flag("models")
	if v.modelSpec == "" {
		if kind.models == modelsRequired && !a.valuesAnswered[flag] {
			return fmt.Errorf("%w: %s needs --%s, for example %s", ErrInvalidOption, kind.title, flag, a.modelExample(id))
		}
		return nil
	}
	if v.modelSpec == a.valuesGiven[flag] {
		allowed = nil
	}
	var err error
	v.models, err = parseModels(kind, v.modelSpec, allowed)
	return err
}

// listedModels are the model ids of the providers when each one has a list. It is
// nil when a provider serves the models of the catalog.
func (a *answers) listedModels(ids []aiKindID) []string {
	var listed []string
	for _, id := range ids {
		if len(a.ai[id].models) == 0 {
			return nil
		}
		for _, model := range a.ai[id].models {
			listed = append(listed, asMap(model)["id"].(string))
		}
	}
	return listed
}

// aiRoleAnswer is the model of one role of ai.roles.
type aiRoleAnswer struct {
	role, flag string
	field      *string
}

func (a *answers) aiRoles() []aiRoleAnswer {
	return []aiRoleAnswer{{"fast", "model-fast", &a.modelFast}, {"small", "model-small", &a.modelSmall}, {"standard", "model-standard", &a.modelStandard}, {"large", "model-large", &a.modelLarge}}
}

// aiFromFiles reports that the values files decide the list of the providers.
func (a *answers) aiFromFiles() bool {
	return len(a.valuesAI) > 0 && a.aiProviders == a.valuesGiven["ai-providers"]
}

// aiEntries are the ai.providers of the answers, the primary first. An entry of the
// values files keeps what no question asks, and a type that the questions do not
// know stays as it is.
func (a *answers) aiEntries() []any {
	entries := []any{}
	if a.aiProviders == "off" {
		return entries
	}
	if !a.aiFromFiles() {
		for _, id := range a.aiKindIDs() {
			entries = append(entries, a.aiEntry(id))
		}
		return entries
	}
	for _, item := range a.valuesAI {
		entry := deepCopyValues(asMap(item))
		if id, known := aiKindOf(fmt.Sprint(entry["type"])); known {
			a.changeAIEntry(id, entry)
		}
		entries = append(entries, entry)
	}
	return entries
}

// changeAIEntry gives the entry of a values file the answers that differ from it.
func (a *answers) changeAIEntry(id aiKindID, entry map[string]any) {
	kind, v, next := aiKinds[id], a.ai[id], a.aiEntry(id)
	for _, change := range []struct{ answer, value, key string }{
		{"region", v.region, "region"}, {"project", v.project, "project"}, {"url", v.url, "baseURL"}, {"models", v.modelSpec, "models"},
		{"auth", v.signIn, "auth"}, {"federation", v.federation, "auth"}, {"headers", v.headers, "headersSecret"},
	} {
		if change.value != "" && change.value != a.valuesGiven[kind.flag(change.answer)] {
			entry[change.key] = next[change.key]
		}
	}
	if entry["auth"] == nil {
		delete(entry, "auth")
	}
}

// aiEntry is the entry of ai.providers for the answers of one provider.
func (a *answers) aiEntry(id aiKindID) map[string]any {
	kind, v := aiKinds[id], a.ai[id]
	entry := map[string]any{"type": kind.name}
	for key, value := range map[string]string{"region": v.region, "project": v.project, "baseURL": v.url} {
		if value != "" {
			entry[key] = value
		}
	}
	switch a.aiSignIn(id) {
	case signInAPIKey:
		entry["auth"] = map[string]any{"apiKeySecret": map[string]any{"name": aiSecret, "key": kind.apiKeyFlag()}}
	case signInWorkloadIdentity:
		entry["auth"] = map[string]any{"workloadIdentity": true}
	case signInCredentials:
		entry["auth"] = map[string]any{"credentialsSecret": map[string]any{"name": aiSecret, "key": kind.flag("credentials")}}
	case signInFederation:
		federation, _ := parseFederation(v.federation)
		entry["auth"] = map[string]any{"federation": federation}
	}
	if headers, _ := parseHeaders(kind, v.headers); len(headers) > 0 {
		names := make([]any, len(headers))
		for i, header := range headers {
			names[i] = header.name
		}
		entry["headersSecret"] = map[string]any{"name": aiHeadersSecret, "headers": names}
	}
	if len(v.models) > 0 {
		entry["models"] = v.models
	}
	return entry
}

const autofixAutoDisableNotice = "Autofix: disabled (features.autofix: false) because the selected AI providers cannot back the AI gateway. Add an anthropic (API key), fireworks, or openai-compatible provider to enable autofix."

// canBackAIGateway reports whether the selected AI configuration includes a
// provider that the AI gateway (used by features.autofix) can call.
func (a *answers) canBackAIGateway() bool {
	if a.aiProviders == "" || a.aiProviderList() == nil || a.nullifyGateway() {
		return true
	}
	for _, entry := range a.aiEntries() {
		m := asMap(entry)
		auth := asMap(m["auth"])
		switch fmt.Sprint(m["type"]) {
		case "anthropic":
			if len(asMap(auth["apiKeySecret"])) > 0 {
				return true
			}
		case "fireworks", "openai-compatible":
			return true
		}
	}
	return false
}

// autofixAutoDisabled reports whether features.autofix should be auto-disabled
// because the selected AI providers cannot back the AI gateway and the operator
// did not explicitly set features.autofix.
func (a *answers) autofixAutoDisabled(features map[string]any) bool {
	if _, explicit := features["autofix"]; explicit {
		return false
	}
	return !a.canBackAIGateway()
}

// allCustomerGateways reports whether every AI provider entry is a private
// gateway (openai-compatible or anthropic-compatible) configured with an API
// key or request headers Secret.
func allCustomerGateways(entries []any) bool {
	if len(entries) == 0 {
		return false
	}
	for _, item := range entries {
		entry := asMap(item)
		id, known := aiKindOf(fmt.Sprint(entry["type"]))
		if !known || !aiKinds[id].private {
			return false
		}
		hasHeaders := len(asMap(entry["headersSecret"])) > 0
		hasAPIKey := len(asMap(asMap(entry["auth"])["apiKeySecret"])) > 0
		if !hasHeaders && !hasAPIKey {
			return false
		}
	}
	return true
}

// aiValues are the ai values of the answers.
func (a *answers) aiValues() map[string]any {
	if a.aiProviders == "" {
		return map[string]any{}
	}
	if a.aiProviderList() == nil {
		return map[string]any{"enabled": false}
	}
	entries := a.aiEntries()
	ai := map[string]any{"enabled": true, "providers": entries}
	switch {
	case a.nullifyGateway():
		ai["mode"] = string(AIModeNullifyGateway)
	case a.installProfile().UsesCustomerGateway() || allCustomerGateways(entries):
		ai["mode"] = string(AIModeCustomerGateway)
	}
	for _, role := range a.aiRoles() {
		if *role.field != "" {
			setPath(ai, "roles."+role.role+".model", *role.field)
		}
	}
	return ai
}

// aiSecrets are the Secrets with the credentials and the headers that the
// providers read. The release of a values file can keep a credential in a Secret of
// its own, which setup does not make.
func (a *answers) aiSecrets() []secretSpec {
	var keys []secretItem
	for _, entry := range a.aiEntries() {
		for _, flag := range aiSecretFlags() {
			if ref := flag.secretRefOf(asMap(entry)); ref.Name == aiSecret {
				keys = append(keys, secretItem{key: ref.Key, flag: flag.name, prompt: flag.usage, file: flag.file})
			}
		}
	}
	var specs []secretSpec
	if len(keys) > 0 {
		specs = append(specs, secretSpec{name: aiSecret, keys: keys})
	}
	headers, _ := a.aiHeaders()
	if len(headers) > 0 {
		spec := secretSpec{name: aiHeadersSecret}
		for _, header := range headers {
			spec.keys = append(spec.keys, secretItem{key: header.name, prompt: "value of the header " + header.name, input: header.input})
		}
		specs = append(specs, spec)
	}
	return specs
}

// providersOf returns the entries of ai.providers of the values.
func providersOf(values map[string]any) []any {
	list, _ := valuesAt(values, "ai.providers")
	providers, _ := list.([]any)
	return providers
}

// aiValuesAnswers read the answers for each provider from the values files. A
// provider of the files answers all its questions.
func aiValuesAnswers() []valuesAnswer {
	var entries []valuesAnswer
	for id, kind := range aiKinds {
		for _, q := range (&answers{}).aiQuestions(aiKindID(id)) {
			answer := strings.TrimPrefix(q.flag, kind.name+"-")
			entries = append(entries, valuesAnswer{flag: q.flag, path: "ai.providers", read: func(values map[string]any) (string, bool) {
				i := slices.IndexFunc(providersOf(values), func(item any) bool { return asMap(item)["type"] == kind.name })
				if i < 0 {
					return "", false
				}
				return providerAnswer(asMap(providersOf(values)[i]), answer), true
			}})
		}
	}
	return entries
}

// providerAnswer reads one answer from an entry of ai.providers. It is empty when
// the entry has a form that the flag cannot give.
func providerAnswer(provider map[string]any, answer string) string {
	auth := asMap(provider["auth"])
	switch answer {
	case "region", "project":
		text, _ := scalarText(provider[answer])
		return text
	case "url":
		text, _ := scalarText(provider["baseURL"])
		return text
	case "models":
		models, _ := provider["models"].([]any)
		return modelSpecOf(models)
	case "auth":
		for key, way := range map[string]string{"apiKeySecret": signInAPIKey, "workloadIdentity": signInWorkloadIdentity, "credentialsSecret": signInCredentials, "federation": signInFederation} {
			if auth[key] != nil {
				return way
			}
		}
		if provider["headersSecret"] != nil {
			return signInHeaders
		}
	case "federation":
		var items []string
		for _, key := range sortedKeys(asMap(auth["federation"])) {
			items = append(items, fmt.Sprintf("%s=%v", key, asMap(auth["federation"])[key]))
		}
		return strings.Join(items, ",")
	}
	return ""
}
