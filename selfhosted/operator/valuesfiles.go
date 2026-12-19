package operator

import (
	"fmt"
	"os"
	"strconv"
	"strings"

	"github.com/spf13/pflag"
	"gopkg.in/yaml.v3"
)

// valuesAnswer reads the answer of one question from the values files that
// setup gets with -f. read returns ok when the files set the value. An
// answer of "" with ok means that the files set it in a form that no flag
// gives, for example a ConfigMap in place of a CA file: setup then does not
// ask the question.
type valuesAnswer struct {
	flag string
	// path is the values key that the answer writes. A flag that the
	// operator gives replaces this key of the files. An empty path is an
	// answer that only selects other questions.
	path string
	read func(values map[string]any) (string, bool)
}

// valuesAnswers maps the questions of setup to the values keys that answer
// them.
var valuesAnswers = []valuesAnswer{
	scalarAnswer("platform", "platform"),
	{flag: "profile", path: "advanced.airGapped", read: airGappedProfile},
	{flag: "scm", read: sourceControl},
	scalarAnswer("sandbox-dns-ip", "advanced.sandbox.dns.clusterIP"),
	scalarAnswer("domain", "domain"),
	{flag: "domain", read: setInFiles("ingress.hosts.app")},
	{flag: "domain", read: setInFiles("advanced.publicURL.app")},
	scalarAnswer("webhooks", "webhooks"),
	scalarAnswer("ingress-mode", "ingress.mode"),
	scalarAnswer("ingress-class", "ingress.className"),
	{flag: "gateway-parent", path: "ingress.gateway.parentRefs", read: parentRef("ingress.gateway.parentRefs")},
	{flag: "webhook-gateway-parent", path: "exposure.webhooks.gateway.parentRefs", read: parentRef("exposure.webhooks.gateway.parentRefs")},
	{flag: "ingress-peer-cidrs", path: "ingress.allowFrom", read: peerCIDRs("ingress.allowFrom")},
	{flag: "ingress-peer-namespace", path: "ingress.allowFrom", read: peerNamespace},
	scalarAnswer("tls-mode", "tls.mode"),
	scalarAnswer("tls-issuer", "tls.certManagerIssuer"),
	scalarAnswer("identity-mode", "identity.mode"),
	scalarAnswer("oidc-issuer", "identity.issuerURL"),
	scalarAnswer("oidc-client-id", "identity.clientId"),
	{flag: "dex-github-org", path: "identity.dex.connectors", read: dexGitHubOrg},
	{flag: "gitlab-signin-client-id", path: "identity.dex.connectors", read: dexGitLabClientID},
	scalarAnswer("github-base-url", "github.baseURL"),
	scalarAnswer("github-app-id", "github.appId"),
	scalarAnswer("github-app-slug", "github.appSlug"),
	scalarAnswer("github-client-id", "github.clientId"),
	scalarAnswer("github-owner-id", "github.ownerId"),
	scalarAnswer("github-owner-type", "github.ownerType"),
	scalarAnswer("github-installation-id", "github.installationId"),
	scalarAnswer("gitlab-base-url", "advanced.scm.gitlab.baseURL"),
	scalarAnswer("gitlab-group-id", "advanced.tenant.gitlab.groupId"),
	scalarAnswer("gitlab-group-name", "advanced.tenant.gitlab.groupName"),
	scalarAnswer("gitlab-oauth-client-id", "advanced.integrations.gitlab.clientId"),
	scalarAnswer("bitbucket-workspace-id", "advanced.tenant.bitbucket.workspaceId"),
	scalarAnswer("bitbucket-workspace-name", "advanced.tenant.bitbucket.workspaceName"),
	{flag: "scm-cidrs", path: "advanced.scm.bitbucketDataCenter.privateCIDRs", read: listAnswer("advanced.scm.bitbucketDataCenter.privateCIDRs")},
	{flag: "scm-cidrs", path: "advanced.networkPolicy.allowedEgressCIDRs", read: setInFiles("advanced.networkPolicy.allowedEgressCIDRs")},
	{flag: "scm-ca-file", path: "advanced.trust.caConfigMap", read: setInFiles("advanced.trust.caConfigMap")},
	{flag: "private-cidrs", path: "advanced.networkPolicy.allowedEgressCIDRs", read: setInFiles("advanced.networkPolicy.allowedEgressCIDRs")},
	{flag: "private-ca-file", path: "advanced.trust.caConfigMap", read: setInFiles("advanced.trust.caConfigMap")},
	{flag: "private-ca-file", path: "advanced.trust.caBundle", read: setInFiles("advanced.trust.caBundle")},
	scalarAnswer("admin-email", "admin.email"),
	{flag: "admin-email", read: mapsAdminGroup},
	{flag: "admin-email", read: setInFiles("admin.subject")},
	{flag: "admin-group", path: "identity.roleMapping", read: mapsAdminGroup},
	{flag: "admin-group", read: setInFiles("admin.subject")},
	scalarAnswer("postgres-mode", "postgresql.mode"),
	scalarAnswer("postgres-provider", "postgresql.external.provider"),
	scalarAnswer("postgres-auth", "postgresql.external.auth"),
	scalarAnswer("postgres-aws-region", "postgresql.external.awsRegion"),
	scalarAnswer("postgres-host", "postgresql.external.host"),
	scalarAnswer("postgres-port", "postgresql.external.port"),
	scalarAnswer("postgres-ssl-mode", "postgresql.external.sslMode"),
	{flag: "postgres-ca-file", path: "postgresql.external.caConfigMap", read: setInFiles("postgresql.external.caConfigMap")},
	scalarAnswer("postgres-owner-user", "postgresql.external.ownerUser"),
	scalarAnswer("postgres-provision", "postgresql.external.provision"),
	scalarAnswer("object-store-mode", "objectStore.mode"),
	scalarAnswer("object-store-provider", "objectStore.external.provider"),
	scalarAnswer("object-store-region", "objectStore.external.region"),
	scalarAnswer("object-store-auth", "objectStore.external.auth"),
	scalarAnswer("aws-role-arn", "advanced.workloadIdentity.aws.roleArn"),
	scalarAnswer("object-store-endpoint", "objectStore.external.endpoint"),
	scalarAnswer("object-store-path-style", "objectStore.external.pathStyle"),
	scalarAnswer("bucket-prefix", "objectStore.bucketPrefix"),
	{flag: "ai-providers", path: "ai", read: aiProviders},
	{flag: "bedrock-region", path: "ai.providers", read: aiProviderField("bedrock", "region")},
	{flag: "bedrock-models", path: "ai.providers", read: aiProviderSet("bedrock", "models")},
	{flag: "ai-base-url", path: "ai.providers", read: aiProviderField("openai-compatible", "baseURL")},
	{flag: "ai-model", path: "ai.providers", read: gatewayModel},
	scalarAnswer("model-small", "ai.roles.small.model"),
	scalarAnswer("model-standard", "ai.roles.standard.model"),
	scalarAnswer("model-large", "ai.roles.large.model"),
	scalarAnswer("observability-mode", "observability.mode"),
	scalarAnswer("otlp-endpoint", "observability.otlp.endpoint"),
	{flag: "kube-api-cidrs", path: "advanced.networkPolicy.kubeAPICIDRs", read: listAnswer("advanced.networkPolicy.kubeAPICIDRs")},
	{flag: "sandbox-security-group-ids", path: "advanced.jobs.sandbox.securityGroupIds", read: listAnswer("advanced.jobs.sandbox.securityGroupIds")},
	{flag: "network-policy-covers-nodes", read: ciliumPolicies},
	scalarAnswer("network-policy-covers-nodes", "advanced.networkPolicy.coversNodeAddresses"),
	scalarAnswer("sandbox-runtime-class", "advanced.jobs.sandbox.runtimeClassName"),
	scalarAnswer("image-registry", "advanced.images.registry"),
	{flag: "image-pull-secret", path: "advanced.images.pullSecrets", read: setInFiles("advanced.images.pullSecrets")},
	scalarAnswer("temporal-address", "advanced.temporal.external.address"),
	scalarAnswer("vulndb-bundle-version", "advanced.vulnDatabase.toolData.bundleVersion"),
	scalarAnswer("sbom-image-mirror", "advanced.sbom.imageMirror.host"),
	scalarAnswer("webhook-host", "exposure.webhooks.host"),
	scalarAnswer("webhook-ingress-class", "exposure.webhooks.className"),
	{flag: "webhook-allow-from", path: "exposure.webhooks.allowFrom", read: peerCIDRs("exposure.webhooks.allowFrom")},
}

func scalarAnswer(flag, path string) valuesAnswer {
	return valuesAnswer{flag: flag, path: path, read: func(values map[string]any) (string, bool) {
		value, ok := valuesAt(values, path)
		if !ok {
			return "", false
		}
		return scalarText(value)
	}}
}

// setInFiles answers a question whose flag names a local file, when the
// files name the object that holds it.
func setInFiles(path string) func(map[string]any) (string, bool) {
	return func(values map[string]any) (string, bool) {
		value, ok := valuesAt(values, path)
		return "", ok && value != ""
	}
}

// ciliumPolicies answers, without a value, the question about the node
// addresses: the chart takes its Cilium policies as the answer.
func ciliumPolicies(values map[string]any) (string, bool) {
	policies, _ := valuesAt(values, "advanced.networkPolicy.fqdnPolicies")
	return "", policies == "cilium"
}

func listAnswer(path string) func(map[string]any) (string, bool) {
	return func(values map[string]any) (string, bool) {
		value, ok := valuesAt(values, path)
		list, isList := value.([]any)
		if !ok || !isList || len(list) == 0 {
			return "", false
		}
		items := make([]string, 0, len(list))
		for _, item := range list {
			text, ok := scalarText(item)
			if !ok {
				return "", true
			}
			items = append(items, text)
		}
		return strings.Join(items, ","), true
	}
}

// peerCIDRs reads the ipBlock CIDRs of a NetworkPolicy peer list. A list
// with other peers answers the question without a value.
func peerCIDRs(path string) func(map[string]any) (string, bool) {
	return func(values map[string]any) (string, bool) {
		value, _ := valuesAt(values, path)
		peers, _ := value.([]any)
		if len(peers) == 0 {
			return "", false
		}
		var cidrs []string
		for _, peer := range peers {
			if cidr, ok := valuesAt(asMap(peer), "ipBlock.cidr"); ok {
				if text, ok := scalarText(cidr); ok {
					cidrs = append(cidrs, text)
				}
			}
		}
		return strings.Join(cidrs, ","), true
	}
}

func peerNamespace(values map[string]any) (string, bool) {
	value, _ := valuesAt(values, "ingress.allowFrom")
	peers, _ := value.([]any)
	if len(peers) == 0 {
		return "", false
	}
	for _, peer := range peers {
		if name, ok := valuesAt(asMap(peer), "namespaceSelector.matchLabels.kubernetes\\.io/metadata\\.name"); ok {
			return scalarText(name)
		}
	}
	return "", true
}

// withGatewayNamespaces returns a copy of values in which each Gateway
// reference names its namespace. Gateway API reads a reference without one as
// the namespace of the HTTPRoute, which is the namespace of the release.
func withGatewayNamespaces(values map[string]any, namespace string) map[string]any {
	values = deepCopyValues(values)
	for _, path := range []string{"ingress.gateway.parentRefs", "exposure.webhooks.gateway.parentRefs"} {
		value, _ := valuesAt(values, path)
		refs, _ := value.([]any)
		for _, item := range refs {
			if ref, ok := item.(map[string]any); ok && (ref["namespace"] == nil || ref["namespace"] == "") {
				ref["namespace"] = namespace
			}
		}
	}
	return values
}

// parentRef reads the first Gateway of a parentRefs list as
// namespace/name[/section].
func parentRef(path string) func(map[string]any) (string, bool) {
	return func(values map[string]any) (string, bool) {
		value, _ := valuesAt(values, path)
		refs, _ := value.([]any)
		if len(refs) == 0 {
			return "", false
		}
		ref := asMap(refs[0])
		parts := []string{fmt.Sprint(ref["namespace"]), fmt.Sprint(ref["name"])}
		if section, ok := ref["sectionName"].(string); ok && section != "" {
			parts = append(parts, section)
		}
		return strings.Join(parts, "/"), true
	}
}

func airGappedProfile(values map[string]any) (string, bool) {
	if value, _ := valuesAt(values, "advanced.airGapped"); value == true {
		return string(ConnectivityAirgapped), true
	}
	return "", false
}

// sourceControl reads --scm from the tenant and the GitHub values. A tenant
// that the questions do not write is scmFromValues.
func sourceControl(values map[string]any) (string, bool) {
	provider, _ := valuesAt(values, "advanced.tenant.provider")
	switch provider {
	case "GitLab":
		return scmGitLab, true
	case "Bitbucket":
		if cloud, _ := valuesAt(values, "advanced.scm.bitbucket.enabled"); cloud == true {
			return scmFromValues, true
		}
		return scmBitbucketDataCenter, true
	case "Azure":
		return scmFromValues, true
	}
	if base, ok := valuesAt(values, "github.baseURL"); ok && base != "" && base != githubCom {
		return scmGitHubEnterprise, true
	}
	if id, ok := valuesAt(values, "github.appId"); ok && id != "" {
		return scmGitHub, true
	}
	return "", false
}

// dexConnector returns the first Dex connector of the type.
func dexConnector(values map[string]any, kind string) map[string]any {
	value, _ := valuesAt(values, "identity.dex.connectors")
	connectors, _ := value.([]any)
	for _, connector := range connectors {
		if m := asMap(connector); m["type"] == kind {
			return m
		}
	}
	return nil
}

func hasDexConnectors(values map[string]any) bool {
	value, _ := valuesAt(values, "identity.dex.connectors")
	connectors, _ := value.([]any)
	return len(connectors) > 0
}

// mapsAdminGroup reports that a group of the identity provider has the admin
// role: the install then needs no --admin-email.
func mapsAdminGroup(values map[string]any) (string, bool) {
	value, _ := valuesAt(values, "identity.roleMapping")
	mappings, _ := value.([]any)
	for _, mapping := range mappings {
		if asMap(mapping)["role"] == "admin" {
			return "", true
		}
	}
	return "", false
}

func dexGitHubOrg(values map[string]any) (string, bool) {
	connector := dexConnector(values, "github")
	if connector == nil {
		return "", hasDexConnectors(values)
	}
	orgs, _ := valuesAt(connector, "config.orgs")
	list, _ := orgs.([]any)
	if len(list) == 0 {
		return "", true
	}
	return scalarText(asMap(list[0])["name"])
}

func dexGitLabClientID(values map[string]any) (string, bool) {
	connector := dexConnector(values, "gitlab")
	if connector == nil {
		return "", hasDexConnectors(values)
	}
	id, _ := valuesAt(connector, "config.clientID")
	text, _ := scalarText(id)
	return text, true
}

// aiProviderNames maps the ai.providers types to the --ai-providers names.
func aiProviderNames() map[string]string {
	names := map[string]string{}
	for name, kind := range aiProviderTypeOf {
		names[kind] = name
	}
	return names
}

func aiProviders(values map[string]any) (string, bool) {
	if enabled, ok := valuesAt(values, "ai.enabled"); ok && enabled == false {
		return "off", true
	}
	value, _ := valuesAt(values, "ai.providers")
	providers, _ := value.([]any)
	if len(providers) == 0 {
		if mode, _ := valuesAt(values, "ai.mode"); mode == string(AIModeNullifyGateway) {
			return aiProviderNullify, true
		}
		return "", false
	}
	names := aiProviderNames()
	var list []string
	for _, provider := range providers {
		name, known := names[fmt.Sprint(asMap(provider)["type"])]
		if !known {
			return "", true
		}
		list = append(list, name)
	}
	return strings.Join(list, ","), true
}

// knownAIProviders returns the --ai-providers names of the providers that the
// files name and the questions know.
func knownAIProviders(values map[string]any) []string {
	value, _ := valuesAt(values, "ai.providers")
	providers, _ := value.([]any)
	names := aiProviderNames()
	var known []string
	for _, provider := range providers {
		if name := names[fmt.Sprint(asMap(provider)["type"])]; name != "" {
			known = append(known, name)
		}
	}
	return known
}

func providerValues(values map[string]any, kind string) map[string]any {
	value, _ := valuesAt(values, "ai.providers")
	providers, _ := value.([]any)
	for _, provider := range providers {
		if m := asMap(provider); m["type"] == kind {
			return m
		}
	}
	return nil
}

func aiProviderField(kind, key string) func(map[string]any) (string, bool) {
	return func(values map[string]any) (string, bool) {
		provider := providerValues(values, kind)
		if provider == nil || provider[key] == nil {
			return "", false
		}
		return scalarText(provider[key])
	}
}

func aiProviderSet(kind, key string) func(map[string]any) (string, bool) {
	return func(values map[string]any) (string, bool) {
		provider := providerValues(values, kind)
		return "", provider != nil && provider[key] != nil
	}
}

// gatewayModel reads --ai-model, id:inputUSD:outputUSD, from the first model
// of the OpenAI-compatible provider.
func gatewayModel(values map[string]any) (string, bool) {
	provider := providerValues(values, "openai-compatible")
	models, _ := provider["models"].([]any)
	if len(models) == 0 {
		return "", false
	}
	model := asMap(models[0])
	id, idOK := scalarText(model["id"])
	in, inOK := scalarText(asMap(model["pricing"])["input"])
	out, outOK := scalarText(asMap(model["pricing"])["output"])
	if !idOK || !inOK || !outOK {
		return "", true
	}
	return id + ":" + in + ":" + out, true
}

// valuesAt returns the value at a dotted path. A backslash keeps the next
// dot in the key.
func valuesAt(values map[string]any, path string) (any, bool) {
	var current any = values
	for _, key := range splitPath(path) {
		m, ok := current.(map[string]any)
		if !ok {
			return nil, false
		}
		if current, ok = m[key]; !ok || current == nil {
			return nil, false
		}
	}
	return current, true
}

// escapeKey makes a key one segment of a dotted path, so that splitPath
// gives it back: a key such as nullify.io/pool keeps its dots.
func escapeKey(key string) string {
	return strings.NewReplacer(`\`, `\\`, ".", `\.`).Replace(key)
}

func splitPath(path string) []string {
	var keys []string
	var key strings.Builder
	for i := 0; i < len(path); i++ {
		switch {
		case path[i] == '\\' && i+1 < len(path):
			i++
			key.WriteByte(path[i])
		case path[i] == '.':
			keys = append(keys, key.String())
			key.Reset()
		default:
			key.WriteByte(path[i])
		}
	}
	return append(keys, key.String())
}

// scalarText returns a scalar value as the text of a flag.
func scalarText(value any) (string, bool) {
	switch v := value.(type) {
	case string:
		return v, true
	case bool:
		return strconv.FormatBool(v), true
	case int:
		return strconv.Itoa(v), true
	case int64:
		return strconv.FormatInt(v, 10), true
	case float64:
		return strconv.FormatFloat(v, 'f', -1, 64), true
	}
	return "", false
}

// readValuesFiles reads the values files and merges them in the order of
// helm: a later file wins.
func readValuesFiles(files []string) (map[string]any, error) {
	merged := map[string]any{}
	for _, file := range files {
		raw, err := os.ReadFile(file)
		if err != nil {
			return nil, fmt.Errorf("read %s: %w", file, err)
		}
		var values map[string]any
		if err := yaml.Unmarshal(raw, &values); err != nil {
			return nil, fmt.Errorf("decode %s: %w", file, err)
		}
		mergeValues(merged, values)
	}
	return merged, nil
}

// answerFields returns the field of each answer question by flag.
func (a *answers) answerFields() map[string]*string {
	fields := map[string]*string{}
	for _, q := range a.allQuestions() {
		if _, seen := fields[q.flag]; !seen {
			fields[q.flag] = q.field
		}
	}
	return fields
}

// prefillFromValues answers each question that no flag answered from the
// values files. The questions that the files answer are not asked.
func (a *answers) prefillFromValues(values map[string]any) {
	a.valuesAnswered, a.valuesGiven = map[string]bool{}, map[string]string{}
	a.otherConnectors = hasDexConnectors(values) && dexConnector(values, "github") == nil && dexConnector(values, "gitlab") == nil
	if list, _ := aiProviders(values); list == "" {
		a.valuesAIProviders = knownAIProviders(values)
	}
	allowPublicApp, _ := valuesAt(values, "exposure.allowPublicApp")
	a.allowPublicApp = allowPublicApp == true
	autofix, _ := valuesAt(values, "features.autofix")
	a.autofixOff = autofix == false
	temporalUser, _ := valuesAt(values, "advanced.temporal.postgresql.user")
	a.temporalUser, _ = temporalUser.(string)
	temporalSecret, _ := valuesAt(values, "advanced.temporal.postgresql.existingSecret")
	a.temporalSecret, _ = temporalSecret.(string)
	fields := a.answerFields()
	for _, entry := range valuesAnswers {
		value, ok := entry.read(values)
		if !ok {
			continue
		}
		a.valuesAnswered[entry.flag] = true
		if value != "" {
			a.valuesGiven[entry.flag] = value
		}
		if field := fields[entry.flag]; field != nil && *field == "" {
			*field = value
		}
	}
}

// flagOverrides returns the values of the answer flags on the command line
// that the files also set. Setup writes them after the files, so a flag
// wins over a file.
func (a *answers) flagOverrides(f *pflag.FlagSet, files, wizard map[string]any) map[string]any {
	overrides := map[string]any{}
	for _, entry := range valuesAnswers {
		flag := f.Lookup(entry.flag)
		if entry.path == "" || flag == nil || !flag.Changed {
			continue
		}
		if _, inFiles := valuesAt(files, entry.path); !inFiles {
			continue
		}
		if value, ok := valuesAt(wizard, entry.path); ok {
			setPath(overrides, entry.path, value)
		}
	}
	return overrides
}

// referencedNames returns every string in the values: the names of the
// Secrets and ConfigMaps that the release reads are among them.
func referencedNames(values any) map[string]bool {
	names := map[string]bool{}
	var walk func(any)
	walk = func(value any) {
		switch v := value.(type) {
		case string:
			names[v] = true
		case map[string]any:
			for _, item := range v {
				walk(item)
			}
		case []any:
			for _, item := range v {
				walk(item)
			}
		}
	}
	walk(values)
	return names
}
