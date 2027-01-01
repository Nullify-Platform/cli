package operator

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"

	"github.com/nullify-platform/cli/selfhosted/redact"
)

// anthropicVersion is the API version header of the Anthropic model list.
const anthropicVersion = "2023-06-01"

// aiKeyTimeout bounds each AI provider key check.
const aiKeyTimeout = 15 * time.Second

// maxProviderMessage is the most characters of a provider error that a check
// prints.
const maxProviderMessage = 300

// aiKeyRequest is the model list request that proves that a provider accepts
// its key. A model list costs nothing; a completion is never sent.
type aiKeyRequest struct {
	url    string
	header http.Header
	keys   []string
	// denied is the text of the provider for a good key without the right to list
	// the models. Empty when each key may list them.
	denied string
}

func (q *aiKeyRequest) mayNotList(body []byte) bool {
	return q.denied != "" && strings.Contains(string(body), q.denied)
}

// checkAIKeys sends each AI provider an authenticated model list request
// from this machine with the key of its Secret. It catches a rejected key,
// which the TCP probe of --in-cluster does not.
func checkAIKeys(ctx context.Context, k *kube, values *chartValues, r *report) {
	if values.InstallProfile().UsesNullifyGateway() {
		if values.AI.Enabled {
			r.skip("ai provider key", "the Nullify AI gateway needs no key; nullify selfhosted health checks the licence and the models")
		}
		return
	}
	if !values.AI.Enabled || len(values.AI.Providers) == 0 {
		return
	}
	if values.Advanced.Install.TestInstall {
		r.skip("ai provider key", "the test profile uses mock providers")
		return
	}

	client := aiKeyClient(ctx, k, values)
	for i, provider := range values.AI.Providers {
		checkAIKey(ctx, k, client, values, i, provider, r)
	}
}

func checkAIKey(ctx context.Context, k *kube, client *http.Client, values *chartValues, index int, provider aiProvider, r *report) {
	check := "ai provider " + provider.Type + " key"
	ref := provider.Auth.APIKeySecret
	if ref.Name == "" || ref.Key == "" {
		r.skip(check, aiKeySkipReason(provider))
		return
	}
	endpoint := strings.TrimRight(providerEndpoint(provider, k.catalog()), "/")
	if endpoint == "" {
		r.skip(check, "no baseURL: nothing to call")
		return
	}
	key, err := secretValue(ctx, k, ref.Name, ref.Key)
	if err != nil {
		r.notChecked(check, "the key is not read: "+err.Error(), "check that the Secret exists and that your kubeconfig user can read it")
		return
	}
	request, reason := aiKeyRequestOf(provider, endpoint, strings.TrimSpace(string(key)))
	if request == nil {
		r.skip(check, reason)
		return
	}
	for _, header := range provider.HeadersSecret.Headers {
		value, err := secretValue(ctx, k, provider.HeadersSecret.Name, header)
		if err != nil {
			r.notChecked(check, "the gateway headers are not read: "+err.Error(), "check that the Secret exists and that your kubeconfig user can read it")
			return
		}
		request.header.Set(header, strings.TrimSpace(string(value)))
		request.keys = append(request.keys, strings.TrimSpace(string(value)))
	}

	option := fmt.Sprintf("ai.providers[%d].auth.apiKeySecret", index)
	where := "GET " + request.url + " from this machine"
	status, body, err := request.send(ctx, client)
	switch {
	case err != nil:
		result := checkResult{check: check, status: statusWarn, detail: where + ": " + withoutSecrets(err.Error(), request.keys),
			fix: "check that this machine reaches the provider; nullify selfhosted health checks the key from the cluster"}
		if values.Advanced.Proxy.HTTPSProxy != "" {
			result.detail += "; with proxy.httpsProxy set, the release may reach it only through the proxy"
		}
		r.add(result)
	case status == http.StatusOK && request.worksWithoutKey(ctx, client):
		r.notChecked(check, where+": "+listsWithoutKey, "run nullify selfhosted health, which asks the provider from the cluster")
	case status == http.StatusOK:
		r.pass(check, where+": HTTP 200, the key is accepted")
	case request.mayNotList(body):
		r.notChecked(check, where+": the key is accepted, and its policy does not allow this list", "nullify selfhosted health asks the models from the cluster")
	case status == http.StatusUnauthorized || status == http.StatusForbidden:
		r.add(checkResult{check: check, status: statusFail,
			detail: fmt.Sprintf("%s: the key is rejected with HTTP %d%s", where, status, providerMessage(body, request.keys)),
			fix:    aiKeyFix(k, provider.Type, option, ref)})
	default:
		r.add(checkResult{check: check, status: statusFail,
			detail: fmt.Sprintf("%s: HTTP %d%s", where, status, providerMessage(body, request.keys)),
			fix:    fmt.Sprintf("check ai.providers[%d].baseURL and the provider status", index)})
	}
}

// aiKeyRequestOf returns the model list request of a key-based provider, or
// the reason that the type has none.
func aiKeyRequestOf(provider aiProvider, endpoint, key string) (*aiKeyRequest, string) {
	header := http.Header{}
	switch provider.Type {
	case "anthropic":
		header.Set("x-api-key", key)
		header.Set("anthropic-version", anthropicVersion)
		return &aiKeyRequest{url: endpoint + "/v1/models?limit=1", header: header, keys: []string{key}}, ""
	case "fireworks":
		header.Set("Authorization", "Bearer "+key)
		return &aiKeyRequest{url: endpoint + "/v1/models", header: header, keys: []string{key}}, ""
	case "openai-compatible":
		header.Set("Authorization", "Bearer "+key)
		return &aiKeyRequest{url: endpoint + "/models", header: header, keys: []string{key}}, ""
	case "azure-openai":
		header.Set("api-key", key)
		return &aiKeyRequest{url: endpoint + "/models", header: header, keys: []string{key}}, ""
	case "bedrock":
		header.Set("Authorization", "Bearer "+key)
		return &aiKeyRequest{url: strings.Replace(endpoint, "://bedrock-runtime.", "://bedrock.", 1) + "/foundation-models", header: header, keys: []string{key}, denied: "is not authorized to perform"}, ""
	case "azure-foundry":
		return nil, "Azure AI Foundry has no free endpoint that checks a key without a model; nullify selfhosted health checks it"
	case "anthropic-compatible":
		return nil, "an Anthropic-compatible gateway has no standard free endpoint; nullify selfhosted health checks its configuration"
	}
	return nil, "type " + provider.Type + " has no key check"
}

// moduleModelInputs are the inputs of the Terraform modules that let the workload
// identity call the models.
var moduleModelInputs = map[string]string{"bedrock": "enable_bedrock of infra/eks", "vertex": "enable_vertex of infra/gke"}

func aiKeySkipReason(provider aiProvider) string {
	switch {
	case provider.Auth.WorkloadIdentity:
		reason := "signs in with workload identity, which only the cluster has; nullify selfhosted health checks it"
		if input := moduleModelInputs[provider.Type]; input != "" {
			reason += ". With the Nullify Terraform module, " + input + " gives the access"
		}
		return reason
	case provider.Auth.CredentialsSecret.Name != "":
		return "signs in with the credentials of Secret " + provider.Auth.CredentialsSecret.Name + "; nullify selfhosted health checks it"
	}
	return "signs in without an API key Secret; nullify selfhosted health checks it"
}

func aiKeyFix(k *kube, providerType, option string, ref secretRef) string {
	fix := fmt.Sprintf("put a valid key in key %s of Secret %s (%s)", ref.Key, ref.Name, option)
	if flag := aiKeyFlag(providerType); flag != "" {
		return fix + "; nullify selfhosted config set --" + flag + " env:<variable> --apply writes it and restarts the Deployments"
	}
	return fix + ", then " + k.kubectlHint("rollout restart deployment --selector "+releaseSelector(k.release))
}

func (q *aiKeyRequest) send(ctx context.Context, client *http.Client) (int, []byte, error) {
	ctx, cancel := context.WithTimeout(ctx, aiKeyTimeout)
	defer cancel()

	request, err := http.NewRequestWithContext(ctx, http.MethodGet, q.url, nil)
	if err != nil {
		return 0, nil, err
	}
	request.Header = q.header
	response, err := client.Do(request)
	if err != nil {
		return 0, nil, err
	}
	defer func() { _ = response.Body.Close() }()
	body, err := io.ReadAll(io.LimitReader(response.Body, 64<<10))
	if err != nil {
		return 0, nil, fmt.Errorf("read the reply: %w", err)
	}
	return response.StatusCode, body, nil
}

// listsWithoutKey is why an accepted request can say nothing about the key.
const listsWithoutKey = "the provider lists its models also without a key, so the answer does not test the key"

// worksWithoutKey reports whether the provider answers the same request with
// no key, as some gateways do. Then a wrong key would pass too.
func (q *aiKeyRequest) worksWithoutKey(ctx context.Context, client *http.Client) bool {
	open := aiKeyRequest{url: q.url, header: q.header.Clone()}
	for _, header := range []string{"Authorization", "X-Api-Key", "Api-Key"} {
		open.header.Del(header)
	}
	status, _, err := open.send(ctx, client)
	return err == nil && status == http.StatusOK
}

// defaultRootCAs returns a clone of the RootCAs configured on transport (such as
// from --ca-bundle or NULLIFY_CA_BUNDLE), else the system certificate pool.
func defaultRootCAs(transport *http.Transport) *x509.CertPool {
	if transport != nil && transport.TLSClientConfig != nil && transport.TLSClientConfig.RootCAs != nil {
		return transport.TLSClientConfig.RootCAs.Clone()
	}
	pool, err := x509.SystemCertPool()
	if err != nil || pool == nil {
		return x509.NewCertPool()
	}
	return pool
}

// appendClusterTrustRoots appends PEM certificates from advanced.trust.caBundle
// and all .crt and .pem keys in advanced.trust.caConfigMap to pool.
func appendClusterTrustRoots(ctx context.Context, k *kube, values *chartValues, pool *x509.CertPool) bool {
	if values == nil {
		return false
	}
	added := false
	if bundle := values.Advanced.Trust.CABundle; bundle != "" {
		if pool.AppendCertsFromPEM([]byte(bundle)) {
			added = true
		}
	}
	if name := values.Advanced.Trust.CAConfigMap; name != "" && k != nil {
		var configMap struct {
			Data map[string]string `json:"data"`
		}
		if k.getJSON(ctx, &configMap, "configmap", name) == nil {
			for _, key := range sortedKeys(configMap.Data) {
				if (strings.HasSuffix(key, ".crt") || strings.HasSuffix(key, ".pem")) && pool.AppendCertsFromPEM([]byte(configMap.Data[key])) {
					added = true
				}
			}
		}
	}
	return added
}

// clusterTrustTransport clones http.DefaultTransport (preserving any --ca-bundle
// roots) and adds certificates from advanced.trust.caBundle and caConfigMap.
func clusterTrustTransport(ctx context.Context, k *kube, values *chartValues) *http.Transport {
	transport := http.DefaultTransport.(*http.Transport).Clone()
	pool := defaultRootCAs(transport)
	if appendClusterTrustRoots(ctx, k, values, pool) {
		config := &tls.Config{MinVersion: tls.VersionTLS12}
		if transport.TLSClientConfig != nil {
			config = transport.TLSClientConfig.Clone()
		}
		config.RootCAs = pool
		transport.TLSClientConfig = config
	}
	return transport
}

// aiKeyClient is the HTTP client of the key checks. It uses the proxy of this
// machine and trusts the system roots, --ca-bundle, and the CAs of
// advanced.trust.caBundle and advanced.trust.caConfigMap.
func aiKeyClient(ctx context.Context, k *kube, values *chartValues) *http.Client {
	return &http.Client{
		Transport:     clusterTrustTransport(ctx, k, values),
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
}

// providerMessage returns ": " and the error text of a provider reply,
// trimmed, without the secrets. It reads the error.message of Anthropic and
// OpenAI, a string error and a top-level message or detail.
func providerMessage(body []byte, secrets []string) string {
	var reply struct {
		Error   json.RawMessage `json:"error"`
		Message string          `json:"message"`
		Detail  string          `json:"detail"`
	}
	text := string(body)
	if json.Unmarshal(body, &reply) == nil {
		var nested struct {
			Message string `json:"message"`
		}
		var plain string
		switch {
		case json.Unmarshal(reply.Error, &nested) == nil && nested.Message != "":
			text = nested.Message
		case json.Unmarshal(reply.Error, &plain) == nil && plain != "":
			text = plain
		case reply.Message != "":
			text = reply.Message
		case reply.Detail != "":
			text = reply.Detail
		}
	}
	text = cell(redact.Text(withoutSecrets(text, secrets)))
	if text == "" {
		return ""
	}
	if runes := []rune(text); len(runes) > maxProviderMessage {
		text = string(runes[:maxProviderMessage]) + "..."
	}
	return ": " + text
}

func withoutSecrets(text string, secrets []string) string {
	for _, secret := range secrets {
		if secret != "" {
			text = strings.ReplaceAll(text, secret, "[REDACTED]")
		}
	}
	return text
}
