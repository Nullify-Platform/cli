package operator

import (
	"context"
	"fmt"
	"net/http"
	"strings"
)

// checkAIKeyInputs sends each AI provider whose key a setup flag gives an
// authenticated model list request from this machine, before setup writes
// the key to the Secret nullify-ai. A rejected key then stops setup before
// the install, not at helm test or at the first scan.
func (c *setupCheck) checkAIKeyInputs(ctx context.Context, r *report) {
	if c.a == nil || c.values == nil || !c.values.AI.Enabled || c.values.Advanced.Install.TestInstall {
		return
	}
	catalog := c.k.catalog()
	client, err := c.privateClient()
	if err != nil {
		client = &http.Client{Timeout: probeTimeout}
	}
	client.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	for _, provider := range c.values.AI.Providers {
		ref := provider.Auth.APIKeySecret
		if ref.Name != aiSecret {
			continue
		}
		flag := aiKeyFlag(provider.Type)
		input := c.a.secretInputs[flag]
		if input == nil || *input == "" {
			continue
		}
		check := "ai provider " + provider.Type + " key"
		key, err := resolveSecret(*input, false)
		if err != nil {
			r.add(checkResult{check: check, status: statusFail, detail: "--" + flag + ": " + err.Error(), fix: "give --" + flag + " " + secretFormReference})
			continue
		}
		endpoint := strings.TrimRight(providerEndpoint(provider, catalog), "/")
		if endpoint == "" || len(provider.HeadersSecret.Headers) > 0 {
			continue
		}
		request, _ := aiKeyRequestOf(provider, endpoint, strings.TrimSpace(key))
		if request == nil {
			continue
		}
		where := "GET " + request.url + " from this machine"
		status, body, err := request.send(ctx, client)
		switch {
		case err != nil:
			r.add(checkResult{check: check, status: statusWarn, detail: where + ": " + withoutSecrets(err.Error(), request.keys),
				fix: "check that this machine reaches the provider; helm test and nullify selfhosted health check the key from the cluster"})
		case status == http.StatusOK && request.worksWithoutKey(ctx, client):
			r.notChecked(check, where+": "+listsWithoutKey, "run helm test after the install: it asks the provider from the cluster")
		case status == http.StatusOK:
			r.pass(check, where+": HTTP 200, the key of --"+flag+" is accepted")
		case request.mayNotList(body):
			r.notChecked(check, where+": the key of --"+flag+" is accepted, and its policy does not allow this list", "run helm test after the install: it asks the provider from the cluster")
		case status == http.StatusUnauthorized || status == http.StatusForbidden:
			r.add(checkResult{check: check, status: statusFail,
				detail: fmt.Sprintf("%s: the key of --%s is rejected with HTTP %d%s", where, flag, status, providerMessage(body, request.keys)),
				fix:    "give --" + flag + " a valid key of the provider account"})
		default:
			r.add(checkResult{check: check, status: statusWarn,
				detail: fmt.Sprintf("%s: HTTP %d%s", where, status, providerMessage(body, request.keys)),
				fix:    "check the base URL and the provider status"})
		}
	}
}
