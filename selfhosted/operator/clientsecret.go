package operator

import (
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"slices"
	"strings"
)

const (
	clientSecretCheck = "sign-in client secret"
	clientSecretKey   = "client-secret"
	// clientSecretAnswerLimit is far above the size of a discovery document or
	// of an error of a token endpoint.
	clientSecretAnswerLimit = 1 << 20
)

// errClientRefused means that the identity provider refuses the client id or
// the client secret.
var errClientRefused = errors.New("the identity provider refuses the client secret")

// checkClientSecret tests the installed client secret at the identity
// provider. When the provider refuses it, nobody can sign in.
func checkClientSecret(ctx context.Context, k *kube, client *http.Client, values *chartValues, r *report) {
	identity := values.Identity
	if identity.Mode != "oidc" || identity.ClientSecretSecret == "" || identity.IssuerURL == "" || identity.ClientID == "" {
		return
	}
	notChecked := func(err error) {
		r.add(checkResult{check: clientSecretCheck, status: statusNotChecked, detail: "no clear answer to this machine: " + err.Error(),
			fix: "run doctor on a machine that reaches " + identity.IssuerURL + ", or sign in once to test the secret"})
	}

	_, data, found, err := readSecret(ctx, k, identity.ClientSecretSecret)
	if err != nil {
		notChecked(err)
		return
	}
	secret := string(data[clientSecretKey])
	if !found || secret == "" {
		r.fail(clientSecretCheck, fmt.Sprintf("Secret %s has no %s", identity.ClientSecretSecret, clientSecretKey))
		return
	}

	endpoint, err := discoverTokenEndpoint(ctx, client, identity.IssuerURL)
	if err == nil {
		err = testClientSecret(ctx, client, endpoint, identity.ClientID, secret, "https://localhost/nullify-doctor-check")
	}
	switch {
	case errors.Is(err, errClientRefused):
		r.add(checkResult{check: clientSecretCheck, status: statusFail,
			detail: fmt.Sprintf("%v; nobody can sign in, and the open sessions end soon", err),
			fix: fmt.Sprintf("make a new secret for client %s at the provider, put it in the key %s of Secret %s in namespace %s, then restart the api with kubectl rollout restart deployment/%s --namespace %s",
				identity.ClientID, clientSecretKey, identity.ClientSecretSecret, k.namespace, name(k.release, "api"), k.namespace)})
	case err != nil:
		notChecked(err)
	default:
		r.pass(clientSecretCheck, identity.IssuerURL+" does not refuse the client secret")
	}
}

// tokenEndpoint is what a discovery document says about the token endpoint.
type tokenEndpoint struct {
	URL     string   `json:"token_endpoint"`
	Methods []string `json:"token_endpoint_auth_methods_supported"`
}

// testClientSecret asks the token endpoint about a code that nobody has. Only
// invalid_grant means that the provider accepted the client and looked at the
// code: then it returns nil. It returns errClientRefused when the provider
// refuses the client with every way to send the secret that it supports, and
// another error when no answer tells. The request starts no session and
// changes nothing at the provider.
func testClientSecret(ctx context.Context, client *http.Client, endpoint tokenEndpoint, clientID, secret, redirectURI string) error {
	address, err := url.Parse(endpoint.URL)
	if err != nil || address.Scheme != "https" {
		return fmt.Errorf("%w: the discovery document names no https token endpoint", ErrInvalidOption)
	}
	// The secret must not go to the target of a redirect.
	direct := *client
	direct.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	direct.Timeout = probeTimeout

	var refused, unclear error
	for _, method := range []string{"client_secret_basic", "client_secret_post"} {
		if len(endpoint.Methods) > 0 && !slices.Contains(endpoint.Methods, method) {
			continue
		}
		answer, err := tryClient(ctx, &direct, address.String(), method, clientID, secret, redirectURI)
		if err != nil {
			return err
		}
		switch answer.Error {
		case "invalid_grant":
			return nil
		case "invalid_client", "unauthorized_client":
			refused = fmt.Errorf("%w (%s)", errClientRefused, answer.Error)
			if answer.Description != "" {
				refused = fmt.Errorf("%w: %s", refused, truncate(cell(answer.Description), 240))
			}
		default:
			unclear = fmt.Errorf("%w: the token endpoint answers %q to a test code, which does not tell", ErrInvalidOption, truncate(cell(answer.Error), 80))
		}
	}

	switch {
	case unclear != nil:
		return unclear
	case refused == nil:
		return fmt.Errorf("%w: the provider supports no client secret at its token endpoint", ErrInvalidOption)
	}
	return refused
}

func discoverTokenEndpoint(ctx context.Context, client *http.Client, issuer string) (tokenEndpoint, error) {
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, strings.TrimSuffix(issuer, "/")+"/.well-known/openid-configuration", nil)
	if err != nil {
		return tokenEndpoint{}, fmt.Errorf("read the discovery document: %w", err)
	}
	bounded := *client
	bounded.Timeout = probeTimeout

	var endpoint tokenEndpoint
	status, err := doJSON(&bounded, request, &endpoint)
	if err != nil {
		return tokenEndpoint{}, fmt.Errorf("read the discovery document: %w", err)
	}
	if status != http.StatusOK {
		return tokenEndpoint{}, fmt.Errorf("%w: the discovery document of %s answers status %d", ErrInvalidOption, issuer, status)
	}
	return endpoint, nil
}

type tokenError struct {
	Error       string `json:"error"`
	Description string `json:"error_description"`
}

func tryClient(ctx context.Context, client *http.Client, endpoint, method, clientID, secret, redirectURI string) (tokenError, error) {
	form := url.Values{"grant_type": {"authorization_code"}, "code": {"nullify-client-check"}, "redirect_uri": {redirectURI}, "code_verifier": {rand.Text() + rand.Text()}}
	if method == "client_secret_post" {
		form.Set("client_id", clientID)
		form.Set("client_secret", secret)
	}
	request, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, strings.NewReader(form.Encode()))
	if err != nil {
		return tokenError{}, fmt.Errorf("ask the token endpoint: %w", err)
	}
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	if method == "client_secret_basic" {
		request.SetBasicAuth(url.QueryEscape(clientID), url.QueryEscape(secret))
	}

	var answer tokenError
	status, err := doJSON(client, request, &answer)
	if err != nil {
		return tokenError{}, fmt.Errorf("ask the token endpoint: %w", err)
	}
	if answer.Error == "" {
		return tokenError{}, fmt.Errorf("%w: the token endpoint answers status %d without an OAuth error", ErrInvalidOption, status)
	}
	return answer, nil
}

// doJSON sends the request and decodes a JSON answer of any status.
func doJSON(client *http.Client, request *http.Request, out any) (int, error) {
	request.Header.Set("Accept", "application/json")
	response, err := client.Do(request)
	if err != nil {
		return 0, err
	}
	defer func() { _ = response.Body.Close() }()
	if err := json.NewDecoder(io.LimitReader(response.Body, clientSecretAnswerLimit)).Decode(out); err != nil {
		return response.StatusCode, fmt.Errorf("status %d without a JSON answer: %w", response.StatusCode, err)
	}
	return response.StatusCode, nil
}
