// Package registrycred exchanges the licence of an install for a pull
// credential of the Nullify distribution registry at the token service
// (POST /v1/registry/token), and writes it as a Kubernetes image pull
// secret. The credential expires after at most one hour, so an install
// refreshes it on a schedule (the pull-credentials CronJob of the chart) and
// the operator CLI makes the first one (nullify selfhosted license pull-secret).
package registrycred

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"
)

// TokenPath is the path of the pull credential endpoint of the token service.
const TokenPath = "/v1/registry/token"

// Environment of the pull-credentials CronJob of the chart.
const (
	// EnvTokenServiceURL is the https base URL of the token service.
	EnvTokenServiceURL = "NULLIFY_DISTRIBUTION_TOKEN_SERVICE_URL"
	// EnvRegistry is the registry host the credential must match when configured.
	EnvRegistry = "NULLIFY_PULL_REGISTRY"
	// EnvSecretName is the image pull secret that the refresh updates.
	EnvSecretName = "NULLIFY_PULL_SECRET_NAME"
	// EnvSecretNamespaces is the comma-separated namespaces of the image pull secret.
	EnvSecretNamespaces = "NULLIFY_PULL_SECRET_NAMESPACES"
)

// ExpiresAtAnnotation is the annotation of the image pull secret that holds
// the expiry of its credential, in RFC 3339.
const ExpiresAtAnnotation = "nullify.io/registry-credential-expires-at"

// SecretType is the Kubernetes type of an image pull secret, and SecretKey
// its key.
const (
	SecretType = "kubernetes.io/dockerconfigjson"
	SecretKey  = ".dockerconfigjson"
)

const (
	maxResponseBytes = 64 << 10
	requestTimeout   = 30 * time.Second
)

// Credential is a registry login that expires.
type Credential struct {
	Registry  string
	ExpiresAt time.Time
	// DockerConfigJSON is the .dockerconfigjson document of an image pull
	// secret for Registry.
	DockerConfigJSON []byte
	// NewerLicenseID names the current licence of the installation when the
	// licence that was sent is older. It is empty otherwise.
	NewerLicenseID string
}

// NewerLicenseNotice is the line that tells the operator to install the
// newer licence newerLicenseID.
func NewerLicenseNotice(newerLicenseID string) string {
	return fmt.Sprintf("a newer licence exists; install it (licence %s) with nullify selfhosted license install nullify-license.json --apply. Nullify refuses the older licence 7 days after the newer one starts.", newerLicenseID)
}

// Client calls the token service.
type Client struct {
	HTTP *http.Client
	// BaseURL is the https base URL of the token service.
	BaseURL string
	// ExpectedRegistry is the registry host, including its port if used. Empty accepts the host from the token service.
	ExpectedRegistry string
	// Now returns the current time.
	Now func() time.Time
	// Credential is the install credential of the licence bundle. Exchange
	// sends it only as a bearer token to BaseURL, never in the body.
	Credential string
}

// New returns a Client of the token service at baseURL. It refuses a base
// URL that is not https, has a user, query or fragment.
func New(baseURL string) (Client, error) {
	if err := checkBaseURL(baseURL); err != nil {
		return Client{}, err
	}
	return Client{HTTP: &http.Client{Timeout: requestTimeout}, BaseURL: strings.TrimSuffix(baseURL, "/"), Now: time.Now}, nil
}

func checkBaseURL(baseURL string) error {
	u, err := url.Parse(baseURL)
	if err != nil || u.Scheme != "https" || u.Host == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" {
		return fmt.Errorf("%w: %q must be an https URL with a host and no user, query or fragment", ErrInvalidTokenServiceURL, baseURL)
	}
	return nil
}

type tokenRequest struct {
	License         json.RawMessage `json:"license"`
	RegistryReplica bool            `json:"registry_replica,omitempty"`
}

type tokenResponse struct {
	Registry         string    `json:"registry"`
	ExpiresAt        time.Time `json:"expires_at"`
	DockerConfigJSON string    `json:"docker_config_json"`
	NewerLicenseID   string    `json:"newer_license_id"`
}

type errorResponse struct {
	Error string `json:"error"`
}

type dockerConfig struct {
	Auths map[string]dockerAuth `json:"auths"`
}

type dockerAuth struct {
	Auth     string `json:"auth"`
	Username string `json:"username"`
	Password string `json:"password"`
}

func (a dockerAuth) valid() bool {
	username, password := a.Username, a.Password
	if a.Auth != "" {
		encoding := base64.RawStdEncoding
		if strings.HasSuffix(a.Auth, "=") {
			encoding = base64.StdEncoding
		}
		decoded, err := encoding.DecodeString(a.Auth)
		if err != nil {
			return false
		}
		username, password, _ = strings.Cut(string(decoded), ":")
	}
	return strings.TrimSpace(username) != "" && strings.TrimSpace(password) != ""
}

// Exchange sends licenseFile to the token service and returns the pull
// credential it issues. It never follows a redirect, so the licence goes to
// the token service only. A refusal of the licence (4xx) is ErrRefused with
// the message of the token service; every other failure, a redirect
// included, is ErrTokenService.
func (c Client) Exchange(ctx context.Context, licenseFile []byte) (Credential, error) {
	if !json.Valid(licenseFile) {
		return Credential{}, ErrInvalidLicenseFile
	}
	body, err := json.Marshal(tokenRequest{License: licenseFile, RegistryReplica: c.preferRegistryReplica()})
	if err != nil {
		return Credential{}, fmt.Errorf("encode the token request: %w", err)
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.BaseURL+TokenPath, bytes.NewReader(body))
	if err != nil {
		return Credential{}, fmt.Errorf("%w: %w", ErrTokenService, err)
	}
	req.Header.Set("Content-Type", "application/json")
	if c.Credential != "" {
		req.Header.Set("Authorization", "Bearer "+c.Credential)
	}
	client := *c.HTTP
	client.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	resp, err := client.Do(req)
	if err != nil {
		return Credential{}, fmt.Errorf("%w: %w", ErrTokenService, err)
	}
	defer func() { _ = resp.Body.Close() }()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, maxResponseBytes+1))
	if err != nil {
		return Credential{}, fmt.Errorf("%w: read the response: %w", ErrTokenService, err)
	}
	if len(raw) > maxResponseBytes {
		return Credential{}, fmt.Errorf("%w: the response is larger than %d bytes", ErrTokenService, maxResponseBytes)
	}

	if resp.StatusCode >= 400 && resp.StatusCode < 500 {
		var refusal errorResponse
		if json.Unmarshal(raw, &refusal) != nil || refusal.Error == "" {
			refusal.Error = http.StatusText(resp.StatusCode)
		}
		return Credential{}, fmt.Errorf("%w: %d %s", ErrRefused, resp.StatusCode, refusal.Error)
	}
	if resp.StatusCode != http.StatusOK {
		return Credential{}, fmt.Errorf("%w: status %d", ErrTokenService, resp.StatusCode)
	}

	var token tokenResponse
	if err := json.Unmarshal(raw, &token); err != nil {
		return Credential{}, fmt.Errorf("%w: decode the response: %w", ErrTokenService, err)
	}
	return c.credential(token)
}

// Check validates a registry login that another service issued, by the rules
// that Exchange applies to the answer of the token service: a registry host,
// the expected registry when c sets one, an expiry after now, and a docker
// config with the login of that registry only.
func (c Client) Check(registry string, expiresAt time.Time, dockerConfigJSON string) (Credential, error) {
	return c.credential(tokenResponse{Registry: registry, ExpiresAt: expiresAt, DockerConfigJSON: dockerConfigJSON})
}

func (c Client) credential(token tokenResponse) (Credential, error) {
	registryURL, err := url.Parse("https://" + token.Registry)
	if err != nil || registryURL.Host != token.Registry || registryURL.Hostname() == "" {
		return Credential{}, fmt.Errorf("%w: the response must name a registry host", ErrTokenService)
	}
	if c.ExpectedRegistry != "" && !strings.EqualFold(token.Registry, c.ExpectedRegistry) {
		return Credential{}, fmt.Errorf("%w: the response names registry %s, expected %s", ErrTokenService, token.Registry, c.ExpectedRegistry)
	}
	if !token.ExpiresAt.After(c.Now()) {
		return Credential{}, fmt.Errorf("%w: the credential expired at %s", ErrTokenService, token.ExpiresAt.Format(time.RFC3339))
	}
	var config dockerConfig
	if err := json.Unmarshal([]byte(token.DockerConfigJSON), &config); err != nil {
		return Credential{}, fmt.Errorf("%w: decode docker_config_json: %w", ErrTokenService, err)
	}
	auth, ok := config.Auths[token.Registry]
	if !ok || len(config.Auths) != 1 {
		return Credential{}, fmt.Errorf("%w: docker_config_json must hold the login of %s only", ErrTokenService, token.Registry)
	}
	if !auth.valid() {
		return Credential{}, fmt.Errorf("%w: docker_config_json must hold a username and password for %s", ErrTokenService, token.Registry)
	}
	return Credential{Registry: token.Registry, ExpiresAt: token.ExpiresAt.UTC(), DockerConfigJSON: []byte(token.DockerConfigJSON), NewerLicenseID: token.NewerLicenseID}, nil
}

func (c Client) preferRegistryReplica() bool {
	if strings.TrimSpace(c.ExpectedRegistry) != "" {
		switch ecrRegion(c.ExpectedRegistry) {
		case "eu-central-1", "us-east-1":
			return true
		default:
			return false
		}
	}
	u, err := url.Parse(c.BaseURL)
	if err != nil {
		return false
	}
	host := strings.ToLower(u.Hostname())
	return strings.HasPrefix(host, "distribution.eu.") || strings.HasPrefix(host, "distribution.us.")
}

func ecrRegion(host string) string {
	host = strings.ToLower(strings.TrimSpace(host))
	if h, _, ok := strings.Cut(host, ":"); ok {
		host = h
	}
	parts := strings.Split(host, ".")
	if len(parts) >= 6 && parts[1] == "dkr" && parts[2] == "ecr" {
		return parts[3]
	}
	return ""
}

// SecretData returns the data and annotations of the image pull secret of
// credential.
func (c Credential) SecretData() (map[string][]byte, map[string]string) {
	return map[string][]byte{SecretKey: c.DockerConfigJSON}, map[string]string{ExpiresAtAnnotation: c.ExpiresAt.Format(time.RFC3339)}
}
