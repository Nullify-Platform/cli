package pkgpolicy

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"
)

// maxFirewallBytes bounds the answer of the policy route.
const maxFirewallBytes = 1 << 20

// explainRoute is the public route that explains the policy decision for one package version.
const explainRoute = "/pkgfirewall/exception-requests/explain"

// OpenRequest is the user's own open exception request for a package version.
type OpenRequest struct {
	RequestID string `json:"requestId"`
	State     string `json:"state"`
	URL       string `json:"url"`
}

// Explainer reads the organisation's policy decision for one package version. It returns ErrNoPolicy when the
// organisation has no package firewall, and an error that wraps ErrFirewall for every other failure.
type Explainer interface {
	Explain(ctx context.Context, e Ecosystem, name, version string) (Decision, error)
}

// Decision is the policy decision for one package version.
type Decision struct {
	Ecosystem      string       `json:"ecosystem"`
	Name           string       `json:"name"`
	PackageVersion string       `json:"packageVersion"`
	Action         string       `json:"action"`
	Rule           string       `json:"rule"`
	Reason         string       `json:"reason"`
	RetryAfter     *time.Time   `json:"retryAfter"`
	Requestable    bool         `json:"requestable"`
	OpenRequest    *OpenRequest `json:"openRequest"`
}

// HTTPExplainer reads the public policy route GET /pkgfirewall/exception-requests/explain with an authenticated
// HTTP client.
type HTTPExplainer struct {
	// Client sends the requests. It adds the bearer token.
	Client *http.Client
	// BaseURL is the API origin, for example https://api.acme.nullify.ai.
	BaseURL string
	// Query is the organisation scope that every request carries.
	Query     map[string]string
	UserAgent string
}

// Explain implements Explainer.
func (h HTTPExplainer) Explain(ctx context.Context, e Ecosystem, name, version string) (Decision, error) {
	if h.Client == nil || h.BaseURL == "" {
		return Decision{}, fmt.Errorf("%w: sign in to Nullify to check packages", ErrFirewall)
	}
	query := url.Values{}
	for k, v := range h.Query {
		query.Set(k, v)
	}
	query.Set("ecosystem", string(e))
	query.Set("name", name)
	query.Set("version", version)

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, strings.TrimRight(h.BaseURL, "/")+explainRoute+"?"+query.Encode(), nil)
	if err != nil {
		return Decision{}, fmt.Errorf("%w: %w", ErrFirewall, err)
	}
	req.Header.Set("Accept", "application/json")
	req.Header.Set("User-Agent", h.UserAgent)
	resp, err := h.Client.Do(req)
	if err != nil {
		return Decision{}, fmt.Errorf("%w: Nullify is unreachable: %w", ErrFirewall, err)
	}
	defer func() { _ = resp.Body.Close() }()
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxFirewallBytes))
	if err != nil {
		return Decision{}, fmt.Errorf("%w: read the answer: %w", ErrFirewall, err)
	}

	switch {
	case resp.StatusCode == http.StatusNotFound:
		return Decision{}, ErrNoPolicy
	case resp.StatusCode == http.StatusUnauthorized || resp.StatusCode == http.StatusForbidden:
		return Decision{}, fmt.Errorf("%w: Nullify refused access (HTTP %d); check that you are signed in to the right organisation",
			ErrFirewall, resp.StatusCode)
	case resp.StatusCode == http.StatusBadRequest:
		return Decision{}, fmt.Errorf("%w: Nullify did not accept the package: %s", ErrFirewall, serverMessage(body))
	case resp.StatusCode != http.StatusOK:
		return Decision{}, fmt.Errorf("%w: Nullify answered HTTP %d", ErrFirewall, resp.StatusCode)
	}

	var d Decision
	if err := json.Unmarshal(body, &d); err != nil {
		return Decision{}, fmt.Errorf("%w: the answer is not valid JSON: %w", ErrFirewall, err)
	}
	return d, nil
}

// serverMessage returns the message of an error answer, or a short part of the body.
func serverMessage(body []byte) string {
	var e struct {
		Error   string `json:"error"`
		Message string `json:"message"`
	}
	if json.Unmarshal(body, &e) == nil {
		if e.Error != "" {
			return e.Error
		}
		if e.Message != "" {
			return e.Message
		}
	}
	s := strings.TrimSpace(string(body))
	if len(s) > 200 {
		s = s[:200]
	}
	return s
}
