package agentlink

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/nullify-platform/cli/internal/agentwire"
	"github.com/nullify-platform/cli/internal/instance"
)

var (
	// ErrUnsupported means the Nullify instance has no agent link yet.
	ErrUnsupported = errors.New("this Nullify instance does not support agent link yet")
	// ErrUnsupportedVersion means the Nullify instance does not speak the
	// protocol version of this CLI.
	ErrUnsupportedVersion = errors.New("this Nullify instance does not speak the agent link version of this CLI; update the nullify CLI on this machine")
	// ErrRevoked means Nullify refused the host token: the host was revoked
	// or its token is no longer valid.
	ErrRevoked = errors.New("the Nullify instance refused this machine's agent host token: the host was revoked or the token expired. Run 'nullify agent enroll' to link it again")
	// ErrCodeRefused means Nullify refused an enrolment code.
	ErrCodeRefused = errors.New("the Nullify instance refused the enrolment code: it is wrong, already used or expired")
	// ErrLoginRefused means Nullify refused the CLI sign-in at enrolment.
	ErrLoginRefused = errors.New("the Nullify instance refused your sign-in for host enrolment: run 'nullify auth login', or ask an admin for a server enrolment code")
	// ErrExpired means the host token expired before the daemon could renew it.
	ErrExpired = errors.New("this machine's agent host token expired. Run 'nullify agent enroll' to link it again")
)

// Agent host routes of the manager API.
const (
	routeEnroll       = "/manager/agent-hosts/enroll"
	routeRedeem       = "/manager/agent-hosts/redeem"
	routeRenew        = "/manager/agent-hosts/renew"
	routeLinkToken    = "/manager/agent-hosts/link-token"
	routeGatewayToken = "/manager/agent-hosts/gateway-token"
	maxReplyBytes     = 1 << 20
)

// API calls the agent host routes of one Nullify instance.
type API struct {
	Host      string
	HTTP      *http.Client
	UserAgent string
}

// NewAPI returns an API client for host that uses the default transport, so
// a CA bundle that the CLI trusts applies.
func NewAPI(host, userAgent string) *API {
	return &API{Host: host, HTTP: &http.Client{Timeout: 30 * time.Second}, UserAgent: userAgent}
}

// HostDetails describes the machine at enrolment.
type HostDetails struct {
	Hostname   string   `json:"hostname"`
	Platform   string   `json:"platform"`
	OSVersion  string   `json:"osVersion,omitempty"`
	CLIVersion string   `json:"cliVersion,omitempty"`
	Backends   []string `json:"backends,omitempty"`
	Label      string   `json:"label,omitempty"`
}

// HostToken is the reply of enroll, redeem and renew. Nullify returns the
// token once.
type HostToken = agentwire.HostToken

// LinkToken is a short-lived agent link token for host:<id>.
type LinkToken = agentwire.LinkToken

// GatewayToken is a short-lived session-scoped gateway JWT minted for an
// enrolled host session.
type GatewayToken struct {
	Token     string    `json:"token"`
	ExpiresAt time.Time `json:"expiresAt"`
}

// RoutingTenant reads the tenant hint for the session. The gateway verifies the signature.
func (t GatewayToken) RoutingTenant(sessionID string) (string, error) {
	parts := strings.Split(t.Token, ".")
	if len(parts) != 3 {
		return "", errors.New("invalid gateway token")
	}
	data, err := base64.RawURLEncoding.DecodeString(parts[1])
	var scope struct {
		TenantID  string `json:"tenant_id"`
		SessionID string `json:"session_id"`
	}
	if err != nil || json.Unmarshal(data, &scope) != nil || scope.TenantID == "" || scope.SessionID != sessionID || sessionID == "" {
		return "", errors.New("invalid gateway session scope")
	}
	return scope.TenantID, nil
}

// Validate checks that the gateway token reply is complete.
func (t GatewayToken) Validate() error {
	if strings.TrimSpace(t.Token) == "" || t.ExpiresAt.IsZero() {
		return errors.New("the Nullify instance returned an incomplete gateway token reply")
	}
	return nil
}

func validRenewal(t HostToken) error {
	if t.HostID == "" || t.HostToken == "" || t.ExpiresAt.IsZero() {
		return errors.New("the Nullify instance returned an incomplete host token reply")
	}
	return nil
}

// Enroll enrols this machine as a laptop host of the signed-in user.
func (a *API) Enroll(ctx context.Context, userToken string, query map[string]string, d HostDetails) (HostToken, error) {
	var out HostToken
	if err := a.post(ctx, routeEnroll, userToken, query, d, &out, ErrLoginRefused); err != nil {
		return HostToken{}, err
	}
	return out, out.Validate()
}

// Redeem swaps a one-time enrolment code for the host token of a server host.
func (a *API) Redeem(ctx context.Context, code string, d HostDetails) (HostToken, error) {
	body := struct {
		Code string `json:"code"`
		HostDetails
	}{code, d}
	var out HostToken
	if err := a.post(ctx, routeRedeem, "", nil, body, &out, ErrCodeRefused); err != nil {
		return HostToken{}, err
	}
	return out, out.Validate()
}

// Renew rotates the host token. Nullify keeps the old token valid for ten
// minutes, so a lost reply can be retried with it.
func (a *API) Renew(ctx context.Context, hostToken string) (HostToken, error) {
	var out HostToken
	if err := a.post(ctx, routeRenew, hostToken, nil, struct{}{}, &out, ErrRevoked); err != nil {
		return HostToken{}, err
	}
	return out, validRenewal(out)
}

// LinkToken returns a ten-minute agent link token.
func (a *API) LinkToken(ctx context.Context, hostToken string) (LinkToken, error) {
	var out LinkToken
	if err := a.post(ctx, routeLinkToken, hostToken, nil, struct{}{}, &out, ErrRevoked); err != nil {
		return LinkToken{}, err
	}
	return out, out.Validate()
}

// GatewayToken returns a short-lived session-scoped gateway JWT for sessionID.
func (a *API) GatewayToken(ctx context.Context, hostToken, sessionID string) (GatewayToken, error) {
	sessionID = strings.TrimSpace(sessionID)
	if sessionID == "" {
		return GatewayToken{}, errors.New("gateway token requires a sessionId")
	}
	body := struct {
		SessionID string `json:"sessionId"`
	}{SessionID: sessionID}
	var out GatewayToken
	if err := a.post(ctx, routeGatewayToken, hostToken, nil, body, &out, ErrRevoked); err != nil {
		return GatewayToken{}, err
	}
	return out, out.Validate()
}

// StatusError is a reply that is not a success and has no specific meaning.
type StatusError struct {
	Route  string
	Status int
	Body   string
}

func (e *StatusError) Error() string {
	return fmt.Sprintf("%s returned HTTP %d: %s", e.Route, e.Status, e.Body)
}

func (a *API) post(ctx context.Context, route, bearer string, query map[string]string, in, out any, refused error) error {
	raw, err := json.Marshal(in)
	if err != nil {
		return fmt.Errorf("encode %s: %w", route, err)
	}
	u := instance.BaseURL(a.Host) + route
	if len(query) > 0 {
		q := url.Values{}
		for k, v := range query {
			q.Set(k, v)
		}
		u += "?" + q.Encode()
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, u, bytes.NewReader(raw))
	if err != nil {
		return fmt.Errorf("build %s: %w", route, err)
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("User-Agent", a.UserAgent)
	if bearer != "" {
		req.Header.Set("Authorization", "Bearer "+bearer)
	}

	resp, err := a.HTTP.Do(req)
	if err != nil {
		return fmt.Errorf("call %s: %w", route, err)
	}
	defer func() { _ = resp.Body.Close() }()
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxReplyBytes))
	if err != nil {
		return fmt.Errorf("read %s reply: %w", route, err)
	}

	switch {
	case resp.StatusCode == http.StatusNotFound || resp.StatusCode == http.StatusMethodNotAllowed || resp.StatusCode == http.StatusNotImplemented:
		return ErrUnsupported
	case resp.StatusCode == http.StatusUnauthorized || resp.StatusCode == http.StatusForbidden || resp.StatusCode == http.StatusGone:
		return refused
	case resp.StatusCode < 200 || resp.StatusCode > 299:
		return &StatusError{Route: route, Status: resp.StatusCode, Body: string(bytes.TrimSpace(body))}
	}
	if err := json.Unmarshal(body, out); err != nil {
		return fmt.Errorf("decode %s reply: %w", route, err)
	}
	return nil
}
