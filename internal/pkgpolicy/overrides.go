package pkgpolicy

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/nullify-platform/cli/internal/api"
)

const (
	// MinOverrideReasonLen is the minimum required length for a package override justification.
	MinOverrideReasonLen = 8
	// MaxOverrideReasonLen is the maximum allowed length for a package override justification.
	MaxOverrideReasonLen = 512

	overrideRequestTimeout = 8 * time.Second
)

// ErrInvalidOverrideReason is returned when a package override or exception reason is invalid.
var ErrInvalidOverrideReason = errors.New("reason must be a single line between 8 and 512 characters")

// OverrideRequest is sent to POST /pkgfirewall/overrides to record a break-glass override.
type OverrideRequest struct {
	Ecosystem      string `json:"ecosystem"`
	Name           string `json:"name"`
	PackageVersion string `json:"packageVersion,omitempty"`
	Rule           string `json:"rule,omitempty"`
	Reason         string `json:"reason"`
	Command        string `json:"command,omitempty"`
}

// OverrideEvent represents one recorded break-glass override from GET/POST /pkgfirewall/overrides.
type OverrideEvent struct {
	ID             string    `json:"id"`
	Ecosystem      string    `json:"ecosystem"`
	Name           string    `json:"name"`
	PackageVersion string    `json:"packageVersion,omitempty"`
	Rule           string    `json:"rule,omitempty"`
	Reason         string    `json:"reason"`
	Actor          string    `json:"actor,omitempty"`
	Command        string    `json:"command,omitempty"`
	CreatedAt      time.Time `json:"createdAt"`
}

// PolicySettings captures Package Firewall v2 tenant enforcement settings from GET /pkgfirewall/policy.
type PolicySettings struct {
	EnforcementTier        EnforcementTier `json:"enforcementTier"`
	AllowLicenseOverride   bool            `json:"allowLicenseOverride"`
	OverrideNotifySecurity bool            `json:"overrideNotifySecurity"`
	VulnBlockSeverity      string          `json:"vulnBlockSeverity"`
	PolicyRevision         int64           `json:"policyRevision"`
	GatewayHost            string          `json:"gatewayHost"`
}

// ValidateOverrideReason validates a break-glass override or exception request justification.
func ValidateOverrideReason(reason string) (string, error) {
	if strings.ContainsAny(reason, "\r\n\x00") {
		return "", ErrInvalidOverrideReason
	}
	trimmed := strings.TrimSpace(reason)
	if len(trimmed) < MinOverrideReasonLen || len(trimmed) > MaxOverrideReasonLen {
		return "", ErrInvalidOverrideReason
	}
	return trimmed, nil
}

// PostOverride records a package break-glass override on POST /pkgfirewall/overrides.
func PostOverride(ctx context.Context, client *api.Client, req OverrideRequest) (*OverrideEvent, error) {
	if client == nil || client.BaseURL == "" {
		return nil, fmt.Errorf("%w: sign in to Nullify to record an override", ErrFirewall)
	}
	cleanReason, err := ValidateOverrideReason(req.Reason)
	if err != nil {
		return nil, err
	}
	if NonOverridableRule(req.Rule) {
		return nil, fmt.Errorf("%w: rule %q cannot be overridden", ErrFirewall, req.Rule)
	}
	req.Reason = cleanReason

	body, err := json.Marshal(req)
	if err != nil {
		return nil, fmt.Errorf("encode package override request: %w", err)
	}
	data, err := doPkgFirewallJSON(ctx, client, http.MethodPost, "/pkgfirewall/overrides", nil, body)
	if err != nil {
		return nil, err
	}
	var out OverrideEvent
	if len(bytes.TrimSpace(data)) > 0 {
		if err := json.Unmarshal(data, &out); err != nil {
			var wrapped struct {
				Override *OverrideEvent `json:"override"`
				Event    *OverrideEvent `json:"event"`
			}
			if json.Unmarshal(data, &wrapped) == nil {
				if wrapped.Override != nil {
					return wrapped.Override, nil
				}
				if wrapped.Event != nil {
					return wrapped.Event, nil
				}
			}
		}
	}
	if out.Ecosystem == "" {
		out.Ecosystem = req.Ecosystem
		out.Name = req.Name
		out.PackageVersion = req.PackageVersion
		out.Rule = req.Rule
		out.Reason = req.Reason
	}
	return &out, nil
}

// ListOverrides fetches recent break-glass overrides from GET /pkgfirewall/overrides.
func ListOverrides(ctx context.Context, client *api.Client, limit int) ([]OverrideEvent, error) {
	if client == nil || client.BaseURL == "" {
		return nil, fmt.Errorf("%w: sign in to Nullify to list overrides", ErrFirewall)
	}
	params := map[string]string{}
	if limit > 0 {
		params["limit"] = strconv.Itoa(limit)
	}
	data, err := doPkgFirewallJSON(ctx, client, http.MethodGet, "/pkgfirewall/overrides", params, nil)
	if err != nil {
		return nil, err
	}
	var wrapped struct {
		Overrides []OverrideEvent `json:"overrides"`
		Events    []OverrideEvent `json:"events"`
		Items     []OverrideEvent `json:"items"`
	}
	if err := json.Unmarshal(data, &wrapped); err == nil {
		switch {
		case wrapped.Overrides != nil:
			return wrapped.Overrides, nil
		case wrapped.Events != nil:
			return wrapped.Events, nil
		case wrapped.Items != nil:
			return wrapped.Items, nil
		}
	}
	var direct []OverrideEvent
	if err := json.Unmarshal(data, &direct); err == nil {
		return direct, nil
	}
	return []OverrideEvent{}, nil
}

// FetchPolicySettings reads Package Firewall v2 enforcement tier and policy settings from GET /pkgfirewall/policy.
func FetchPolicySettings(ctx context.Context, client *api.Client) (PolicySettings, error) {
	defaults := PolicySettings{
		EnforcementTier:        TierHardBlock,
		OverrideNotifySecurity: true,
	}
	if client == nil || client.BaseURL == "" {
		return defaults, fmt.Errorf("%w: sign in to Nullify to check package policy", ErrFirewall)
	}
	data, err := doPkgFirewallJSON(ctx, client, http.MethodGet, "/pkgfirewall/policy", nil, nil)
	if err != nil {
		return defaults, err
	}
	var raw struct {
		GatewayHost    string `json:"gatewayHost"`
		PolicyRevision int64  `json:"policyRevision"`
		Revision       int64  `json:"revision"`
		Policy         struct {
			Mode                   string `json:"mode"`
			EnforcementTier        string `json:"enforcementTier"`
			AllowLicenseOverride   bool   `json:"allowLicenseOverride"`
			OverrideNotifySecurity *bool  `json:"overrideNotifySecurity"`
			VulnBlockSeverity      string `json:"vulnBlockSeverity"`
		} `json:"policy"`
	}
	if err := json.Unmarshal(data, &raw); err != nil {
		return defaults, fmt.Errorf("%w: invalid package policy payload", ErrFirewall)
	}
	settings := defaults
	settings.GatewayHost = raw.GatewayHost
	settings.PolicyRevision = raw.PolicyRevision
	if settings.PolicyRevision == 0 {
		settings.PolicyRevision = raw.Revision
	}
	tierRaw := raw.Policy.EnforcementTier
	if tierRaw == "" {
		tierRaw = raw.Policy.Mode
	}
	if parsed, ok := ParseEnforcementTier(tierRaw); ok {
		settings.EnforcementTier = parsed
	}
	settings.AllowLicenseOverride = raw.Policy.AllowLicenseOverride
	if raw.Policy.OverrideNotifySecurity != nil {
		settings.OverrideNotifySecurity = *raw.Policy.OverrideNotifySecurity
	}
	settings.VulnBlockSeverity = raw.Policy.VulnBlockSeverity
	return settings, nil
}

func doPkgFirewallJSON(ctx context.Context, client *api.Client, method, endpointPath string, extraParams map[string]string, body []byte) ([]byte, error) {
	reqCtx, cancel := context.WithTimeout(ctx, overrideRequestTimeout)
	defer cancel()

	query := url.Values{}
	for k, v := range client.DefaultParams {
		query.Set(k, v)
	}
	for k, v := range extraParams {
		query.Set(k, v)
	}
	fullURL := strings.TrimRight(client.BaseURL, "/") + endpointPath
	if len(query) > 0 {
		fullURL += "?" + query.Encode()
	}

	var reader io.Reader
	if body != nil {
		reader = bytes.NewReader(body)
	}
	req, err := http.NewRequestWithContext(reqCtx, method, fullURL, reader)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", "Nullify-CLI/"+api.Version)
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if client.Token != "" {
		req.Header.Set("Authorization", "Bearer "+client.Token)
	}

	hc := http.Client{Timeout: overrideRequestTimeout}
	if client.HTTPClient != nil {
		hc = *client.HTTPClient
	}
	hc.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }

	resp, err := hc.Do(req)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrFirewall, err)
	}
	defer func() { _ = resp.Body.Close() }()

	respBody, err := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrFirewall, err)
	}
	if resp.StatusCode == http.StatusUnauthorized || resp.StatusCode == http.StatusForbidden {
		return nil, fmt.Errorf("%w: Nullify %w (HTTP %d)", ErrFirewall, ErrAccessRefused, resp.StatusCode)
	}
	if resp.StatusCode == http.StatusNotFound {
		return nil, fmt.Errorf("%w: %w", ErrFirewall, ErrNoFirewall)
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return nil, fmt.Errorf("%w: Nullify answered HTTP %d", ErrFirewall, resp.StatusCode)
	}
	return respBody, nil
}
