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
	"github.com/nullify-platform/cli/internal/apierror"
	"github.com/nullify-platform/cli/internal/client"
	"github.com/nullify-platform/cli/internal/firewallcache"
)

const (
	// MinOverrideReasonLen is the minimum required length for a package override justification.
	MinOverrideReasonLen = firewallcache.MinOverrideReasonLen
	// MaxOverrideReasonLen is the maximum allowed length for a package override justification.
	MaxOverrideReasonLen = firewallcache.MaxOverrideReasonLen

	overrideRequestTimeout = 15 * time.Second
)

// ErrInvalidOverrideReason is returned when a package override or exception reason is invalid.
var ErrInvalidOverrideReason = firewallcache.ErrInvalidOverrideReason

// OverrideRequest matches RecordPkgFirewallOverrideInput sent to POST /pkgfirewall/overrides.
type OverrideRequest struct {
	DeviceID  string `json:"deviceId,omitempty"`
	Ecosystem string `json:"ecosystem"`
	Name      string `json:"name"`
	Version   string `json:"version,omitempty"`
	Rule      string `json:"rule"`
	Reason    string `json:"reason"`
	Command   string `json:"command,omitempty"`
}

// OverrideRecord represents one recorded break-glass override from GET/POST /pkgfirewall/overrides.
type OverrideRecord struct {
	ID              string    `json:"id"`
	UserID          string    `json:"userId,omitempty"`
	DeviceID        string    `json:"deviceId,omitempty"`
	Ecosystem       string    `json:"ecosystem"`
	Name            string    `json:"name"`
	Version         string    `json:"version,omitempty"`
	Rule            string    `json:"rule,omitempty"`
	Reason          string    `json:"reason"`
	EnforcementTier string    `json:"enforcementTier,omitempty"`
	Command         string    `json:"command,omitempty"`
	CreatedAt       time.Time `json:"createdAt"`
}

// PolicySettings captures Package Firewall tenant enforcement settings from GET /pkgfirewall/policy.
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
	return firewallcache.ValidateOverrideReason(reason)
}

// PostOverride records a package break-glass override on POST /pkgfirewall/overrides.
func PostOverride(ctx context.Context, apiClient *api.Client, req OverrideRequest) (*OverrideRecord, error) {
	if apiClient == nil || apiClient.BaseURL == "" {
		return nil, fmt.Errorf("%w: sign in to Nullify to record an override", ErrOverride)
	}
	cleanReason, err := ValidateOverrideReason(req.Reason)
	if err != nil {
		return nil, err
	}
	if NonOverridableRule(req.Rule) {
		return nil, fmt.Errorf("%w: rule %q cannot be overridden", ErrOverride, req.Rule)
	}
	req.Name = strings.TrimSpace(req.Name)
	if req.Name == "" {
		return nil, fmt.Errorf("%w: name is required", ErrOverride)
	}
	req.Reason = cleanReason

	body, err := json.Marshal(req)
	if err != nil {
		return nil, fmt.Errorf("encode package override request: %w", err)
	}
	data, err := doPkgFirewallJSON(ctx, apiClient, http.MethodPost, "/pkgfirewall/overrides", nil, body, ErrOverride)
	if err != nil {
		return nil, err
	}

	var wrapped struct {
		Override *OverrideRecord `json:"override"`
	}
	if err := json.Unmarshal(data, &wrapped); err != nil {
		return nil, fmt.Errorf("%w: invalid override response payload", ErrOverride)
	}

	ev := wrapped.Override
	if ev == nil || strings.TrimSpace(ev.ID) == "" || ev.Ecosystem != req.Ecosystem ||
		ev.Name != overrideName(req.Ecosystem, req.Name) || ev.Version != req.Version ||
		ev.Rule != req.Rule || ev.EnforcementTier != string(TierBlockWithOverride) {
		return nil, fmt.Errorf("%w: server did not confirm the requested package override", ErrOverride)
	}
	return ev, nil
}

func overrideName(ecosystem, name string) string {
	switch ecosystem {
	case "pypi", "pytorch":
		return normalizeLockPyPIName(name)
	case "cargo":
		return strings.ReplaceAll(strings.ToLower(name), "_", "-")
	case "conda", "npm", "gem":
		return strings.ToLower(name)
	default:
		return name
	}
}

// ListOverrides fetches recent break-glass overrides from GET /pkgfirewall/overrides.
func ListOverrides(ctx context.Context, apiClient *api.Client, limit int) ([]OverrideRecord, error) {
	if apiClient == nil || apiClient.BaseURL == "" {
		return nil, fmt.Errorf("%w: sign in to Nullify to list overrides", ErrListOverrides)
	}
	params := map[string]string{}
	if limit > 0 {
		params["limit"] = strconv.Itoa(limit)
	}
	data, err := doPkgFirewallJSON(ctx, apiClient, http.MethodGet, "/pkgfirewall/overrides", params, nil, ErrListOverrides)
	if err != nil {
		return nil, err
	}
	var wrapped struct {
		Overrides []OverrideRecord `json:"overrides"`
	}
	if err := json.Unmarshal(data, &wrapped); err != nil {
		return nil, fmt.Errorf("%w: invalid overrides payload", ErrListOverrides)
	}
	if wrapped.Overrides == nil {
		return []OverrideRecord{}, nil
	}
	return wrapped.Overrides, nil
}

// FetchPolicySettings reads Package Firewall enforcement tier and policy settings from GET /pkgfirewall/policy.
func FetchPolicySettings(ctx context.Context, apiClient *api.Client) (PolicySettings, error) {
	defaults := PolicySettings{
		EnforcementTier:        TierHardBlock,
		OverrideNotifySecurity: true,
	}
	if apiClient == nil || apiClient.BaseURL == "" {
		return defaults, fmt.Errorf("%w: sign in to Nullify to check package policy", ErrFirewall)
	}
	data, err := doPkgFirewallJSON(ctx, apiClient, http.MethodGet, "/pkgfirewall/policy", nil, nil, ErrFirewall)
	if err != nil {
		return defaults, err
	}
	var raw struct {
		GatewayHost    string `json:"gatewayHost"`
		PolicyRevision int64  `json:"policyRevision"`
		Revision       int64  `json:"revision"`
		Policy         struct {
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
	if parsed, ok := ParseEnforcementTier(raw.Policy.EnforcementTier); ok {
		settings.EnforcementTier = parsed
	}
	settings.AllowLicenseOverride = raw.Policy.AllowLicenseOverride
	if raw.Policy.OverrideNotifySecurity != nil {
		settings.OverrideNotifySecurity = *raw.Policy.OverrideNotifySecurity
	}
	settings.VulnBlockSeverity = raw.Policy.VulnBlockSeverity
	return settings, nil
}

func doPkgFirewallJSON(
	ctx context.Context,
	apiClient *api.Client,
	method, endpointPath string,
	extraParams map[string]string,
	body []byte,
	baseErr error,
) ([]byte, error) {
	reqCtx, cancel := context.WithTimeout(ctx, overrideRequestTimeout)
	defer cancel()

	query := url.Values{}
	for k, v := range apiClient.DefaultParams {
		query.Set(k, v)
	}
	for k, v := range extraParams {
		query.Set(k, v)
	}
	fullURL := strings.TrimRight(apiClient.BaseURL, "/") + endpointPath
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
	if apiClient.Token != "" {
		if baseParsed, parseErr := url.Parse(apiClient.BaseURL); parseErr == nil && baseParsed.Host != "" {
			host := baseParsed.Host
			if baseParsed.Path != "" && baseParsed.Path != "/" {
				host += strings.TrimRight(baseParsed.Path, "/")
			}
			if client.BearerAllowed(host, req) {
				req.Header.Set("Authorization", "Bearer "+apiClient.Token)
			}
		}
	}

	hc := http.Client{Timeout: overrideRequestTimeout}
	if apiClient.HTTPClient != nil {
		hc = *apiClient.HTTPClient
	}
	hc.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }

	resp, err := hc.Do(req)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", baseErr, err)
	}
	defer func() { _ = resp.Body.Close() }()

	if resp.StatusCode == http.StatusNotFound && endpointPath == "/pkgfirewall/policy" {
		var apiErr *apierror.APIError
		if errors.As(apierror.HandleError(resp), &apiErr) {
			switch {
			case apiErr.ContextReason() == disabledReason:
				return nil, fmt.Errorf("%w: %w", baseErr, ErrNoPolicy)
			case apiErr.IsRouteMissing():
				return nil, fmt.Errorf("%w: %w", baseErr, ErrNoFirewall)
			}
		}
		return nil, fmt.Errorf("%w: Nullify answered HTTP %d", baseErr, resp.StatusCode)
	}

	respBody, err := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
	if err != nil {
		return nil, fmt.Errorf("%w: %w", baseErr, err)
	}
	if resp.StatusCode == http.StatusUnauthorized || resp.StatusCode == http.StatusForbidden {
		return nil, fmt.Errorf("%w: Nullify %w (HTTP %d)", baseErr, ErrAccessRefused, resp.StatusCode)
	}
	if resp.StatusCode == http.StatusNotFound {
		var failure struct {
			Context struct {
				Reason string `json:"reason"`
			} `json:"context"`
		}
		if endpointPath == "/pkgfirewall/policy" && json.Unmarshal(respBody, &failure) == nil && failure.Context.Reason == disabledReason {
			return nil, fmt.Errorf("%w: %w", baseErr, ErrNoPolicy)
		}
		return nil, fmt.Errorf("%w: %w", baseErr, ErrNoFirewall)
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		if detail := extractPkgFirewallErrorDetail(respBody); detail != "" {
			return nil, fmt.Errorf("%w: Nullify answered HTTP %d: %s", baseErr, resp.StatusCode, detail)
		}
		return nil, fmt.Errorf("%w: Nullify answered HTTP %d", baseErr, resp.StatusCode)
	}
	return respBody, nil
}

func extractPkgFirewallErrorDetail(body []byte) string {
	var parsed struct {
		Message string `json:"message"`
		Error   string `json:"error"`
	}
	if json.Unmarshal(body, &parsed) == nil {
		if msg := strings.TrimSpace(parsed.Message); msg != "" {
			return msg
		}
		if msg := strings.TrimSpace(parsed.Error); msg != "" {
			return msg
		}
	}
	return ""
}
