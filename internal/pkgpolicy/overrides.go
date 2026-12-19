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
	"github.com/nullify-platform/cli/internal/client"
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

// OverrideRequest matches RecordPkgFirewallOverrideInput sent to POST /pkgfirewall/overrides.
type OverrideRequest struct {
	DeviceID       string `json:"deviceId,omitempty"`
	Ecosystem      string `json:"ecosystem"`
	PackageName    string `json:"packageName"`
	Name           string `json:"-"`
	PackageVersion string `json:"packageVersion,omitempty"`
	Rule           string `json:"rule"`
	Reason         string `json:"reason"`
	Command        string `json:"command,omitempty"`
}

// OverrideRecord represents one recorded break-glass override from GET/POST /pkgfirewall/overrides.
type OverrideRecord struct {
	ID              string    `json:"id"`
	UserID          string    `json:"userId,omitempty"`
	DeviceID        string    `json:"deviceId,omitempty"`
	Ecosystem       string    `json:"ecosystem"`
	PackageName     string    `json:"packageName,omitempty"`
	Name            string    `json:"name,omitempty"`
	PackageVersion  string    `json:"packageVersion,omitempty"`
	Rule            string    `json:"rule,omitempty"`
	Reason          string    `json:"reason"`
	EnforcementTier string    `json:"enforcementTier,omitempty"`
	Actor           string    `json:"actor,omitempty"`
	Command         string    `json:"command,omitempty"`
	CreatedAt       time.Time `json:"createdAt"`
}

// OverrideEvent is an alias for OverrideRecord kept for callers using the previous name.
type OverrideEvent = OverrideRecord

// EffectivePackageName returns PackageName when set, otherwise falls back to legacy Name.
func (e OverrideRecord) EffectivePackageName() string {
	if trimmed := strings.TrimSpace(e.PackageName); trimmed != "" {
		return trimmed
	}
	return strings.TrimSpace(e.Name)
}

// EffectiveActor returns UserID when set, otherwise falls back to legacy Actor.
func (e OverrideRecord) EffectiveActor() string {
	if trimmed := strings.TrimSpace(e.UserID); trimmed != "" {
		return trimmed
	}
	return strings.TrimSpace(e.Actor)
}

func normalizeOverrideRecord(r *OverrideRecord) {
	if r == nil {
		return
	}
	if r.PackageName == "" && r.Name != "" {
		r.PackageName = r.Name
	}
	if r.Name == "" && r.PackageName != "" {
		r.Name = r.PackageName
	}
	if r.UserID == "" && r.Actor != "" {
		r.UserID = r.Actor
	}
	if r.Actor == "" && r.UserID != "" {
		r.Actor = r.UserID
	}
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
func PostOverride(ctx context.Context, client *api.Client, req OverrideRequest) (*OverrideRecord, error) {
	if client == nil || client.BaseURL == "" {
		return nil, fmt.Errorf("%w: sign in to Nullify to record an override", ErrOverride)
	}
	cleanReason, err := ValidateOverrideReason(req.Reason)
	if err != nil {
		return nil, err
	}
	if NonOverridableRule(req.Rule) {
		return nil, fmt.Errorf("%w: rule %q cannot be overridden", ErrOverride, req.Rule)
	}
	if req.PackageName == "" && req.Name != "" {
		req.PackageName = req.Name
	}
	req.PackageName = strings.TrimSpace(req.PackageName)
	if req.PackageName == "" {
		return nil, fmt.Errorf("%w: packageName is required", ErrOverride)
	}
	req.Reason = cleanReason

	body, err := json.Marshal(req)
	if err != nil {
		return nil, fmt.Errorf("encode package override request: %w", err)
	}
	data, err := doPkgFirewallJSON(ctx, client, http.MethodPost, "/pkgfirewall/overrides", nil, body, ErrOverride)
	if err != nil {
		return nil, err
	}

	var out OverrideRecord
	trimmed := bytes.TrimSpace(data)
	if len(trimmed) > 0 {
		var wrapped struct {
			Override *OverrideRecord `json:"override"`
			Event    *OverrideRecord `json:"event"`
		}
		if json.Unmarshal(trimmed, &wrapped) == nil {
			if wrapped.Override != nil {
				normalizeOverrideRecord(wrapped.Override)
				return wrapped.Override, nil
			}
			if wrapped.Event != nil {
				normalizeOverrideRecord(wrapped.Event)
				return wrapped.Event, nil
			}
		}
		_ = json.Unmarshal(trimmed, &out)
	}
	if out.Ecosystem == "" {
		out.Ecosystem = req.Ecosystem
		out.PackageName = req.PackageName
		out.Name = req.PackageName
		out.PackageVersion = req.PackageVersion
		out.Rule = req.Rule
		out.Reason = req.Reason
	}
	normalizeOverrideRecord(&out)
	return &out, nil
}

// ListOverrides fetches recent break-glass overrides from GET /pkgfirewall/overrides.
func ListOverrides(ctx context.Context, client *api.Client, limit int) ([]OverrideRecord, error) {
	if client == nil || client.BaseURL == "" {
		return nil, fmt.Errorf("%w: sign in to Nullify to list overrides", ErrListOverrides)
	}
	params := map[string]string{}
	if limit > 0 {
		params["limit"] = strconv.Itoa(limit)
	}
	data, err := doPkgFirewallJSON(ctx, client, http.MethodGet, "/pkgfirewall/overrides", params, nil, ErrListOverrides)
	if err != nil {
		return nil, err
	}
	var wrapped struct {
		Overrides []OverrideRecord `json:"overrides"`
		Events    []OverrideRecord `json:"events"`
		Items     []OverrideRecord `json:"items"`
	}
	var list []OverrideRecord
	if err := json.Unmarshal(data, &wrapped); err == nil {
		switch {
		case wrapped.Overrides != nil:
			list = wrapped.Overrides
		case wrapped.Events != nil:
			list = wrapped.Events
		case wrapped.Items != nil:
			list = wrapped.Items
		}
	}
	if list == nil {
		var direct []OverrideRecord
		if err := json.Unmarshal(data, &direct); err == nil {
			list = direct
		} else {
			list = []OverrideRecord{}
		}
	}
	for i := range list {
		normalizeOverrideRecord(&list[i])
	}
	return list, nil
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
	data, err := doPkgFirewallJSON(ctx, client, http.MethodGet, "/pkgfirewall/policy", nil, nil, ErrFirewall)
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

	respBody, err := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
	if err != nil {
		return nil, fmt.Errorf("%w: %w", baseErr, err)
	}
	if resp.StatusCode == http.StatusUnauthorized || resp.StatusCode == http.StatusForbidden {
		return nil, fmt.Errorf("%w: Nullify %w (HTTP %d)", baseErr, ErrAccessRefused, resp.StatusCode)
	}
	if resp.StatusCode == http.StatusNotFound {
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
