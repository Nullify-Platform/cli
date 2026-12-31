package operator

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"strings"
	"time"
	"unicode/utf8"
)

// InstallState is the answer of GET /admin/install of a self-hosted install:
// its release, licence, limits, modes, usage reports, update channel,
// vulnerability data, migrations and maintenance lock. A part that the install
// cannot read has its Error set.
type InstallState struct {
	Release struct {
		Version string `json:"version"`
	} `json:"release"`
	License     InstallLicense     `json:"license"`
	Limits      []InstallLimit     `json:"limits"`
	Modes       InstallModes       `json:"modes"`
	UsageReport InstallUsageReport `json:"usageReport"`
	Update      InstallUpdate      `json:"update"`
	VulnData    InstallVulnData    `json:"vulnData"`
	Migrations  InstallMigrations  `json:"migrations"`
	Maintenance InstallMaintenance `json:"maintenance"`
	// LicenseSync is nil for a release that does not report it.
	LicenseSync *InstallLicenseSync `json:"licenseSync"`
	// ExpiringTokens are the organization API tokens expiring within 7 days.
	ExpiringTokens  *InstallExpiringTokens `json:"expiringTokens,omitempty"`
	CheckedAt       *time.Time             `json:"checkedAt,omitempty"`
	HealthChecklist []InstallHealthCheck   `json:"healthChecklist,omitempty"`
	WebhookHost     string                 `json:"webhookHost,omitempty"`
}

// InstallExpiringTokens lists organization API tokens expiring soon.
type InstallExpiringTokens struct {
	Tokens []InstallExpiringToken `json:"tokens"`
	Error  string                 `json:"error,omitempty"`
}

// InstallExpiringToken is one organization API token that expires soon.
type InstallExpiringToken struct {
	ServiceAccountName string    `json:"serviceAccountName"`
	ExpiresAt          time.Time `json:"expiresAt"`
}

// InstallHealthCheck is one server-side health checklist entry from GET /admin/install.
type InstallHealthCheck struct {
	ID                 string    `json:"id"`
	Category           string    `json:"category"`
	Title              string    `json:"title"`
	Status             string    `json:"status"`
	Summary            string    `json:"summary"`
	Detail             string    `json:"detail,omitempty"`
	RemediationCommand string    `json:"remediationCommand,omitempty"`
	CheckedAt          time.Time `json:"checkedAt"`
}

// InstallLicense is the verified licence of the install.
type InstallLicense struct {
	// State is active, grace, read_only or unlicensed.
	State        string     `json:"state"`
	Reason       string     `json:"reason,omitempty"`
	ID           string     `json:"id,omitempty"`
	Customer     string     `json:"customer,omitempty"`
	Plan         string     `json:"plan,omitempty"`
	InstallID    string     `json:"installId,omitempty"`
	NotBefore    *time.Time `json:"notBefore,omitempty"`
	ExpiresAt    *time.Time `json:"expiresAt,omitempty"`
	GraceEndsAt  *time.Time `json:"graceEndsAt,omitempty"`
	Products     []string   `json:"products"`
	Connectivity string     `json:"connectivity,omitempty"`
	Region       string     `json:"region,omitempty"`
	AISource     string     `json:"aiSource,omitempty"`
	BillingModes []string   `json:"billingModes"`
	AIModes      []string   `json:"aiModes"`
}

// InstallLimit is one limit of the licence and its use. Limit zero is no
// limit; Used is nil when the install cannot count it.
type InstallLimit struct {
	Name   string   `json:"name"`
	Limit  float64  `json:"limit"`
	Used   *float64 `json:"used,omitempty"`
	Error  string   `json:"error,omitempty"`
	Period string   `json:"period,omitempty"`
}

// InstallModes are the billing and AI modes of the install.
type InstallModes struct {
	Billing  string `json:"billing"`
	AI       string `json:"ai"`
	CloudURL string `json:"cloudUrl,omitempty"`
}

// InstallUsageReport is the state of the usage reports to Nullify.
type InstallUsageReport struct {
	LastAcknowledgedAt *time.Time `json:"lastAcknowledgedAt,omitempty"`
	PendingDays        int64      `json:"pendingDays"`
	OldestPendingStart *time.Time `json:"oldestPendingStart,omitempty"`
	// MaxAgeHours is how long the licence allows no acknowledged usage report. Zero is no limit.
	MaxAgeHours int64 `json:"maxAgeHours,omitempty"`
	// OverdueAt is when the licence stops new AI work without a further acknowledged usage report.
	OverdueAt *time.Time `json:"overdueAt,omitempty"`
	Error     string     `json:"error,omitempty"`
}

// InstallLicenseSync is the last sync of the licence of a connected install from Nullify. Next is the step
// that the operator takes, or empty.
type InstallLicenseSync struct {
	Enabled          bool       `json:"enabled"`
	At               *time.Time `json:"at,omitempty"`
	Result           string     `json:"result,omitempty"`
	LicenseID        string     `json:"licenseId,omitempty"`
	PendingLicenseID string     `json:"pendingLicenseId,omitempty"`
	Message          string     `json:"message,omitempty"`
	Next             string     `json:"next,omitempty"`
	CredentialEndsAt *time.Time `json:"credentialEndsAt,omitempty"`
	Error            string     `json:"error,omitempty"`
}

// InstallReleaseNotice is what the signed release index says about the installed release.
type InstallReleaseNotice struct {
	State              string     `json:"state"`
	Withdrawn          string     `json:"withdrawn,omitempty"`
	SecurityFix        bool       `json:"securityFix,omitempty"`
	SecurityFixVersion string     `json:"securityFixVersion,omitempty"`
	ReadAt             *time.Time `json:"readAt,omitempty"`
	LastReadFailed     bool       `json:"lastReadFailed,omitempty"`
}

// InstallUpdate is the release channel that Nullify sent with the last usage
// report acknowledgement.
type InstallUpdate struct {
	LatestVersion       string                `json:"latestVersion,omitempty"`
	MinSupportedVersion string                `json:"minSupportedVersion,omitempty"`
	CheckedAt           *time.Time            `json:"checkedAt,omitempty"`
	Available           bool                  `json:"available"`
	Unsupported         bool                  `json:"unsupported"`
	Error               string                `json:"error,omitempty"`
	Notice              *InstallReleaseNotice `json:"notice,omitempty"`
}

// InstallVulnData is the freshness of the vulnerability data.
type InstallVulnData struct {
	Status  string `json:"status,omitempty"`
	Sources []struct {
		Name    string `json:"name"`
		Healthy bool   `json:"healthy"`
		DataAge string `json:"dataAge,omitempty"`
		Error   string `json:"error,omitempty"`
	} `json:"sources"`
	Error string `json:"error,omitempty"`
}

// InstallMigrations tells whether the database has the migrations of the
// release.
type InstallMigrations struct {
	Key     string `json:"key,omitempty"`
	Applied bool   `json:"applied"`
	Error   string `json:"error,omitempty"`
}

// InstallMaintenance is the maintenance lock of the install.
type InstallMaintenance struct {
	Held      bool       `json:"held"`
	Holder    string     `json:"holder,omitempty"`
	RenewedAt *time.Time `json:"renewedAt,omitempty"`
	Error     string     `json:"error,omitempty"`
}

// Errors of the API plane.
var (
	// ErrNoAPIRoute is returned when the API of the install has no
	// GET /admin/install: an older release, or not a self-hosted install.
	ErrNoAPIRoute = errors.New("the API has no GET /admin/install (an older release, or not a self-hosted install)")
	// ErrAPIAuth is returned when the API refuses the token.
	ErrAPIAuth = errors.New("the API refused the token")
)

const maxInstallStateBytes = 1 << 20

// installState calls GET /admin/install of the install at s.g.host.
func (s *settings) installState(ctx context.Context) (*InstallState, error) {
	if s.g.host == "" {
		return nil, fmt.Errorf("%w: no --host and no host in the install profile", ErrInvalidOption)
	}
	credentials := s.opts.API
	if credentials == nil {
		credentials = defaultAPICredentials
	}
	base, token, err := credentials(ctx, s.g.host)
	if err != nil {
		return nil, err
	}
	endpoint, err := url.JoinPath(base, "admin", "install")
	if err != nil {
		return nil, fmt.Errorf("%w: API address %q: %w", ErrInvalidOption, base, err)
	}

	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Accept", "application/json")
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	client := &http.Client{Timeout: 30 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	resp, err := client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("GET %s: %w", endpoint, err)
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxInstallStateBytes))
	if err != nil {
		return nil, fmt.Errorf("GET %s: %w", endpoint, err)
	}

	switch {
	case resp.StatusCode == http.StatusNotFound || resp.StatusCode == http.StatusMethodNotAllowed:
		return nil, ErrNoAPIRoute
	case resp.StatusCode == http.StatusForbidden:
		msg, code := apiErrorDetail(body)
		if strings.EqualFold(strings.TrimSpace(resp.Header.Get("X-Nullify-Licence-State")), "read_only") {
			detail := firstNonEmpty(msg, code, "licence is read-only (only administrators can sign in)")
			return nil, fmt.Errorf("%w: GET %s: %s: %s", ErrAPIAuth, endpoint, resp.Status, detail)
		}
		if isLicenseRestrictedError(msg, code) {
			return nil, fmt.Errorf("%w: GET %s: %s: %s", ErrAPIAuth, endpoint, resp.Status, firstNonEmpty(msg, code))
		}
		return nil, fmt.Errorf("%w: GET %s: %s (the token needs config:read)", ErrAPIAuth, endpoint, resp.Status)
	case resp.StatusCode == http.StatusUnauthorized:
		return nil, fmt.Errorf("%w: GET %s: %s (the token needs config:read)", ErrAPIAuth, endpoint, resp.Status)
	case resp.StatusCode != http.StatusOK:
		return nil, fmt.Errorf("GET %s: %s", endpoint, resp.Status)
	}
	var state InstallState
	if err := json.Unmarshal(body, &state); err != nil {
		return nil, fmt.Errorf("decode GET %s: %w", endpoint, err)
	}
	return &state, nil
}

// apiErrorDetail extracts a short error message and code from a JSON or plain-text API error body.
func apiErrorDetail(body []byte) (message, code string) {
	trimmed := strings.TrimSpace(string(body))
	if trimmed == "" || trimmed == "{}" || trimmed == "[]" {
		return "", ""
	}
	var payload struct {
		Error   any    `json:"error"`
		Message string `json:"message"`
		Detail  string `json:"detail"`
		Code    string `json:"code"`
	}
	if err := json.Unmarshal(body, &payload); err == nil {
		code = strings.TrimSpace(payload.Code)
		message = firstNonEmpty(strings.TrimSpace(payload.Message), strings.TrimSpace(payload.Detail))
		switch e := payload.Error.(type) {
		case string:
			message = firstNonEmpty(message, strings.TrimSpace(e))
		case map[string]any:
			if m, ok := e["message"].(string); ok {
				message = firstNonEmpty(message, strings.TrimSpace(m))
			}
			if c, ok := e["code"].(string); ok {
				code = firstNonEmpty(code, strings.TrimSpace(c))
			}
		}
		return sanitizeAPIError(message), code
	}
	if strings.HasPrefix(trimmed, "<") {
		return "", ""
	}
	return sanitizeAPIError(trimmed), ""
}

func sanitizeAPIError(text string) string {
	clean := strings.Join(strings.Fields(text), " ")
	const maxLen = 256
	if len(clean) <= maxLen {
		return clean
	}
	cut := maxLen
	for cut > 0 && !utf8.RuneStart(clean[cut]) {
		cut--
	}
	return clean[:cut]
}

// isLicenseRestrictedError reports whether a 403 error message or code indicates
// that the install restricted access because of its licence state rather than a missing token scope.
func isLicenseRestrictedError(message, code string) bool {
	combined := strings.ToLower(message + " " + code)
	if strings.TrimSpace(combined) == "" {
		return false
	}
	for _, needle := range []string{"license", "licence", "read-only", "read_only", "only administrators", "only admins", "admins only", "admins-only"} {
		if strings.Contains(combined, needle) {
			return true
		}
	}
	return false
}

// defaultAPICredentials uses https://<host> and $NULLIFY_TOKEN.
func defaultAPICredentials(_ context.Context, host string) (string, string, error) {
	base, err := apiBaseURL(host)
	if err != nil {
		return "", "", err
	}
	return base, os.Getenv("NULLIFY_TOKEN"), nil
}

// apiBaseURL returns host as an https URL without a trailing slash.
func apiBaseURL(host string) (string, error) {
	raw := strings.TrimSpace(host)
	if !strings.Contains(raw, "://") {
		raw = "https://" + raw
	}
	u, err := url.Parse(raw)
	if err != nil || u.Scheme != "https" || u.Host == "" || u.User != nil {
		return "", fmt.Errorf("%w: --host %q must be an https address", ErrInvalidOption, host)
	}
	u.RawQuery, u.Fragment = "", ""
	return strings.TrimSuffix(u.String(), "/"), nil
}

// checkHost refuses a cluster whose public API address is not --host, so a
// command never mixes the API of one install with the cluster of another.
func (s *settings) checkHost(clusterAPI string) error {
	if s.g.host == "" || clusterAPI == "" {
		return nil
	}
	want, err := apiBaseURL(s.g.host)
	if err != nil {
		return err
	}
	got, err := apiBaseURL(clusterAPI)
	if err != nil {
		return fmt.Errorf("%w: the release of this kubeconfig context records the API address %q, which is not an https address, so it cannot be compared with --host %s", ErrInvalidOption, clusterAPI, want)
	}
	if !strings.EqualFold(want, got) {
		return fmt.Errorf("%w: the release of this kubeconfig context serves %s, not --host %s; check --install, --kube-context and --host", ErrInvalidOption, got, want)
	}
	return nil
}
