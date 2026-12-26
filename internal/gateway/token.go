package gateway

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"

	"golang.org/x/sync/singleflight"

	"github.com/nullify-platform/cli/internal/instance"
)

const (
	defaultRefreshSkew      = 2 * time.Minute
	defaultFallbackTokenTTL = 5 * time.Minute
	defaultMintTimeout      = 30 * time.Second
	maxMintResponseBytes    = 1 << 20
	tokenMintEndpointPath   = "/auth/ai-gateway/token"
)

// GatewayToken is the short-lived token minted by POST /auth/ai-gateway/token.
type GatewayToken struct {
	Token      string    `json:"token"`
	ExpiresAt  time.Time `json:"expiresAt"`
	GatewayURL string    `json:"gatewayUrl"`
	// AllowedModels is the policy of the organization. It is empty when every model is allowed.
	AllowedModels []string `json:"allowedModels"`
	// ServedModels are the models that this person can use, the default first.
	ServedModels []string `json:"servedModels"`
	UserID       string   `json:"userId"`
	TenantID     string   `json:"tenantId"`
}

// ValidAt reports whether the token is non-empty, has an expiry, and has at least skew remaining before expiry.
func (t GatewayToken) ValidAt(now time.Time, skew time.Duration) bool {
	if t.Token == "" || t.ExpiresAt.IsZero() {
		return false
	}
	return now.Add(skew).Before(t.ExpiresAt)
}

// TokenManagerConfig configures a TokenManager.
type TokenManagerConfig struct {
	// BaseURL is the Nullify API base URL (for example https://api.acme.nullify.ai).
	// When empty, Host is mapped via instance.BaseURL.
	BaseURL string
	// Host is the Nullify instance host used when BaseURL is empty.
	Host string
	// AuthToken returns the user's Nullify bearer token used to mint gateway tokens.
	AuthToken func(ctx context.Context) (string, error)
	// QueryParams are optional organisation query parameters appended to the mint request.
	QueryParams map[string]string
	// HTTPClient performs the token mint request. Defaults to a 30s timeout client.
	HTTPClient *http.Client
	// RefreshSkew is how far before ExpiresAt the manager proactively refreshes. Defaults to 2m.
	RefreshSkew time.Duration
	// Now returns the current clock time. Defaults to time.Now.
	Now func() time.Time
	// UserAgent is sent on mint requests when non-empty.
	UserAgent string
}

// TokenManager mints, caches, and proactively refreshes short-lived AI Gateway JWTs.
// Concurrent refresh attempts collapse through singleflight.
type TokenManager struct {
	baseURL     string
	authToken   func(ctx context.Context) (string, error)
	queryParams map[string]string
	httpClient  *http.Client
	refreshSkew time.Duration
	now         func() time.Time
	userAgent   string

	mu     sync.Mutex
	cached GatewayToken
	group  singleflight.Group
}

// NewTokenManager builds a TokenManager from cfg.
func NewTokenManager(cfg TokenManagerConfig) (*TokenManager, error) {
	baseURL := strings.TrimRight(strings.TrimSpace(cfg.BaseURL), "/")
	if baseURL == "" && strings.TrimSpace(cfg.Host) != "" {
		baseURL = strings.TrimRight(instance.BaseURL(strings.TrimSpace(cfg.Host)), "/")
	}
	if baseURL == "" {
		return nil, fmt.Errorf("gateway token manager requires BaseURL or Host")
	}
	if cfg.AuthToken == nil {
		return nil, fmt.Errorf("gateway token manager requires AuthToken provider")
	}

	httpClient := cfg.HTTPClient
	if httpClient == nil {
		httpClient = &http.Client{Timeout: defaultMintTimeout}
	}
	skew := cfg.RefreshSkew
	if skew <= 0 {
		skew = defaultRefreshSkew
	}
	now := cfg.Now
	if now == nil {
		now = time.Now
	}

	var qp map[string]string
	if len(cfg.QueryParams) > 0 {
		qp = make(map[string]string, len(cfg.QueryParams))
		for k, v := range cfg.QueryParams {
			qp[k] = v
		}
	}

	return &TokenManager{
		baseURL:     baseURL,
		authToken:   cfg.AuthToken,
		queryParams: qp,
		httpClient:  httpClient,
		refreshSkew: skew,
		now:         now,
		userAgent:   cfg.UserAgent,
	}, nil
}

// Token returns a valid cached gateway JWT or mints a fresh one via singleflight.
func (m *TokenManager) Token(ctx context.Context) (GatewayToken, error) {
	if err := ctx.Err(); err != nil {
		return GatewayToken{}, err
	}

	m.mu.Lock()
	cached := m.cached
	valid := cached.ValidAt(m.now(), m.refreshSkew)
	m.mu.Unlock()
	if valid {
		return cached, nil
	}

	return m.mintSingleflight(ctx, false)
}

// Refresh forces a singleflight token mint, ignoring any cached token.
func (m *TokenManager) Refresh(ctx context.Context) (GatewayToken, error) {
	if err := ctx.Err(); err != nil {
		return GatewayToken{}, err
	}
	m.Invalidate()
	return m.mintSingleflight(ctx, true)
}

// Invalidate clears the cached gateway token.
func (m *TokenManager) Invalidate() {
	m.mu.Lock()
	m.cached = GatewayToken{}
	m.mu.Unlock()
}

// GatewayURL resolves the gateway base URL from the minted token or falls back to BaseURL.
func (m *TokenManager) GatewayURL(ctx context.Context) (string, error) {
	tok, err := m.Token(ctx)
	if err != nil {
		return "", err
	}
	if u := strings.TrimRight(strings.TrimSpace(tok.GatewayURL), "/"); u != "" {
		return u, nil
	}
	return m.baseURL, nil
}

func (m *TokenManager) mintSingleflight(ctx context.Context, force bool) (GatewayToken, error) {
	for attempt := range 2 {
		v, err, shared := m.group.Do("mint", func() (any, error) {
			if !force {
				m.mu.Lock()
				cached := m.cached
				valid := cached.ValidAt(m.now(), m.refreshSkew)
				m.mu.Unlock()
				if valid {
					return cached, nil
				}
			}

			tok, err := m.mint(ctx)
			if err != nil {
				return GatewayToken{}, err
			}

			m.mu.Lock()
			m.cached = tok
			m.mu.Unlock()
			return tok, nil
		})
		if err == nil {
			return v.(GatewayToken), nil
		}
		if shared && attempt == 0 && (errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded)) && ctx.Err() == nil {
			continue
		}
		return GatewayToken{}, err
	}
	return GatewayToken{}, ctx.Err()
}

func (m *TokenManager) mint(ctx context.Context) (GatewayToken, error) {
	authToken, err := m.authToken(ctx)
	if err != nil {
		return GatewayToken{}, fmt.Errorf("%w: %w", ErrNoAuthToken, err)
	}
	if strings.TrimSpace(authToken) == "" {
		return GatewayToken{}, fmt.Errorf("%w: empty auth token", ErrUnauthorized)
	}

	endpoint := m.baseURL + tokenMintEndpointPath
	if len(m.queryParams) > 0 {
		u, err := url.Parse(endpoint)
		if err != nil {
			return GatewayToken{}, fmt.Errorf("build token mint url: %w", err)
		}
		q := u.Query()
		for k, v := range m.queryParams {
			q.Set(k, v)
		}
		u.RawQuery = q.Encode()
		endpoint = u.String()
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, http.NoBody)
	if err != nil {
		return GatewayToken{}, fmt.Errorf("create token mint request: %w", err)
	}
	req.Header.Set("Authorization", "Bearer "+authToken)
	req.Header.Set("Accept", "application/json")
	if m.userAgent != "" {
		req.Header.Set("User-Agent", m.userAgent)
	}

	resp, err := m.httpClient.Do(req)
	if err != nil {
		return GatewayToken{}, fmt.Errorf("mint ai gateway token: %w", err)
	}
	defer resp.Body.Close()

	body, err := io.ReadAll(io.LimitReader(resp.Body, maxMintResponseBytes))
	if err != nil {
		return GatewayToken{}, fmt.Errorf("read ai gateway token response: %w", err)
	}

	if resp.StatusCode != http.StatusOK && resp.StatusCode != http.StatusCreated {
		return GatewayToken{}, classifyGatewayHTTPError(resp.StatusCode, resp.Header, body)
	}

	var tok GatewayToken
	if err := json.Unmarshal(body, &tok); err != nil {
		return GatewayToken{}, fmt.Errorf("decode ai gateway token response: %w", err)
	}
	if strings.TrimSpace(tok.Token) == "" {
		return GatewayToken{}, fmt.Errorf("ai gateway token response missing token")
	}
	if tok.ExpiresAt.IsZero() {
		tok.ExpiresAt = m.now().Add(defaultFallbackTokenTTL)
	}
	tok.GatewayURL = strings.TrimRight(strings.TrimSpace(tok.GatewayURL), "/")
	if tok.GatewayURL == "" {
		tok.GatewayURL = m.baseURL
	}
	return tok, nil
}

func classifyGatewayHTTPError(statusCode int, hdr http.Header, body []byte) error {
	budget := parseBudgetHeaders(hdr)
	msg, code, resetAt, isBudget := parseErrorPayload(body)

	switch statusCode {
	case http.StatusUnauthorized:
		if msg != "" {
			return fmt.Errorf("%w (HTTP %d): %s", ErrUnauthorized, statusCode, msg)
		}
		return fmt.Errorf("%w (HTTP %d)", ErrUnauthorized, statusCode)
	case http.StatusForbidden:
		if isModelNotAllowedError(msg, code) {
			if msg != "" {
				return fmt.Errorf("%w: %w (HTTP %d): %s", ErrForbidden, ErrModelNotAllowed, statusCode, msg)
			}
			return fmt.Errorf("%w: %w (HTTP %d)", ErrForbidden, ErrModelNotAllowed, statusCode)
		}
		if msg != "" {
			return fmt.Errorf("%w (HTTP %d): %s", ErrForbidden, statusCode, msg)
		}
		return fmt.Errorf("%w (HTTP %d)", ErrForbidden, statusCode)
	case http.StatusNotImplemented:
		if msg != "" {
			return fmt.Errorf("%w (HTTP %d): %s", ErrUnavailable, statusCode, msg)
		}
		return fmt.Errorf("%w (HTTP %d)", ErrUnavailable, statusCode)
	case http.StatusPaymentRequired, http.StatusTooManyRequests:
		retryAfter := parseRetryAfter(hdr.Get("Retry-After"))
		return &BudgetError{
			StatusCode:              statusCode,
			Message:                 msg,
			ResetAt:                 resetAt,
			RetryAfter:              retryAfter,
			DailyRemainingCredits:   budget.DailyRemainingCredits,
			MonthlyRemainingCredits: budget.MonthlyRemainingCredits,
			BudgetLimit:             statusCode == http.StatusPaymentRequired || isBudget,
		}
	default:
		if msg != "" {
			return fmt.Errorf("ai gateway returned HTTP %d: %s", statusCode, msg)
		}
		return fmt.Errorf("ai gateway returned HTTP %d", statusCode)
	}
}

func isModelNotAllowedError(msg, code string) bool {
	lowerCode := strings.ToLower(strings.TrimSpace(code))
	if lowerCode == "model_not_allowed" || lowerCode == "model_forbidden" || lowerCode == "disallowed_model" {
		return true
	}
	lowerMsg := strings.ToLower(msg)
	if !strings.Contains(lowerMsg, "model") {
		return false
	}
	for _, needle := range []string{"not allowed", "disallowed", "forbidden", "not permitted", "blocked", "denied"} {
		if strings.Contains(lowerMsg, needle) {
			return true
		}
	}
	return false
}

func parseErrorPayload(body []byte) (msg, code string, resetAt time.Time, isBudget bool) {
	if len(body) == 0 {
		return "", "", time.Time{}, false
	}

	var raw struct {
		Message        string `json:"message"`
		Error          any    `json:"error"`
		Code           string `json:"code"`
		ResetAt        string `json:"resetAt"`
		DailyResetAt   string `json:"dailyResetAt"`
		MonthlyResetAt string `json:"monthlyResetAt"`
	}
	if err := json.Unmarshal(body, &raw); err != nil {
		trimmed := strings.TrimSpace(string(body))
		if len(trimmed) > 256 {
			trimmed = trimmed[:256]
		}
		return trimmed, "", time.Time{}, strings.Contains(strings.ToLower(trimmed), "budget")
	}

	msg = raw.Message
	if msg == "" {
		switch v := raw.Error.(type) {
		case string:
			msg = v
		case map[string]any:
			if m, ok := v["message"].(string); ok {
				msg = m
			}
			if c, ok := v["code"].(string); ok && raw.Code == "" {
				raw.Code = c
			}
			if t, ok := v["type"].(string); ok && raw.Code == "" {
				raw.Code = t
			}
			if r, ok := v["resetAt"].(string); ok && raw.ResetAt == "" {
				raw.ResetAt = r
			}
		}
	}

	for _, candidate := range []string{raw.ResetAt, raw.DailyResetAt, raw.MonthlyResetAt} {
		if candidate == "" {
			continue
		}
		if ts, err := time.Parse(time.RFC3339Nano, candidate); err == nil {
			resetAt = ts
			break
		}
		if ts, err := time.Parse(time.RFC3339, candidate); err == nil {
			resetAt = ts
			break
		}
	}

	lower := strings.ToLower(msg + " " + raw.Code)
	isBudget = strings.Contains(lower, "budget") || strings.Contains(lower, "quota") || strings.Contains(lower, "spending")
	return msg, raw.Code, resetAt, isBudget
}

func parseRetryAfter(val string) time.Duration {
	val = strings.TrimSpace(val)
	if val == "" {
		return 0
	}
	if secs, err := strconv.Atoi(val); err == nil && secs > 0 {
		return time.Duration(secs) * time.Second
	}
	if ts, err := http.ParseTime(val); err == nil {
		if d := time.Until(ts); d > 0 {
			return d
		}
	}
	return 0
}
