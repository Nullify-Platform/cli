// Package topagent implements the stateless CLI top-level client agent, its
// direct AI Gateway client, TUI/platform/daemon tool set, and real-time voice
// mode.
package topagent

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"golang.org/x/sync/singleflight"
)

const (
	tokenMintPath         = "/auth/ai-gateway/token"
	anthropicMessagesPath = "/anthropic/v1/messages"
	anthropicAPIVersion   = "2023-06-01"
	usageSourceHeader     = "X-Nullify-Usage-Source"
	usageSourceTopAgent   = "cli_topagent"

	defaultTokenTTL       = 15 * time.Minute
	defaultRefreshSkew    = 2 * time.Minute
	defaultHTTPTimeout    = 2 * time.Minute
	defaultMintTimeout    = 30 * time.Second
	defaultMaxTokens      = 4096
	defaultFallbackModel  = "claude-haiku-4-5"
	maxGatewayBodyBytes   = 8 << 20
	maxMintBodyBytes      = 1 << 20
	maxErrorSnippetLength = 512
)

// GatewayToken is the short-lived AI Gateway credential returned by
// POST /auth/ai-gateway/token.
type GatewayToken struct {
	Token         string    `json:"token"`
	ExpiresAt     time.Time `json:"expiresAt"`
	GatewayURL    string    `json:"gatewayUrl"`
	AllowedModels []string  `json:"allowedModels"`
	UserID        string    `json:"userId,omitempty"`
	TenantID      string    `json:"tenantId,omitempty"`
}

// ValidAt reports whether the token is usable at now with skew margin remaining.
func (t GatewayToken) ValidAt(now time.Time, skew time.Duration) bool {
	if strings.TrimSpace(t.Token) == "" || t.ExpiresAt.IsZero() {
		return false
	}
	return now.Add(skew).Before(t.ExpiresAt)
}

// ContentBlock represents a single Anthropic Messages content block.
type ContentBlock struct {
	Type      string          `json:"type"`
	Text      string          `json:"text,omitempty"`
	ID        string          `json:"id,omitempty"`
	Name      string          `json:"name,omitempty"`
	Input     json.RawMessage `json:"input,omitempty"`
	ToolUseID string          `json:"tool_use_id,omitempty"`
	Content   string          `json:"content,omitempty"`
	IsError   bool            `json:"is_error,omitempty"`
}

// Message is one conversation turn in an Anthropic Messages API request.
type Message struct {
	Role    string         `json:"role"`
	Content []ContentBlock `json:"content"`
}

// ToolSpec describes a tool exposed to the model.
type ToolSpec struct {
	Name        string          `json:"name"`
	Description string          `json:"description"`
	InputSchema json.RawMessage `json:"input_schema"`
}

// MessagesRequest is the request payload for POST ${gatewayUrl}/anthropic/v1/messages.
type MessagesRequest struct {
	Model     string     `json:"model"`
	MaxTokens int        `json:"max_tokens"`
	System    string     `json:"system,omitempty"`
	Messages  []Message  `json:"messages"`
	Tools     []ToolSpec `json:"tools,omitempty"`
}

// Usage reports token usage returned by the Messages API.
type Usage struct {
	InputTokens  int `json:"input_tokens"`
	OutputTokens int `json:"output_tokens"`
}

// MessagesResponse is the decoded reply from POST ${gatewayUrl}/anthropic/v1/messages.
type MessagesResponse struct {
	ID         string         `json:"id"`
	Type       string         `json:"type"`
	Role       string         `json:"role"`
	Model      string         `json:"model"`
	Content    []ContentBlock `json:"content"`
	StopReason string         `json:"stop_reason"`
	Usage      Usage          `json:"usage"`
}

// MessagesClient executes one Anthropic Messages API turn.
type MessagesClient interface {
	CreateMessage(ctx context.Context, req MessagesRequest) (MessagesResponse, error)
}

// GatewayError describes an HTTP failure returned by the AI Gateway or token mint route.
type GatewayError struct {
	StatusCode int
	Endpoint   string
	Message    string
}

func (e *GatewayError) Error() string {
	if e.Message != "" {
		return fmt.Sprintf("ai gateway %s returned HTTP %d: %s", e.Endpoint, e.StatusCode, e.Message)
	}
	return fmt.Sprintf("ai gateway %s returned HTTP %d", e.Endpoint, e.StatusCode)
}

// GatewayConfig configures a direct AI Gateway client.
type GatewayConfig struct {
	// BaseURL is the Nullify API base URL used to call POST /auth/ai-gateway/token.
	BaseURL string
	// AuthToken returns the user's bearer token for minting gateway tokens.
	// Optional when APIHTTPClient already attaches user authentication headers.
	AuthToken func(ctx context.Context) (string, error)
	// QueryParams are optional tenant or organisation query parameters for the mint request.
	QueryParams map[string]string
	// APIHTTPClient executes POST /auth/ai-gateway/token.
	APIHTTPClient *http.Client
	// HTTPClient executes POST ${gatewayUrl}/anthropic/v1/messages.
	HTTPClient *http.Client
	// Model overrides automatic selection from allowedModels when set and not "auto".
	Model string
	// MaxTokens sets the default max_tokens when a request leaves it zero.
	MaxTokens int
	// RefreshSkew controls how early before expiresAt a cached token is renewed.
	RefreshSkew time.Duration
	// UserAgent is sent on outbound requests when non-empty.
	UserAgent string
	// Now overrides time.Now for testing.
	Now func() time.Time
}

// GatewayClient mints and caches short-lived AI Gateway tokens and invokes
// POST ${gatewayUrl}/anthropic/v1/messages directly.
type GatewayClient struct {
	baseURL       string
	authToken     func(ctx context.Context) (string, error)
	queryParams   map[string]string
	apiHTTPClient *http.Client
	httpClient    *http.Client
	model         string
	maxTokens     int
	refreshSkew   time.Duration
	userAgent     string
	now           func() time.Time

	mu     sync.Mutex
	cached GatewayToken
	group  singleflight.Group
}

// NewGatewayClient builds a GatewayClient from cfg.
func NewGatewayClient(cfg GatewayConfig) (*GatewayClient, error) {
	baseURL := strings.TrimRight(strings.TrimSpace(cfg.BaseURL), "/")
	if baseURL == "" {
		return nil, errors.New("topagent gateway client requires BaseURL")
	}

	noRedirect := func(*http.Request, []*http.Request) error {
		return http.ErrUseLastResponse
	}
	apiHTTP := cfg.APIHTTPClient
	if apiHTTP == nil {
		apiHTTP = &http.Client{Timeout: defaultMintTimeout, CheckRedirect: noRedirect}
	} else if apiHTTP.CheckRedirect == nil {
		cloned := *apiHTTP
		cloned.CheckRedirect = noRedirect
		apiHTTP = &cloned
	}
	gwHTTP := cfg.HTTPClient
	if gwHTTP == nil {
		gwHTTP = &http.Client{Timeout: defaultHTTPTimeout, CheckRedirect: noRedirect}
	} else if gwHTTP.CheckRedirect == nil {
		cloned := *gwHTTP
		cloned.CheckRedirect = noRedirect
		gwHTTP = &cloned
	}
	skew := cfg.RefreshSkew
	if skew <= 0 {
		skew = defaultRefreshSkew
	}
	maxTokens := cfg.MaxTokens
	if maxTokens <= 0 {
		maxTokens = defaultMaxTokens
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

	return &GatewayClient{
		baseURL:       baseURL,
		authToken:     cfg.AuthToken,
		queryParams:   qp,
		apiHTTPClient: apiHTTP,
		httpClient:    gwHTTP,
		model:         strings.TrimSpace(cfg.Model),
		maxTokens:     maxTokens,
		refreshSkew:   skew,
		userAgent:     strings.TrimSpace(cfg.UserAgent),
		now:           now,
	}, nil
}

// Token returns a valid cached AI Gateway token or mints a fresh one via
// POST /auth/ai-gateway/token. Concurrent renewals collapse through singleflight.
func (c *GatewayClient) Token(ctx context.Context) (GatewayToken, error) {
	if err := ctx.Err(); err != nil {
		return GatewayToken{}, err
	}

	c.mu.Lock()
	cached := c.cached
	valid := cached.ValidAt(c.now(), c.refreshSkew)
	c.mu.Unlock()
	if valid {
		return cached, nil
	}

	return c.mintSingleflight(ctx, false)
}

// InvalidateToken clears the cached AI Gateway token so the next call mints a new one.
func (c *GatewayClient) InvalidateToken() {
	c.mu.Lock()
	c.cached = GatewayToken{}
	c.mu.Unlock()
}

// SelectFastModel picks a fast default Anthropic-compatible model from allowed.
func SelectFastModel(allowed []string) string {
	var clean []string
	for _, m := range allowed {
		if s := strings.TrimSpace(m); s != "" {
			clean = append(clean, s)
		}
	}
	if len(clean) == 0 {
		return defaultFallbackModel
	}
	for _, m := range clean {
		lower := strings.ToLower(m)
		if strings.Contains(lower, "claude") && strings.Contains(lower, "haiku") {
			return m
		}
	}
	for _, m := range clean {
		lower := strings.ToLower(m)
		if strings.Contains(lower, "claude") && strings.Contains(lower, "sonnet") {
			return m
		}
	}
	for _, m := range clean {
		if strings.Contains(strings.ToLower(m), "claude") {
			return m
		}
	}
	return clean[0]
}

// CreateMessage sends an Anthropic Messages API request to
// POST ${gatewayUrl}/anthropic/v1/messages, retrying once with a refreshed token on 401.
func (c *GatewayClient) CreateMessage(ctx context.Context, req MessagesRequest) (MessagesResponse, error) {
	if err := ctx.Err(); err != nil {
		return MessagesResponse{}, err
	}

	tok, err := c.Token(ctx)
	if err != nil {
		return MessagesResponse{}, err
	}

	resp, err := c.doMessage(ctx, tok, req)
	var gwErr *GatewayError
	if errors.As(err, &gwErr) && gwErr.StatusCode == http.StatusUnauthorized {
		c.InvalidateToken()
		refreshed, refreshErr := c.mintSingleflight(ctx, true)
		if refreshErr != nil {
			return MessagesResponse{}, refreshErr
		}
		return c.doMessage(ctx, refreshed, req)
	}
	return resp, err
}

func (c *GatewayClient) doMessage(ctx context.Context, tok GatewayToken, req MessagesRequest) (MessagesResponse, error) {
	payload := req
	if payload.Model == "" || strings.EqualFold(payload.Model, "auto") {
		if c.model != "" && !strings.EqualFold(c.model, "auto") {
			payload.Model = c.model
		} else {
			payload.Model = SelectFastModel(tok.AllowedModels)
		}
	}
	if payload.MaxTokens <= 0 {
		payload.MaxTokens = c.maxTokens
	}

	bodyBytes, err := json.Marshal(payload)
	if err != nil {
		return MessagesResponse{}, fmt.Errorf("encode messages request: %w", err)
	}

	endpoint := messagesEndpoint(tok.GatewayURL, c.baseURL)
	if err := validateGatewayURL(endpoint); err != nil {
		return MessagesResponse{}, err
	}
	httpReq, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, bytes.NewReader(bodyBytes))
	if err != nil {
		return MessagesResponse{}, fmt.Errorf("create messages request: %w", err)
	}
	httpReq.Header.Set("Content-Type", "application/json")
	httpReq.Header.Set("Accept", "application/json")
	httpReq.Header.Set("X-Api-Key", tok.Token)
	httpReq.Header.Set("anthropic-version", anthropicAPIVersion)
	httpReq.Header.Set(usageSourceHeader, usageSourceTopAgent)
	if c.userAgent != "" {
		httpReq.Header.Set("User-Agent", c.userAgent)
	}

	resp, err := c.httpClient.Do(httpReq)
	if err != nil {
		return MessagesResponse{}, fmt.Errorf("call ai gateway messages: %w", err)
	}
	defer func() { _ = resp.Body.Close() }()

	raw, err := io.ReadAll(io.LimitReader(resp.Body, maxGatewayBodyBytes+1))
	if err != nil {
		return MessagesResponse{}, fmt.Errorf("read ai gateway response: %w", err)
	}
	if len(raw) > maxGatewayBodyBytes {
		return MessagesResponse{}, fmt.Errorf("ai gateway response exceeds %d bytes", maxGatewayBodyBytes)
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return MessagesResponse{}, &GatewayError{
			StatusCode: resp.StatusCode,
			Endpoint:   anthropicMessagesPath,
			Message:    extractGatewayErrorMessage(raw),
		}
	}

	var out MessagesResponse
	if err := json.Unmarshal(raw, &out); err != nil {
		return MessagesResponse{}, fmt.Errorf("decode ai gateway messages response: %w", err)
	}
	return out, nil
}

func (c *GatewayClient) mintSingleflight(ctx context.Context, force bool) (GatewayToken, error) {
	for attempt := range 2 {
		v, err, shared := c.group.Do("mint", func() (any, error) {
			if !force {
				c.mu.Lock()
				cached := c.cached
				valid := cached.ValidAt(c.now(), c.refreshSkew)
				c.mu.Unlock()
				if valid {
					return cached, nil
				}
			}

			tok, err := c.mint(ctx)
			if err != nil {
				return GatewayToken{}, err
			}
			c.mu.Lock()
			c.cached = tok
			c.mu.Unlock()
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

func (c *GatewayClient) mint(ctx context.Context) (GatewayToken, error) {
	endpoint := c.baseURL + tokenMintPath
	if len(c.queryParams) > 0 {
		u, err := url.Parse(endpoint)
		if err != nil {
			return GatewayToken{}, fmt.Errorf("build token mint url: %w", err)
		}
		q := u.Query()
		for k, v := range c.queryParams {
			q.Set(k, v)
		}
		u.RawQuery = q.Encode()
		endpoint = u.String()
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, http.NoBody)
	if err != nil {
		return GatewayToken{}, fmt.Errorf("create token mint request: %w", err)
	}
	req.Header.Set("Accept", "application/json")
	if c.userAgent != "" {
		req.Header.Set("User-Agent", c.userAgent)
	}
	if c.authToken != nil {
		bearer, err := c.authToken(ctx)
		if err != nil {
			return GatewayToken{}, fmt.Errorf("resolve auth token for ai gateway: %w", err)
		}
		if strings.TrimSpace(bearer) != "" {
			req.Header.Set("Authorization", "Bearer "+strings.TrimSpace(bearer))
		}
	}

	resp, err := c.apiHTTPClient.Do(req)
	if err != nil {
		return GatewayToken{}, fmt.Errorf("mint ai gateway token: %w", err)
	}
	defer func() { _ = resp.Body.Close() }()

	body, err := io.ReadAll(io.LimitReader(resp.Body, maxMintBodyBytes))
	if err != nil {
		return GatewayToken{}, fmt.Errorf("read ai gateway token response: %w", err)
	}
	if resp.StatusCode != http.StatusOK && resp.StatusCode != http.StatusCreated {
		return GatewayToken{}, &GatewayError{
			StatusCode: resp.StatusCode,
			Endpoint:   tokenMintPath,
			Message:    extractGatewayErrorMessage(body),
		}
	}

	var tok GatewayToken
	if err := json.Unmarshal(body, &tok); err != nil {
		return GatewayToken{}, fmt.Errorf("decode ai gateway token response: %w", err)
	}
	if strings.TrimSpace(tok.Token) == "" {
		return GatewayToken{}, errors.New("ai gateway token response missing token")
	}
	if tok.ExpiresAt.IsZero() {
		tok.ExpiresAt = c.now().Add(defaultTokenTTL)
	}
	tok.GatewayURL = strings.TrimRight(strings.TrimSpace(tok.GatewayURL), "/")
	if tok.GatewayURL == "" {
		tok.GatewayURL = c.baseURL
	}
	if err := validateGatewayURL(tok.GatewayURL); err != nil {
		return GatewayToken{}, err
	}
	return tok, nil
}

func validateGatewayURL(raw string) error {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || u.Host == "" || u.User != nil {
		return fmt.Errorf("invalid ai gateway url %q", raw)
	}
	switch strings.ToLower(u.Scheme) {
	case "https":
		return nil
	case "http":
		host := u.Hostname()
		if host == "127.0.0.1" || host == "::1" {
			return nil
		}
		return fmt.Errorf("ai gateway url %q must use https (http is only allowed for loopback)", raw)
	default:
		return fmt.Errorf("ai gateway url %q has unsupported scheme %q", raw, u.Scheme)
	}
}

func messagesEndpoint(gatewayURL, fallbackBaseURL string) string {
	base := strings.TrimRight(strings.TrimSpace(gatewayURL), "/")
	if base == "" {
		base = strings.TrimRight(strings.TrimSpace(fallbackBaseURL), "/")
	}
	if strings.HasSuffix(base, anthropicMessagesPath) {
		return base
	}
	return base + anthropicMessagesPath
}

func extractGatewayErrorMessage(body []byte) string {
	trimmed := strings.TrimSpace(string(body))
	if trimmed == "" {
		return ""
	}
	var payload struct {
		Message string `json:"message"`
		Error   any    `json:"error"`
	}
	if err := json.Unmarshal(body, &payload); err == nil {
		if payload.Message != "" {
			return payload.Message
		}
		switch v := payload.Error.(type) {
		case string:
			if v != "" {
				return v
			}
		case map[string]any:
			if msg, ok := v["message"].(string); ok && msg != "" {
				return msg
			}
		}
	}
	if len(trimmed) > maxErrorSnippetLength {
		return trimmed[:maxErrorSnippetLength]
	}
	return trimmed
}
