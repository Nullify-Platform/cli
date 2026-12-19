package sandboxcli

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/nullify-platform/cli/internal/api"
	"github.com/nullify-platform/cli/internal/apierror"
	"github.com/nullify-platform/cli/internal/client"
)

// Client communicates with Nullify's /manager/sandboxes endpoints.
type Client struct {
	Host          string
	BaseURL       string
	Token         string
	DefaultParams map[string]string
	HTTPClient    client.HTTPClient
	UserAgent     string
}

// NewClient constructs a sandbox API client from a NullifyClient and default query parameters.
func NewClient(nc *client.NullifyClient, defaultParams map[string]string) *Client {
	var httpClient client.HTTPClient
	var host, baseURL, token string
	if nc != nil {
		host = nc.Host
		baseURL = strings.TrimRight(nc.BaseURL, "/")
		token = nc.Token
		httpClient = nc.HttpClient
	}
	if httpClient == nil {
		httpClient = &http.Client{Timeout: 30 * time.Second}
	}
	return &Client{
		Host:          host,
		BaseURL:       baseURL,
		Token:         token,
		DefaultParams: defaultParams,
		HTTPClient:    httpClient,
		UserAgent:     "Nullify-CLI",
	}
}

// Create starts a new cloud agent sandbox via POST /manager/sandboxes.
func (c *Client) Create(ctx context.Context, req CreateRequest) (Sandbox, error) {
	if req.Mode != ModeCoding && req.Mode != ModeSecurity {
		return Sandbox{}, fmt.Errorf("%w: mode must be coding or security", ErrInvalidRequest)
	}
	if strings.TrimSpace(req.Prompt) == "" {
		return Sandbox{}, fmt.Errorf("%w: prompt is required", ErrInvalidRequest)
	}
	var out Sandbox
	err := c.doJSON(ctx, http.MethodPost, "/manager/sandboxes", nil, req, &out)
	return out, err
}

// List fetches sandboxes matching params via GET /manager/sandboxes.
func (c *Client) List(ctx context.Context, params ListParams) (ListResponse, error) {
	q := url.Values{}
	if params.UserID != "" {
		q.Set("userId", params.UserID)
	}
	if params.Status != "" {
		q.Set("status", params.Status)
	}
	if params.Mode != "" {
		q.Set("mode", params.Mode)
	}
	if params.RepositoryID != "" {
		q.Set("repositoryId", params.RepositoryID)
	}
	if params.Limit > 0 {
		q.Set("limit", strconv.Itoa(params.Limit))
	}
	if params.Offset > 0 {
		q.Set("offset", strconv.Itoa(params.Offset))
	}

	raw, err := c.doRaw(ctx, http.MethodGet, "/manager/sandboxes", q, nil)
	if err != nil {
		return ListResponse{}, err
	}
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) > 0 && trimmed[0] == '[' {
		var items []Sandbox
		if err := json.Unmarshal(trimmed, &items); err != nil {
			return ListResponse{}, fmt.Errorf("decode sandbox list: %w", err)
		}
		return ListResponse{Sandboxes: items, Total: len(items)}, nil
	}
	var resp ListResponse
	if err := json.Unmarshal(trimmed, &resp); err != nil {
		return ListResponse{}, fmt.Errorf("decode sandbox list: %w", err)
	}
	return resp, nil
}

// Get fetches one sandbox session via GET /manager/sandboxes/{sessionId}.
func (c *Client) Get(ctx context.Context, sessionID string) (Sandbox, error) {
	if strings.TrimSpace(sessionID) == "" {
		return Sandbox{}, fmt.Errorf("%w: sessionId is required", ErrInvalidRequest)
	}
	var out Sandbox
	route := "/manager/sandboxes/" + url.PathEscape(sessionID)
	err := c.doJSON(ctx, http.MethodGet, route, nil, nil, &out)
	return out, err
}

// Events fetches ordered events after sinceSeq via GET /manager/sandboxes/{sessionId}/events.
func (c *Client) Events(ctx context.Context, sessionID string, sinceSeq uint64, limit int) (EventsResponse, error) {
	if strings.TrimSpace(sessionID) == "" {
		return EventsResponse{}, fmt.Errorf("%w: sessionId is required", ErrInvalidRequest)
	}
	q := url.Values{}
	if sinceSeq > 0 {
		q.Set("sinceSeq", strconv.FormatUint(sinceSeq, 10))
	}
	if limit > 0 {
		q.Set("limit", strconv.Itoa(limit))
	}
	route := "/manager/sandboxes/" + url.PathEscape(sessionID) + "/events"
	raw, err := c.doRaw(ctx, http.MethodGet, route, q, nil)
	if err != nil {
		return EventsResponse{}, err
	}
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) > 0 && trimmed[0] == '[' {
		var events []Event
		if err := json.Unmarshal(trimmed, &events); err != nil {
			return EventsResponse{}, fmt.Errorf("decode sandbox events: %w", err)
		}
		return EventsResponse{Events: events}, nil
	}
	var resp EventsResponse
	if err := json.Unmarshal(trimmed, &resp); err != nil {
		return EventsResponse{}, fmt.Errorf("decode sandbox events: %w", err)
	}
	return resp, nil
}

// SendMessage sends a message or steering instruction via POST /manager/sandboxes/{sessionId}/messages.
func (c *Client) SendMessage(ctx context.Context, sessionID string, req MessageRequest) error {
	if strings.TrimSpace(sessionID) == "" {
		return fmt.Errorf("%w: sessionId is required", ErrInvalidRequest)
	}
	if strings.TrimSpace(req.Content) == "" {
		return fmt.Errorf("%w: content is required", ErrInvalidRequest)
	}
	route := "/manager/sandboxes/" + url.PathEscape(sessionID) + "/messages"
	return c.doJSON(ctx, http.MethodPost, route, nil, req, nil)
}

// Control sends a lifecycle control action via POST /manager/sandboxes/{sessionId}/control.
func (c *Client) Control(ctx context.Context, sessionID string, req ControlRequest) error {
	if strings.TrimSpace(sessionID) == "" {
		return fmt.Errorf("%w: sessionId is required", ErrInvalidRequest)
	}
	switch req.Action {
	case ActionPause, ActionResume, ActionStop, ActionKill:
	default:
		return fmt.Errorf("%w: action must be pause, resume, stop, or kill", ErrInvalidRequest)
	}
	route := "/manager/sandboxes/" + url.PathEscape(sessionID) + "/control"
	return c.doJSON(ctx, http.MethodPost, route, nil, req, nil)
}

// RespondApproval approves or denies a pending gate via POST /manager/sandboxes/{sessionId}/approvals/{approvalId}.
func (c *Client) RespondApproval(ctx context.Context, sessionID, approvalID string, req ApprovalRequest) error {
	if strings.TrimSpace(sessionID) == "" || strings.TrimSpace(approvalID) == "" {
		return fmt.Errorf("%w: sessionId and approvalId are required", ErrInvalidRequest)
	}
	if req.Decision != DecisionApproved && req.Decision != DecisionDenied {
		return fmt.Errorf("%w: decision must be approved or denied", ErrInvalidRequest)
	}
	route := "/manager/sandboxes/" + url.PathEscape(sessionID) + "/approvals/" + url.PathEscape(approvalID)
	return c.doJSON(ctx, http.MethodPost, route, nil, req, nil)
}

// Diff fetches the sandbox workspace diff via GET /manager/sandboxes/{sessionId}/diff.
func (c *Client) Diff(ctx context.Context, sessionID string) (DiffResponse, error) {
	if strings.TrimSpace(sessionID) == "" {
		return DiffResponse{}, fmt.Errorf("%w: sessionId is required", ErrInvalidRequest)
	}
	route := "/manager/sandboxes/" + url.PathEscape(sessionID) + "/diff"
	raw, err := c.doRaw(ctx, http.MethodGet, route, nil, nil)
	if err != nil {
		return DiffResponse{}, err
	}
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) > 0 && trimmed[0] == '{' {
		var out DiffResponse
		if err := json.Unmarshal(trimmed, &out); err != nil {
			return DiffResponse{}, fmt.Errorf("decode sandbox diff: %w", err)
		}
		return out, nil
	}
	return DiffResponse{Diff: string(raw)}, nil
}

// PublishPR publishes a pull request via POST /manager/sandboxes/{sessionId}/publish-pr.
func (c *Client) PublishPR(ctx context.Context, sessionID string, req PublishPRRequest) (PublishPRResponse, error) {
	if strings.TrimSpace(sessionID) == "" {
		return PublishPRResponse{}, fmt.Errorf("%w: sessionId is required", ErrInvalidRequest)
	}
	if strings.TrimSpace(req.Title) == "" {
		return PublishPRResponse{}, fmt.Errorf("%w: title is required", ErrInvalidRequest)
	}
	var out PublishPRResponse
	route := "/manager/sandboxes/" + url.PathEscape(sessionID) + "/publish-pr"
	err := c.doJSON(ctx, http.MethodPost, route, nil, req, &out)
	return out, err
}

func (c *Client) doJSON(ctx context.Context, method, route string, query url.Values, body any, dst any) error {
	raw, err := c.doRaw(ctx, method, route, query, body)
	if err != nil {
		return err
	}
	if dst == nil || len(bytes.TrimSpace(raw)) == 0 {
		return nil
	}
	if err := json.Unmarshal(raw, dst); err != nil {
		return fmt.Errorf("decode response from %s: %w", route, err)
	}
	return nil
}

func (c *Client) apiClient() *api.Client {
	var hc *http.Client
	switch existing := c.HTTPClient.(type) {
	case *http.Client:
		cp := *existing
		hc = &cp
	case nil:
		hc = &http.Client{Timeout: 30 * time.Second}
	default:
		hc = &http.Client{
			Transport: roundTripFunc(existing.Do),
		}
	}

	if c.Host != "" {
		ac := api.NewClient(c.Host, c.Token, c.DefaultParams, api.WithHTTPClient(hc))
		if c.BaseURL != "" {
			ac.BaseURL = strings.TrimRight(c.BaseURL, "/")
		}
		return ac
	}
	return &api.Client{
		BaseURL:       strings.TrimRight(c.BaseURL, "/"),
		Token:         c.Token,
		DefaultParams: c.DefaultParams,
		HTTPClient:    hc,
	}
}

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func (c *Client) doRaw(ctx context.Context, method, route string, query url.Values, body any) ([]byte, error) {
	var bodyBytes []byte
	var contentType string
	if body != nil {
		var err error
		bodyBytes, err = json.Marshal(body)
		if err != nil {
			return nil, fmt.Errorf("encode request for %s: %w", route, err)
		}
		contentType = "application/json"
	}

	_, respBody, _, err := c.apiClient().DoRaw(ctx, method, route, query, bodyBytes, contentType)
	if err != nil {
		var apiErr *apierror.APIError
		if errors.As(err, &apiErr) {
			return nil, &APIError{
				StatusCode: apiErr.StatusCode,
				Route:      route,
				Message:    extractErrorMessage([]byte(apiErr.Message)),
			}
		}
		return nil, fmt.Errorf("request %s: %w", route, err)
	}
	return respBody, nil
}

func extractErrorMessage(body []byte) string {
	var parsed struct {
		Error   string `json:"error"`
		Message string `json:"message"`
	}
	if json.Unmarshal(body, &parsed) == nil {
		if parsed.Message != "" {
			return parsed.Message
		}
		if parsed.Error != "" {
			return parsed.Error
		}
	}
	return strings.TrimSpace(string(body))
}
