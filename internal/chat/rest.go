package chat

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
	"time"

	"github.com/nullify-platform/cli/internal/apierror"
)

// REST makes the chat's REST calls to the Nullify API.
type REST struct {
	// BaseURL is the API origin, for example https://api.acme.nullify.ai.
	BaseURL string
	// HTTPClient sends the requests. It adds the bearer token.
	HTTPClient *http.Client
	// Query is the organisation scope that every request carries.
	Query map[string]string
	// UserAgent is the User-Agent header.
	UserAgent string
	// RetryDelay is the first delay between result submission attempts. It doubles for each retry.
	RetryDelay time.Duration
	// Retries is the number of retries of a result submission after a network error or a server error.
	Retries int
}

// maxChatIDLen is the longest chat id that CheckChatID accepts.
const maxChatIDLen = 128

// CheckChatID returns ErrInvalidChatID unless id is 1 to 128 ASCII letters, digits, hyphens and underscores, the
// characters of a chat id. The id goes into URL paths, so "." and "..", slashes and other characters are refused.
func CheckChatID(id string) error {
	if id == "" || len(id) > maxChatIDLen {
		return ErrInvalidChatID
	}
	for _, c := range []byte(id) {
		switch {
		case c >= 'a' && c <= 'z', c >= 'A' && c <= 'Z', c >= '0' && c <= '9', c == '-', c == '_':
		default:
			return ErrInvalidChatID
		}
	}
	return nil
}

// ModelOption is an available model for an interactive chat.
type ModelOption struct {
	ID      string `json:"id"`
	Name    string `json:"name"`
	Default bool   `json:"default"`
}

// SelectModel resolves the requested model against the server catalog.
func (g General) SelectModel(id string) (string, error) {
	if id == "" || id == "auto" {
		return "", nil
	}
	for _, opt := range g.Models {
		if opt.ID == id {
			return id, nil
		}
	}
	return "", fmt.Errorf("model %q unavailable: choose auto or use /model to see available models", SafeLine(id))
}

// General is the user's general chat.
type General struct {
	Models []ModelOption
	ChatID string
	// LocalTools is set when the server runs local tools in this chat.
	LocalTools bool
	// ReviewMode is set when sendMessage accepts Mode ModeReview.
	ReviewMode bool
	// NewChats is set when NewChat can start a new chat.
	NewChats bool
}

// EnsureGeneral returns the user's general chat and creates it when it does not exist.
func (r *REST) EnsureGeneral(ctx context.Context) (General, error) {
	var out struct {
		Models     []ModelOption `json:"models"`
		ChatID     string        `json:"chatId"`
		LocalTools bool          `json:"localTools"`
		ReviewMode bool          `json:"reviewMode"`
		NewChats   bool          `json:"newChats"`
	}
	if err := r.do(ctx, http.MethodPut, r.url("/manager/chat/general", nil), nil, &out); err != nil {
		return General{}, fmt.Errorf("open your Nullify chat: %w", err)
	}
	if err := CheckChatID(out.ChatID); err != nil {
		return General{}, fmt.Errorf("open your Nullify chat: %w: %w", ErrUnexpectedResponse, err)
	}
	return General{Models: out.Models, ChatID: out.ChatID, LocalTools: out.LocalTools, ReviewMode: out.ReviewMode, NewChats: out.NewChats}, nil
}

// NewChat starts a new chat with POST /manager/chat/sessions and returns its id. Call it only when General.NewChats
// is set: an older server does not have the route.
func (r *REST) NewChat(ctx context.Context) (string, error) {
	var out struct {
		ChatID string `json:"chatId"`
	}
	if err := r.do(ctx, http.MethodPost, r.url("/manager/chat/sessions", nil), nil, &out); err != nil {
		return "", fmt.Errorf("start a new Nullify chat: %w", err)
	}
	if err := CheckChatID(out.ChatID); err != nil {
		return "", fmt.Errorf("start a new Nullify chat: %w: %w", ErrUnexpectedResponse, err)
	}
	return out.ChatID, nil
}

// LocalToolResult is the result of one local tool call.
type LocalToolResult struct {
	RequestID string `json:"requestId"`
	Outcome   string `json:"outcome"`
	Output    string `json:"output"`
}

// SubmitResult posts the result of a local tool call. It retries after a network error or a server error. It returns
// ErrCallNotAwaited for HTTP 404 and ErrCallAnswered for HTTP 409.
func (r *REST) SubmitResult(ctx context.Context, chatID, callID string, result LocalToolResult) error {
	if err := CheckChatID(chatID); err != nil {
		return fmt.Errorf("%w: %w", ErrResultNotSent, err)
	}
	body, err := json.Marshal(result)
	if err != nil {
		return fmt.Errorf("encode result: %w", err)
	}
	path := fmt.Sprintf("/manager/chat/sessions/%s/local-tool-calls/", url.PathEscape(chatID)) + url.PathEscape(callID)
	target := r.url(path, nil)

	delay := r.RetryDelay
	for attempt := 0; ; attempt++ {
		err = r.do(ctx, http.MethodPost, target, body, nil)

		var apiErr *apierror.APIError
		switch {
		case err == nil:
			return nil
		case errors.As(err, &apiErr) && apiErr.StatusCode == http.StatusNotFound:
			return ErrCallNotAwaited
		case errors.As(err, &apiErr) && apiErr.StatusCode == http.StatusConflict:
			return ErrCallAnswered
		case errors.As(err, &apiErr) && apiErr.StatusCode < http.StatusInternalServerError:
			return fmt.Errorf("%w: %w", ErrResultNotSent, err)
		case ctx.Err() != nil, attempt >= r.Retries:
			return fmt.Errorf("%w: %w", ErrResultNotSent, err)
		}

		timer := time.NewTimer(delay)
		select {
		case <-timer.C:
		case <-ctx.Done():
			timer.Stop()
			return fmt.Errorf("%w: %w", ErrResultNotSent, err)
		}
		delay *= 2
	}
}

// SessionSummary is one chat in the chat list.
type SessionSummary struct {
	ID        string `json:"id"`
	Title     string `json:"title"`
	UpdatedAt string `json:"updatedAt"`
}

// ListSessions returns one page of the user's chats, newest first, and the token of the next page.
func (r *REST) ListSessions(ctx context.Context, limit int, nextToken string) ([]SessionSummary, string, error) {
	query := url.Values{"limit": {strconv.Itoa(limit)}}
	if nextToken != "" {
		query.Set("nextToken", nextToken)
	}

	var out struct {
		Sessions  []SessionSummary `json:"sessions"`
		NextToken string           `json:"nextToken"`
	}
	if err := r.do(ctx, http.MethodGet, r.url("/manager/chat/sessions", query), nil, &out); err != nil {
		return nil, "", fmt.Errorf("list chats: %w", err)
	}
	return out.Sessions, out.NextToken, nil
}

// HistoryMessage is one message of a chat's history.
type HistoryMessage struct {
	Body      string `json:"body"`
	IsNullify bool   `json:"isNullify"`
	CreatedAt string `json:"createdAt"`
}

// History returns the last messages of a chat, oldest first.
func (r *REST) History(ctx context.Context, chatID string, pageSize int) ([]HistoryMessage, error) {
	messages, _, err := r.HistoryPage(ctx, chatID, 1, pageSize)
	return messages, err
}

// HistoryPage returns one chronological window and reports if there are older messages.
func (r *REST) HistoryPage(ctx context.Context, chatID string, page, pageSize int) ([]HistoryMessage, bool, error) {
	if err := CheckChatID(chatID); err != nil {
		return nil, false, fmt.Errorf("read chat history: %w", err)
	}
	query := url.Values{"pageSize": {strconv.Itoa(pageSize)}}
	if page > 1 {
		query.Set("page", strconv.Itoa(page))
	}
	var out struct {
		Messages []HistoryMessage `json:"messages"`
		HasMore  bool             `json:"hasMore"`
	}
	path := fmt.Sprintf("/manager/chat/sessions/%s/history", url.PathEscape(chatID))
	if err := r.do(ctx, http.MethodGet, r.url(path, query), nil, &out); err != nil {
		return nil, false, fmt.Errorf("read chat history: %w", err)
	}
	return out.Messages, out.HasMore, nil
}

// ChatAction is one server action of a chat.
type ChatAction struct {
	ActionID    string `json:"actionId"`
	DisplayName string `json:"displayName"`
	Description string `json:"description"`
	Severity    string `json:"severity"`
	Status      string `json:"status"`
	ToolName    string `json:"toolName"`
}

// PendingActions returns the server actions of a chat that wait for approval.
func (r *REST) PendingActions(ctx context.Context, chatID string) ([]ChatAction, error) {
	if err := CheckChatID(chatID); err != nil {
		return nil, fmt.Errorf("list approvals: %w", err)
	}
	var out struct {
		Actions []ChatAction `json:"actions"`
	}
	path := fmt.Sprintf("/manager/chat/sessions/%s/actions", url.PathEscape(chatID))
	if err := r.do(ctx, http.MethodGet, r.url(path, nil), nil, &out); err != nil {
		return nil, fmt.Errorf("list approvals: %w", err)
	}

	var pending []ChatAction
	for _, a := range out.Actions {
		if a.Status == "pending" {
			pending = append(pending, a)
		}
	}
	return pending, nil
}

func (r *REST) url(path string, query url.Values) string {
	merged := url.Values{}
	for k, v := range r.Query {
		merged.Set(k, v)
	}
	for k, v := range query {
		merged[k] = v
	}
	if len(merged) == 0 {
		return r.BaseURL + path
	}
	return r.BaseURL + path + "?" + merged.Encode()
}

func (r *REST) do(ctx context.Context, method, target string, body []byte, out any) error {
	var reader io.Reader
	if body != nil {
		reader = bytes.NewReader(body)
	}
	req, err := http.NewRequestWithContext(ctx, method, target, reader)
	if err != nil {
		return err
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if r.UserAgent != "" {
		req.Header.Set("User-Agent", r.UserAgent)
	}

	resp, err := r.HTTPClient.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()

	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return apierror.HandleError(resp)
	}
	if out == nil {
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 64<<10))
		return nil
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 10<<20)).Decode(out); err != nil {
		return fmt.Errorf("%w: %w", ErrUnexpectedResponse, err)
	}
	return nil
}
