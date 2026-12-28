package gateway

import (
	"bufio"
	"bytes"
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"
)

const (
	// ProviderAnthropic routes requests to the Anthropic Messages endpoint on the AI Gateway.
	ProviderAnthropic Provider = "anthropic"
	// ProviderOpenAI routes requests to the OpenAI Responses endpoint on the AI Gateway.
	ProviderOpenAI Provider = "openai"
	// ProviderFireworks routes requests to the Fireworks Anthropic-compatible Messages endpoint on the AI Gateway.
	ProviderFireworks Provider = "fireworks"
	// ProviderGemini identifies Google Gemini models on the AI Gateway.
	ProviderGemini Provider = "gemini"

	anthropicMessagesPath = "/ai/v1/anthropic/v1/messages"
	fireworksMessagesPath = "/ai/v1/fireworks/v1/messages"
	openaiResponsesPath   = "/ai/v1/openai/v1/responses"
	anthropicVersion      = "2023-06-01"
	defaultMaxTokens      = 8192
	maxErrorBodyBytes     = 256 << 10

	defaultUsageSourceChat  = "cli_chat"
	defaultUsageSourceProxy = "cli_proxy"
	usageSourceHeader       = "X-Nullify-Usage-Source"

	defaultMaxTransientRetries = 3
	defaultRetryBaseDelay      = 500 * time.Millisecond
	maxRetryAfterWait          = 10 * time.Second
)

// responseHeaderTimeout is how long the gateway itself waits for a model provider. A shorter wait here would stop a
// request that the person still pays for.
const responseHeaderTimeout = 10 * time.Minute

// Provider identifies an upstream wire protocol exposed by the Nullify AI Gateway.
type Provider string

// ProviderForModel infers the AI Gateway provider wire format for a model identifier.
func ProviderForModel(model string) Provider {
	m := strings.ToLower(strings.TrimSpace(model))
	switch {
	case strings.HasPrefix(m, "accounts/fireworks/"),
		strings.HasPrefix(m, "fireworks/"):
		return ProviderFireworks
	case strings.HasPrefix(m, "gemini-"),
		strings.HasPrefix(m, "gemini/"),
		strings.HasPrefix(m, "google/gemini-"):
		return ProviderGemini
	case strings.HasPrefix(m, "openai/"),
		strings.HasPrefix(m, "gpt-"),
		strings.HasPrefix(m, "o1"),
		strings.HasPrefix(m, "o3"),
		strings.HasPrefix(m, "o4"),
		strings.HasPrefix(m, "codex"):
		return ProviderOpenAI
	default:
		return ProviderAnthropic
	}
}

// BudgetStatus captures Nullify AI Gateway per-user metering headers.
type BudgetStatus struct {
	Metered                 bool
	Warning                 bool
	DailyRemainingCredits   string
	MonthlyRemainingCredits string
}

// Notice returns a user-facing budget warning string when Warning is active, or empty otherwise.
func (b BudgetStatus) Notice() string {
	if !b.Warning {
		return ""
	}
	var parts []string
	if b.DailyRemainingCredits != "" {
		parts = append(parts, "daily credits remaining: "+b.DailyRemainingCredits)
	}
	if b.MonthlyRemainingCredits != "" {
		parts = append(parts, "monthly credits remaining: "+b.MonthlyRemainingCredits)
	}
	if len(parts) == 0 {
		return "AI budget soft warning reached."
	}
	return "AI budget warning: " + strings.Join(parts, ", ")
}

func parseBudgetHeaders(h http.Header) BudgetStatus {
	return BudgetStatus{
		Metered:                 strings.EqualFold(strings.TrimSpace(h.Get("X-Nullify-Gateway-Metered")), "true"),
		Warning:                 strings.EqualFold(strings.TrimSpace(h.Get("X-Nullify-User-Budget-Warning")), "true"),
		DailyRemainingCredits:   strings.TrimSpace(h.Get("X-Nullify-User-Daily-Remaining-Credits")),
		MonthlyRemainingCredits: strings.TrimSpace(h.Get("X-Nullify-User-Monthly-Remaining-Credits")),
	}
}

// ToolDefinition declares a tool to the model.
type ToolDefinition struct {
	Name        string          `json:"name"`
	Description string          `json:"description"`
	InputSchema json.RawMessage `json:"inputSchema"`
}

// ToolCall is a completed model tool invocation.
type ToolCall struct {
	ID         string          `json:"id"`
	Name       string          `json:"name"`
	Input      json.RawMessage `json:"input"`
	InputError string          `json:"inputError,omitempty"`
}

// ThinkingBlock captures an Anthropic thinking or redacted_thinking content block
// so it can be round-tripped unmodified in assistant conversation history.
type ThinkingBlock struct {
	Type      string `json:"type"`
	Thinking  string `json:"thinking,omitempty"`
	Signature string `json:"signature,omitempty"`
	Data      string `json:"data,omitempty"`
}

// CacheControl marks an Anthropic content block or tool definition for ephemeral prompt caching.
type CacheControl struct {
	Type string `json:"type"`
}

// Usage tracks input, output, and prompt-cache token counts reported by the model.
type Usage struct {
	InputTokens              int `json:"inputTokens"`
	OutputTokens             int `json:"outputTokens"`
	CacheCreationInputTokens int `json:"cacheCreationInputTokens,omitempty"`
	CacheReadInputTokens     int `json:"cacheReadInputTokens,omitempty"`
}

// StreamEventType classifies a streamed event emitted by Client.
type StreamEventType string

const (
	EventTextDelta     StreamEventType = "text_delta"
	EventThinkingDelta StreamEventType = "thinking_delta"
	EventToolDelta     StreamEventType = "tool_delta"
	EventToolUse       StreamEventType = "tool_use"
	EventDone          StreamEventType = "done"
)

// StreamEvent is emitted incrementally as SSE frames arrive from the AI Gateway.
type StreamEvent struct {
	Type       StreamEventType
	Text       string
	ToolCall   *ToolCall
	StopReason string
	Usage      Usage
	Budget     BudgetStatus
}

// TurnResult summarizes one completed streaming LLM call.
type TurnResult struct {
	Text           string
	ThinkingBlocks []ThinkingBlock
	ToolCalls      []ToolCall
	StopReason     string
	Usage          Usage
	Budget         BudgetStatus
	ResponseID     string
}

// AnthropicContentBlock is one block inside an Anthropic message.
type AnthropicContentBlock struct {
	Type         string          `json:"type"`
	Text         string          `json:"text,omitempty"`
	Thinking     string          `json:"thinking,omitempty"`
	Signature    string          `json:"signature,omitempty"`
	Data         string          `json:"data,omitempty"`
	ID           string          `json:"id,omitempty"`
	Name         string          `json:"name,omitempty"`
	Input        json.RawMessage `json:"input,omitempty"`
	ToolUseID    string          `json:"tool_use_id,omitempty"`
	Content      string          `json:"content,omitempty"`
	IsError      bool            `json:"is_error,omitempty"`
	CacheControl *CacheControl   `json:"cache_control,omitempty"`
}

// AnthropicMessage is one message in an Anthropic Messages API request.
type AnthropicMessage struct {
	Role    string                  `json:"role"`
	Content []AnthropicContentBlock `json:"content"`
}

// AnthropicRequest is the payload sent to POST /ai/v1/anthropic/v1/messages.
type AnthropicRequest struct {
	Model     string
	MaxTokens int
	System    string
	Messages  []AnthropicMessage
	Tools     []ToolDefinition
}

// OpenAIRequest is the payload sent to POST /ai/v1/openai/v1/responses.
type OpenAIRequest struct {
	Model           string
	Instructions    string
	Input           []any
	Tools           []ToolDefinition
	MaxOutputTokens int
}

// ClientConfig configures an AI Gateway SSE client.
type ClientConfig struct {
	Tokens *TokenManager
	// ModelURLs sends the calls of each provider to a model relay that adds
	// the credential itself, for example a sandbox guest's loopback relay.
	// When set, the client sends no credential and Tokens is not used.
	ModelURLs      map[Provider]string
	HTTPClient     *http.Client
	UserAgent      string
	UsageSource    string
	MaxRetries     int
	RetryBaseDelay time.Duration
	sleep          func(context.Context, time.Duration) error
}

// Client streams Anthropic Messages and OpenAI Responses over the Nullify AI Gateway.
type Client struct {
	tokens         *TokenManager
	modelURLs      map[Provider]string
	httpClient     *http.Client
	userAgent      string
	usageSource    string
	maxRetries     int
	retryBaseDelay time.Duration
	sleep          func(context.Context, time.Duration) error
}

// NewClient constructs a streaming AI Gateway client using HTTP/2 when supported.
func NewClient(cfg ClientConfig) (*Client, error) {
	if cfg.Tokens == nil && len(cfg.ModelURLs) == 0 {
		return nil, fmt.Errorf("gateway client requires TokenManager or ModelURLs")
	}

	httpClient := cfg.HTTPClient
	if httpClient == nil {
		httpClient = &http.Client{Transport: newGatewayTransport()}
	}

	usageSource := strings.TrimSpace(cfg.UsageSource)
	if usageSource == "" {
		usageSource = defaultUsageSourceChat
	}
	maxRetries := cfg.MaxRetries
	if maxRetries <= 0 {
		maxRetries = defaultMaxTransientRetries
	}
	baseDelay := cfg.RetryBaseDelay
	if baseDelay <= 0 {
		baseDelay = defaultRetryBaseDelay
	}
	sleepFn := cfg.sleep
	if sleepFn == nil {
		sleepFn = sleepContext
	}

	return &Client{
		tokens:         cfg.Tokens,
		modelURLs:      cfg.ModelURLs,
		httpClient:     httpClient,
		userAgent:      cfg.UserAgent,
		usageSource:    usageSource,
		maxRetries:     maxRetries,
		retryBaseDelay: baseDelay,
		sleep:          sleepFn,
	}, nil
}

// newGatewayTransport returns the transport of every model call. The proxy and the chat share it.
func newGatewayTransport() *http.Transport {
	transport := http.DefaultTransport.(*http.Transport).Clone()
	transport.ForceAttemptHTTP2 = true
	transport.ResponseHeaderTimeout = responseHeaderTimeout
	return transport
}

// defaultModel returns the model that the gateway names for a person who chose none.
func (c *Client) defaultModel(ctx context.Context) (string, error) {
	if c.tokens == nil {
		return "", ErrNoModel
	}
	tok, err := c.tokens.Token(ctx)
	if err != nil {
		return "", err
	}
	if len(tok.ServedModels) == 0 {
		return "", ErrNoModel
	}
	return tok.ServedModels[0], nil
}

// StreamAnthropic streams a Messages API turn from /ai/v1/anthropic/v1/messages,
// or from /ai/v1/fireworks/v1/messages when req.Model selects Fireworks.
func (c *Client) StreamAnthropic(ctx context.Context, req AnthropicRequest, onEvent func(StreamEvent)) (TurnResult, error) {
	provider := ProviderForModel(req.Model)
	targetPath := anthropicMessagesPath
	enablePromptCache := true
	if provider == ProviderFireworks {
		targetPath = fireworksMessagesPath
		enablePromptCache = false
	}
	return c.streamMessages(ctx, targetPath, enablePromptCache, req, onEvent)
}

// StreamFireworks streams an Anthropic-compatible Messages API turn from /ai/v1/fireworks/v1/messages.
func (c *Client) StreamFireworks(ctx context.Context, req AnthropicRequest, onEvent func(StreamEvent)) (TurnResult, error) {
	return c.streamMessages(ctx, fireworksMessagesPath, false, req, onEvent)
}

func (c *Client) streamMessages(
	ctx context.Context,
	targetPath string,
	enablePromptCache bool,
	req AnthropicRequest,
	onEvent func(StreamEvent),
) (TurnResult, error) {
	maxTokens := req.MaxTokens
	if maxTokens <= 0 {
		maxTokens = defaultMaxTokens
	}

	messages := req.Messages
	if enablePromptCache {
		messages = withAnthropicPromptCache(req.Messages)
	}

	payload := map[string]any{
		"model":      req.Model,
		"max_tokens": maxTokens,
		"stream":     true,
		"messages":   messages,
	}
	if req.System != "" {
		if enablePromptCache {
			payload["system"] = []map[string]any{{
				"type":          "text",
				"text":          req.System,
				"cache_control": map[string]string{"type": "ephemeral"},
			}}
		} else {
			payload["system"] = req.System
		}
	}
	if len(req.Tools) > 0 {
		tools := make([]map[string]any, 0, len(req.Tools))
		for i, t := range req.Tools {
			schema := t.InputSchema
			if len(schema) == 0 {
				schema = json.RawMessage(`{"type":"object","properties":{}}`)
			}
			toolDef := map[string]any{
				"name":         t.Name,
				"description":  t.Description,
				"input_schema": schema,
			}
			if enablePromptCache && i == len(req.Tools)-1 {
				toolDef["cache_control"] = map[string]string{"type": "ephemeral"}
			}
			tools = append(tools, toolDef)
		}
		payload["tools"] = tools
	}

	body, err := json.Marshal(payload)
	if err != nil {
		return TurnResult{}, fmt.Errorf("marshal anthropic request: %w", err)
	}

	extraHeaders := map[string]string{
		"anthropic-version": anthropicVersion,
	}
	resp, err := c.doStreamRequest(ctx, targetPath, body, extraHeaders)
	if err != nil {
		return TurnResult{}, err
	}
	defer resp.Body.Close()

	budget := parseBudgetHeaders(resp.Header)
	return parseAnthropicSSE(resp.Body, budget, onEvent)
}

func withAnthropicPromptCache(messages []AnthropicMessage) []AnthropicMessage {
	if len(messages) == 0 {
		return messages
	}

	var userIndices []int
	for i, m := range messages {
		if m.Role == "user" {
			userIndices = append(userIndices, i)
		}
	}
	if len(userIndices) < 2 {
		return messages
	}

	targetMsgIdx := userIndices[len(userIndices)-2]
	origBlocks := messages[targetMsgIdx].Content
	targetBlockIdx := -1
	for i := len(origBlocks) - 1; i >= 0; i-- {
		b := origBlocks[i]
		if b.Type == "thinking" || b.Type == "redacted_thinking" {
			continue
		}
		if b.Type == "text" && strings.TrimSpace(b.Text) == "" {
			continue
		}
		targetBlockIdx = i
		break
	}
	if targetBlockIdx < 0 {
		return messages
	}

	cloned := make([]AnthropicMessage, len(messages))
	copy(cloned, messages)
	blocksCopy := make([]AnthropicContentBlock, len(origBlocks))
	copy(blocksCopy, origBlocks)
	blocksCopy[targetBlockIdx].CacheControl = &CacheControl{Type: "ephemeral"}
	cloned[targetMsgIdx].Content = blocksCopy
	return cloned
}

// StreamOpenAI streams a Responses API turn from /ai/v1/openai/v1/responses.
func (c *Client) StreamOpenAI(ctx context.Context, req OpenAIRequest, onEvent func(StreamEvent)) (TurnResult, error) {
	payload := map[string]any{
		"model":  req.Model,
		"stream": true,
		"input":  req.Input,
	}
	if req.Instructions != "" {
		payload["instructions"] = req.Instructions
	}
	if req.MaxOutputTokens > 0 {
		payload["max_output_tokens"] = req.MaxOutputTokens
	}
	if len(req.Tools) > 0 {
		tools := make([]map[string]any, 0, len(req.Tools))
		for _, t := range req.Tools {
			schema := t.InputSchema
			if len(schema) == 0 {
				schema = json.RawMessage(`{"type":"object","properties":{}}`)
			}
			tools = append(tools, map[string]any{
				"type":        "function",
				"name":        t.Name,
				"description": t.Description,
				"parameters":  schema,
			})
		}
		payload["tools"] = tools
	}

	body, err := json.Marshal(payload)
	if err != nil {
		return TurnResult{}, fmt.Errorf("marshal openai request: %w", err)
	}

	resp, err := c.doStreamRequest(ctx, openaiResponsesPath, body, nil)
	if err != nil {
		return TurnResult{}, err
	}
	defer resp.Body.Close()

	budget := parseBudgetHeaders(resp.Header)
	return parseOpenAISSE(resp.Body, budget, onEvent)
}

func (c *Client) doStreamRequest(ctx context.Context, path string, body []byte, extraHeaders map[string]string) (*http.Response, error) {
	refreshedAuth := false
	transientRetries := 0

	for {
		endpoint, bearer, err := c.target(ctx, path, refreshedAuth)
		if err != nil {
			return nil, err
		}
		req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, bytes.NewReader(body))
		if err != nil {
			return nil, fmt.Errorf("create gateway request: %w", err)
		}
		if bearer != "" {
			req.Header.Set("Authorization", "Bearer "+bearer)
		}
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Accept", "text/event-stream")
		req.Header.Set(usageSourceHeader, c.usageSource)
		if c.userAgent != "" {
			req.Header.Set("User-Agent", c.userAgent)
		}
		for k, v := range extraHeaders {
			req.Header.Set(k, v)
		}

		resp, err := c.httpClient.Do(req)
		if err != nil {
			return nil, fmt.Errorf("call ai gateway: %w", err)
		}

		if resp.StatusCode == http.StatusUnauthorized && !refreshedAuth && c.modelURLs == nil {
			_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, maxErrorBodyBytes))
			_ = resp.Body.Close()
			refreshedAuth = true
			continue
		}

		if resp.StatusCode >= 200 && resp.StatusCode < 300 {
			return resp, nil
		}

		errBody, _ := io.ReadAll(io.LimitReader(resp.Body, maxErrorBodyBytes))
		_ = resp.Body.Close()
		classified := classifyGatewayHTTPError(resp.StatusCode, resp.Header, errBody)

		if shouldRetryTransientStatus(resp.StatusCode, classified) && transientRetries < c.maxRetries {
			delay, ok := retryDelayForAttempt(transientRetries, resp.Header.Get("Retry-After"), c.retryBaseDelay)
			if ok {
				transientRetries++
				refreshedAuth = false
				if serr := c.sleep(ctx, delay); serr != nil {
					return nil, serr
				}
				continue
			}
		}

		return nil, classified
	}
}

// target returns the endpoint of an AI Gateway path and the bearer token to
// send. With ModelURLs it returns the relay endpoint of the path's provider
// and no token.
func (c *Client) target(ctx context.Context, path string, refresh bool) (string, string, error) {
	if c.modelURLs != nil {
		provider, rest, _ := strings.Cut(strings.TrimPrefix(path, "/ai/v1/"), "/")
		base, ok := c.modelURLs[Provider(provider)]
		if !ok {
			return "", "", fmt.Errorf("%w: no model relay for provider %q", ErrInvalidProvider, provider)
		}
		endpoint, err := buildGatewayEndpoint(base, "/"+rest)
		return endpoint, "", err
	}

	var tok GatewayToken
	var err error
	if refresh {
		tok, err = c.tokens.Refresh(ctx)
	} else {
		tok, err = c.tokens.Token(ctx)
	}
	if err != nil {
		return "", "", err
	}
	endpoint, err := buildGatewayEndpoint(tok.GatewayURL, path)
	return endpoint, tok.Token, err
}

func shouldRetryTransientStatus(statusCode int, classified error) bool {
	if errors.Is(classified, ErrBudgetExceeded) {
		return false
	}
	switch statusCode {
	case http.StatusTooManyRequests, http.StatusBadGateway, http.StatusServiceUnavailable, 529:
		return true
	default:
		return false
	}
}

func retryDelayForAttempt(attempt int, retryAfterHeader string, baseDelay time.Duration) (time.Duration, bool) {
	if ra := parseRetryAfter(retryAfterHeader); ra > 0 {
		if ra > maxRetryAfterWait {
			return 0, false
		}
		return ra, true
	}
	delay := baseDelay << attempt
	if delay > maxRetryAfterWait {
		delay = maxRetryAfterWait
	}
	return delay, true
}

func sleepContext(ctx context.Context, d time.Duration) error {
	if d <= 0 {
		return ctx.Err()
	}
	timer := time.NewTimer(d)
	defer timer.Stop()
	select {
	case <-timer.C:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

func buildGatewayEndpoint(gatewayURL, targetPath string) (string, error) {
	u, err := url.Parse(strings.TrimSpace(gatewayURL))
	if err != nil || u.Scheme == "" || u.Host == "" {
		return "", fmt.Errorf("invalid gateway url %q", gatewayURL)
	}
	u.Path = joinGatewayPath(u.Path, targetPath)
	u.RawPath = ""
	return u.String(), nil
}

// ErrStreamIncomplete means that the connection ended before the model ended its reply. No tool of the reply runs.
var ErrStreamIncomplete = errors.New("the connection ended before the reply was complete; send the message again")

type sseFrame struct {
	Event string
	Data  string
}

func readSSE(r io.Reader, handle func(sseFrame) error) error {
	br := bufio.NewReaderSize(r, 64*1024)
	var eventName string
	var dataLines []string

	flush := func() error {
		if eventName == "" && len(dataLines) == 0 {
			return nil
		}
		frame := sseFrame{
			Event: eventName,
			Data:  strings.Join(dataLines, "\n"),
		}
		eventName = ""
		dataLines = dataLines[:0]
		return handle(frame)
	}

	for {
		line, err := br.ReadString('\n')
		if err != nil && !errors.Is(err, io.EOF) {
			return err
		}

		line = strings.TrimRight(line, "\r\n")
		if line == "" {
			if ferr := flush(); ferr != nil {
				return ferr
			}
		} else if !strings.HasPrefix(line, ":") {
			field, value, found := strings.Cut(line, ":")
			if found {
				value = strings.TrimPrefix(value, " ")
				switch field {
				case "event":
					eventName = value
				case "data":
					dataLines = append(dataLines, value)
				}
			}
		}

		if errors.Is(err, io.EOF) {
			return flush()
		}
	}
}

func finalizeToolCall(id, name, rawInput string) ToolCall {
	raw := strings.TrimSpace(rawInput)
	if raw == "" {
		return ToolCall{ID: id, Name: name, Input: json.RawMessage("{}")}
	}
	var obj map[string]any
	if !json.Valid([]byte(raw)) || json.Unmarshal([]byte(raw), &obj) != nil || obj == nil {
		return ToolCall{
			ID:         id,
			Name:       name,
			Input:      json.RawMessage("{}"),
			InputError: fmt.Sprintf("truncated or invalid JSON tool arguments for %q", name),
		}
	}
	return ToolCall{ID: id, Name: name, Input: json.RawMessage(raw)}
}

func parseAnthropicSSE(r io.Reader, budget BudgetStatus, onEvent func(StreamEvent)) (TurnResult, error) {
	type activeTool struct {
		id    string
		name  string
		input strings.Builder
	}
	type activeThinking struct {
		blockType string
		thinking  strings.Builder
		signature strings.Builder
		data      string
	}

	var result TurnResult
	result.Budget = budget
	var text strings.Builder
	activeTools := make(map[int]*activeTool)
	toolOrder := make([]int, 0)
	complete := false
	activeThink := make(map[int]*activeThinking)
	thinkOrder := make([]int, 0)

	emit := func(ev StreamEvent) {
		if onEvent != nil {
			ev.Budget = budget
			onEvent(ev)
		}
	}

	err := readSSE(r, func(frame sseFrame) error {
		data := strings.TrimSpace(frame.Data)
		if data == "" || data == "[DONE]" {
			return nil
		}

		var env struct {
			Type    string `json:"type"`
			Index   int    `json:"index"`
			Message struct {
				ID    string `json:"id"`
				Usage struct {
					InputTokens              int `json:"input_tokens"`
					OutputTokens             int `json:"output_tokens"`
					CacheCreationInputTokens int `json:"cache_creation_input_tokens"`
					CacheReadInputTokens     int `json:"cache_read_input_tokens"`
				} `json:"usage"`
			} `json:"message"`
			ContentBlock struct {
				Type      string          `json:"type"`
				ID        string          `json:"id"`
				Name      string          `json:"name"`
				Text      string          `json:"text"`
				Thinking  string          `json:"thinking"`
				Signature string          `json:"signature"`
				Data      string          `json:"data"`
				Input     json.RawMessage `json:"input"`
			} `json:"content_block"`
			Delta struct {
				Type        string `json:"type"`
				Text        string `json:"text"`
				Thinking    string `json:"thinking"`
				Signature   string `json:"signature"`
				PartialJSON string `json:"partial_json"`
				StopReason  string `json:"stop_reason"`
			} `json:"delta"`
			Usage struct {
				InputTokens              int `json:"input_tokens"`
				OutputTokens             int `json:"output_tokens"`
				CacheCreationInputTokens int `json:"cache_creation_input_tokens"`
				CacheReadInputTokens     int `json:"cache_read_input_tokens"`
			} `json:"usage"`
			Error *struct {
				Type    string `json:"type"`
				Message string `json:"message"`
			} `json:"error"`
		}
		if err := json.Unmarshal([]byte(data), &env); err != nil {
			return fmt.Errorf("parse anthropic sse frame: %w", err)
		}

		evType := env.Type
		if evType == "" {
			evType = frame.Event
		}

		switch evType {
		case "message_start":
			result.ResponseID = env.Message.ID
			result.Usage.InputTokens += env.Message.Usage.InputTokens
			result.Usage.OutputTokens += env.Message.Usage.OutputTokens
			result.Usage.CacheCreationInputTokens += env.Message.Usage.CacheCreationInputTokens
			result.Usage.CacheReadInputTokens += env.Message.Usage.CacheReadInputTokens

		case "content_block_start":
			switch env.ContentBlock.Type {
			case "text":
				if env.ContentBlock.Text != "" {
					text.WriteString(env.ContentBlock.Text)
					emit(StreamEvent{Type: EventTextDelta, Text: env.ContentBlock.Text})
				}
			case "thinking":
				at := &activeThinking{blockType: "thinking"}
				if env.ContentBlock.Thinking != "" {
					at.thinking.WriteString(env.ContentBlock.Thinking)
					emit(StreamEvent{Type: EventThinkingDelta, Text: env.ContentBlock.Thinking})
				}
				if env.ContentBlock.Signature != "" {
					at.signature.WriteString(env.ContentBlock.Signature)
				}
				activeThink[env.Index] = at
				thinkOrder = append(thinkOrder, env.Index)
			case "redacted_thinking":
				at := &activeThinking{blockType: "redacted_thinking", data: env.ContentBlock.Data}
				activeThink[env.Index] = at
				thinkOrder = append(thinkOrder, env.Index)
			case "tool_use":
				at := &activeTool{id: env.ContentBlock.ID, name: env.ContentBlock.Name}
				if len(env.ContentBlock.Input) > 0 && string(env.ContentBlock.Input) != "{}" {
					at.input.Write(env.ContentBlock.Input)
				}
				activeTools[env.Index] = at
				toolOrder = append(toolOrder, env.Index)
			}

		case "content_block_delta":
			switch env.Delta.Type {
			case "text_delta":
				if env.Delta.Text != "" {
					text.WriteString(env.Delta.Text)
					emit(StreamEvent{Type: EventTextDelta, Text: env.Delta.Text})
				}
			case "thinking_delta":
				if at, ok := activeThink[env.Index]; ok && env.Delta.Thinking != "" {
					at.thinking.WriteString(env.Delta.Thinking)
					emit(StreamEvent{Type: EventThinkingDelta, Text: env.Delta.Thinking})
				}
			case "signature_delta":
				if at, ok := activeThink[env.Index]; ok && env.Delta.Signature != "" {
					at.signature.WriteString(env.Delta.Signature)
				}
			case "input_json_delta":
				if at, ok := activeTools[env.Index]; ok && env.Delta.PartialJSON != "" {
					at.input.WriteString(env.Delta.PartialJSON)
					emit(StreamEvent{Type: EventToolDelta, Text: env.Delta.PartialJSON})
				}
			}

		case "content_block_stop":
			if at, ok := activeThink[env.Index]; ok {
				result.ThinkingBlocks = append(result.ThinkingBlocks, ThinkingBlock{
					Type:      at.blockType,
					Thinking:  at.thinking.String(),
					Signature: at.signature.String(),
					Data:      at.data,
				})
				delete(activeThink, env.Index)
			}
			if at, ok := activeTools[env.Index]; ok {
				tc := finalizeToolCall(at.id, at.name, at.input.String())
				result.ToolCalls = append(result.ToolCalls, tc)
				delete(activeTools, env.Index)
				emit(StreamEvent{Type: EventToolUse, ToolCall: &tc})
			}

		case "message_delta":
			if env.Delta.StopReason != "" {
				result.StopReason = env.Delta.StopReason
				complete = true
			}
			if env.Usage.InputTokens > 0 {
				result.Usage.InputTokens = env.Usage.InputTokens
			}
			if env.Usage.OutputTokens > 0 {
				result.Usage.OutputTokens = env.Usage.OutputTokens
			}
			if env.Usage.CacheCreationInputTokens > 0 {
				result.Usage.CacheCreationInputTokens = env.Usage.CacheCreationInputTokens
			}
			if env.Usage.CacheReadInputTokens > 0 {
				result.Usage.CacheReadInputTokens = env.Usage.CacheReadInputTokens
			}

		case "message_stop":
			complete = true
			emit(StreamEvent{
				Type:       EventDone,
				StopReason: result.StopReason,
				Usage:      result.Usage,
			})

		case "error":
			if env.Error != nil {
				return fmt.Errorf("anthropic stream error (%s): %s", env.Error.Type, env.Error.Message)
			}
			return fmt.Errorf("anthropic stream error")
		}
		return nil
	})
	if err != nil {
		return TurnResult{}, err
	}

	if !complete {
		return TurnResult{}, ErrStreamIncomplete
	}

	for _, idx := range thinkOrder {
		if at, ok := activeThink[idx]; ok {
			result.ThinkingBlocks = append(result.ThinkingBlocks, ThinkingBlock{
				Type:      at.blockType,
				Thinking:  at.thinking.String(),
				Signature: at.signature.String(),
				Data:      at.data,
			})
		}
	}

	for _, idx := range toolOrder {
		if at, ok := activeTools[idx]; ok {
			tc := finalizeToolCall(at.id, at.name, at.input.String())
			result.ToolCalls = append(result.ToolCalls, tc)
			emit(StreamEvent{Type: EventToolUse, ToolCall: &tc})
		}
	}

	result.Text = text.String()
	return result, nil
}

func parseOpenAISSE(r io.Reader, budget BudgetStatus, onEvent func(StreamEvent)) (TurnResult, error) {
	type activeCall struct {
		id   string
		name string
		args strings.Builder
		done bool
	}

	var result TurnResult
	result.Budget = budget
	var text strings.Builder
	callsByItemID := make(map[string]*activeCall)
	callsByIndex := make(map[int]*activeCall)
	callOrder := make([]*activeCall, 0)
	complete := false

	emit := func(ev StreamEvent) {
		if onEvent != nil {
			ev.Budget = budget
			onEvent(ev)
		}
	}

	finalizeCall := func(ac *activeCall, finalArgs string) {
		if ac == nil || ac.done {
			return
		}
		ac.done = true
		raw := strings.TrimSpace(finalArgs)
		if raw == "" {
			raw = strings.TrimSpace(ac.args.String())
		}
		tc := finalizeToolCall(ac.id, ac.name, raw)
		result.ToolCalls = append(result.ToolCalls, tc)
		emit(StreamEvent{Type: EventToolUse, ToolCall: &tc})
	}

	err := readSSE(r, func(frame sseFrame) error {
		data := strings.TrimSpace(frame.Data)
		if data == "" || data == "[DONE]" {
			return nil
		}

		var env struct {
			Type        string `json:"type"`
			Delta       string `json:"delta"`
			Text        string `json:"text"`
			ItemID      string `json:"item_id"`
			OutputIndex int    `json:"output_index"`
			Arguments   string `json:"arguments"`
			Name        string `json:"name"`
			CallID      string `json:"call_id"`
			Item        struct {
				ID        string `json:"id"`
				Type      string `json:"type"`
				CallID    string `json:"call_id"`
				Name      string `json:"name"`
				Arguments string `json:"arguments"`
			} `json:"item"`
			Response struct {
				ID     string `json:"id"`
				Status string `json:"status"`
				Usage  struct {
					InputTokens        int `json:"input_tokens"`
					OutputTokens       int `json:"output_tokens"`
					InputTokensDetails struct {
						CachedTokens int `json:"cached_tokens"`
					} `json:"input_tokens_details"`
				} `json:"usage"`
				IncompleteDetails struct {
					Reason string `json:"reason"`
				} `json:"incomplete_details"`
				Error *struct {
					Code    string `json:"code"`
					Message string `json:"message"`
				} `json:"error"`
			} `json:"response"`
			Error *struct {
				Code    string `json:"code"`
				Message string `json:"message"`
			} `json:"error"`
		}
		if err := json.Unmarshal([]byte(data), &env); err != nil {
			return fmt.Errorf("parse openai sse frame: %w", err)
		}

		evType := env.Type
		if evType == "" {
			evType = frame.Event
		}

		switch evType {
		case "response.output_text.delta":
			if env.Delta != "" {
				text.WriteString(env.Delta)
				emit(StreamEvent{Type: EventTextDelta, Text: env.Delta})
			}

		case "response.output_item.added":
			if env.Item.Type == "function_call" {
				callID := env.Item.CallID
				if callID == "" {
					callID = env.Item.ID
				}
				ac := &activeCall{id: callID, name: env.Item.Name}
				if env.Item.Arguments != "" {
					ac.args.WriteString(env.Item.Arguments)
				}
				if env.Item.ID != "" {
					callsByItemID[env.Item.ID] = ac
				}
				callsByIndex[env.OutputIndex] = ac
				callOrder = append(callOrder, ac)
			}

		case "response.function_call_arguments.delta":
			ac := callsByItemID[env.ItemID]
			if ac == nil {
				ac = callsByIndex[env.OutputIndex]
			}
			if ac == nil {
				callID := env.CallID
				if callID == "" {
					callID = env.ItemID
				}
				ac = &activeCall{id: callID, name: env.Name}
				if env.ItemID != "" {
					callsByItemID[env.ItemID] = ac
				}
				callsByIndex[env.OutputIndex] = ac
				callOrder = append(callOrder, ac)
			}
			if env.Delta != "" {
				ac.args.WriteString(env.Delta)
				emit(StreamEvent{Type: EventToolDelta, Text: env.Delta})
			}

		case "response.function_call_arguments.done":
			ac := callsByItemID[env.ItemID]
			if ac == nil {
				ac = callsByIndex[env.OutputIndex]
			}
			if ac != nil {
				if env.Name != "" && ac.name == "" {
					ac.name = env.Name
				}
				finalizeCall(ac, env.Arguments)
			}

		case "response.output_item.done":
			if env.Item.Type == "function_call" {
				ac := callsByItemID[env.Item.ID]
				if ac == nil {
					ac = callsByIndex[env.OutputIndex]
				}
				if ac == nil {
					callID := env.Item.CallID
					if callID == "" {
						callID = env.Item.ID
					}
					ac = &activeCall{id: callID, name: env.Item.Name}
					callOrder = append(callOrder, ac)
				}
				finalizeCall(ac, env.Item.Arguments)
			}

		case "response.completed", "response.incomplete":
			complete = true
			result.ResponseID = env.Response.ID
			result.StopReason = cmp.Or(env.Response.IncompleteDetails.Reason, env.Response.Status)
			result.Usage.InputTokens = env.Response.Usage.InputTokens
			result.Usage.OutputTokens = env.Response.Usage.OutputTokens
			result.Usage.CacheReadInputTokens = env.Response.Usage.InputTokensDetails.CachedTokens
			for _, ac := range callOrder {
				finalizeCall(ac, "")
			}
			emit(StreamEvent{
				Type:       EventDone,
				StopReason: result.StopReason,
				Usage:      result.Usage,
			})

		case "response.failed":
			if env.Response.Error != nil {
				return fmt.Errorf("openai response failed (%s): %s", env.Response.Error.Code, env.Response.Error.Message)
			}
			return fmt.Errorf("openai response failed")

		case "error":
			if env.Error != nil {
				return fmt.Errorf("openai stream error (%s): %s", env.Error.Code, env.Error.Message)
			}
			return fmt.Errorf("openai stream error")
		}
		return nil
	})
	if err != nil {
		return TurnResult{}, err
	}

	if !complete {
		return TurnResult{}, ErrStreamIncomplete
	}
	result.Text = text.String()
	return result, nil
}
