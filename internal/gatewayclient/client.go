// Package gatewayclient implements Gateway Transport Mode for the Nullify CLI:
// routing API calls, tool invocations, and stdio MCP over a local 0600 Unix
// socket (NULLIFY_API_GATEWAY_SOCKET) or a strict loopback URL
// (NULLIFY_API_GATEWAY_URL, 127.0.0.1 / [::1] only) without reading
// ~/.nullify/credentials.json.
package gatewayclient

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"mime"
	"net"
	"net/http"
	"net/url"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/nullify-platform/cli/internal/api"
	"github.com/nullify-platform/cli/internal/apierror"
	"github.com/nullify-platform/cli/internal/logger"
)

// Environment variables enabling Gateway Transport Mode.
const (
	EnvSocket     = "NULLIFY_API_GATEWAY_SOCKET"
	EnvURL        = "NULLIFY_API_GATEWAY_URL"
	SessionHeader = "X-Nullify-Agent-Session"

	ToolsPath = "/manager/agent-gateway/v1/tools"
	MCPPath   = "/manager/agent-gateway/v1/mcp"
)

const (
	defaultTimeout   = 2 * time.Minute
	maxBodyBytes     = 16 << 20
	maxMCPMessage    = 16 << 20
	maxMCPReply      = 32 << 20
	maxMCPConcurrent = 8
	sessionHeader    = "Mcp-Session-Id"
	protocolHeader   = "MCP-Protocol-Version"
	jsonRPCInternal  = -32603
	jsonRPCParseFail = -32700
)

var (
	// ErrNotConfigured means neither NULLIFY_API_GATEWAY_SOCKET nor
	// NULLIFY_API_GATEWAY_URL is set.
	ErrNotConfigured = errors.New("gateway transport is not configured")
	// ErrNonLoopbackURL means NULLIFY_API_GATEWAY_URL does not target 127.0.0.1 or [::1].
	ErrNonLoopbackURL = errors.New("NULLIFY_API_GATEWAY_URL must use http:// on 127.0.0.1 or [::1]")
	// ErrInvalidSocket means NULLIFY_API_GATEWAY_SOCKET is empty or invalid.
	ErrInvalidSocket = errors.New("invalid NULLIFY_API_GATEWAY_SOCKET")
)

// Enabled reports whether Gateway Transport Mode is active in the environment.
func Enabled() bool {
	return strings.TrimSpace(os.Getenv(EnvSocket)) != "" || strings.TrimSpace(os.Getenv(EnvURL)) != ""
}

// ValidateLoopbackURL checks that raw is an http:// URL targeting strictly
// 127.0.0.1 or [::1] with no embedded credentials.
func ValidateLoopbackURL(raw string) (*url.URL, error) {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrNonLoopbackURL, err)
	}
	if !strings.EqualFold(u.Scheme, "http") || u.Host == "" || u.User != nil {
		return nil, ErrNonLoopbackURL
	}
	host := u.Hostname()
	if host != "127.0.0.1" && host != "::1" {
		return nil, fmt.Errorf("%w: host %q is not 127.0.0.1 or ::1", ErrNonLoopbackURL, host)
	}
	return u, nil
}

// Client speaks to the Nullify Agent Gateway over a local proxy transport.
type Client struct {
	baseURL    string
	httpClient *http.Client
	socketPath string
	sessionID  string
	query      url.Values
}

// NewFromEnv builds a Client from NULLIFY_API_GATEWAY_SOCKET (preferred) or
// NULLIFY_API_GATEWAY_URL without reading local credential files.
func NewFromEnv() (*Client, error) {
	if sock := strings.TrimSpace(os.Getenv(EnvSocket)); sock != "" {
		return NewFromSocket(sock)
	}
	if rawURL := strings.TrimSpace(os.Getenv(EnvURL)); rawURL != "" {
		return NewFromURL(rawURL)
	}
	return nil, ErrNotConfigured
}

// NewFromSocket builds a Client that routes all HTTP traffic over a Unix domain
// socket.
func NewFromSocket(sockPath string) (*Client, error) {
	sockPath = strings.TrimSpace(sockPath)
	if sockPath == "" {
		return nil, ErrInvalidSocket
	}
	dialer := &net.Dialer{Timeout: 10 * time.Second}
	tr := &http.Transport{
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			return dialer.DialContext(ctx, "unix", sockPath)
		},
		MaxIdleConns:          16,
		IdleConnTimeout:       60 * time.Second,
		ResponseHeaderTimeout: defaultTimeout,
	}
	return &Client{
		baseURL:    "http://nullify-gateway.local",
		socketPath: sockPath,
		httpClient: &http.Client{
			Timeout:   defaultTimeout,
			Transport: tr,
			CheckRedirect: func(*http.Request, []*http.Request) error {
				return http.ErrUseLastResponse
			},
		},
	}, nil
}

// NewFromURL builds a Client targeting a strict loopback URL (127.0.0.1 or [::1]).
func NewFromURL(rawURL string) (*Client, error) {
	u, err := ValidateLoopbackURL(rawURL)
	if err != nil {
		return nil, err
	}
	base := "http://" + u.Host + strings.TrimRight(u.Path, "/")
	tr := http.DefaultTransport.(*http.Transport).Clone()
	tr.Proxy = nil
	return &Client{
		baseURL: base,
		httpClient: &http.Client{
			Timeout:   defaultTimeout,
			Transport: tr,
			CheckRedirect: func(*http.Request, []*http.Request) error {
				return http.ErrUseLastResponse
			},
		},
	}, nil
}

// NewWithHTTPClient builds a Client wrapping an already-configured HTTP client
// and base URL (used for direct authenticated fallback outside gateway mode).
func NewWithHTTPClient(baseURL string, hc *http.Client) *Client {
	if hc == nil {
		hc = &http.Client{Timeout: defaultTimeout}
	}
	return &Client{
		baseURL:    strings.TrimRight(strings.TrimSpace(baseURL), "/"),
		httpClient: hc,
	}
}

// NewSessionClient scopes signed-in REST calls to one live agent session.
func NewSessionClient(baseURL string, hc *http.Client, tenantID, sessionID string, scope map[string]string) *Client {
	c := NewWithHTTPClient(baseURL, hc)
	c.sessionID = sessionID
	c.query = url.Values{}
	for k, v := range scope {
		c.query.Set(k, v)
	}
	c.query.Set("tenantId", tenantID)
	return c
}

// BaseURL returns the base URL used for gateway requests.
func (c *Client) BaseURL() string { return c.baseURL }

// HTTPClient returns the underlying HTTP client.
func (c *Client) HTTPClient() *http.Client { return c.httpClient }

// NewAPIClient returns an *api.Client routed through this gateway client with
// no direct bearer token (the gateway proxy injects upstream credentials).
func (c *Client) NewAPIClient() *api.Client {
	client := api.NewClient("gateway.local", "", map[string]string{}, api.WithHTTPClient(c.httpClient))
	client.BaseURL = c.baseURL
	return client
}

// Tool describes one tool exposed by the agent gateway.
type Tool struct {
	Name        string          `json:"name"`
	Description string          `json:"description,omitempty"`
	InputSchema json.RawMessage `json:"inputSchema,omitempty"`
	Category    string          `json:"category,omitempty"`
	Source      string          `json:"source,omitempty"`
}

// ToolCallResult is the structured result returned by calling a gateway tool.
type ToolCallResult struct {
	ToolName         string          `json:"toolName,omitempty"`
	Status           string          `json:"status,omitempty"`
	Output           string          `json:"output,omitempty"`
	ApprovalRequired bool            `json:"approvalRequired,omitempty"`
	ApprovalID       string          `json:"approvalId,omitempty"`
	Message          string          `json:"message,omitempty"`
	Truncated        bool            `json:"truncated,omitempty"`
	OK               bool            `json:"ok,omitempty"`
	IsError          bool            `json:"isError,omitempty"`
	Result           json.RawMessage `json:"result,omitempty"`
	Content          json.RawMessage `json:"content,omitempty"`
	Error            string          `json:"error,omitempty"`
}

func (c *Client) toolRPC(ctx context.Context, method string, params any) (json.RawMessage, error) {
	msg, err := json.Marshal(map[string]any{"jsonrpc": "2.0", "id": 1, "method": method, "params": params})
	if err != nil {
		return nil, err
	}
	relay := mcpRelay{client: c}
	replies, err := relay.forward(ctx, msg, false)
	if err != nil {
		return nil, err
	}
	for _, reply := range replies {
		var rpc struct {
			ID     json.RawMessage `json:"id"`
			Result json.RawMessage `json:"result"`
			Error  *struct {
				Message string `json:"message"`
			} `json:"error"`
		}
		if err := json.Unmarshal(reply, &rpc); err != nil {
			return nil, err
		}
		if string(rpc.ID) != "1" {
			continue
		}
		if rpc.Error != nil {
			return nil, fmt.Errorf("gateway %s: %s", method, rpc.Error.Message)
		}
		if len(rpc.Result) > 0 {
			return rpc.Result, nil
		}
	}
	return nil, errors.New("gateway returned no matching tool response")
}

// ListTools discovers tools over the session proxy or the signed-in REST API.
func (c *Client) ListTools(ctx context.Context) ([]Tool, json.RawMessage, error) {
	var raw json.RawMessage
	var err error
	if c.sessionID != "" {
		raw, err = c.doJSON(ctx, http.MethodGet, ToolsPath, nil)
	} else {
		raw, err = c.toolRPC(ctx, "tools/list", struct{}{})
	}
	if err != nil {
		return nil, nil, err
	}
	var wrapped struct {
		Tools []Tool `json:"tools"`
	}
	if err := json.Unmarshal(raw, &wrapped); err == nil && wrapped.Tools != nil {
		return wrapped.Tools, raw, nil
	}
	var list []Tool
	if err := json.Unmarshal(raw, &list); err == nil {
		return list, raw, nil
	}
	return nil, raw, fmt.Errorf("decode gateway tools response: unexpected JSON shape")
}

// CallTool invokes one tool over MCP or the session-scoped REST API.
func (c *Client) CallTool(ctx context.Context, name string, input json.RawMessage) (ToolCallResult, json.RawMessage, error) {
	name = strings.TrimSpace(name)
	if name == "" || name == "." || name == ".." || strings.ContainsAny(name, "/\\?#%") {
		return ToolCallResult{}, nil, errors.New("expected a single tool name")
	}
	if len(bytes.TrimSpace(input)) == 0 {
		input = json.RawMessage(`{}`)
	}
	if !json.Valid(input) || bytes.TrimSpace(input)[0] != '{' {
		return ToolCallResult{}, nil, errors.New("tool input must be a JSON object")
	}
	var raw json.RawMessage
	var err error
	if c.sessionID != "" {
		body, marshalErr := json.Marshal(map[string]json.RawMessage{"arguments": input})
		if marshalErr != nil {
			return ToolCallResult{}, nil, marshalErr
		}
		raw, err = c.doJSON(ctx, http.MethodPost, ToolsPath+"/"+url.PathEscape(name), body)
	} else {
		raw, err = c.toolRPC(ctx, "tools/call", map[string]any{"name": name, "arguments": input})
	}
	if err != nil {
		return ToolCallResult{}, nil, err
	}
	var res ToolCallResult
	if err := json.Unmarshal(raw, &res); err != nil {
		return ToolCallResult{}, raw, err
	}
	res.OK = !res.IsError && res.Error == "" && !res.ApprovalRequired
	return res, raw, nil
}

func (c *Client) doJSON(ctx context.Context, method, path string, body []byte) ([]byte, error) {
	var r io.Reader
	if body != nil {
		r = bytes.NewReader(body)
	}
	req, err := http.NewRequestWithContext(ctx, method, c.baseURL+path, r)
	if err != nil {
		return nil, err
	}
	req.Header.Set(SessionHeader, c.sessionID)
	req.URL.RawQuery = c.query.Encode()
	req.Header.Set("Accept", "application/json")
	req.Header.Set("User-Agent", "Nullify-CLI/"+logger.Version)
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}

	resp, err := c.httpClient.Do(req)
	if err != nil {
		return nil, err
	}
	defer func() { _ = resp.Body.Close() }()

	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return nil, apierror.HandleErrorForRoute(resp, path)
	}
	data, err := io.ReadAll(io.LimitReader(resp.Body, maxBodyBytes+1))
	if err != nil {
		return nil, err
	}
	if len(data) > maxBodyBytes {
		return nil, fmt.Errorf("gateway response exceeds %d bytes", maxBodyBytes)
	}
	return data, nil
}

// ServeMCPStdio bridges newline-delimited JSON-RPC MCP messages on in/out to
// POST /manager/agent-gateway/v1/mcp.
func (c *Client) ServeMCPStdio(ctx context.Context, in io.Reader, out, logOut io.Writer) error {
	if logOut == nil {
		logOut = io.Discard
	}
	relay := &mcpRelay{
		client: c,
		in:     in,
		out:    out,
		log:    logOut,
	}
	return relay.run(ctx)
}

type mcpRelay struct {
	client *Client
	in     io.Reader
	out    io.Writer
	log    io.Writer

	outMu    sync.Mutex
	logMu    sync.Mutex
	stateMu  sync.Mutex
	session  string
	protocol string
}

func (r *mcpRelay) run(ctx context.Context) error {
	reader := bufio.NewReaderSize(r.in, 64<<10)
	slots := make(chan struct{}, maxMCPConcurrent)
	var wg sync.WaitGroup
	defer wg.Wait()

	for {
		line, err := readMCPLine(reader)
		if trimmed := bytes.TrimSpace(line); len(trimmed) > 0 {
			select {
			case slots <- struct{}{}:
			case <-ctx.Done():
				return ctx.Err()
			}
			msg := append([]byte(nil), trimmed...)
			wg.Add(1)
			go func() {
				defer wg.Done()
				defer func() { <-slots }()
				r.handle(ctx, msg)
			}()
		}
		if errors.Is(err, io.EOF) {
			return nil
		}
		if err != nil {
			return err
		}
	}
}

func readMCPLine(reader *bufio.Reader) ([]byte, error) {
	var line []byte
	for {
		chunk, isPrefix, err := reader.ReadLine()
		line = append(line, chunk...)
		if len(line) > maxMCPMessage {
			return nil, fmt.Errorf("MCP message exceeds %d bytes", maxMCPMessage)
		}
		if err != nil || !isPrefix {
			return line, err
		}
	}
}

type rpcEnvelope struct {
	ID     json.RawMessage `json:"id"`
	Method string          `json:"method"`
}

func (r *mcpRelay) handle(ctx context.Context, msg []byte) {
	var head rpcEnvelope
	if msg[0] == '{' {
		if err := json.Unmarshal(msg, &head); err != nil {
			r.writeError(json.RawMessage("null"), jsonRPCParseFail, "parse error")
			return
		}
	}
	replies, err := r.forward(ctx, msg, head.Method == "initialize")
	if err == nil && len(replies) == 0 && len(head.ID) > 0 && head.Method != "" {
		err = errors.New("agent gateway MCP endpoint returned no reply")
	}
	if err != nil {
		if len(head.ID) > 0 && head.Method != "" {
			r.writeError(head.ID, jsonRPCInternal, err.Error())
			return
		}
		r.logf("nullify mcp gateway: %v\n", err)
		return
	}
	for _, reply := range replies {
		r.write(reply)
	}
}

func (r *mcpRelay) forward(ctx context.Context, msg []byte, initialize bool) ([][]byte, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, r.client.baseURL+MCPPath, bytes.NewReader(msg))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json, text/event-stream")
	req.Header.Set("User-Agent", "Nullify-CLI/"+logger.Version)

	r.stateMu.Lock()
	if r.session != "" {
		req.Header.Set(sessionHeader, r.session)
	}
	if r.protocol != "" {
		req.Header.Set(protocolHeader, r.protocol)
	}
	r.stateMu.Unlock()

	resp, err := r.client.httpClient.Do(req)
	if err != nil {
		return nil, fmt.Errorf("reach agent gateway MCP endpoint: %w", err)
	}
	defer func() { _ = resp.Body.Close() }()

	switch {
	case resp.StatusCode == http.StatusAccepted || resp.StatusCode == http.StatusNoContent:
		return nil, nil
	case resp.StatusCode < 200 || resp.StatusCode >= 300:
		return nil, fmt.Errorf("agent gateway MCP endpoint returned HTTP %d", resp.StatusCode)
	}

	if id := resp.Header.Get(sessionHeader); id != "" {
		r.stateMu.Lock()
		r.session = id
		r.stateMu.Unlock()
	}

	replies, err := readMCPReplies(resp)
	if err != nil {
		return nil, err
	}
	if initialize {
		for _, reply := range replies {
			var initResp struct {
				Result struct {
					ProtocolVersion string `json:"protocolVersion"`
				} `json:"result"`
			}
			if json.Unmarshal(reply, &initResp) == nil && initResp.Result.ProtocolVersion != "" {
				r.stateMu.Lock()
				r.protocol = initResp.Result.ProtocolVersion
				r.stateMu.Unlock()
				break
			}
		}
	}
	return replies, nil
}

func readMCPReplies(resp *http.Response) ([][]byte, error) {
	body := io.LimitReader(resp.Body, maxMCPReply+1)
	mediaType, _, _ := mime.ParseMediaType(resp.Header.Get("Content-Type"))
	if mediaType == "text/event-stream" {
		return readMCPEvents(body)
	}
	data, err := io.ReadAll(body)
	if err != nil {
		return nil, fmt.Errorf("read agent gateway MCP reply: %w", err)
	}
	if len(data) > maxMCPReply {
		return nil, fmt.Errorf("agent gateway MCP reply exceeds %d bytes", maxMCPReply)
	}
	if len(bytes.TrimSpace(data)) == 0 {
		return nil, nil
	}
	compactReply, err := compactJSON(data)
	if err != nil {
		return nil, err
	}
	return [][]byte{compactReply}, nil
}

func readMCPEvents(body io.Reader) ([][]byte, error) {
	scanner := bufio.NewScanner(body)
	scanner.Buffer(make([]byte, 64<<10), maxMCPReply)
	var replies [][]byte
	var data []byte
	flush := func() error {
		if len(data) == 0 {
			return nil
		}
		reply, err := compactJSON(data)
		if err != nil {
			return err
		}
		replies = append(replies, reply)
		data = nil
		return nil
	}
	for scanner.Scan() {
		line := scanner.Bytes()
		switch {
		case len(line) == 0:
			if err := flush(); err != nil {
				return nil, err
			}
		case bytes.HasPrefix(line, []byte("data:")):
			if len(data) > 0 {
				data = append(data, '\n')
			}
			data = append(data, bytes.TrimPrefix(bytes.TrimPrefix(line, []byte("data:")), []byte(" "))...)
		}
	}
	if err := scanner.Err(); err != nil {
		return nil, err
	}
	if err := flush(); err != nil {
		return nil, err
	}
	return replies, nil
}

func compactJSON(data []byte) ([]byte, error) {
	var out bytes.Buffer
	if err := json.Compact(&out, data); err != nil {
		return nil, errors.New("agent gateway MCP reply is not JSON")
	}
	return out.Bytes(), nil
}

func (r *mcpRelay) logf(format string, args ...any) {
	r.logMu.Lock()
	defer r.logMu.Unlock()
	_, _ = fmt.Fprintf(r.log, format, args...)
}

func (r *mcpRelay) write(msg []byte) {
	r.outMu.Lock()
	defer r.outMu.Unlock()
	_, _ = r.out.Write(append(msg, '\n'))
}

func (r *mcpRelay) writeError(id json.RawMessage, code int, message string) {
	reply, err := json.Marshal(map[string]any{
		"jsonrpc": "2.0",
		"id":      id,
		"error":   map[string]any{"code": code, "message": message},
	})
	if err != nil {
		return
	}
	r.write(reply)
}
