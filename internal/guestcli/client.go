package guestcli

import (
	"bytes"
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/nullify-platform/cli/internal/logger"
)

const (
	maxRetries       = 3
	retryBackoff     = 500 * time.Millisecond
	approvalInterval = 3 * time.Second
	maxResponseBytes = 32 << 20

	approvalHeader = "X-Nullify-Approval-Id"
)

// Tool is one tool that the gateway offers to this session.
type Tool struct {
	Name           string          `json:"name"`
	Description    string          `json:"description"`
	Category       string          `json:"category,omitempty"`
	Integration    string          `json:"integration,omitempty"`
	ReadOnly       bool            `json:"readOnly"`
	ApprovalPolicy string          `json:"approvalPolicy,omitempty"`
	InputSchema    json.RawMessage `json:"inputSchema,omitempty"`
}

// Integration is the state of one kind of connected product.
type Integration struct {
	Kind      string   `json:"kind"`
	Connected bool     `json:"connected"`
	Providers []string `json:"providers,omitempty"`
	Reason    string   `json:"reason,omitempty"`
}

// Unavailable is a tool that this session cannot use, with the reason.
type Unavailable struct {
	Name     string `json:"name"`
	Category string `json:"category,omitempty"`
	Code     string `json:"code"`
	Reason   string `json:"reason"`
}

// Catalog is what the gateway offers to this session.
type Catalog struct {
	Approvals    bool          `json:"approvals"`
	Tools        []Tool        `json:"tools"`
	Integrations []Integration `json:"integrations"`
	Unavailable  []Unavailable `json:"unavailable"`
}

func (c Catalog) tool(name string) (Tool, error) {
	for _, tool := range c.Tools {
		if tool.Name == name {
			return tool, nil
		}
	}
	for _, tool := range c.Unavailable {
		if tool.Name != name {
			continue
		}
		if tool.Code == codeDisconnected {
			return Tool{}, fmt.Errorf("%w: %s", ErrNotConnected, tool.Reason)
		}
		return Tool{}, fmt.Errorf("%w: %s", ErrNotAllowed, tool.Reason)
	}
	return Tool{}, fmt.Errorf("%w: no tool %q, run 'nullify tools list' for the names", ErrInput, name)
}

func (c Catalog) integration(kind string) Integration {
	for _, integration := range c.Integrations {
		if integration.Kind == kind {
			return integration
		}
	}
	return Integration{Kind: kind}
}

type client struct {
	base string
	http *http.Client
}

func newClient(getenv func(string) string) (*client, error) {
	gateway, err := gatewayFromEnv(getenv)
	if err != nil {
		return nil, err
	}
	return &client{base: gateway.BaseURL(), http: gateway.HTTPClient()}, nil
}

// request is one call of the gateway. A request with read set changes
// nothing, so it is the only kind that is sent again after a failure.
type request struct {
	method string
	path   string
	header http.Header
	body   []byte
	read   bool
}

type response struct {
	status int
	header http.Header
	body   []byte
}

func (r response) ok() bool { return r.status >= 200 && r.status < 300 }

func (c *client) open(ctx context.Context, r request) (*http.Response, error) {
	req, err := http.NewRequestWithContext(ctx, r.method, c.base+r.path, bytes.NewReader(r.body))
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrInput, err)
	}
	for name, values := range r.header {
		req.Header[name] = values
	}
	req.Header.Set("User-Agent", "Nullify-CLI/"+logger.Version)
	return c.http.Do(req)
}

func (c *client) send(ctx context.Context, r request) (response, error) {
	resp, err := c.open(ctx, r)
	if err != nil {
		return response{}, err
	}
	defer func() { _ = resp.Body.Close() }()

	body, err := io.ReadAll(io.LimitReader(resp.Body, maxResponseBytes+1))
	if err != nil {
		return response{}, err
	}
	if len(body) > maxResponseBytes {
		return response{}, fmt.Errorf("%w: the answer is over %d bytes, ask for less", ErrFailed, maxResponseBytes)
	}
	return response{status: resp.StatusCode, header: resp.Header, body: body}, nil
}

// do sends r. It sends a read again after a temporary failure, and sends any
// other request once.
func (c *client) do(ctx context.Context, r request) (response, error) {
	for attempt := 0; ; attempt++ {
		resp, err := c.send(ctx, r)
		if errors.Is(err, ErrFailed) || errors.Is(err, ErrInput) || (err == nil && !temporaryStatus(resp.status)) {
			return resp, err
		}
		if !r.read || attempt == maxRetries {
			return resp, transportError(err, r.read)
		}
		if err := sleep(ctx, retryBackoff<<attempt); err != nil {
			return response{}, err
		}
	}
}

// transportError names what a failed exchange means. A connection that never
// opened sent nothing.
func transportError(err error, read bool) error {
	if err == nil {
		return nil
	}
	var op *net.OpError
	if read || (errors.As(err, &op) && op.Op == "dial") {
		return fmt.Errorf("%w: the tool gateway did not answer: %w", ErrTemporary, err)
	}
	return fmt.Errorf("%w: the tool gateway did not answer: %w", ErrUnknownResult, err)
}

func sleep(ctx context.Context, d time.Duration) error {
	timer := time.NewTimer(d)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-timer.C:
		return nil
	}
}

func (c *client) catalog(ctx context.Context) (Catalog, error) {
	resp, err := c.do(ctx, request{method: http.MethodGet, path: "/tools", read: true})
	if err != nil {
		return Catalog{}, err
	}
	if !resp.ok() {
		return Catalog{}, statusError(resp, true)
	}
	var catalog Catalog
	if err := json.Unmarshal(resp.body, &catalog); err != nil {
		return Catalog{}, fmt.Errorf("%w: read the tool list: %w", ErrFailed, err)
	}
	return catalog, nil
}

// call is one use of a tool.
type call struct {
	tool       string
	args       map[string]any
	read       bool
	cursor     string
	maxBytes   int
	approvalID string
	wait       time.Duration
}

// result is what a command prints for a call.
type result struct {
	Tool       string          `json:"tool,omitempty"`
	Status     string          `json:"status"`
	Output     json.RawMessage `json:"output,omitempty"`
	Truncated  bool            `json:"truncated,omitempty"`
	NextCursor string          `json:"nextCursor,omitempty"`
	ApprovalID string          `json:"approvalId,omitempty"`
	Message    string          `json:"message,omitempty"`
	Continue   string          `json:"continue,omitempty"`

	text string
}

type toolReply struct {
	Status           string `json:"status"`
	Output           string `json:"output"`
	Truncated        bool   `json:"truncated"`
	NextCursor       string `json:"nextCursor"`
	ApprovalRequired bool   `json:"approvalRequired"`
	ApprovalID       string `json:"approvalId"`
	Message          string `json:"message"`
}

// run calls a tool. Only a read has a cursor: to read on after a change would
// make the change again. It waits for an approval for at most the wait time of
// the call, and reads the next pages of a read until maxBytes. When a later
// page fails, it returns the pages before it together with the error.
func (c *client) run(ctx context.Context, in call) (*result, error) {
	if in.cursor != "" && !in.read {
		return nil, fmt.Errorf("%w: %s changes something, so it cannot read on from a cursor", ErrInput, in.tool)
	}
	deadline := time.Now().Add(in.wait)
	reply, err := c.post(ctx, in)
	for err == nil && reply.ApprovalRequired && time.Now().Add(approvalInterval).Before(deadline) {
		in.approvalID = reply.ApprovalID
		if err := sleep(ctx, approvalInterval); err != nil {
			return nil, err
		}
		reply, err = c.post(ctx, in)
	}
	if err != nil {
		return nil, err
	}
	if reply.ApprovalRequired {
		return pendingTool(in, reply)
	}

	pages := []string{reply.Output}
	size := len(reply.Output)
	for in.read && reply.NextCursor != "" && reply.NextCursor != in.cursor && size < in.maxBytes {
		in.cursor = reply.NextCursor
		next, pageErr := c.post(ctx, in)
		if pageErr != nil {
			err = pageErr
			break
		}
		reply = next
		pages = append(pages, reply.Output)
		size += len(reply.Output)
	}
	if !in.read && reply.NextCursor != "" {
		reply.NextCursor, reply.Truncated = "", true
	}
	text := strings.Join(pages, "")
	return &result{
		Tool: in.tool, Status: reply.Status, Output: outputJSON(pages, text), text: text,
		Truncated: reply.Truncated || reply.NextCursor != "", NextCursor: reply.NextCursor,
	}, err
}

func (c *client) post(ctx context.Context, in call) (toolReply, error) {
	body, err := encode(struct {
		Arguments  map[string]any `json:"arguments"`
		Cursor     string         `json:"cursor,omitempty"`
		ApprovalID string         `json:"approvalId,omitempty"`
	}{in.args, in.cursor, in.approvalID})
	if err != nil {
		return toolReply{}, err
	}
	resp, err := c.do(ctx, request{
		method: http.MethodPost, path: "/tools/" + url.PathEscape(in.tool), body: body, read: in.read,
		header: http.Header{"Content-Type": {"application/json"}, "Accept": {"application/json"}},
	})
	if err != nil {
		return toolReply{}, err
	}
	if resp.status == http.StatusForbidden && in.approvalID != "" {
		return toolReply{Status: codeApprovalRequired, ApprovalRequired: true, ApprovalID: in.approvalID, Message: readRefusal(resp).sentence}, nil
	}
	if !resp.ok() {
		return toolReply{}, statusError(resp, in.read)
	}

	var reply toolReply
	if err := json.Unmarshal(resp.body, &reply); err != nil {
		if in.read {
			return toolReply{}, fmt.Errorf("%w: read the answer of %s: %w", ErrFailed, in.tool, err)
		}
		return toolReply{}, fmt.Errorf("%w: read the answer of %s: %w", ErrUnknownResult, in.tool, err)
	}
	if reply.ApprovalRequired {
		reply.ApprovalID = cmp.Or(reply.ApprovalID, in.approvalID)
	}
	return reply, nil
}

func pendingTool(in call, reply toolReply) (*result, error) {
	args, err := encode(in.args)
	if err != nil {
		return nil, err
	}
	next := fmt.Sprintf("nullify tools call %s --args %s --approval-id %s --wait", shellQuote(in.tool), shellQuote(string(args)), shellQuote(reply.ApprovalID))
	return pending(in.tool, reply.ApprovalID, reply.Message, next)
}

func pending(tool, approvalID, message, next string) (*result, error) {
	return &result{Tool: tool, Status: codeApprovalRequired, ApprovalID: approvalID, Message: message, Continue: next},
		fmt.Errorf("%w: %s Nothing was changed. Approval id: %s. After a person approves it, run: %s", ErrApprovalRequired, message, approvalID, next)
}

// outputJSON returns the pages of a tool as one JSON value: the document
// that they form together, a list when each page is a document of its own,
// and a string for any other text.
func outputJSON(pages []string, text string) json.RawMessage {
	if json.Valid([]byte(text)) {
		return json.RawMessage(text)
	}
	documents := make([]json.RawMessage, 0, len(pages))
	for _, page := range pages {
		if json.Valid([]byte(page)) {
			documents = append(documents, json.RawMessage(page))
		}
	}
	var value any = documents
	if len(documents) != len(pages) {
		value = text
	}
	raw, err := encode(value)
	if err != nil {
		return nil
	}
	return raw
}

// encode returns v as compact JSON that keeps <, > and & as they are.
func encode(v any) ([]byte, error) {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(v); err != nil {
		return nil, fmt.Errorf("%w: %w", ErrInput, err)
	}
	return bytes.TrimSpace(buf.Bytes()), nil
}

func shellQuote(s string) string {
	return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'"
}
