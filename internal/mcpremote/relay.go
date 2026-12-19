package mcpremote

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"mime"
	"net/http"
	"sync"
)

const (
	maxMessageBytes  = 16 << 20
	maxReplyBytes    = 32 << 20
	maxConcurrent    = 8
	sessionHeader    = "Mcp-Session-Id"
	protocolHeader   = "MCP-Protocol-Version"
	jsonRPCInternal  = -32603
	jsonRPCParseFail = -32700
)

// Relay copies JSON-RPC messages between stdio and the hosted server's
// Streamable HTTP endpoint. Each line on In is one message; each reply
// message is written to Out as one line.
type Relay struct {
	Client *Client
	In     io.Reader
	Out    io.Writer
	// Log receives relay errors that have no request to answer.
	Log io.Writer

	outMu    sync.Mutex
	stateMu  sync.Mutex
	session  string
	protocol string
}

// Run relays until In ends or ctx is cancelled, then waits for the replies
// still in flight.
func (r *Relay) Run(ctx context.Context) error {
	reader := bufio.NewReaderSize(r.In, 64<<10)
	slots := make(chan struct{}, maxConcurrent)
	var wg sync.WaitGroup
	defer wg.Wait()

	for {
		line, err := readLine(reader)
		if len(bytes.TrimSpace(line)) > 0 {
			select {
			case slots <- struct{}{}:
			case <-ctx.Done():
				return ctx.Err()
			}
			wg.Add(1)
			go func(msg []byte) {
				defer wg.Done()
				defer func() { <-slots }()
				r.handle(ctx, msg)
			}(bytes.TrimSpace(line))
		}
		if errors.Is(err, io.EOF) {
			return nil
		}
		if err != nil {
			return err
		}
	}
}

func readLine(reader *bufio.Reader) ([]byte, error) {
	var line []byte
	for {
		chunk, isPrefix, err := reader.ReadLine()
		line = append(line, chunk...)
		if len(line) > maxMessageBytes {
			return nil, fmt.Errorf("an MCP message is larger than %d bytes", maxMessageBytes)
		}
		if err != nil || !isPrefix {
			return line, err
		}
	}
}

type envelope struct {
	ID     json.RawMessage `json:"id"`
	Method string          `json:"method"`
}

func (r *Relay) handle(ctx context.Context, msg []byte) {
	var head envelope
	if msg[0] == '{' {
		if err := json.Unmarshal(msg, &head); err != nil {
			r.writeError(json.RawMessage("null"), jsonRPCParseFail, "parse error")
			return
		}
	}

	replies, err := r.forward(ctx, msg, head.Method == "initialize")
	if err == nil && len(replies) == 0 && len(head.ID) > 0 && head.Method != "" {
		err = errors.New("the hosted Nullify MCP server sent no reply")
	}
	if err != nil {
		if len(head.ID) > 0 && head.Method != "" {
			r.writeError(head.ID, jsonRPCInternal, err.Error())
			return
		}
		fmt.Fprintf(r.Log, "nullify mcp relay: %v\n", err)
		return
	}
	for _, reply := range replies {
		r.write(reply)
	}
}

// forward posts one message and returns the messages the server replied
// with. A refused token is replaced once: by a refresh, else a new sign-in.
func (r *Relay) forward(ctx context.Context, msg []byte, initialize bool) ([][]byte, error) {
	token, err := r.Client.Token(ctx, "")
	if err != nil {
		return nil, err
	}
	resp, err := r.post(ctx, msg, token)
	if err != nil {
		return nil, err
	}
	if resp.StatusCode == http.StatusUnauthorized {
		resp.Body.Close()
		if token, err = r.Client.Token(ctx, token); err != nil {
			return nil, err
		}
		if resp, err = r.post(ctx, msg, token); err != nil {
			return nil, err
		}
	}
	defer resp.Body.Close()

	switch {
	case resp.StatusCode == http.StatusUnauthorized:
		return nil, errors.New("the hosted Nullify MCP server refused the sign-in (HTTP 401); run 'nullify mcp login'")
	case resp.StatusCode == http.StatusForbidden:
		return nil, errors.New("the hosted Nullify MCP server denied access (HTTP 403)")
	case resp.StatusCode >= 300 && resp.StatusCode < 400:
		return nil, fmt.Errorf("the hosted Nullify MCP server redirected the request (HTTP %d); the relay does not follow redirects", resp.StatusCode)
	case resp.StatusCode == http.StatusAccepted || resp.StatusCode == http.StatusNoContent:
		return nil, nil
	case resp.StatusCode != http.StatusOK:
		return nil, fmt.Errorf("the hosted Nullify MCP server returned HTTP %d", resp.StatusCode)
	}

	if id := resp.Header.Get(sessionHeader); id != "" {
		r.stateMu.Lock()
		r.session = id
		r.stateMu.Unlock()
	}

	replies, err := readReplies(resp)
	if err != nil {
		return nil, err
	}
	if initialize {
		r.rememberProtocol(replies)
	}
	return replies, nil
}

func (r *Relay) post(ctx context.Context, msg []byte, token string) (*http.Response, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, r.Client.Server.String(), bytes.NewReader(msg))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json, text/event-stream")
	req.Header.Set("Authorization", "Bearer "+token)

	r.stateMu.Lock()
	if r.session != "" {
		req.Header.Set(sessionHeader, r.session)
	}
	if r.protocol != "" {
		req.Header.Set(protocolHeader, r.protocol)
	}
	r.stateMu.Unlock()

	resp, err := r.Client.HTTP.Do(req)
	if err != nil {
		return nil, fmt.Errorf("reach the hosted Nullify MCP server: %w", err)
	}
	return resp, nil
}

func readReplies(resp *http.Response) ([][]byte, error) {
	body := io.LimitReader(resp.Body, maxReplyBytes+1)
	mediaType, _, _ := mime.ParseMediaType(resp.Header.Get("Content-Type"))

	if mediaType == "text/event-stream" {
		return readEvents(body)
	}

	data, err := io.ReadAll(body)
	if err != nil {
		return nil, fmt.Errorf("read the hosted Nullify MCP server's reply: %w", err)
	}
	if len(data) > maxReplyBytes {
		return nil, fmt.Errorf("the hosted Nullify MCP server's reply is larger than %d bytes", maxReplyBytes)
	}
	if len(bytes.TrimSpace(data)) == 0 {
		return nil, nil
	}
	reply, err := compact(data)
	if err != nil {
		return nil, err
	}
	return [][]byte{reply}, nil
}

// readEvents returns the data of each server-sent event as one message.
func readEvents(body io.Reader) ([][]byte, error) {
	scanner := bufio.NewScanner(body)
	scanner.Buffer(make([]byte, 64<<10), maxReplyBytes)

	var replies [][]byte
	var data []byte
	flush := func() error {
		if len(data) == 0 {
			return nil
		}
		reply, err := compact(data)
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
		return nil, fmt.Errorf("read the hosted Nullify MCP server's event stream: %w", err)
	}
	if err := flush(); err != nil {
		return nil, err
	}
	return replies, nil
}

func compact(data []byte) ([]byte, error) {
	var out bytes.Buffer
	if err := json.Compact(&out, data); err != nil {
		return nil, errors.New("the hosted Nullify MCP server's reply is not JSON")
	}
	return out.Bytes(), nil
}

func (r *Relay) rememberProtocol(replies [][]byte) {
	for _, reply := range replies {
		var init struct {
			Result struct {
				ProtocolVersion string `json:"protocolVersion"`
			} `json:"result"`
		}
		if json.Unmarshal(reply, &init) == nil && init.Result.ProtocolVersion != "" {
			r.stateMu.Lock()
			r.protocol = init.Result.ProtocolVersion
			r.stateMu.Unlock()
			return
		}
	}
}

func (r *Relay) write(msg []byte) {
	r.outMu.Lock()
	defer r.outMu.Unlock()
	_, _ = r.Out.Write(append(msg, '\n'))
}

func (r *Relay) writeError(id json.RawMessage, code int, message string) {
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
