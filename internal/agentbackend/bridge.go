// Package agentbackend adapts external coding CLIs to the chat session.
package agentbackend

import (
	"context"
	"crypto/rand"
	"crypto/subtle"
	"encoding/hex"
	"net"
	"net/http"
	"time"
)

// BridgeToolProvider supplies an HTTP MCP handler and the allowlisted tool names exposed on it.
type BridgeToolProvider interface {
	Handler() http.Handler
	Tools() []string
}

// StaticToolProvider pairs an MCP HTTP handler with an explicit tool allowlist.
type StaticToolProvider struct {
	handler http.Handler
	tools   []string
}

// NewStaticToolProvider constructs a BridgeToolProvider from a handler and tool names.
func NewStaticToolProvider(handler http.Handler, tools []string) *StaticToolProvider {
	return &StaticToolProvider{
		handler: handler,
		tools:   append([]string(nil), tools...),
	}
}

// Handler returns the underlying MCP HTTP handler.
func (p *StaticToolProvider) Handler() http.Handler { return p.handler }

// Tools returns a copy of the allowlisted tool names.
func (p *StaticToolProvider) Tools() []string { return append([]string(nil), p.tools...) }

// Bridge is a turn-scoped loopback capability, never a Nullify access token.
type Bridge struct {
	URL    string
	Token  string
	Tools  []string
	server *http.Server
	done   chan struct{}
}

// StartBridge serves only the supplied defensive handler on loopback.
func StartBridge(ctx context.Context, handler http.Handler) (*Bridge, error) {
	return StartBridgeWithProvider(ctx, NewStaticToolProvider(handler, nil))
}

// StartBridgeWithProvider serves the supplied MCP tool provider on loopback with
// constant-time bearer verification, host pinning, and Origin rejection.
func StartBridgeWithProvider(ctx context.Context, provider BridgeToolProvider) (*Bridge, error) {
	var handler http.Handler
	var tools []string
	if provider != nil {
		handler = provider.Handler()
		tools = provider.Tools()
	}
	if handler == nil {
		handler = http.NotFoundHandler()
	}

	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		return nil, err
	}
	secret := make([]byte, 32)
	if _, err := rand.Read(secret); err != nil {
		_ = listener.Close()
		return nil, err
	}
	b := &Bridge{
		URL:   "http://" + listener.Addr().String() + "/mcp",
		Token: hex.EncodeToString(secret),
		Tools: tools,
		done:  make(chan struct{}),
	}
	b.server = &http.Server{
		ReadHeaderTimeout: 5 * time.Second,
		IdleTimeout:       30 * time.Second,
		BaseContext:       func(net.Listener) context.Context { return ctx },
		Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.Host != listener.Addr().String() || r.URL.Path != "/mcp" || r.Header.Get("Origin") != "" ||
				subtle.ConstantTimeCompare([]byte(r.Header.Get("Authorization")), []byte("Bearer "+b.Token)) != 1 {
				http.Error(w, "forbidden", http.StatusForbidden)
				return
			}
			r.Body = http.MaxBytesReader(w, r.Body, 1<<20)
			handler.ServeHTTP(w, r)
		}),
	}
	go func() {
		defer close(b.done)
		_ = b.server.Serve(listener)
	}()
	return b, nil
}

// Close revokes the capability and closes active connections.
func (b *Bridge) Close() {
	_ = b.server.Close()
	<-b.done
}
