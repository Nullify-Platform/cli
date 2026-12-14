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

// Bridge is a turn-scoped loopback capability, never a Nullify access token.
type Bridge struct {
	URL    string
	Token  string
	server *http.Server
	done   chan struct{}
}

// StartBridge serves only the supplied defensive handler on loopback.
func StartBridge(ctx context.Context, handler http.Handler) (*Bridge, error) {
	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		return nil, err
	}
	secret := make([]byte, 32)
	if _, err := rand.Read(secret); err != nil {
		_ = listener.Close()
		return nil, err
	}
	b := &Bridge{URL: "http://" + listener.Addr().String() + "/mcp",
		Token: hex.EncodeToString(secret), done: make(chan struct{})}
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
