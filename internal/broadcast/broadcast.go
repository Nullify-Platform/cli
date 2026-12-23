// Package broadcast connects to the Nullify broadcast WebSocket, which
// carries the live events of chats and agent sessions.
package broadcast

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/coder/websocket"

	"github.com/nullify-platform/cli/internal/instance"
	"github.com/nullify-platform/cli/internal/logger"
)

const (
	// readLimitBytes is the largest message the client reads. Server frames are at most 128 KB.
	readLimitBytes = 1 << 20

	defaultDialTimeout = 30 * time.Second
	pingTimeout        = 10 * time.Second
)

// MaxFrameBytes is the largest websocket frame that Send writes. API Gateway refuses frames over 32 KB.
const MaxFrameBytes = 16 * 1024

// DefaultOrigin is the Origin header that every Nullify Cloud stack accepts.
const DefaultOrigin = "https://app.nullify.ai"

// ErrRefused reports that the server refused the connection after one token refresh.
var ErrRefused = errors.New("the Nullify server refused the live connection")

// TokenSource gives the token for a connection.
type TokenSource interface {
	// Token returns a valid token. It may return a stored token.
	Token(ctx context.Context) (string, error)
	// Refresh returns a new token, ignoring any stored expiry.
	Refresh(ctx context.Context) (string, error)
}

// Conn is a connection to the broadcast WebSocket.
type Conn struct {
	*websocket.Conn
	// Header holds the headers of the handshake answer.
	Header http.Header
}

// Subscription names a topic and the event to continue after.
type Subscription struct {
	RunKind string `json:"runKind"`
	RunID   string `json:"runId"`
	// SinceID continues after this event of the topic.
	SinceID string `json:"sinceId,omitempty"`
	// StartAtLatest starts at the newest event. Only a chat takes it.
	StartAtLatest bool `json:"startAtLatest,omitempty"`
}

// Dialer opens connections to the broadcast WebSocket.
type Dialer struct {
	// URL is the WebSocket URL, see URL.
	URL string
	// Origin is the Origin header, see Origin.
	Origin string
	// UserAgent is the User-Agent header.
	UserAgent string
	// Tokens gives the token for each dial.
	Tokens TokenSource
	// HTTPClient makes the handshake request. It must not add a bearer header.
	HTTPClient *http.Client
	// Log takes the debug lines. When it is nil, the logger of the context does.
	Log *logger.Logger
	// Timeout is the longest wait for one handshake. Zero means 30 seconds.
	Timeout time.Duration
}

// URL returns the broadcast WebSocket URL for a data host, for example acme.nullify.ai.
func URL(dataHost, tenantID string) string {
	base := strings.TrimPrefix(instance.BaseURL(dataHost), "https://")
	return "wss://" + base + "/broadcast?tenantId=" + url.QueryEscape(tenantID)
}

// Origin returns the Origin header for a data host: DefaultOrigin, or the dashboard of a self-hosted install.
func Origin(dataHost string) string {
	if !instance.IsSelfHosted(dataHost) {
		return DefaultOrigin
	}
	dashboard := strings.TrimPrefix(instance.DashboardURL(dataHost), "https://")
	authority, _, _ := strings.Cut(dashboard, "/")
	return "https://" + authority
}

// Dial opens a connection. It refreshes the token once when
// the server refuses it, and returns ErrRefused when the server refuses the new token too.
func (d Dialer) Dial(ctx context.Context) (*Conn, error) {
	token, err := d.Tokens.Token(ctx)
	if err != nil {
		return nil, fmt.Errorf("get token: %w", err)
	}

	conn, status, err := d.dialWith(ctx, token)
	if !refused(status) {
		return conn, err
	}

	token, err = d.Tokens.Refresh(ctx)
	if err != nil {
		return nil, fmt.Errorf("%w (refresh: %w)", ErrRefused, err)
	}
	conn, status, err = d.dialWith(ctx, token)
	if refused(status) {
		return nil, fmt.Errorf("%w (HTTP %d)", ErrRefused, status)
	}
	return conn, err
}

func refused(status int) bool {
	return status == http.StatusUnauthorized || status == http.StatusForbidden
}

func (d Dialer) dialWith(ctx context.Context, token string) (*Conn, int, error) {
	header := http.Header{}
	header.Set("Cookie", "access_token="+url.QueryEscape(token))
	header.Set("Origin", d.Origin)
	if d.UserAgent != "" {
		header.Set("User-Agent", d.UserAgent)
	}

	log := d.Log
	if log == nil {
		log = logger.L(ctx)
	}
	log.Debug("broadcast: dial", logger.String("url", d.URL), logger.String("origin", d.Origin))
	timeout := d.Timeout
	if timeout <= 0 {
		timeout = defaultDialTimeout
	}
	dialCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	conn, resp, err := websocket.Dial(dialCtx, d.URL, &websocket.DialOptions{
		HTTPClient:      d.HTTPClient,
		HTTPHeader:      header,
		CompressionMode: websocket.CompressionDisabled,
	})
	status := 0
	if resp != nil {
		status = resp.StatusCode
		if resp.Body != nil && err != nil {
			_ = resp.Body.Close()
		}
	}
	if err != nil {
		log.Debug("broadcast: dial failed", logger.Int("status", status), logger.Err(err))
		return nil, status, fmt.Errorf("connect to Nullify: %w", err)
	}

	log.Debug("broadcast: connected", logger.Int("status", status))
	conn.SetReadLimit(readLimitBytes)
	return &Conn{Conn: conn, Header: resp.Header}, status, nil
}

// Subscribe asks for the events of a topic.
func (c *Conn) Subscribe(ctx context.Context, topic Subscription) error {
	payload, err := json.Marshal(struct {
		Action string `json:"action"`
		Subscription
	}{"subscribe", topic})
	if err != nil {
		return fmt.Errorf("encode subscribe: %w", err)
	}
	if err := c.Send(ctx, payload); err != nil {
		return fmt.Errorf("subscribe: %w", err)
	}
	return nil
}

// KeepAlive sends a ping at each interval, because the server closes a connection that sends nothing. It closes the
// connection when a ping fails. The function it returns stops it. An interval of zero or less sends no ping.
func (c *Conn) KeepAlive(interval time.Duration) func() {
	if interval <= 0 {
		return func() {}
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		defer close(done)
		ticker := time.NewTicker(interval)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
			}
			sendCtx, cancelSend := context.WithTimeout(ctx, pingTimeout)
			err := c.Send(sendCtx, []byte(`{"action":"ping"}`))
			cancelSend()
			if err != nil {
				_ = c.CloseNow()
				return
			}
		}
	}()
	return func() {
		cancel()
		<-done
	}
}

// Send writes payload as one text message in frames that every Nullify server accepts.
func (c *Conn) Send(ctx context.Context, payload []byte) error {
	w, err := c.Writer(ctx, websocket.MessageText)
	if err != nil {
		return fmt.Errorf("write: %w", err)
	}

	r := bytes.NewReader(payload)
	chunk := make([]byte, MaxFrameBytes)
	for r.Len() > 0 {
		n, _ := r.Read(chunk)
		if _, err := w.Write(chunk[:n]); err != nil {
			_ = w.Close()
			return fmt.Errorf("write: %w", err)
		}
	}
	if err := w.Close(); err != nil {
		return fmt.Errorf("write: %w", err)
	}
	return nil
}
